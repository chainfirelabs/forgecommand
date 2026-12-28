"""Stored API keys for hosted API connections (Stage 17b.2, D-027, D-038, D-040).

A **key** is a named record: the hosts it may be sent to (one to eight host names), an optional stated expiry date, where its value is read from, and its versions.  The value of a
key is never kept in the controller's settings, a log, the audit trail, route evidence, a command's output, the dashboard, an error message or a backup (the encrypted source keeps
ciphertext in the database, which a backup may contain; the controller key that decrypts it is never in a backup).

Three sources, each read **fresh at every use** (nothing is cached; a new value applies to the next call):

* ``systemd``: ``$CREDENTIALS_DIRECTORY/forgecommand-key-<name>``, a credential of the controller's service.  The controller cannot write it: rotating it means replacing the
  credential and restarting the service, then asking the controller to test the value it now sees.
* ``encrypted``: each version is ciphertext in the controller database, sealed under the controller key (``credentials.ControllerKey``) with labels of its own, and tagged with the key's
  name and the version's id, so a row cannot be moved to another key or version.  A database restored on another machine cannot decrypt it; the key must be entered again there.
* ``openbao``: a KV version 2 secret (mount, path, field) in a key store that speaks the OpenBao/Vault-compatible HTTP API, reached over HTTPS with AppRole (``openbao.py``).  The
  controller keeps the number of the KV version it uses; a rotation switches to a newer one only after it is proved.

``resolve`` returns the value (wrapped, so it cannot be printed by accident) and an opaque **version id** that is recorded with each route, never the value: the id of an encrypted version,
``kv<number>`` for a KV version, and for a systemd credential a keyed fingerprint of the value (``HMAC(controller key, label, value)``, truncated).

Rotation stores the new value as PENDING, has the caller prove it (one small authenticated call per connection that uses the key), and only when every proof passes switches the current
version and retires the old one (ciphertext wiped, metadata kept).  If any proof fails the pending version is discarded and nothing changes.

Everything fails closed: an unknown key, a host the key does not allow, a missing or damaged controller key, a changed ciphertext, a credential that is missing or too open, or a store that
does not answer gives a plain ``KeyUnavailable`` (what failed, why it matters, what to do next); the value is not in the message.
"""
from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import re
import secrets as token_source
import sqlite3
import stat
import threading
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Mapping

from . import __version__
from . import credentials as cred

from . import credentials as cred
from .key_rules import (  # noqa: F401 - the rules live in key_rules; they are re-exported for the callers of the key store
    ENTERED_VIA, ENTRY_LIMIT_PER_HOUR, EXPIRY_WARNING_DAYS, HOST, MAX_HOSTS, MAX_VALUE_BYTES, NAME, PRESENCE, SECRETS_LIST, SOURCES, VALUE, KeyInvalid, StoredKeyError, checked_expiry, checked_hosts,
    checked_name, checked_openbao_ref, checked_value, days_until,
)
from .key_rules import checked_purpose, checked_ssh_value, ssh_public_key

POLICY = "stored-keys-1"
CREDENTIAL_PREFIX = "forgecommand-key-"
ENCRYPTION_LABEL = b"forgecommand-apikey-enc"
MAC_LABEL = b"forgecommand-apikey-mac"
FINGERPRINT_LABEL = b"forgecommand-apikey-fingerprint"


class KeyUnavailable(StoredKeyError):
    """A key whose value cannot be read right now (or may not go where it was asked to go).  The call that needed it does not happen."""

    def __init__(self, message: str, *, code: str = "KEY_UNAVAILABLE") -> None:
        super().__init__(message)
        self.code = code


class RotationFailed(StoredKeyError):
    """The new value did not pass its proof, so nothing changed.  ``failures`` names each connection and the fixed cause."""

    def __init__(self, message: str, failures: list[str]) -> None:
        super().__init__(message)
        self.failures = failures


class Secret:
    """A key's value on its way to the one call that sends it.  It cannot be printed, pickled, logged or put in JSON by accident: ``reveal()`` is the only way to the text."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        object.__setattr__(self, "_value", value)

    def reveal(self) -> str:
        return self._value

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("a secret cannot be changed")

    def __repr__(self) -> str:
        return "<secret>"

    __str__ = __repr__

    def __reduce__(self) -> Any:
        raise TypeError("a secret cannot be copied out")

    def __len__(self) -> int:
        return len(self._value)

    def __bool__(self) -> bool:
        return bool(self._value)

    def __format__(self, spec: str) -> str:
        return "<secret>"


@dataclass(frozen=True)
class Resolved:
    value: Secret
    version_id: str
    source: str


@dataclass(frozen=True)
class KeyInfo:
    name: str
    source: str
    source_ref: Mapping[str, Any]
    hosts: tuple[str, ...]
    expires_on: str | None
    current_version: str | None
    pending_version: str | None
    refused_version: str | None
    refused_at: str | None
    created_at: str
    created_by: str
    updated_at: str
    updated_by: str
    purpose: str = "api"            # what the key is for: `api` (sent to a provider's host) or `ssh` (signs in to a machine); each refuses the other's use

    @property
    def refused_now(self) -> bool:
        """Whether a refusal by the provider still applies.  For an encrypted or key-store key it applies to the version in use; a systemd credential's version is only known by reading it, so a
        recorded refusal stands until it is cleared (``refusal_for_use`` clears one whose credential has changed)."""
        return self.refused_version is not None and (self.source == "systemd" or self.refused_version == self.current_version)

    def view(self) -> dict[str, Any]:
        """What may be shown of a key anywhere: never a value."""
        return {"name": self.name, "purpose": self.purpose, "source": self.source, "source_ref": dict(self.source_ref), "hosts": list(self.hosts), "expires_on": self.expires_on,
                "version": self.current_version, "pending_version": self.pending_version, "refused": self.refused_now,
                "refused_at": self.refused_at, "created_at": self.created_at, "updated_at": self.updated_at, "updated_by": self.updated_by}


# ===================================================================================================== sealing (the encrypted source)
def _subkeys(key: bytes) -> tuple[bytes, bytes]:
    return hmac.new(key, ENCRYPTION_LABEL, hashlib.sha256).digest(), hmac.new(key, MAC_LABEL, hashlib.sha256).digest()


def _tag(mac_key: bytes, name: str, version_id: str, nonce: bytes, ciphertext: bytes) -> bytes:
    """The tag covers the key's name and the version id: a row cannot be moved to another key or version."""
    return hmac.new(mac_key, b"v1" + name.encode("utf-8") + b"\0" + version_id.encode("utf-8") + b"\0" + nonce + ciphertext, hashlib.sha256).digest()


def seal(key: bytes, name: str, version_id: str, value: str, *, nonce: bytes | None = None) -> dict[str, Any]:
    enc_key, mac_key = _subkeys(key)
    plain = value.encode("utf-8")
    nonce = nonce if nonce is not None else token_source.token_bytes(16)
    ciphertext = bytes(a ^ b for a, b in zip(plain, cred._keystream(enc_key, nonce, len(plain))))
    return {"enc_version": 1, "nonce_hex": nonce.hex(), "ciphertext_hex": ciphertext.hex(), "tag_hex": _tag(mac_key, name, version_id, nonce, ciphertext).hex()}


def unseal(key: bytes, name: str, version_id: str, record: Mapping[str, Any]) -> str:
    """The value, after the tag has been verified in constant time.  Any problem (a version we do not know, a bad length, the wrong controller key, a row of another key or version, a
    changed byte) is ``KeyUnavailable`` with no detail about the bytes."""
    try:
        if int(record["enc_version"]) != 1:
            raise ValueError("version")
        nonce, ciphertext, tag = bytes.fromhex(record["nonce_hex"]), bytes.fromhex(record["ciphertext_hex"]), bytes.fromhex(record["tag_hex"])
        if len(nonce) != 16 or not 1 <= len(ciphertext) <= MAX_VALUE_BYTES or len(tag) != 32:
            raise ValueError("shape")
    except (KeyError, TypeError, ValueError):
        raise KeyUnavailable(f"The stored key `{name}` is unreadable, so it was not used. Enter it again: forgecommand secrets rotate {name}", code="KEY_DAMAGED") from None
    enc_key, mac_key = _subkeys(key)
    if not hmac.compare_digest(_tag(mac_key, name, version_id, nonce, ciphertext), tag):
        raise KeyUnavailable(f"The stored key `{name}` does not match this controller's key (the controller key file may have been replaced, the database may have come from another machine, or "
                             f"the record may have been changed), so it was not used. Enter it again: forgecommand secrets rotate {name}", code="KEY_MISMATCH")
    return bytes(a ^ b for a, b in zip(ciphertext, cred._keystream(enc_key, nonce, len(ciphertext)))).decode("utf-8", "replace")


def verify_seal(key: bytes, name: str, version_id: str, record: Mapping[str, Any]) -> None:
    """The same checks as ``unseal`` on the tag and the shape, without decrypting anything (for the pages that only need to know a key can be read here)."""
    try:
        if int(record["enc_version"]) != 1:
            raise ValueError("version")
        nonce, ciphertext, tag = bytes.fromhex(record["nonce_hex"]), bytes.fromhex(record["ciphertext_hex"]), bytes.fromhex(record["tag_hex"])
        if len(nonce) != 16 or not 1 <= len(ciphertext) <= MAX_VALUE_BYTES or len(tag) != 32:
            raise ValueError("shape")
    except (KeyError, TypeError, ValueError):
        raise KeyUnavailable(f"The stored key `{name}` is unreadable. Enter it again: forgecommand secrets rotate {name}", code="KEY_DAMAGED") from None
    _enc, mac_key = _subkeys(key)
    if not hmac.compare_digest(_tag(mac_key, name, version_id, nonce, ciphertext), tag):
        raise KeyUnavailable(f"The stored key `{name}` does not match this controller's key. Enter it again: forgecommand secrets rotate {name}", code="KEY_MISMATCH")


def fingerprint(key: bytes, name: str, value: str) -> str:
    """The version id of a systemd credential: a keyed fingerprint, so the id says when the value changed without helping anyone find it."""
    return "f" + hmac.new(key, FINGERPRINT_LABEL + b"\0" + name.encode("utf-8") + b"\0" + value.encode("utf-8"), hashlib.sha256).hexdigest()[:12]


# ===================================================================================================== the store
class KeyStore:
    """Metadata and versions in the controller database, and the three sources.  ``openbao`` is a function returning the key store setting (``keys.openbao``) read now, or ``None``;
    ``bao`` replaces the key store client (tests).  Reads need no write access: a read-only database works for ``get``, ``all`` and ``status``."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None, state_dir: str | Path | None = None, environ: Mapping[str, str] | None = None,
                 openbao: Callable[[], Mapping[str, Any] | None] | None = None, bao: Any | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))
        self.state_dir = Path(state_dir) if state_dir is not None else Path(database.path).parent
        self._controller_key = cred.ControllerKey(self.state_dir)
        self._environ = os.environ if environ is None else environ
        self._openbao = openbao or (lambda: None)
        self._bao = bao
        self._write = threading.Lock()

    # ---- helpers
    def now(self) -> datetime:
        return self._clock().astimezone(UTC)

    def _stamp(self) -> str:
        return self.now().replace(microsecond=0).isoformat()

    def today(self) -> date:
        return self.now().date()

    def _audit(self, connection: Any, actor: str, event_type: str, reason: str, **details: Any) -> None:
        self.db.audit(connection, actor=actor[:128] or "controller", event_type=event_type, reason=reason[:300], controller_version=__version__, policy_version=POLICY,
                      details=details, correlation={"outcome_class": "SUCCEEDED"})

    @staticmethod
    def _info(row: Any, pending: str | None) -> KeyInfo:
        return KeyInfo(row["name"], row["source"], json.loads(row["source_ref_json"]), tuple(json.loads(row["hosts_json"])), row["expires_on"], row["current_version"], pending,
                       row["refused_version"], row["refused_at"], row["created_at"], row["created_by"], row["updated_at"], row["updated_by"], row["purpose"])

    @staticmethod
    def _value_check(purpose: str) -> Callable[[Any], str]:
        return checked_ssh_value if purpose == "ssh" else checked_value

    # ---- reading the records
    def all(self) -> list[KeyInfo]:
        pending = {row["name"]: row["version_id"] for row in self.db.query("SELECT name,version_id FROM api_key_versions WHERE state='PENDING'")}
        return [self._info(row, pending.get(row["name"])) for row in self.db.query("SELECT * FROM api_keys ORDER BY name")]

    def get(self, name: str) -> KeyInfo | None:
        rows = self.db.query("SELECT * FROM api_keys WHERE name=?", (name,))
        if not rows:
            return None
        pending = self.db.query("SELECT version_id FROM api_key_versions WHERE name=? AND state='PENDING'", (name,))
        return self._info(rows[0], pending[0]["version_id"] if pending else None)

    def require(self, name: str) -> KeyInfo:
        info = self.get(name)
        if info is None:
            raise KeyUnavailable(f"There is no stored key called `{name}`, so nothing was sent. See the keys with: {SECRETS_LIST}", code="KEY_UNKNOWN")
        return info

    def versions(self, name: str) -> list[dict[str, Any]]:
        """The history of a key's versions (ids, states, who and how); never a value."""
        rows = self.db.query("SELECT version_id,state,created_at,created_by,entered_via,presence,activated_at,retired_at FROM api_key_versions WHERE name=? ORDER BY row_id DESC LIMIT 50", (name,))
        return [dict(row) for row in rows]

    def sealed_ok(self, name: str) -> None:
        """For an encrypted key: raises ``KeyUnavailable`` unless the current version is present and its tag verifies under this machine's controller key.  Nothing is decrypted."""
        row = self._version_row(name, "CURRENT")
        if row is None or row["ciphertext_hex"] is None:
            raise KeyUnavailable(f"The stored key `{name}` has no value in this database. Enter it: forgecommand secrets rotate {name}", code="KEY_MISSING")
        verify_seal(self._key_bytes(create=False, name=name), name, row["version_id"], row)

    def allows(self, name: str, host: str) -> bool:
        info = self.get(name)
        return info is not None and host.lower() in info.hosts

    # ---- status
    def status(self, info: KeyInfo) -> dict[str, Any]:
        """``{state, words, fix}`` for one key from durable facts only (no value is read): ``refused``, ``expired``, ``expiring`` or ``ok``."""
        days = days_until(info.expires_on, self.today())
        if info.refused_now:
            return {"state": "refused", "days_left": days, "words": f"the provider refused the stored key `{info.name}`", "fix": f"forgecommand secrets rotate {info.name}"}
        if days is not None and days < 0:
            return {"state": "expired", "days_left": days, "words": f"the stored key `{info.name}` passed its stated expiry on {info.expires_on}", "fix": f"forgecommand secrets rotate {info.name}"}
        if days is not None and days <= EXPIRY_WARNING_DAYS:
            return {"state": "expiring", "days_left": days, "words": f"the stored key `{info.name}` reaches its stated expiry on {info.expires_on} ({days} day{'s' if days != 1 else ''} left)",
                    "fix": f"forgecommand secrets rotate {info.name}"}
        return {"state": "ok", "days_left": days, "words": f"the stored key `{info.name}` is in order", "fix": None}

    def _forget_refusal(self, name: str, stale: str) -> None:
        try:
            self.clear_refused(name, actor="controller", only_version=stale, why="the credential or version changed; the refusal no longer applies to it")
        except Exception:  # noqa: BLE001 - a read-only view (Status) cannot write; the refusal is out of date either way
            pass

    def refusal_for_use(self, name: str, host: str, purpose: str = "api") -> tuple[str, str] | None:
        """``(code, plain words)`` when a connection to ``host`` may not use this key right now, from durable facts (no network): the key does not exist, it is not bound to ``host``, or the
        provider refused the version in use.  A refusal that was recorded against a version that has since been replaced is cleared here.  ``None`` when the key may be used."""
        info = self.get(name)
        if info is None:
            return ("KEY_UNKNOWN", f"the stored key `{name}` does not exist (see the keys: {SECRETS_LIST})")
        if info.purpose != purpose:
            return ("KEY_PURPOSE", self._purpose_words(info, purpose))
        if host.lower() not in info.hosts:
            return ("KEY_HOST", f"the stored key `{name}` is bound to {', '.join(info.hosts)}, not to {host}; enter it again for the new host: forgecommand secrets rotate {name} --host {host}")
        if info.refused_version is None:
            return None
        if info.source == "systemd":            # the credential may have been replaced and the service restarted since: compare what is there now with what was refused
            try:
                now = fingerprint(self._key_bytes(create=False, name=name), name, self._read_systemd(name))
            except KeyUnavailable:
                now = info.refused_version
            if now != info.refused_version:
                self._forget_refusal(name, info.refused_version)
                return None
        elif info.refused_version != info.current_version:
            self._forget_refusal(name, info.refused_version)
            return None
        return ("KEY_REFUSED", f"the provider refused the stored key `{name}`. Replace it: forgecommand secrets rotate {name}")

    # ---- the controller key
    def _key_bytes(self, *, create: bool, name: str) -> bytes:
        try:
            return self._controller_key.load(create=create)
        except cred.KeyUnavailable:
            raise KeyUnavailable(f"The controller key file is missing or unreadable, so the stored key `{name}` cannot be decrypted and was not used. Restore the file from your own copy of the "
                                 f"controller's state directory, or enter the key again: forgecommand secrets rotate {name}", code="CONTROLLER_KEY") from None

    # ---- reading a value (fresh, every time)
    def _read_systemd(self, name: str) -> str:
        directory = self._environ.get("CREDENTIALS_DIRECTORY")
        credential = CREDENTIAL_PREFIX + name
        fix = f"Give the controller's service the credential `{credential}` (LoadCredential={credential}:<file> in its unit), restart it, then run: forgecommand secrets test {name}"
        if not directory:
            raise KeyUnavailable(f"The stored key `{name}` is read from a systemd credential, and this process was given none. {fix}", code="CREDENTIAL_MISSING")
        path = os.path.join(directory, credential)
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)      # (a named pipe put there must not make the read wait)
        except OSError as exc:
            what = "is missing" if exc.errno in {errno.ENOENT, errno.ELOOP} else "cannot be opened"
            raise KeyUnavailable(f"The systemd credential `{credential}` {what}, so the stored key `{name}` was not used. {fix}", code="CREDENTIAL_MISSING") from None
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid() or info.st_size > MAX_VALUE_BYTES + 2:
                raise KeyUnavailable(f"The systemd credential `{credential}` is not a regular file of at most 4 KiB owned by the controller's user that nobody else can read, so the stored key `{name}` was not used. {fix}", code="CREDENTIAL_UNSAFE")
            data = os.read(descriptor, MAX_VALUE_BYTES + 3)
        finally:
            os.close(descriptor)
        try:
            return checked_value(data.decode("utf-8"))
        except (UnicodeDecodeError, KeyInvalid):
            raise KeyUnavailable(f"The systemd credential `{credential}` is empty or is not a key (visible characters, no spaces, at most 4 KiB), so the stored key `{name}` was not used. {fix}",
                                 code="CREDENTIAL_UNSAFE") from None

    def _version_row(self, name: str, state: str) -> Any:
        rows = self.db.query("SELECT * FROM api_key_versions WHERE name=? AND state=?", (name, state))
        return rows[0] if rows else None

    def _read_encrypted(self, name: str, row: Any) -> str:
        if row is None or row["ciphertext_hex"] is None:
            raise KeyUnavailable(f"The stored key `{name}` has no value in this database (it was never entered here, or it was retired), so it was not used. Enter it: forgecommand secrets rotate {name}",
                                 code="KEY_MISSING")
        return unseal(self._key_bytes(create=False, name=name), name, row["version_id"], row)

    def _bao_client(self) -> tuple[Any, Mapping[str, Any]]:
        config = self._openbao()
        if not config:
            raise KeyUnavailable("No key store is set up on this controller, so a key kept there cannot be read. A key store is set at the workstation: forgecommand secrets store set --help",
                                 code="STORE_NOT_SET")
        from . import openbao
        return (self._bao or openbao.shared_client(config, self.state_dir, self)), config

    def _read_openbao(self, name: str, info: KeyInfo, version: str | None) -> tuple[str, str]:
        client, config = self._bao_client()
        number = None
        wanted = version or info.current_version
        if wanted:
            match = re.fullmatch(r"kv([0-9]{1,9})", wanted)
            if match is None:
                raise KeyUnavailable(f"The stored key `{name}` has no version recorded in the key store, so it was not used. Check it: forgecommand secrets test {name}", code="KEY_MISSING")
            number = int(match.group(1))
        ref = info.source_ref
        value, got = client.read(ref["mount"], ref["path"], ref["field"], number, name=name)
        return checked_value(value), f"kv{got}"

    @staticmethod
    def _purpose_words(info: KeyInfo, wanted: str) -> str:
        if wanted == "api":
            return (f"the stored key `{info.name}` is an SSH key (it signs in to a machine), not an API key, so it is never sent to a provider. Use a key made for the provider "
                    "(see the keys: " + SECRETS_LIST + ")")
        return (f"the stored key `{info.name}` is an API key (it goes to a provider's host), not an SSH key, so it is never used to sign in to a machine. Store an SSH key for it: "
                "forgecommand secrets add machine-key --purpose ssh --source encrypted --host ssh.example.test")

    def resolve(self, name: str, *, host: str | None = None, purpose: str = "api") -> Resolved:
        """The key's current value and its version id, read now.  With ``host``, a host the key does not allow is refused before the value is read.  A key is used only for what it was stored
        for: an SSH key is never an API key and an API key is never an SSH key."""
        info = self.require(name)
        if info.purpose != purpose:
            raise KeyUnavailable(self._purpose_words(info, purpose) + ". Nothing was sent.", code="KEY_PURPOSE")
        if host is not None and host.lower() not in info.hosts:
            raise KeyUnavailable(f"The stored key `{name}` may not be sent to {host}: it is bound to {', '.join(info.hosts)}. Nothing was sent. Connect to one of those hosts, or enter the key again "
                                 f"for the new host: forgecommand secrets rotate {name} --host {host}", code="HOST_NOT_ALLOWED")
        if info.source == "systemd":
            value = self._read_systemd(name)
            return Resolved(Secret(self._shaped(info, value)), fingerprint(self._key_bytes(create=False, name=name), name, value), "systemd")
        if info.source == "encrypted":
            row = self._version_row(name, "CURRENT")
            return Resolved(Secret(self._shaped(info, self._read_encrypted(name, row))), str(row["version_id"]), "encrypted")
        value, version_id = self._read_openbao(name, info, None)
        return Resolved(Secret(self._shaped(info, value)), version_id, "openbao")

    def _shaped(self, info: KeyInfo, value: str) -> str:
        """An SSH key's value is checked to be the Ed25519 key the fallback uses whenever it is read; an API key's value needs no more than it already had."""
        if info.purpose == "ssh":
            try:
                ssh_public_key(value)
            except KeyInvalid:
                raise KeyUnavailable(f"The stored key `{info.name}` is not an unencrypted Ed25519 SSH key, so it was not used. Store it again: forgecommand secrets rotate {info.name}", code="KEY_DAMAGED") from None
        return value

    def resolve_pending(self, name: str) -> Resolved:
        """The value of a key's pending version (the one a rotation is proving)."""
        info = self.require(name)
        if info.pending_version is None:
            raise KeyUnavailable(f"The stored key `{name}` has no pending version.", code="KEY_MISSING")
        if info.source == "encrypted":
            return Resolved(Secret(self._shaped(info, self._read_encrypted(name, self._version_row(name, "PENDING")))), info.pending_version, "encrypted")
        if info.source == "systemd":
            value = self._read_systemd(name)
            return Resolved(Secret(self._shaped(info, value)), fingerprint(self._key_bytes(create=False, name=name), name, value), "systemd")
        value, version_id = self._read_openbao(name, info, info.pending_version)
        return Resolved(Secret(self._shaped(info, value)), version_id, "openbao")

    # ---- the key store (OpenBao) for writing and for looking at the newest version
    def _bao_write(self, info: KeyInfo, value: str, name: str) -> str:
        client, _config = self._bao_client()
        ref = info.source_ref
        return f"kv{client.write(ref['mount'], ref['path'], ref['field'], value, name=name)}"

    def _bao_latest(self, info: KeyInfo | Mapping[str, Any], name: str) -> str:
        client, _config = self._bao_client()
        ref = info.source_ref if isinstance(info, KeyInfo) else info
        return f"kv{client.latest_version(ref['mount'], ref['path'], name=name)}"

    # ---- adding
    def add(self, name: str, *, source: str, hosts: Any, expires_on: Any = None, source_ref: Any = None, value: str | None = None, actor: str, entered_via: str, presence: str | None,
            purpose: str = "api") -> KeyInfo:
        """Create a key.  ``encrypted`` needs a value; ``systemd`` takes none (the credential must already be readable here); ``openbao`` takes one only to write it to the store.
        Nothing is stored unless the value can be read back the way it will be read at every use."""
        name = checked_name(name)
        if source not in SOURCES:
            raise KeyInvalid(f"The key source {str(source)[:30]!r} is not one this controller knows. The sources are: {', '.join(SOURCES)}. Nothing was changed.")
        purpose = checked_purpose(purpose)
        hosts = checked_hosts(hosts, purpose)
        expires_on = checked_expiry(expires_on)
        check = self._value_check(purpose)
        if entered_via not in ENTERED_VIA or (presence is not None and presence not in PRESENCE):
            raise KeyInvalid("How the key was entered is not recorded in a form this controller knows. Nothing was changed.")
        ref: dict[str, str] = {}
        if source == "openbao":
            ref = checked_openbao_ref(source_ref)
        elif source_ref:
            raise KeyInvalid(f"A {source} key has no mount, path or field. Nothing was changed.")
        if source == "encrypted":
            value = check(value)
        elif source == "systemd" and value is not None:
            raise KeyInvalid(f"A systemd key cannot be typed here: the controller cannot write a service credential. Put the value in the credential `{CREDENTIAL_PREFIX}{name}` and restart the "
                             "service. Nothing was changed.")
        elif value is not None:
            value = check(value)
        with self._write:
            if self.get(name) is not None:
                raise KeyInvalid(f"There is already a stored key called `{name}`. To put a new value in it: forgecommand secrets rotate {name}. Nothing was changed.")
            if source == "openbao":
                owner = self.db.query("SELECT name FROM api_keys WHERE source='openbao' AND source_ref_json=?", (json.dumps(ref, sort_keys=True),))
                if owner:
                    raise KeyInvalid(f"The key store secret {ref['mount']}/{ref['path']} (field {ref['field']}) already belongs to the stored key `{owner[0]['name']}`, and a secret belongs to one key only, "
                                     "so it cannot be bound to other hosts. Use that key, or choose another path. Nothing was changed.")
            stamp = self._stamp()
            version_id: str
            row_extra: dict[str, Any] = {}
            info = KeyInfo(name, source, ref, tuple(hosts), expires_on, None, None, None, None, stamp, actor, stamp, actor, purpose)
            if source == "encrypted":
                version_id = "e" + token_source.token_hex(6)
                row_extra = seal(self._key_bytes(create=True, name=name), name, version_id, str(value))
            elif source == "systemd":
                found = self._read_systemd(name)           # the credential must be readable by this process now
                version_id = fingerprint(self._key_bytes(create=True, name=name), name, found)
            else:
                if value is not None:           # a typed value is written to a path nothing holds yet: it never replaces a secret that is already there
                    try:
                        self._bao_latest(ref, name)
                    except KeyUnavailable as exc:
                        if exc.code != "STORE_MISSING":
                            raise
                    else:
                        raise KeyInvalid(f"The key store already holds a secret at {ref['mount']}/{ref['path']}, so a typed value would replace it. Choose a path that is not in use, or add the key "
                                         "without a value to use what is there (at the workstation: forgecommand secrets add). Nothing was changed.")
                version_id = self._bao_write(info, str(value), name) if value is not None else self._bao_latest(ref, name)
                self._read_openbao(name, KeyInfo(name, source, ref, tuple(hosts), expires_on, version_id, None, None, None, stamp, actor, stamp, actor, purpose), version_id)   # readable the way it will be used
            try:
                with self.db.transaction() as connection:
                    connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,expires_on,current_version,created_at,created_by,updated_at,updated_by,purpose) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                                       (name, source, json.dumps(ref, sort_keys=True), json.dumps(hosts), expires_on, version_id, stamp, actor[:128], stamp, actor[:128], purpose))
                    connection.execute(
                        """INSERT INTO api_key_versions(name,version_id,state,enc_version,nonce_hex,ciphertext_hex,tag_hex,created_at,created_by,entered_via,presence,activated_at)
                           VALUES(?,?,'CURRENT',?,?,?,?,?,?,?,?,?)""",
                        (name, version_id, row_extra.get("enc_version"), row_extra.get("nonce_hex"), row_extra.get("ciphertext_hex"), row_extra.get("tag_hex"), stamp, actor[:128], entered_via, presence, stamp))
                    self._audit(connection, actor, "API_KEY_ADDED", f"the stored key {name} was added", name=name, source=source, hosts=hosts, expires_on=expires_on, version=version_id,
                                entered_via=entered_via, presence=presence, purpose=purpose)
            except sqlite3.IntegrityError:
                raise self._in_progress(name) from None
        return self.require(name)

    @staticmethod
    def _in_progress(name: str) -> StoredKeyError:
        return StoredKeyError(f"Another change to the stored key `{name}` is in progress or has just finished (or its key store secret is already in use), so nothing was changed. "
                              f"See where it stands with `forgecommand secrets show {name}`, then try again.")

    # ---- rotating
    def begin_rotation(self, name: str, *, value: str | None, hosts: Any = None, actor: str, entered_via: str, presence: str | None) -> tuple[KeyInfo, str, list[str] | None]:
        """Put the new value in place as PENDING and return ``(key, pending version id, new hosts or None)``.  Nothing else changes.  A change of hosts needs the value (typed, or for a
        systemd key the credential the controller now reads): changing where a key may go is a new decision about the key, so it is proved again."""
        info = self.require(name)
        new_hosts = checked_hosts(hosts, info.purpose) if hosts else None
        if new_hosts is not None and new_hosts == list(info.hosts):
            new_hosts = None
        if info.source == "systemd" and value is not None:
            raise KeyInvalid(f"A systemd key cannot be typed here. Replace the credential `{CREDENTIAL_PREFIX}{name}`, restart the service, then run: forgecommand secrets rotate {name}. Nothing was changed.")
        if info.source == "systemd" and new_hosts is not None and entered_via != "command-line":
            raise KeyInvalid(f"Where the systemd key `{name}` may be sent is changed only at the workstation, because no value is typed to prove the decision. At the workstation run: "
                             f"forgecommand secrets rotate {name} {' '.join('--host ' + host for host in new_hosts)}. Nothing was changed.")
        if new_hosts is not None and value is None and info.source != "systemd":
            raise KeyInvalid(f"Changing the hosts of `{name}` changes where its value may be sent, so the value must be entered again: forgecommand secrets rotate {name} "
                             f"{' '.join('--host ' + host for host in new_hosts)} (then type the value). Nothing was changed.")
        if info.source == "encrypted":
            if value is None:
                raise KeyInvalid("A stored key's new value must be entered to rotate it (type it at the prompt, or pipe it in). Nothing was changed.")
            value = self._value_check(info.purpose)(value)
        if info.source == "openbao" and value is not None:
            value = self._value_check(info.purpose)(value)
        with self._write:
            info = self.require(name)
            if info.pending_version is not None:
                self._discard(name, info.pending_version, actor, "a new rotation started")
                info = self.require(name)
            stamp = self._stamp()
            if info.source == "encrypted":
                version_id = "e" + token_source.token_hex(6)
                sealed = seal(self._key_bytes(create=True, name=name), name, version_id, str(value))
                try:
                    with self.db.transaction() as connection:
                        connection.execute(
                            """INSERT INTO api_key_versions(name,version_id,state,enc_version,nonce_hex,ciphertext_hex,tag_hex,created_at,created_by,entered_via,presence)
                               VALUES(?,?,'PENDING',?,?,?,?,?,?,?,?)""",
                            (name, version_id, sealed["enc_version"], sealed["nonce_hex"], sealed["ciphertext_hex"], sealed["tag_hex"], stamp, actor[:128], entered_via, presence))
                        self._audit(connection, actor, "API_KEY_ROTATION_STARTED", f"a new value for the stored key {name} was entered", name=name, version=version_id, entered_via=entered_via, presence=presence)
                except sqlite3.IntegrityError:
                    raise self._in_progress(name) from None
                return self.require(name), version_id, new_hosts
            if info.source == "systemd":
                seen = self._read_systemd(name)
                version_id = fingerprint(self._key_bytes(create=True, name=name), name, seen)
                if version_id == info.current_version and new_hosts is None:
                    raise KeyInvalid(f"The controller still sees the same value for `{name}` as before, so there is nothing new to prove. Replace the credential `{CREDENTIAL_PREFIX}{name}`, restart "
                                     f"the service, then run: forgecommand secrets rotate {name}. Nothing was changed.")
            else:
                if value is not None:
                    version_id = self._bao_write(info, str(value), name)
                else:
                    version_id = self._bao_latest(info, name)
                    if version_id == info.current_version:
                        raise KeyInvalid(f"The key store holds no newer version of `{name}` than the one in use ({version_id}). Put the new key in the store, or type it here: forgecommand secrets "
                                         f"rotate {name} (then type the value). Nothing was changed.")
            if version_id == info.current_version:       # the value is unchanged and only the hosts are being changed (proved again): there is no second version to hold
                return info, version_id, new_hosts
            try:
                with self.db.transaction() as connection:
                    connection.execute("DELETE FROM api_key_versions WHERE name=? AND version_id=? AND state IN ('DISCARDED','RETIRED')", (name, version_id))
                    connection.execute("INSERT INTO api_key_versions(name,version_id,state,created_at,created_by,entered_via,presence) VALUES(?,?,'PENDING',?,?,?,?)",
                                       (name, version_id, stamp, actor[:128], "source" if value is None else entered_via, presence))
                    self._audit(connection, actor, "API_KEY_ROTATION_STARTED", f"a new version of the stored key {name} was put in place", name=name, version=version_id, entered_via=entered_via,
                                presence=presence)
            except sqlite3.IntegrityError:
                raise self._in_progress(name) from None
            return self.require(name), version_id, new_hosts

    def _discard(self, name: str, version_id: str, actor: str, why: str) -> None:
        with self.db.transaction() as connection:
            changed = connection.execute(
                "UPDATE api_key_versions SET state='DISCARDED',enc_version=NULL,nonce_hex=NULL,ciphertext_hex=NULL,tag_hex=NULL,retired_at=? WHERE name=? AND version_id=? AND state='PENDING'",
                (self._stamp(), name, version_id)).rowcount
            if changed:
                self._audit(connection, actor, "API_KEY_VERSION_DISCARDED", f"a pending version of the stored key {name} was discarded: {why}", name=name, version=version_id)

    def discard_pending(self, name: str, version_id: str, *, actor: str, why: str) -> None:
        with self._write:
            self._discard(name, version_id, actor, why)

    def commit_rotation(self, name: str, version_id: str, *, hosts: list[str] | None, expires_on: Any = "unchanged", actor: str,
                        required_hosts: Callable[[Any], list[str]] | None = None) -> KeyInfo:
        """Switch to the pending version and retire the old one (its ciphertext is wiped; its metadata stays).  One transaction.  ``required_hosts`` is given the open connection and returns the
        hosts the key's users are at *now*; each must be among the hosts the key will have, so a connection moved by another process after the proof began is not left outside them."""
        try:
            return self._commit_rotation(name, version_id, hosts, expires_on, actor, required_hosts)
        except sqlite3.IntegrityError:
            raise self._in_progress(name) from None

    def _commit_rotation(self, name: str, version_id: str, hosts: list[str] | None, expires_on: Any, actor: str, required_hosts: Callable[[Any], list[str]] | None) -> KeyInfo:
        stamp = self._stamp()
        expiry = checked_expiry(expires_on) if expires_on != "unchanged" else "unchanged"
        with self._write, self.db.transaction() as connection:
            row = connection.execute("SELECT * FROM api_keys WHERE name=?", (name,)).fetchone()
            if row is None:
                raise StoredKeyError(f"There is no stored key called `{name}`. Nothing was switched.")
            if required_hosts is not None:
                final = hosts if hosts is not None else json.loads(row["hosts_json"])
                outside = sorted({host for host in required_hosts(connection) if host not in final})
                if outside:
                    raise StoredKeyError(f"A connection of `{name}` is now at {', '.join(outside)}, which would be outside the hosts the key will have ({', '.join(final)}), so nothing was switched. "
                                         f"Keep that host among the hosts, then run the rotation again: forgecommand secrets rotate {name}")
            old = row["current_version"]
            if version_id != old:
                pending = connection.execute("SELECT 1 FROM api_key_versions WHERE name=? AND version_id=? AND state='PENDING'", (name, version_id)).fetchone()
                if pending is None:
                    raise StoredKeyError(f"The pending version of `{name}` is no longer there, so nothing was switched. Run the rotation again: forgecommand secrets rotate {name}")
                connection.execute("UPDATE api_key_versions SET state='RETIRED',enc_version=NULL,nonce_hex=NULL,ciphertext_hex=NULL,tag_hex=NULL,retired_at=? WHERE name=? AND state='CURRENT'", (stamp, name))
                connection.execute("UPDATE api_key_versions SET state='CURRENT',activated_at=? WHERE name=? AND version_id=? AND state='PENDING'", (stamp, name, version_id))
            connection.execute("UPDATE api_keys SET current_version=?,refused_version=NULL,refused_at=NULL,updated_at=?,updated_by=?,hosts_json=?,expires_on=? WHERE name=?",
                               (version_id, stamp, actor[:128], json.dumps(hosts) if hosts is not None else row["hosts_json"], row["expires_on"] if expiry == "unchanged" else expiry, name))
            self._audit(connection, actor, "API_KEY_ROTATED", f"the stored key {name} now uses a new version", name=name, was_version=old, version=version_id, hosts_changed=hosts is not None,
                        hosts=hosts if hosts is not None else json.loads(row["hosts_json"]))
        return self.require(name)

    # ---- the provider's verdict
    def mark_refused(self, name: str, version_id: str) -> None:
        """A provider refused this version (401 or 403): the entries that use it stay unavailable until a new version is in place (or ``secrets test`` shows it works again)."""
        stamp = self._stamp()
        try:
            with self.db.transaction() as connection:
                changed = connection.execute("UPDATE api_keys SET refused_version=?,refused_at=? WHERE name=? AND refused_version IS NOT ?", (version_id, stamp, name, version_id)).rowcount
                if changed:
                    self._audit(connection, "controller", "API_KEY_REFUSED_BY_PROVIDER", f"a provider refused the stored key {name}", name=name, version=version_id)
        except Exception:  # noqa: BLE001 - recording the refusal is visibility; the call has already failed
            return

    def clear_refused(self, name: str, *, actor: str, only_version: str | None = None, why: str | None = None) -> bool:
        """Forget a recorded refusal.  With ``only_version`` only that (stale) refusal is cleared, never one recorded against a newer version meanwhile."""
        with self.db.transaction() as connection:
            if only_version is None:
                changed = connection.execute("UPDATE api_keys SET refused_version=NULL,refused_at=NULL WHERE name=? AND refused_version IS NOT NULL", (name,)).rowcount
            else:
                changed = connection.execute("UPDATE api_keys SET refused_version=NULL,refused_at=NULL WHERE name=? AND refused_version=?", (name, only_version)).rowcount
            if changed:
                self._audit(connection, actor, "API_KEY_REFUSAL_CLEARED", f"the refusal recorded against the stored key {name} was cleared: " + (why or "the provider accepted the key again"), name=name)
        return bool(changed)

    # ---- removing
    def remove(self, name: str, *, actor: str, before_delete: Callable[[Any], None] | None = None) -> dict[str, Any]:
        """Delete a key and all its versions.  ``before_delete`` is called inside the write transaction (SQLite's write lock is held, so no settings write can land meanwhile) with its
        connection and may raise to refuse; the key is looked at again there, so a concurrent removal is a plain refusal rather than a second audit row."""
        self.require(name)
        with self._write, self.db.transaction() as connection:
            rows = connection.execute("SELECT source,current_version FROM api_keys WHERE name=?", (name,)).fetchall()
            if not rows:
                raise StoredKeyError(f"There is no stored key called `{name}` (it may already have been removed). Refresh the list. Nothing was changed.")
            if before_delete is not None:
                before_delete(connection)
            connection.execute("DELETE FROM api_key_versions WHERE name=?", (name,))
            connection.execute("DELETE FROM api_keys WHERE name=?", (name,))
            self._audit(connection, actor, "API_KEY_REMOVED", f"the stored key {name} was removed", name=name, source=rows[0]["source"], last_version=rows[0]["current_version"])
        return {"name": name, "removed": True}

    # ---- the entry limit for the Admin page
    def entry_attempts(self, account_id: str) -> int:
        since = (self.now().replace(microsecond=0) - timedelta(hours=1)).isoformat()
        rows = self.db.query("SELECT COUNT(*) n FROM api_key_entry_attempts WHERE account_id=? AND attempted_at>?", (account_id, since))
        return int(rows[0]["n"])

    def settle_attempt(self, account_id: str) -> None:
        """The attempt that has just been counted was accepted (it still counts toward the limit)."""
        with self.db.transaction() as connection:
            connection.execute("UPDATE api_key_entry_attempts SET outcome='ACCEPTED' WHERE attempt_id=(SELECT MAX(attempt_id) FROM api_key_entry_attempts WHERE account_id=?)", (account_id,))

    def note_attempt(self, account_id: str, outcome: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO api_key_entry_attempts(account_id,attempted_at,outcome) VALUES(?,?,?)", (account_id, self._stamp(), outcome))
            old = (self.now() - timedelta(days=2)).replace(microsecond=0).isoformat()
            connection.execute("DELETE FROM api_key_entry_attempts WHERE attempted_at<?", (old,))
