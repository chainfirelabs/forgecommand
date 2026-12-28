"""The rules for stored keys that need no database and no secret (Stage 17b.2, D-027, D-040): names, hosts, dates, values, key store references and the key store setting.

Pure: it validates and describes values.  ``key_store`` keeps the keys; ``settings_store`` uses these rules for the setting ``keys.openbao`` and to bind a connection's host to its key.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import struct
import urllib.parse
from datetime import date
from typing import Any, Mapping

from .connections import DNS_HOST
from .errors import ConductorError

NAME = re.compile(r"^[a-z][a-z0-9-]{0,47}$")
HOST = DNS_HOST
VALUE = re.compile(r"^[\x21-\x7e]{1,4096}$")
SOURCES = ("systemd", "encrypted", "openbao")
MAX_VALUE_BYTES = 4096
MAX_HOSTS = 8
EXPIRY_WARNING_DAYS = 14
ENTRY_LIMIT_PER_HOUR = 5
PRESENCE = ("authenticator-code", "recent-sign-in", "workstation")
ENTERED_VIA = ("command-line", "admin-page", "source")
SECRETS_LIST = "forgecommand secrets list"
PURPOSES = ("api", "ssh")          # what a stored key is for (Stage 18c): an 'api' key goes to a provider's host, an 'ssh' key signs in to a machine; each refuses the other's use
SSH_KEY_MAGIC = b"openssh-key-v1\0"
SSH_KEY_TYPE = b"ssh-ed25519"
_PEM_LINE = re.compile(r"^-----(BEGIN|END) OPENSSH PRIVATE KEY-----$")
# What a field of an OpenBao secret reference may be (nothing here can climb out of its mount or carry a query).
_MOUNT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_PATH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){0,5}$")
_FIELD = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class StoredKeyError(ConductorError):
    """A refusal about a stored key, in plain words (what failed, why it matters, what to do next).  Nothing was changed.  Never contains a value."""


class KeyInvalid(StoredKeyError):
    """A key name, host, date, source or value that is not allowed."""


# ===================================================================================================== small checks
def checked_name(value: Any) -> str:
    text = value.strip() if isinstance(value, str) else None
    if not text or not NAME.fullmatch(text):
        raise KeyInvalid("That key name is not allowed (it is not repeated here, in case it was a secret pasted by mistake). Use 1 to 48 lowercase letters, digits or hyphens, starting with a letter (example: hosted-one). Nothing was changed.")
    return text


def checked_purpose(value: Any) -> str:
    text = value.strip().lower() if isinstance(value, str) else None
    if text not in PURPOSES:
        raise KeyInvalid("A stored key is for either `api` (sent to a provider's host) or `ssh` (signs in to a machine); what was given is neither (it is not repeated here). Nothing was changed.")
    return text


def checked_hosts(value: Any, purpose: str = "api") -> list[str]:
    """One to eight lower-case host names (letters, digits, hyphens and dots; no port, no address literal, no wildcard).  A key for signing in to a machine (``ssh``) may also be bound to the
    machine's address, because that is how a machine on a private network is reached."""
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, (list, tuple)) or not 1 <= len(items) <= MAX_HOSTS:
        raise KeyInvalid(f"A key must name the hosts it may be sent to: at least one and at most {MAX_HOSTS} host names (example: --host api.example.test). Nothing was changed.")
    out: list[str] = []
    for item in items:
        text = item.strip().lower() if isinstance(item, str) else ""
        if purpose == "ssh" and is_address(text):
            text = ipaddress.ip_address(text).compressed          # (the form a machine's host is stored in, so the two compare equal)
            if text not in out:
                out.append(text)
            continue
        if not HOST.fullmatch(text) or re.fullmatch(r"[0-9.]+", text):
            raise KeyInvalid("One of the hosts given is not a host name (it is not repeated here). Give only the name, such as api.example.test (no https://, no port, no path, no wildcard, no address). Nothing was changed.")
        if text not in out:
            out.append(text)
    return sorted(out)


def checked_expiry(value: Any) -> str | None:
    if value in (None, ""):
        return None
    text = str(value).strip()
    try:
        parsed = date.fromisoformat(text)
    except ValueError:
        raise KeyInvalid(f"The expiry {text[:40]!r} is not a date. Write it as YYYY-MM-DD (example: --expires 2027-01-31). Nothing was changed.") from None
    if parsed.isoformat() != text:
        raise KeyInvalid(f"The expiry {text[:40]!r} is not written as YYYY-MM-DD (example: 2027-01-31). Nothing was changed.")
    return text


def checked_value(value: Any) -> str:
    """The value of a key as typed or piped: one trailing line break is dropped; it must be visible characters only (no spaces or control characters), at most 4 KiB."""
    text = value if isinstance(value, str) else None
    if text is not None:
        text = text[:-2] if text.endswith("\r\n") else text[:-1] if text.endswith("\n") else text
    if not text or not VALUE.fullmatch(text):
        raise KeyInvalid("The key's value must be 1 to 4096 visible characters with no spaces or line breaks. It was not stored. Nothing was changed.")
    return text


def checked_openbao_ref(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping) or set(value) != {"mount", "path", "field"}:
        raise KeyInvalid("A key in a key store is named by its mount, path and field (example: --mount secret --path forgecommand/hosted-one --field value). Nothing was changed.")
    mount, path, field = str(value["mount"]).strip("/"), str(value["path"]).strip("/"), str(value["field"])
    if not _MOUNT.fullmatch(mount) or not _PATH.fullmatch(path) or ".." in path.split("/") or not _FIELD.fullmatch(field):
        raise KeyInvalid("The key store mount, path or field is not allowed. Use letters, digits and . _ - (and / between path parts), with no '..'. Nothing was changed.")
    return {"mount": mount, "path": path, "field": field}


def days_until(expires_on: str | None, today: date) -> int | None:
    if not expires_on:
        return None
    try:
        return (date.fromisoformat(expires_on) - today).days
    except ValueError:
        return None




OPENBAO_FIELDS = ("address", "ca_file", "approle_mount", "role_id_key", "secret_id_key")
_APPROLE_MOUNT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


def canonical_openbao(raw: Any) -> dict[str, Any] | None:
    """The key store setting (``keys.openbao``) in its stored form, or ``None`` for "no key store".  The address is https with a host name; the role ID and the secret ID are named as stored
    keys (their sources and hosts are judged against the store when the setting is saved)."""
    if raw is None or (isinstance(raw, str) and raw.strip().lower() in {"off", "none", ""}):
        return None
    if not isinstance(raw, Mapping):
        raise KeyInvalid("The key store setting is a set of named values (address, role_id_key, secret_id_key and optionally ca_file and approle_mount). Set it with: forgecommand secrets store set. "
                         "Nothing was changed.")
    extra = sorted(set(raw) - set(OPENBAO_FIELDS))
    if extra:
        raise KeyInvalid(f"The key store setting has no field called {', '.join(repr(str(item)[:30]) for item in extra[:3])}. Its fields are: {', '.join(OPENBAO_FIELDS)}. Nothing was changed.")
    from .connections import ConnectionInvalid, checked_base_url
    try:
        address = checked_base_url(raw.get("address"))
    except ConnectionInvalid:
        raise KeyInvalid(f"The key store address {str(raw.get('address'))[:80]!r} must be an https:// address with a host name and no user name, query or fragment (example: https://bao.example.test:8200). "
                         "Nothing was changed.") from None
    out: dict[str, Any] = {"address": address, "approle_mount": str(raw.get("approle_mount") or "approle")}
    if not _APPROLE_MOUNT.fullmatch(out["approle_mount"]):
        raise KeyInvalid("The AppRole mount is not allowed. Use letters, digits, - and _ (the default is approle). Nothing was changed.")
    for field in ("role_id_key", "secret_id_key"):
        out[field] = checked_name(raw.get(field))
    if out["role_id_key"] == out["secret_id_key"]:
        raise KeyInvalid("The role ID and the secret ID are two different stored keys. Nothing was changed.")
    ca = raw.get("ca_file")
    if ca not in (None, ""):
        text = str(ca)
        if not text.startswith("/") or len(text) > 300 or ".." in text.split("/") or any(ord(char) < 32 or ord(char) == 127 for char in text):
            raise KeyInvalid("The certificate authority file must be an absolute path with no '..' (directly inside the controller's keys directory, or under a system certificate directory). Nothing was changed.")
        out["ca_file"] = text
    return out


def openbao_host(config: Mapping[str, Any]) -> str:
    return str(urllib.parse.urlsplit(str(config["address"])).hostname or "").lower()


def hosts_in(db: Any, name: str) -> list[str] | None:
    """The hosts a stored key is bound to (``None`` when there is no such key), read from the database now."""
    import json
    rows = db.query("SELECT hosts_json FROM api_keys WHERE name=?", (name,))
    return list(json.loads(rows[0]["hosts_json"])) if rows else None


def purpose_of(db: Any, name: str) -> str | None:
    rows = db.query("SELECT purpose FROM api_keys WHERE name=?", (name,))
    return str(rows[0]["purpose"]) if rows else None


def source_of(db: Any, name: str) -> str | None:
    rows = db.query("SELECT source FROM api_keys WHERE name=?", (name,))
    return str(rows[0]["source"]) if rows else None


def is_address(text: str) -> bool:
    if "%" in text:
        return False          # (a scope id such as fe80::1%eth0 is not part of an address the controller connects to)
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


# ===================================================================================================== SSH keys (Stage 18c, D-040, D-046)
def _ssh_string(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise ValueError("short")
    (length,) = struct.unpack(">I", data[offset:offset + 4])
    end = offset + 4 + length
    if length > 1 << 16 or end > len(data):
        raise ValueError("short")
    return data[offset + 4:end], end


def ssh_key_body(text: Any) -> str:
    """The one-line base64 body of an OpenSSH private key file, from what was typed or piped: the file itself (with its BEGIN and END lines and line breaks) or the body alone.  Nothing is
    judged here beyond its shape; ``ssh_public_key`` judges the key."""
    if not isinstance(text, str):
        raise KeyInvalid("The SSH key is the text of an OpenSSH private key file (or its base64 body). It was not stored. Nothing was changed.")
    lines = [line.strip() for line in text.replace("\r", "").split("\n") if line.strip()]
    if lines and _PEM_LINE.fullmatch(lines[0]) and len(lines) >= 3 and _PEM_LINE.fullmatch(lines[-1]):
        lines = lines[1:-1]
    return "".join(lines)


def ssh_public_key(body: str) -> str:
    """The public key line (``ssh-ed25519 AAAA...``) derived from the stored body of an Ed25519 key, after checking that the key is exactly what the SSH fallback uses: an unencrypted OpenSSH
    key file holding one ``ssh-ed25519`` key whose private and public parts agree.  Raises ``KeyInvalid`` in plain words otherwise (never with any of the key)."""
    wrong = ("The SSH key must be an unencrypted Ed25519 key in the OpenSSH format (make one with `ssh-keygen -t ed25519 -N ''`). It was not stored. Nothing was changed.")
    try:
        if not VALUE.fullmatch(body or ""):
            raise ValueError("shape")
        data = base64.b64decode(body, validate=True)
        if not data.startswith(SSH_KEY_MAGIC):
            raise ValueError("magic")
        offset = len(SSH_KEY_MAGIC)
        cipher, offset = _ssh_string(data, offset)
        kdf, offset = _ssh_string(data, offset)
        options, offset = _ssh_string(data, offset)
        if cipher != b"none" or kdf != b"none" or options:
            raise KeyInvalid("The SSH key is protected by a passphrase. ForgeCommand signs in without anyone to type it, so use a key without one (make it with `ssh-keygen -t ed25519 -N ''`). It was not stored. Nothing was changed.")
        (count,) = struct.unpack(">I", data[offset:offset + 4])
        offset += 4
        if count != 1:
            raise ValueError("count")
        public_blob, offset = _ssh_string(data, offset)
        private, offset = _ssh_string(data, offset)
        if offset != len(data):
            raise ValueError("trailing")
        kind, position = _ssh_string(public_blob, 0)
        public, position = _ssh_string(public_blob, position)
        if kind != SSH_KEY_TYPE or len(public) != 32 or position != len(public_blob):
            raise ValueError("type")
        if len(private) % 8 or len(private) < 8:
            raise ValueError("private")
        first, second = struct.unpack(">II", private[:8])
        if first != second:
            raise ValueError("check")
        kind2, position = _ssh_string(private, 8)
        public2, position = _ssh_string(private, position)
        secret, position = _ssh_string(private, position)
        _comment, position = _ssh_string(private, position)
        if kind2 != SSH_KEY_TYPE or public2 != public or len(secret) != 64 or secret[32:] != public:
            raise ValueError("parts")
        if private[position:] != bytes(range(1, len(private) - position + 1)):
            raise ValueError("padding")
    except KeyInvalid:
        raise
    except (ValueError, binascii.Error, struct.error):
        raise KeyInvalid(wrong) from None
    return "ssh-ed25519 " + base64.b64encode(public_blob).decode("ascii")


def checked_ssh_value(value: Any) -> str:
    """The stored form of an SSH key: the one-line base64 body, once ``ssh_public_key`` has accepted it."""
    body = ssh_key_body(value)
    ssh_public_key(body)
    return body


def ssh_key_file_text(body: str) -> str:
    """The key file ``ssh`` reads, rebuilt from the stored body (the only place a key becomes a file's text; it is handed to ``ssh`` through memory, never written to disk)."""
    lines = [body[index:index + 70] for index in range(0, len(body), 70)]
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----\n"
