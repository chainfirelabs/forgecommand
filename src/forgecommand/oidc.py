"""Optional sign-in with an identity provider (OpenID Connect), Stage 17a.5 (D-028, D-035).

Off by default.  Nothing about any provider is assumed: an administrator names the provider's address (the issuer), the client id, where the client secret is read from, which
provider groups mean *admin* and which mean *operator*, and the controller does the rest.  Password and token sign-in are untouched and keep working.

The flow is the authorization code flow with PKCE (always S256) and a nonce, as a confidential client:

1. ``start`` (``GET /api/v1/sign-in/oidc/start``) makes a random 256-bit state, a PKCE verifier and a nonce, keeps the state's SHA-256 digest, the verifier and the nonce on the
   server (single use, 10 minutes, bound to the address that asked, bound to the provider settings in force) and returns the provider's authorization address.
2. The provider returns the person's browser to ``<dashboard address>/sign-in`` with ``code`` and ``state``.  The page removes them from the address bar at once and posts them
   to the existing ``POST /api/v1/sign-in`` as ``{"oidc": {"code": ..., "state": ...}}``.
3. ``complete`` consumes the state (a state is never usable twice, even when it is refused), exchanges the code at the provider's token endpoint over TLS with the PKCE verifier and
   the client secret, validates the ID token's claims and maps the provider's groups to a role, links or creates the account and opens the same ``fcs1.`` session a password
   sign-in opens (method ``oidc``).

Why the ID token's signature is not checked: OpenID Connect Core 3.1.3.7 says a client that receives the ID token **directly from the token endpoint over TLS** (as this one does,
authenticated as a confidential client, with the server's certificate verified and the host name matched) may rely on that TLS channel for the issuer's authenticity instead of
verifying the signature.  The controller therefore never accepts an ID token from the browser, only from the token endpoint it called itself, and it validates every claim that
binds the token to this sign-in: ``iss``, ``aud`` (and ``azp`` when there are several audiences), ``exp``, ``iat`` (with a bounded clock skew) and the ``nonce``.

Where the controller may connect: only to the issuer's host (discovery, token endpoint, userinfo endpoint), or to hosts the administrator listed explicitly in the setting.  Over
TLS with the system's (or the configured private CA's) certificates and host name checking on, with no proxy, a 5 second connect and 10 second total limit, a 1 MiB response
limit, and no redirect to any other host.  Everything unknown, missing or malformed fails closed with a plain message; the detail goes to the log and the audit trail, never a
secret.

The client secret is never stored in the settings, the database, a log or any output: the setting names the source (``systemd:<name>``, a credential in ``$CREDENTIALS_DIRECTORY``,
or ``file:<absolute path>``, a private file the controller's user owns) and the secret is read fresh at each use.

Group mapping is exact and case sensitive; a person in neither list is refused.  The role is taken from the groups at each sign-in; a person who is no longer in a mapped group is
refused and their sign-ins end.  A provider's account has no password and no setup code.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import socket
import ssl
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Mapping

from . import __version__
from . import address_rules
from . import accounts as acc
from .credentials import SESSION_PREFIX
from .errors import ConductorError

LOG = logging.getLogger("forgecommand.oidc")
POLICY = "oidc-1"
STATE_MINUTES = 10
SKEW_SECONDS = 120                       # clock difference tolerated between the provider and this controller
ID_TOKEN_MAX_AGE_SECONDS = 600           # an ID token issued longer ago than this (plus the skew) is not from this sign-in
CONNECT_TIMEOUT_SECONDS = 5.0            # one connect, one handshake step, one read
TOTAL_TIMEOUT_SECONDS = 10.0             # the whole request, name lookup to the last byte: a watchdog shuts the connection at this moment
DNS_TIMEOUT_SECONDS = 4.0
MAX_CONFIG_BYTES = 3500                  # the encoded provider setting must leave room in the 4,096-byte settings document
TEST_LOOPBACK_HTTP_VARIABLE = "FORGECOMMAND_OIDC_TEST_ALLOW_LOOPBACK_HTTP"   # TEST HARNESS ONLY: lets plain http to a loopback address through; never set in production
OIDC_DIRECTORY = "oidc"                  # <controller state directory>/oidc: the only place a file secret or a private CA file may live
SYSTEMD_CREDENTIAL_PREFIX = "forgecommand-oidc"
SYSTEM_CA_PREFIXES = ("/etc/ssl/", "/etc/pki/", "/etc/ca-certificates/", "/usr/share/ca-certificates/", "/usr/local/share/ca-certificates/")
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_REDIRECTS = 2
DISCOVERY_CACHE_SECONDS = 600
START_BURST, START_WINDOW_SECONDS = 20, 600      # starts one address may make per window
PENDING_PER_ADDRESS, PENDING_TOTAL = 10, 500
MAX_TRACKED_ADDRESSES = 2000
DEFAULT_SCOPES = ("openid", "email", "profile", "groups")
DEFAULT_GROUPS_CLAIM = "groups"
DEFAULT_LABEL = "your identity provider"
SECRET_MAX_BYTES = 4096
GROUPS_MAX = 500
GROUP_NAME_MAX = 200

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$")
_STATE_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")
_CODE_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{1,2000}$")
_SCOPE_RE = re.compile(r"^[\x21\x23-\x5b\x5d-\x7e]{1,40}$")
_CLAIM_RE = re.compile(r"^[A-Za-z0-9_:./-]{1,60}$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()&'-]{0,39}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,98}[A-Za-z0-9])?(:[0-9]{1,5})?$")
_IPV6_HOST_RE = re.compile(r"^\[([0-9A-Fa-f:.]{2,45})\](:[0-9]{1,5})?$")      # an IPv6 address literal in brackets, with an optional port
_SYSTEMD_RE = re.compile(r"^systemd:([A-Za-z0-9][A-Za-z0-9._-]{0,99})$")
_FILE_RE = re.compile(r"^file:(/[^\x00]{1,298})$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")
_BINDING_RE = re.compile(r"^[A-Za-z0-9_-]{32,100}$")
CONFIG_FIELDS = ("issuer", "client_id", "client_secret_source", "ca_file", "scopes", "groups_claim", "admin_groups", "operator_groups", "label", "extra_hosts")
# Where the client secret is sent and what vouches for the place it is sent to: these are set only from the workstation command line (the local identity), never from the admin page.
WORKSTATION_ONLY_FIELDS = ("issuer", "client_id", "client_secret_source", "ca_file")
ADMIN_PAGE_FIELDS = tuple(name for name in CONFIG_FIELDS if name not in WORKSTATION_ONLY_FIELDS)
WORKSTATION_ONLY_WORDS = ("The provider's address, client id, client secret source and certificate authority file decide where the client secret is sent, so they can be set only at the workstation "
                          "(forgecommand sign-in oidc configure), not from the admin page. Nothing was changed.")


class OidcError(ConductorError):
    """A plain refusal about sign-in with an identity provider; nothing was changed."""


class OidcConfigInvalid(OidcError):
    """A provider setting that is not allowed."""


class OidcNotConfigured(OidcError):
    """Sign-in with an identity provider is off."""


class OidcUnavailable(OidcError):
    """The provider, its answer or the controller's own setup for it is not working.  ``detail`` is for the log and the administrator; the message is for the person."""

    def __init__(self, message: str, *, detail: str = "") -> None:
        super().__init__(message)
        self.detail = detail or message


class OidcInvalid(OidcError):
    """The request itself is not usable (for example a page that does not send what this controller needs)."""


class OidcThrottled(OidcError):
    def __init__(self, message: str, *, retry_after: int = 60) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class OidcRefused(OidcError):
    """The sign-in was not accepted.  ``kind`` is a short constant for the audit trail; ``counted`` says whether it counts as a failed guess for the address."""

    def __init__(self, message: str, *, kind: str, account: str | None = None, account_id: str | None = None, counted: bool = True) -> None:
        super().__init__(message)
        self.kind = kind
        self.account = account
        self.account_id = account_id
        self.counted = counted


# ===================================================================================================== the setting
def _text(value: Any, name: str, *, limit: int, required: bool = True) -> str | None:
    if value is None or value == "":
        if required:
            raise OidcConfigInvalid(f"{name} is needed. Nothing was changed.")
        return None
    if not isinstance(value, str) or len(value) > limit or any(ord(char) < 32 or ord(char) == 127 for char in value) or value != value.strip():
        raise OidcConfigInvalid(f"{name} must be plain text of at most {limit} characters, with no spaces at either end. Nothing was changed.")
    return value


def loopback_http_allowed() -> bool:
    """Plain http to a loopback address is for the test harness only: it needs an environment variable that no production setting or service file sets."""
    return os.environ.get(TEST_LOOPBACK_HTTP_VARIABLE) == "1"


def is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def checked_url(value: Any, what: str, *, allow_path: bool = True, allowed: frozenset[str] | None = None) -> urllib.parse.SplitResult:
    """A provider address that is allowed: HTTPS (plain HTTP only for a loopback address, for tests), no user name, no fragment, and, with ``allowed``, a host the setting allows."""
    if not isinstance(value, str) or not value or len(value) > 500 or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise OidcConfigInvalid(f"{what} must be a web address such as https://id.example.test. Nothing was changed.")
    try:
        parts = urllib.parse.urlsplit(value)
        port = parts.port
    except ValueError:
        raise OidcConfigInvalid(f"{what} is not a valid web address. Nothing was changed.") from None
    if parts.netloc.endswith(":"):      # an authority ending in a colon with no digits (https://host:/) is not a valid address
        raise OidcConfigInvalid(f"{what} is not a valid web address. Nothing was changed.")
    host = parts.hostname or ""
    if parts.scheme not in {"https", "http"} or not host or parts.username is not None or parts.password is not None or parts.fragment or (parts.scheme == "http" and not (is_loopback(host) and loopback_http_allowed())):
        raise OidcConfigInvalid(f"{what} must be an https:// address with a host name and no user name or fragment. Nothing was changed.")
    if not allow_path and (parts.path not in {"", "/"} or parts.query):
        raise OidcConfigInvalid(f"{what} must be just a host. Nothing was changed.")
    if allowed is not None and hostport(parts) not in allowed:
        raise OidcUnavailable("The identity provider sent an address on a host this setting does not allow, so it was not used.",
                              detail=f"{what} names {hostport(parts)}, which is not the issuer's host or a listed extra host")
    return parts


def hostport(parts: urllib.parse.SplitResult) -> str:
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if ":" in host:        # an IPv6 literal is bracketed, in its one canonical spelling (it is how an extra host is stored too)
        try:
            host = str(ipaddress.IPv6Address(host))
        except ValueError:
            pass
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _names(value: Any, name: str, *, limit: int, item_limit: int, required: bool = False) -> list[str]:
    if value is None:
        value = []
    if not isinstance(value, (list, tuple)) or len(value) > limit:
        raise OidcConfigInvalid(f"{name} is a list of at most {limit} names. Nothing was changed.")
    out: list[str] = []
    for item in value:
        text = _text(item, name, limit=item_limit)
        assert text is not None
        if text not in out:
            out.append(text)
    if required and not out:
        raise OidcConfigInvalid(f"{name} needs at least one entry. Nothing was changed.")
    return out


def canonical_config(raw: Any) -> dict[str, Any]:
    """The stored form of the provider setting from what a person typed or a file held; refuses anything else in plain words.  Contains no secret, only where it is read from."""
    if not isinstance(raw, Mapping):
        raise OidcConfigInvalid("The sign-in provider setting is a set of named values. Nothing was changed.")
    extra = sorted(str(key)[:40] for key in set(raw) - set(CONFIG_FIELDS))
    if extra:
        raise OidcConfigInvalid(f"The sign-in provider setting has unsupported field(s): {', '.join(extra)}. The fields are: {', '.join(CONFIG_FIELDS)}. Nothing was changed.")
    issuer = _text(raw.get("issuer"), "The issuer address", limit=200)
    assert issuer is not None
    parts = checked_url(issuer, "The issuer address")
    if parts.query:
        raise OidcConfigInvalid("The issuer address has no query part. Nothing was changed.")
    client_id = _text(raw.get("client_id"), "The client id", limit=200)
    source = _text(raw.get("client_secret_source"), "Where the client secret is read from", limit=300)
    assert source is not None
    if _SYSTEMD_RE.fullmatch(source) is None and _FILE_RE.fullmatch(source) is None:
        raise OidcConfigInvalid("The client secret is read from systemd:forgecommand-oidc... (a credential given to the controller by systemd) or file:<absolute path> (a private file in "
                                "the controller's oidc directory). The secret itself is never stored in the settings. Nothing was changed.")
    if source.startswith("systemd:") and not source[len("systemd:"):].startswith(SYSTEMD_CREDENTIAL_PREFIX):
        raise OidcConfigInvalid(f"A systemd credential for the client secret must be named starting with {SYSTEMD_CREDENTIAL_PREFIX} (for example systemd:{SYSTEMD_CREDENTIAL_PREFIX}-secret), "
                                "so a setting cannot name any other credential of the service. Nothing was changed.")
    if source.startswith("file:") and ".." in source.split("/"):
        raise OidcConfigInvalid("The client secret file must be an absolute path without '..'. Nothing was changed.")
    ca_file = _text(raw.get("ca_file"), "The CA file", limit=300, required=False)
    if ca_file is not None and (not ca_file.startswith("/") or ".." in ca_file.split("/")):
        raise OidcConfigInvalid("The CA file is the absolute path of a file holding the certificate authority that signed the provider's certificate. Nothing was changed.")
    scopes_raw = raw.get("scopes")
    scopes = list(DEFAULT_SCOPES) if scopes_raw in (None, [], ()) else _names(scopes_raw, "The scopes", limit=10, item_limit=40)
    if any(_SCOPE_RE.fullmatch(item) is None for item in scopes):
        raise OidcConfigInvalid("A scope is a short word with no spaces, such as openid, email, profile or groups. Nothing was changed.")
    scopes = ["openid"] + [item for item in scopes if item != "openid"]
    groups_claim = raw.get("groups_claim") or DEFAULT_GROUPS_CLAIM
    if not isinstance(groups_claim, str) or _CLAIM_RE.fullmatch(groups_claim) is None:
        raise OidcConfigInvalid("The claim that holds the groups is a short name such as groups. Nothing was changed.")
    admin_groups = _names(raw.get("admin_groups"), "The admin groups", limit=10, item_limit=64)
    operator_groups = _names(raw.get("operator_groups"), "The operator groups", limit=10, item_limit=64)
    if not admin_groups and not operator_groups:
        raise OidcConfigInvalid("Name at least one group that may sign in: the admin groups or the operator groups. People in neither are refused, so with none nobody could sign in. Nothing was changed.")
    label = raw.get("label") or DEFAULT_LABEL
    if not isinstance(label, str) or _LABEL_RE.fullmatch(label) is None:
        raise OidcConfigInvalid("The button label is 1 to 40 characters (letters, digits, spaces and . _ ( ) & ' -), for example Example ID. Nothing was changed.")
    hosts_in = _names(raw.get("extra_hosts"), "The extra hosts", limit=5, item_limit=100)
    hosts: list[str] = []
    for host in hosts_in:
        literal = _IPV6_HOST_RE.fullmatch(host)
        if literal is not None:
            try:
                name = f"[{ipaddress.IPv6Address(literal.group(1))}]"        # the canonical short form, so one address has one spelling
            except ValueError:
                raise OidcConfigInvalid("An extra host written in brackets is an IPv6 address with an optional port, for example [fd00::10]:8443. Nothing was changed.") from None
            port = (literal.group(2) or "")[1:]
        elif _HOST_RE.fullmatch(host) is not None:
            name, _, port = host.partition(":")
            name = name.lower()
        else:
            raise OidcConfigInvalid("An extra host is a host name with an optional port, for example login.example.test:8443, or an IPv6 address in brackets, for example [fd00::10]:8443. Nothing was changed.")
        if port and not 1 <= int(port) <= 65535:
            raise OidcConfigInvalid("An extra host's port is between 1 and 65535. Nothing was changed.")
        hosts.append(f"{name}:{port or '443'}")
    config = {"issuer": issuer, "client_id": client_id, "client_secret_source": source, "ca_file": ca_file, "scopes": scopes, "groups_claim": groups_claim,
              "admin_groups": admin_groups, "operator_groups": operator_groups, "label": label, "extra_hosts": sorted(set(hosts))}
    if len(json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")) > MAX_CONFIG_BYTES:
        raise OidcConfigInvalid("The identity provider settings are too large: shorten the group names or extra hosts. Nothing was changed.")
    return config


def config_digest(config: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(dict(config), sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def allowed_hosts(config: Mapping[str, Any]) -> frozenset[str]:
    return frozenset({hostport(urllib.parse.urlsplit(config["issuer"])), *config.get("extra_hosts", [])})


def words(value: Any) -> str:
    return "off" if not isinstance(value, Mapping) else f"on (sign in with {value.get('label')} at {value.get('issuer')})"


def audit_summary(value: Any) -> Any:
    """What the audit trail keeps of the provider setting: that it is on and which provider, plus the digest of the whole (no secret is in it either way)."""
    if not isinstance(value, Mapping):
        return None
    return {"on": True, "issuer": str(value.get("issuer"))[:200], "label": str(value.get("label"))[:40], "digest": config_digest(value)}


def _list_words(items: Any) -> str:
    return ", ".join(str(item) for item in items) if items else "none"


_FIELD_WORDS = (("issuer", "Provider address (issuer)"), ("client_id", "Client id"), ("client_secret_source", "Client secret is read from"), ("ca_file", "Private CA file"),
                ("scopes", "Scopes asked for"), ("groups_claim", "Claim that holds the groups"), ("admin_groups", "Groups that become Admin"),
                ("operator_groups", "Groups that become Operator"), ("label", "Button label"), ("extra_hosts", "Extra hosts the controller may contact"))


def change_lines(before: Any, after: Any) -> list[str]:
    """The details of a change of the provider setting, field by field, in plain words (no secret: only where it is read from)."""
    if not isinstance(after, Mapping):
        return []
    out = []
    for key, label in _FIELD_WORDS:
        new = after.get(key)
        old = before.get(key) if isinstance(before, Mapping) else None
        if isinstance(before, Mapping) and old == new:
            continue
        shown = _list_words(new) if isinstance(new, list) else (str(new) if new else "none")
        out.append(f"  {label}: {shown}" if not isinstance(before, Mapping) else f"  {label}: {_list_words(old) if isinstance(old, list) else (old or 'none')} → {shown}")
    return out


def change_notes(before: Any, after: Any) -> list[str]:
    if isinstance(after, Mapping):
        notes = [f"The sign-in page shows a \"Sign in with {after.get('label')}\" button above the password form. Password and access-token sign-in keep working."]
        notes.append("People are named from the provider; their role comes from their groups at every sign-in, and a person in neither group list is refused. "
                     "A provider's account has no password.")
        if isinstance(before, Mapping) and before.get("issuer") != after.get("issuer"):
            notes.append("The provider address changed, so everyone signed in through the earlier provider is signed out.")
        return notes
    if isinstance(before, Mapping):
        return ["Everyone signed in through the identity provider is signed out. Their accounts stay (they can sign in again if it is turned back on); password and access-token sign-in are untouched."]
    return []


_REFUSAL_WORDS = {
    "binding": "the sign-in was not started in this browser tab", "state": "the sign-in expired or was already used", "address": "the sign-in was started from a different address", "settings_changed": "the sign-in settings changed during the sign-in",
    "code": "the provider did not accept the sign-in code", "malformed": "the sign-in could not be read", "disabled": "the account is disabled", "removed": "the account was removed",
    "not_in_group": "the person is not in a group that may use ForgeCommand", "no_accounts": "no account exists yet to build on",
}


def refusal_words(kind: Any) -> str | None:
    """A refused provider sign-in's reason in plain words, for the admin page (``kind`` is the short constant the audit trail keeps)."""
    if not isinstance(kind, str):
        return None
    if kind.startswith("claims:"):
        return "the provider's answer did not pass the controller's checks" + (" (it did not say which groups the person belongs to)" if kind == "claims:groups" else "")
    return _REFUSAL_WORDS.get(kind)


# ===================================================================================================== the client secret
def _directory_ok(directory: Path) -> str | None:
    """None when ``directory`` is the controller's private oidc directory (a real directory, owned by the controller's user, nobody else may enter), else why not."""
    try:
        info = os.lstat(directory)
    except OSError:
        return f"{directory} does not exist (create it with: mkdir -m 700 {directory})"
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        return f"{directory} must be a real directory owned by the controller's user that nobody else can enter (chmod 700)"
    return None


def prepare_directory(directory: Path) -> Path:
    """Create the private oidc directory when it is missing (mode 0700); refuse one that is not private.  Used by the workstation command line."""
    if not os.path.lexists(directory):
        directory.mkdir(mode=0o700)
        os.chmod(directory, 0o700)
    problem = _directory_ok(directory)
    if problem:
        raise OidcUnavailable("The controller's private directory for the sign-in secret is not private. Ask an administrator.", detail=problem)
    return directory


def read_secret(source: str, *, directory: Path | None, environ: Mapping[str, str] | None = None) -> str:
    """The client secret, read fresh from its source.  ``systemd:forgecommand-oidc...`` is ``$CREDENTIALS_DIRECTORY/<name>``; ``file:<path>`` must be a regular file (not a symbolic link)
    directly inside the controller's private ``oidc`` directory (``directory``), owned by the controller's user, with no access for anyone else (mode 0600).  The secret is never logged or
    returned in any message; a refusal names the source, not the secret."""
    environ = os.environ if environ is None else environ
    systemd = _SYSTEMD_RE.fullmatch(source or "")
    plain = _FILE_RE.fullmatch(source or "")
    if systemd is not None:
        if not systemd.group(1).startswith(SYSTEMD_CREDENTIAL_PREFIX):
            raise OidcUnavailable("The identity provider's client secret cannot be read. Ask an administrator.", detail=f"{source}: a systemd credential for this must be named starting with {SYSTEMD_CREDENTIAL_PREFIX}")
        base = environ.get("CREDENTIALS_DIRECTORY")
        if not base:
            raise OidcUnavailable("The identity provider's client secret cannot be read: this controller was not given a systemd credential. Ask an administrator.",
                                  detail=f"$CREDENTIALS_DIRECTORY is not set, so {source} cannot be read; give the controller's service LoadCredential=")
        path, owner = os.path.join(base, systemd.group(1)), False
    elif plain is not None:
        path, owner = plain.group(1), True
        if directory is None or os.path.dirname(os.path.normpath(path)) != str(directory) or os.path.normpath(path) != path:
            raise OidcUnavailable("The identity provider's client secret cannot be read. Ask an administrator.",
                                  detail=f"{source} must be a file directly inside the controller's private directory {directory}")
        problem = _directory_ok(directory)
        if problem:
            raise OidcUnavailable("The identity provider's client secret cannot be read. Ask an administrator.", detail=problem)
    else:
        raise OidcConfigInvalid("The client secret source is not valid. Nothing was changed.")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise OidcUnavailable("The identity provider's client secret cannot be read. Ask an administrator.", detail=f"{source} cannot be opened ({exc.strerror or type(exc).__name__})") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise OidcUnavailable("The identity provider's client secret cannot be read. Ask an administrator.", detail=f"{source} is not a regular file")
        if owner and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise OidcUnavailable("The identity provider's client secret cannot be read. Ask an administrator.",
                                  detail=f"{source} must be owned by the controller's user and readable by nobody else (chmod 600)")
        if not owner and info.st_mode & 0o007:
            raise OidcUnavailable("The identity provider's client secret cannot be read. Ask an administrator.", detail=f"{source} is readable by everyone; a credential must be private")
        if info.st_size > SECRET_MAX_BYTES:
            raise OidcUnavailable("The identity provider's client secret cannot be read. Ask an administrator.", detail=f"{source} is larger than {SECRET_MAX_BYTES} bytes")
        data = os.read(descriptor, SECRET_MAX_BYTES + 1)
    finally:
        os.close(descriptor)
    try:
        secret = data.decode("utf-8").strip("\r\n")
    except UnicodeDecodeError:
        raise OidcUnavailable("The identity provider's client secret cannot be read. Ask an administrator.", detail=f"{source} is not text") from None
    if not secret.strip() or len(data) > SECRET_MAX_BYTES:
        raise OidcUnavailable("The identity provider's client secret cannot be read. Ask an administrator.", detail=f"{source} is empty")
    return secret


MAX_CA_BYTES = 1024 * 1024


def read_ca_file(path: str, directory: Path | None) -> str:
    """The text of a private certificate authority file the controller may trust: a regular file (not a symbolic link) that only root or the controller's user can write, in the controller's
    private ``oidc`` directory or under a system certificate path.  Refused otherwise (the secret would go to whatever that file vouches for).  The checks are made on the open file and the
    text is read from that same open file, so the file cannot be swapped between the check and the use (FC-26)."""
    inside = directory is not None and os.path.dirname(os.path.normpath(path)) == str(directory) and os.path.normpath(path) == path
    system = path.startswith(SYSTEM_CA_PREFIXES) and ".." not in path.split("/")
    if not (inside or system):
        raise OidcUnavailable("The identity provider's certificate authority file is not in an allowed place, so nothing was sent. Ask an administrator.",
                              detail=f"the CA file {path} must be directly inside {directory} or under a system certificate directory ({', '.join(SYSTEM_CA_PREFIXES)})")
    if inside:
        problem = _directory_ok(directory)  # type: ignore[arg-type]
        if problem:
            raise OidcUnavailable("The identity provider's certificate authority file is not in an allowed place, so nothing was sent. Ask an administrator.", detail=problem)
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise OidcUnavailable("The identity provider's certificate authority file cannot be read. Ask an administrator.", detail=f"the CA file {path} cannot be opened ({exc.strerror or type(exc).__name__})") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_uid not in {0, os.geteuid()} or info.st_size > MAX_CA_BYTES:
            raise OidcUnavailable("The identity provider's certificate authority file is not safe to trust. Ask an administrator.",
                                  detail=f"the CA file {path} must be a regular file of at most 1 MiB owned by root or the controller's user that nobody else can write")
        data = os.read(descriptor, MAX_CA_BYTES + 1)
    finally:
        os.close(descriptor)
    text = data.decode("ascii", "ignore")      # PEM is ASCII; a bundle's comment lines may hold other characters, which carry no trust and are dropped
    if "-----BEGIN CERTIFICATE-----" not in text:
        raise OidcUnavailable("The identity provider's certificate authority file is not safe to trust. Ask an administrator.", detail=f"the CA file {path} holds no PEM certificate")
    return text


def check_ca_file(path: str, directory: Path | None) -> str:
    """The same checks as ``read_ca_file``, for a caller that only needs to know the file passes; returns the path."""
    read_ca_file(path, directory)
    return path


SECRET_FILE_NAME = "client-secret"
CA_FILE_NAME = "provider-ca.pem"


def _refuse_placing(message: str) -> OidcUnavailable:
    return OidcUnavailable(message, detail=message)


def check_secret_input(data: bytes) -> str:
    """The client secret in ``data`` (what was sent on standard input), or a plain refusal that never repeats any of it.  Checked before anything is written."""
    try:
        secret = data.decode("utf-8").strip("\r\n")
    except UnicodeDecodeError:
        raise _refuse_placing("What was sent is not text (it is not valid UTF-8), so no client secret was stored. Send the secret exactly as the provider gave it, for example: "
                              "forgecommand sign-in oidc secret set --from client-secret.txt") from None
    if not secret.strip():
        raise _refuse_placing("Nothing was sent (or only blank lines), so no client secret was stored. Name the file with --from, or send it on standard input, for example: forgecommand sign-in oidc secret set --from client-secret.txt")
    if len(secret.encode("utf-8")) > SECRET_MAX_BYTES:
        raise _refuse_placing(f"What was sent is longer than {SECRET_MAX_BYTES} bytes, which no client secret is, so nothing was stored. Check that you sent the secret file and not another file.")
    if "\n" in secret or "\r" in secret or "\x00" in secret:
        raise _refuse_placing("What was sent spans several lines (or holds a control character), which no client secret does, so nothing was stored. Check that you sent only the secret.")
    return secret


def check_ca_input(data: bytes) -> str:
    """The text of the certificate authority in ``data`` once it is known to load as a trust anchor, or a plain refusal.  Checked before anything is written."""
    if len(data) > MAX_CA_BYTES:
        raise _refuse_placing(f"What was sent is larger than {MAX_CA_BYTES} bytes, which no certificate authority file is, so nothing was stored. Check that you sent the PEM file.")
    text = data.decode("ascii", "ignore")      # the same reading the controller makes of the stored file
    if "-----BEGIN CERTIFICATE-----" not in text:
        raise _refuse_placing("What was sent holds no PEM certificate (no -----BEGIN CERTIFICATE----- line), so nothing was stored. Send the authority's certificate as a PEM file, "
                              "for example: forgecommand sign-in oidc ca set --from provider-ca.pem")
    try:
        tls_context(cadata=text)
    except OidcError:
        raise _refuse_placing("The certificate in what was sent could not be loaded as a certificate authority, so nothing was stored. Check that it is a complete PEM file "
                              "(a certificate between -----BEGIN CERTIFICATE----- and -----END CERTIFICATE-----).") from None
    return text


def place_private_file(directory: Path, name: str, data: bytes, mode: int) -> Path:
    """Put ``data`` into ``directory/name`` atomically: a temporary file made in the same directory (new, never through a link, ``mode``), written and synced, then renamed onto ``name``,
    then the directory synced.  A failure removes the temporary file and leaves any earlier ``name`` as it was.  Refuses when the controller's state directory belongs to another user
    (the command must run as the controller's user), when the private directory is not private, and when ``name`` is a link or not a regular file."""
    state = directory.parent
    try:
        info = os.lstat(state)
    except OSError:
        raise _refuse_placing(f"The controller's state directory {state} does not exist, so nothing was stored. Check --root, or start the controller once to create it.") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise _refuse_placing(f"The controller's state directory {state} does not belong to the user running this command, so nothing was stored. Run this as the controller's user "
                              "(inside a container or pod, run it through the controller's own entry point).")
    prepare_directory(directory)
    target = directory / name
    try:
        existing = os.lstat(target)
    except FileNotFoundError:
        existing = None
    except OSError:
        raise _refuse_placing(f"{target} cannot be examined, so nothing was stored. Check the directory's permissions.") from None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        raise _refuse_placing(f"{target} is a link or not a regular file, so nothing was stored. Remove it as the controller's user, then run this command again.")
    temporary = directory / f".{name}.{secrets.token_hex(8)}.tmp"
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    except OSError as exc:
        raise _refuse_placing(f"A file could not be created in {directory} ({exc.strerror or type(exc).__name__}), so nothing was stored. Check that the controller's user may write there.") from None
    try:
        try:
            os.fchmod(descriptor, mode)                   # exact, whatever the umask
            view = memoryview(data)
            while view:
                view = view[os.write(descriptor, view):]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(temporary, target)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise _refuse_placing(f"The file could not be written into {directory} ({exc.strerror or type(exc).__name__}), so nothing was changed. Check that there is room and that the controller's user may write there.") from None
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise
    try:
        directory_descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    except OSError:
        pass                                              # the file is in place; only its durability across a power loss was not confirmed
    return target


def place_client_secret(directory: Path, data: bytes) -> Path:
    """Check and place the client secret, then read it back the way the controller will, so the stored file is known to pass the controller's own checks."""
    secret = check_secret_input(data)
    target = place_private_file(directory, SECRET_FILE_NAME, secret.encode("utf-8"), 0o600)
    read_secret(f"file:{target}", directory=directory)
    return target


def place_ca_file(directory: Path, data: bytes) -> Path:
    """Check and place the certificate authority file, then read it back the way the controller will."""
    check_ca_input(data)
    target = place_private_file(directory, CA_FILE_NAME, data, 0o644)
    read_ca_file(str(target), directory)
    return target


def doctor_facts(config: Mapping[str, Any] | None, directory: Path | None, last_sign_in_at: str | None) -> dict[str, Any]:
    """What ``forgecommand doctor`` may say about the provider sign-in: read-only, from the stored setting and files.  The issuer's host name (never the full address, a query or a path),
    whether the CA file passes its checks (and nothing it holds), whether discovery was checked (doctor makes no request to the provider, so it is always ``not checked``) and when a person
    last signed in through the provider.  No secret, token, client id or group name is ever included."""
    if config is None:
        return {"configured": False}
    host = urllib.parse.urlsplit(str(config.get("issuer", ""))).hostname or "unknown"
    ca = config.get("ca_file")
    ca_state, ca_problem = "none configured", None
    if ca:
        try:
            read_ca_file(str(ca), directory)
            ca_state = "passes its checks"
        except OidcError as exc:
            ca_state, ca_problem = "refused", str(getattr(exc, "detail", None) or exc)
    return {"configured": True, "issuer_host": host, "ca_file": ca_state, "ca_problem": ca_problem, "discovery": "not checked", "last_sign_in_at": last_sign_in_at}


# ===================================================================================================== talking to the provider
class _Redirects(urllib.request.HTTPRedirectHandler):
    """A redirect is followed only for a GET, to an allowed host, a couple of times; anything else is an error (the response is then refused)."""
    max_redirections = MAX_REDIRECTS

    def __init__(self, allowed: frozenset[str]) -> None:
        self._allowed = allowed

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if req.get_method() != "GET":
            return None
        try:
            checked_url(newurl, "A redirect address", allowed=self._allowed)
        except OidcError:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def tls_context(ca_file: str | None = None, *, cadata: str | None = None) -> ssl.SSLContext:
    """The controller's TLS settings for the provider: certificates verified, host name checked.  With the text of a (checked) private CA file (``cadata``), that authority alone is trusted
    and nothing is read from disk again; ``ca_file`` (a path read here) remains only for callers that have not checked a file."""
    try:
        if cadata:
            context = ssl.create_default_context(cadata=cadata)
        else:
            context = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    except (OSError, ssl.SSLError, ValueError):
        raise OidcUnavailable("The identity provider's certificate authority file cannot be read. Ask an administrator.",
                              detail=f"the CA file {ca_file or 'given'} could not be loaded") from None
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


class _Deadline:
    """One wall-clock limit for a whole request.  A watchdog shuts every connection it was given at that moment, so a provider that drips its answer, a handshake that never
    finishes or a stalled read cannot hold the caller longer than the limit (a per-read timeout does not bound a slow trickle)."""

    def __init__(self, seconds: float) -> None:
        self.expires = time.monotonic() + seconds
        self.fired = False
        self._sockets: list[Any] = []
        self._lock = threading.Lock()
        self._timer = threading.Timer(seconds, self._fire)
        self._timer.daemon = True
        self._timer.start()

    def remaining(self) -> float:
        return self.expires - time.monotonic()

    def watch(self, sock: Any) -> None:
        with self._lock:
            self._sockets.append(sock)
            fired = self.fired
        if fired:
            self._kill(sock)

    @staticmethod
    def _kill(sock: Any) -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except (OSError, ValueError):
            pass

    def _fire(self) -> None:
        with self._lock:
            self.fired = True
            sockets = list(self._sockets)
        for sock in sockets:
            self._kill(sock)

    def cancel(self) -> None:
        self._timer.cancel()


def _resolve(host: str, port: int, timeout: float) -> list[Any]:
    """Name lookup with its own time limit (the system call itself cannot be interrupted, so it runs in a helper thread that is left behind if it hangs)."""
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            box["result"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            box["error"] = exc
    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(max(timeout, 0.01))
    if "result" in box:
        return box["result"]
    if "error" in box:
        raise box["error"]
    raise TimeoutError("the name lookup took too long")


ADDRESS_REFUSED_WORDS = "The identity provider's address leads somewhere the controller will not connect to, so nothing was sent. Ask an administrator."


def refused_address(text: str) -> str | None:
    """Why the controller never connects to this address for the identity provider, or ``None``: link-local (where cloud metadata services live), unspecified, multicast, broadcast and
    reserved addresses (D-074, as D-057 does for tool servers), judged by the shared rule (``address_rules``, which also unwraps translated IPv6 forms).  Loopback and private ranges are allowed:
    a provider on the local network is the normal case."""
    try:
        address: Any = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return "not an address"
    kind = address_rules.refusal_kind(address)
    return {address_rules.LINK_LOCAL: "a link-local address", address_rules.UNUSABLE: "an unspecified, multicast or reserved address"}.get(kind)


def _checked_addresses(host: str, port: int, timeout: float) -> list[Any]:
    """Look the host up once and refuse the request, before anything is sent, if any address it leads to is one the controller never connects to.  The caller connects to exactly the entries
    returned (the lookup is never repeated, so a resolver that answers differently the second time cannot redirect the connection); the host name still decides the certificate."""
    infos = _resolve(host, port, timeout)
    for _family, _kind, _proto, _name, address in infos:
        why = refused_address(str(address[0]))
        if why is not None:
            raise OidcUnavailable(ADDRESS_REFUSED_WORDS, detail=f"{host} leads to {why}, which the controller does not connect to for an identity provider")
    return infos


class _BoundedConnection:
    """Connection behaviour shared by the plain and TLS variants: one bounded and checked name lookup, then connect to those addresses, and every socket registered with the request's deadline."""
    _deadline: _Deadline

    def _connect_socket(self) -> socket.socket:
        deadline = self._deadline
        addresses = _checked_addresses(self.host, self.port, min(DNS_TIMEOUT_SECONDS, max(deadline.remaining(), 0.01)))  # type: ignore[attr-defined]
        last: Exception | None = None
        for family, kind, proto, _name, address in addresses:
            remaining = deadline.remaining()
            if remaining <= 0:
                raise TimeoutError("the request took too long")
            candidate = socket.socket(family, kind, proto)
            candidate.settimeout(min(CONNECT_TIMEOUT_SECONDS, remaining))
            deadline.watch(candidate)
            try:
                candidate.connect(address)
                return candidate
            except OSError as exc:
                last = exc
                candidate.close()
        raise last or OSError("no address to connect to")


def _plain_connection(deadline: _Deadline) -> Any:
    class Connection(_BoundedConnection, http.client.HTTPConnection):
        _deadline = deadline

        def connect(self) -> None:
            self.sock = self._connect_socket()
    return Connection


def _tls_connection(deadline: _Deadline) -> Any:
    class Connection(_BoundedConnection, http.client.HTTPSConnection):
        _deadline = deadline

        def connect(self) -> None:
            raw = self._connect_socket()
            wrapped = self._context.wrap_socket(raw, server_hostname=self.host, do_handshake_on_connect=False)
            deadline.watch(wrapped)
            wrapped.settimeout(min(CONNECT_TIMEOUT_SECONDS, max(deadline.remaining(), 0.01)))
            wrapped.do_handshake()
            wrapped.settimeout(CONNECT_TIMEOUT_SECONDS)
            self.sock = wrapped
    return Connection


class _BoundedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, deadline: _Deadline) -> None:
        super().__init__()
        self._bounded = _plain_connection(deadline)

    def http_open(self, req: Any) -> Any:
        return self.do_open(self._bounded, req)


class _BoundedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext, deadline: _Deadline) -> None:
        super().__init__(context=context)
        self._bounded = _tls_connection(deadline)

    def https_open(self, req: Any) -> Any:
        return self.do_open(self._bounded, req, context=self._context)


def fetch(url: str, config: Mapping[str, Any], *, form: Mapping[str, str] | None = None, headers: Mapping[str, str] | None = None,
          context: ssl.SSLContext | None = None) -> tuple[int, dict[str, Any] | None]:
    """One request to the provider: GET, or POST when ``form`` is given.  Returns ``(status, JSON object or None)``.  The whole request, from the name lookup to the last byte, is
    limited to ``TOTAL_TIMEOUT_SECONDS`` of wall-clock time.  Network and TLS failures raise ``OidcUnavailable``.  ``context`` is the TLS context the caller built from a checked CA file
    (the setting's ``ca_file`` is never loaded here)."""
    allowed = allowed_hosts(config)
    checked_url(url, "The provider's address", allowed=allowed)
    data = urllib.parse.urlencode(form).encode("ascii") if form is not None else None
    request = urllib.request.Request(url, data=data, method="POST" if form is not None else "GET",
                                     headers={"Accept": "application/json", "User-Agent": f"ForgeCommand/{__version__}", **({"Content-Type": "application/x-www-form-urlencoded"} if form is not None else {}),
                                              **dict(headers or {})})
    ctx = context or tls_context(None)
    host = urllib.parse.urlsplit(url).hostname
    deadline = _Deadline(TOTAL_TIMEOUT_SECONDS)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _BoundedHTTPHandler(deadline), _BoundedHTTPSHandler(ctx, deadline), _Redirects(allowed))
    too_slow = OidcUnavailable("The identity provider took too long to answer. Try again in a moment.", detail=f"{host} did not finish answering within {TOTAL_TIMEOUT_SECONDS:g} seconds")
    try:
        try:
            try:
                response = opener.open(request, timeout=CONNECT_TIMEOUT_SECONDS)
                status = int(response.status)
            except urllib.error.HTTPError as exc:       # an error status still has a body (the provider's error code)
                response, status = exc, int(exc.code)
                if 300 <= status < 400:
                    raise OidcUnavailable("The identity provider answered with a redirect that was not followed, so it was not used.",
                                          detail=f"{host} answered {status} (a redirect to another host or a redirected POST is refused)") from None
            try:
                chunks, total = [], 0
                while True:
                    if deadline.fired or deadline.remaining() <= 0:
                        raise too_slow
                    piece = response.read(min(65536, MAX_RESPONSE_BYTES + 1 - total))
                    if not piece:
                        break
                    total += len(piece)
                    if total > MAX_RESPONSE_BYTES:
                        raise OidcUnavailable("The identity provider's answer was too large, so it was not used.", detail=f"{host} answered with more than {MAX_RESPONSE_BYTES} bytes")
                    chunks.append(piece)
            finally:
                response.close()
            if deadline.fired:
                raise too_slow
        except OidcError:
            raise
        except ssl.SSLCertVerificationError as exc:
            raise OidcUnavailable("The identity provider's certificate was not accepted, so nothing was sent. Ask an administrator.",
                                  detail=f"the certificate of {host} was not accepted ({exc.verify_message}); check the host name and the CA file") from None
        except (urllib.error.URLError, http.client.HTTPException, OSError, ssl.SSLError, ValueError, TimeoutError) as exc:
            reason = getattr(exc, "reason", exc)
            if deadline.fired or deadline.remaining() <= 0:
                raise too_slow from None
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise OidcUnavailable("The identity provider's certificate was not accepted, so nothing was sent. Ask an administrator.",
                                      detail=f"the certificate of {host} was not accepted ({reason.verify_message}); check the host name and the CA file") from None
            raise OidcUnavailable("The identity provider could not be reached. Try again in a moment; if it keeps happening, tell an administrator.",
                                  detail=f"{host} could not be reached ({type(reason).__name__}: {str(reason)[:120]})") from None
    finally:
        deadline.cancel()
    try:
        body = json.loads(b"".join(chunks).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return status, None
    return status, body if isinstance(body, dict) else None


# ===================================================================================================== claims
def _b64url_json(part: str) -> dict[str, Any]:
    if not part or _B64URL_RE.fullmatch(part) is None:
        raise ValueError("not base64url")
    value = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)).decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("not an object")
    return value


def decode_id_token(token: Any) -> dict[str, Any]:
    """The claims of an ID token received from the token endpoint.  The signature is not checked (see the module notes); the shape is."""
    if not isinstance(token, str) or len(token) > 65536 or token.count(".") != 2:
        raise OidcRefused("The identity provider's answer could not be accepted. Start the sign-in again.", kind="claims:token")
    header, payload, signature = token.split(".")
    try:
        _b64url_json(header)
        claims = _b64url_json(payload)
    except (ValueError, UnicodeDecodeError):
        raise OidcRefused("The identity provider's answer could not be accepted. Start the sign-in again.", kind="claims:token") from None
    if _B64URL_RE.fullmatch(signature) is None:
        raise OidcRefused("The identity provider's answer could not be accepted. Start the sign-in again.", kind="claims:token")
    return claims


def _number(value: Any) -> float | None:
    return None if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) else float(value)


def validate_claims(claims: Mapping[str, Any], config: Mapping[str, Any], nonce: str, now: datetime) -> str:
    """Check the claims that bind an ID token to this sign-in; returns the subject.  Raises ``OidcRefused`` with a short ``kind`` (never a claim's value)."""
    def refuse(kind: str) -> OidcRefused:
        return OidcRefused("The identity provider's answer could not be accepted. Start the sign-in again; if it keeps happening, tell an administrator.", kind="claims:" + kind)
    if claims.get("iss") != config["issuer"]:
        raise refuse("issuer")
    audience = claims.get("aud")
    audiences = [audience] if isinstance(audience, str) else audience
    if not isinstance(audiences, list) or not audiences or not all(isinstance(item, str) for item in audiences) or config["client_id"] not in audiences:
        raise refuse("audience")
    authorized = claims.get("azp")
    if authorized is not None and authorized != config["client_id"]:
        raise refuse("azp")
    if len(audiences) > 1 and authorized != config["client_id"]:
        raise refuse("azp")
    stamp = now.timestamp()
    expires, issued = _number(claims.get("exp")), _number(claims.get("iat"))
    if expires is None or expires < stamp - SKEW_SECONDS:
        raise refuse("expired")
    if issued is None or issued > stamp + SKEW_SECONDS:
        raise refuse("issued_at")
    if issued < stamp - ID_TOKEN_MAX_AGE_SECONDS - SKEW_SECONDS:
        raise refuse("too_old")
    seen = claims.get("nonce")
    if not isinstance(seen, str) or not hmac.compare_digest(seen.encode("utf-8"), nonce.encode("utf-8")):
        raise refuse("nonce")
    subject = claims.get("sub")
    if not isinstance(subject, str) or not 1 <= len(subject) <= 255 or any(ord(char) < 33 or ord(char) == 127 for char in subject):
        raise refuse("subject")
    return subject


def groups_of(claims: Mapping[str, Any], claim: str) -> list[str] | None:
    """The groups claim as a list of names, or ``None`` when it is missing or malformed (which refuses the sign-in)."""
    value = claims.get(claim)
    if not isinstance(value, list) or len(value) > GROUPS_MAX or not all(isinstance(item, str) and 0 < len(item) <= GROUP_NAME_MAX for item in value):
        return None
    return list(value)


def role_for(groups: list[str], config: Mapping[str, Any]) -> str | None:
    """``admin``, ``operator`` or ``None``: an exact, case-sensitive match of a group name; an administrator group wins."""
    if any(group in config["admin_groups"] for group in groups):
        return "admin"
    if any(group in config["operator_groups"] for group in groups):
        return "operator"
    return None


def account_name_from(claims: Mapping[str, Any], subject: str) -> str:
    """A ForgeCommand account name from the provider's ``preferred_username`` or ``email`` (letters, digits, space and . _ - only), or one made from the subject."""
    for claim in ("preferred_username", "email"):
        value = claims.get(claim)
        if isinstance(value, str) and value.strip():
            cleaned = re.sub(r"[^A-Za-z0-9 ._-]", "-", value.strip())[:34].strip(" .-_")
            if cleaned and _NAME_RE.fullmatch(cleaned):
                return cleaned
    return "person-" + hashlib.sha256(subject.encode("utf-8")).hexdigest()[:8]


def _pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def _parse(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value)).astimezone(UTC)
    except (TypeError, ValueError):
        return None


# ===================================================================================================== the service
class OidcService:
    """Start, finish, test and configure sign-in with an identity provider.  Every change is one transaction with one audit row; nothing secret is audited."""

    def __init__(self, database: Any, *, settings: Any, credentials: Any, clock: Callable[[], datetime] | None = None, monotonic: Callable[[], float] | None = None,
                 environ: Mapping[str, str] | None = None) -> None:
        self.db = database
        self.settings = settings
        self.credentials = credentials
        self._clock = clock or (lambda: datetime.now(UTC))
        self._monotonic = monotonic or time.monotonic
        self._environ = environ
        self._lock = threading.Lock()
        self._starts: OrderedDict[str, list[float]] = OrderedDict()
        self._discovery_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        path = getattr(database, "path", None)
        self.directory: Path | None = None if path is None else Path(path).resolve().parent / OIDC_DIRECTORY   # the only place a file secret or a private CA file may be

    # ---- where secrets and trust come from (checked at every use)
    def prepare_directory(self) -> Path:
        """Create the private directory for the secret file and the CA file when it is missing (workstation command line only)."""
        if self.directory is None:
            raise OidcUnavailable("This controller has no state directory to keep the sign-in secret in.")
        return prepare_directory(self.directory)

    def _secret(self, config: Mapping[str, Any]) -> str:
        return read_secret(config["client_secret_source"], directory=self.directory, environ=self._environ)

    def _context(self, config: Mapping[str, Any]) -> ssl.SSLContext:
        """The TLS context for this provider: the system's certificates, or, when the setting names a private CA file, only that file after it passed its checks."""
        ca = config.get("ca_file")
        return tls_context(cadata=read_ca_file(ca, self.directory)) if ca else tls_context(None)   # the file is read once, here, and the context is built from that text

    # ---- the setting
    def config(self) -> dict[str, Any] | None:
        """The provider setting while it is on and readable, else ``None``."""
        return self.settings.current().oidc

    def public(self) -> dict[str, Any]:
        """What the sign-in page may know (no address, no id): whether the button is shown, and its label."""
        config = self.config()
        return {"configured": config is not None, "label": None if config is None else config["label"]}

    def _audit(self, connection: Any, actor: str, event_type: str, reason: str, **details: Any) -> None:
        self.db.audit(connection, actor=actor, event_type=event_type, reason=reason[:300], controller_version=__version__, policy_version=POLICY, details=details,
                      correlation={"outcome_class": "SUCCEEDED"})

    # ---- discovery
    def discovery(self, config: Mapping[str, Any], *, fresh: bool = False) -> dict[str, Any]:
        """The provider's discovery document, checked: the issuer in it equals the configured one, and the endpoints are on allowed hosts.  Cached for ten minutes."""
        key = config_digest(config)
        now = self._monotonic()
        with self._lock:
            cached = self._discovery_cache.get(key)
        if cached is not None and not fresh and cached[0] > now:
            return cached[1]
        url = config["issuer"].rstrip("/") + "/.well-known/openid-configuration"
        status, document = fetch(url, config, context=self._context(config))
        if status != 200 or document is None:
            raise OidcUnavailable("The identity provider did not give its settings, so sign-in with it is not working. Ask an administrator.",
                                  detail=f"discovery at {url} answered {status} without a JSON object")
        if document.get("issuer") != config["issuer"]:
            raise OidcUnavailable("The identity provider says it is a different provider than the one set up, so it was not used. Ask an administrator.",
                                  detail="the issuer in the discovery document is not the configured issuer")
        allowed = allowed_hosts(config)
        for name in ("authorization_endpoint", "token_endpoint"):
            try:
                checked_url(document.get(name), f"The provider's {name.replace('_', ' ')}", allowed=allowed)
            except OidcConfigInvalid:
                raise OidcUnavailable("The identity provider's settings are missing an address this controller needs, so it was not used. Ask an administrator.",
                                      detail=f"the discovery document has no usable {name}") from None
        challenge_methods = document.get("code_challenge_methods_supported")
        if challenge_methods is not None and (not isinstance(challenge_methods, list) or "S256" not in challenge_methods):
            raise OidcUnavailable("The identity provider does not support the secure code exchange (PKCE S256) this controller requires, so it was not used.",
                                  detail="code_challenge_methods_supported does not include S256")
        response_types = document.get("response_types_supported")
        if response_types is not None and (not isinstance(response_types, list) or "code" not in response_types):
            raise OidcUnavailable("The identity provider does not offer the authorization code flow, so it was not used.", detail="response_types_supported does not include code")
        grants = document.get("grant_types_supported")
        if grants is not None and (not isinstance(grants, list) or "authorization_code" not in grants):
            raise OidcUnavailable("The identity provider does not offer the authorization code flow, so it was not used.", detail="grant_types_supported does not include authorization_code")
        methods = document.get("token_endpoint_auth_methods_supported")
        if methods is None:
            document["_auth_method"] = "client_secret_basic"
        elif isinstance(methods, list) and "client_secret_basic" in methods:
            document["_auth_method"] = "client_secret_basic"
        elif isinstance(methods, list) and "client_secret_post" in methods:
            document["_auth_method"] = "client_secret_post"
        else:
            raise OidcUnavailable("The identity provider does not accept a client secret at its token endpoint, so it was not used.",
                                  detail="token_endpoint_auth_methods_supported lists neither client_secret_basic nor client_secret_post")
        with self._lock:
            if len(self._discovery_cache) >= 8:
                self._discovery_cache.clear()
            self._discovery_cache[key] = (now + DISCOVERY_CACHE_SECONDS, document)
        return document

    # ---- starting
    def _allow_start(self, address: str) -> None:
        """At most ``START_BURST`` starts per address per window.  The table of addresses is bounded by dropping the addresses that have been quiet longest, one at a time; a flood
        of other addresses can never reset the count of this one."""
        now = self._monotonic()
        with self._lock:
            recent = [stamp for stamp in self._starts.get(address, []) if now - stamp < START_WINDOW_SECONDS]
            if len(recent) >= START_BURST:
                self._starts[address] = recent
                self._starts.move_to_end(address)
                raise OidcThrottled("Too many sign-ins were started from this address. Wait a few minutes and try again.", retry_after=int(START_WINDOW_SECONDS - (now - recent[0])) + 1)
            recent.append(now)
            self._starts[address] = recent
            self._starts.move_to_end(address)
            while len(self._starts) > MAX_TRACKED_ADDRESSES:
                self._starts.popitem(last=False)

    def start(self, address: str, origin: str, binding: str | None = None) -> dict[str, Any]:
        """A new sign-in: remember a state (single use, 10 minutes, this address, bound to a random value the sign-in page keeps in this browser tab) and return the provider's
        authorization address for the person's browser to open.  ``binding`` is that random value; only its digest is kept."""
        config = self.config()
        if config is None:
            raise OidcNotConfigured("Sign-in with an identity provider is not turned on.")
        if not isinstance(binding, str) or _BINDING_RE.fullmatch(binding) is None:
            raise OidcInvalid("This sign-in page is out of date or was not opened in a browser. Reload the page and try again.")
        address = str(address)[:100]
        self._allow_start(address)
        document = self.discovery(config)
        redirect_uri = origin.rstrip("/") + "/sign-in"
        if len(redirect_uri) > 300:
            raise OidcUnavailable("The dashboard address is too long to sign in with.", detail="redirect address longer than 300 characters")
        state, verifier, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(48), secrets.token_urlsafe(24)
        now = self._clock()
        with self.db.transaction() as connection:
            connection.execute("DELETE FROM oidc_pending_states WHERE expires_at<=?", (_iso(now),))
            if connection.execute("SELECT COUNT(*) FROM oidc_pending_states").fetchone()[0] >= PENDING_TOTAL:
                raise OidcThrottled("Many sign-ins are waiting to be finished. Wait a few minutes and try again.", retry_after=60)
            mine = connection.execute("SELECT state_sha256 FROM oidc_pending_states WHERE address=? ORDER BY created_at,state_sha256", (address,)).fetchall()
            for old in mine[:max(0, len(mine) - PENDING_PER_ADDRESS + 1)]:      # the oldest waiting sign-in of this address is dropped, never the newest
                connection.execute("DELETE FROM oidc_pending_states WHERE state_sha256=?", (old[0],))
            connection.execute("INSERT INTO oidc_pending_states(state_sha256,code_verifier,nonce,redirect_uri,config_digest,address,binding_sha256,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)",
                               (hashlib.sha256(state.encode("ascii")).hexdigest(), verifier, nonce, redirect_uri, config_digest(config), address,
                                hashlib.sha256(binding.encode("ascii")).hexdigest(), _iso(now), _iso(now + timedelta(minutes=STATE_MINUTES))))
        endpoint = urllib.parse.urlsplit(document["authorization_endpoint"])
        query = urllib.parse.parse_qsl(endpoint.query, keep_blank_values=True)
        query += [("response_type", "code"), ("client_id", config["client_id"]), ("redirect_uri", redirect_uri), ("scope", " ".join(config["scopes"])), ("state", state),
                  ("nonce", nonce), ("code_challenge", _pkce_challenge(verifier)), ("code_challenge_method", "S256")]
        url = urllib.parse.urlunsplit((endpoint.scheme, endpoint.netloc, endpoint.path, urllib.parse.urlencode(query), ""))
        return {"configured": True, "label": config["label"], "authorization_url": url, "expires_in_seconds": STATE_MINUTES * 60}

    # ---- finishing
    def _consume_state(self, state: str, address: str, config: Mapping[str, Any], binding: Any = None) -> dict[str, Any]:
        """The pending sign-in for this state, removed in the same step (a state is never usable twice, even when refused)."""
        digest = hashlib.sha256(state.encode("ascii")).hexdigest()
        now = self._clock()
        with self.db.transaction() as connection:
            row = connection.execute("SELECT * FROM oidc_pending_states WHERE state_sha256=?", (digest,)).fetchone()
            connection.execute("DELETE FROM oidc_pending_states WHERE state_sha256=? OR expires_at<=?", (digest, _iso(now)))
        gone = OidcRefused("This sign-in expired or was already used. Start it again from the sign-in page.", kind="state")
        if row is None:
            raise gone
        expires = _parse(row["expires_at"])
        if expires is None or now >= expires:
            raise gone
        if row["address"] != str(address)[:100]:
            raise OidcRefused("This sign-in was started from a different address, so it was refused. Start it again from the sign-in page on this device.", kind="address")
        if not isinstance(binding, str) or _BINDING_RE.fullmatch(binding) is None or not hmac.compare_digest(hashlib.sha256(binding.encode("ascii")).hexdigest(), row["binding_sha256"]):
            raise OidcRefused("This sign-in was not started in this browser tab, so it was refused. Start it again from the sign-in page.", kind="binding")
        if row["config_digest"] != config_digest(config):
            raise OidcRefused("The sign-in settings changed while you were signing in. Start it again from the sign-in page.", kind="settings_changed")
        return dict(row)

    def _client_auth(self, config: Mapping[str, Any], document: Mapping[str, Any], form: dict[str, str]) -> tuple[dict[str, str], dict[str, str]]:
        secret = self._secret(config)
        form = {**form, "client_id": config["client_id"]}
        if document.get("_auth_method") == "client_secret_post":
            return {**form, "client_secret": secret}, {}
        pair = f"{urllib.parse.quote_plus(config['client_id'])}:{urllib.parse.quote_plus(secret)}".encode("utf-8")
        return form, {"Authorization": "Basic " + base64.b64encode(pair).decode("ascii")}

    def _token_exchange(self, config: Mapping[str, Any], document: Mapping[str, Any], code: str, pending: Mapping[str, Any]) -> dict[str, Any]:
        form, headers = self._client_auth(config, document, {"grant_type": "authorization_code", "code": code, "redirect_uri": pending["redirect_uri"],
                                                              "code_verifier": pending["code_verifier"]})
        status, body = fetch(document["token_endpoint"], config, form=form, headers=headers, context=self._context(config))
        if status == 200 and body is not None:
            if str(body.get("token_type", "")).lower() != "bearer" or not isinstance(body.get("id_token"), str):
                raise OidcRefused("The identity provider's answer could not be accepted. Start the sign-in again; if it keeps happening, tell an administrator.", kind="claims:response")
            return body
        error = str((body or {}).get("error", ""))[:60] if body else ""
        if status in {400, 401} and error in {"invalid_client", "unauthorized_client"}:
            raise OidcUnavailable("The identity provider did not accept this controller's client id or secret, so sign-in with it is not working. Ask an administrator.",
                                  detail=f"the token endpoint answered {status} {error}: the client id or secret was refused")
        if status == 400 and error == "invalid_grant":
            raise OidcRefused("The identity provider did not accept the sign-in code (it may have expired or been used). Start it again from the sign-in page.", kind="code")
        raise OidcUnavailable("The identity provider could not complete the sign-in. Try again in a moment; if it keeps happening, tell an administrator.",
                              detail=f"the token endpoint answered {status} {error or 'without an error code'}")

    def _userinfo_groups(self, config: Mapping[str, Any], document: Mapping[str, Any], access_token: Any, subject: str) -> list[str] | None:
        endpoint = document.get("userinfo_endpoint")
        if not isinstance(endpoint, str) or not isinstance(access_token, str) or not access_token or len(access_token) > 8192:
            return None
        checked_url(endpoint, "The provider's userinfo endpoint", allowed=allowed_hosts(config))
        status, body = fetch(endpoint, config, headers={"Authorization": "Bearer " + access_token}, context=self._context(config))
        if status != 200 or body is None or body.get("sub") != subject:
            return None
        return groups_of(body, config["groups_claim"])

    def complete(self, code: Any, state: Any, *, address: str, remember: bool = False, user_agent: Any = None, binding: Any = None, iss: Any = None) -> dict[str, Any]:
        """Finish a sign-in: the code and state the provider returned in the browser, the random value this browser tab kept since the sign-in was started, and, when the provider sent
        one (RFC 9207), its ``iss``.  Returns what a password sign-in returns (the session credential once, and who).  A provider sign-in is never remembered (``remember`` is ignored):
        it lasts at most 12 hours and 2 idle hours, and the provider re-authenticates quickly.

        Raises ``OidcRefused`` (the sign-in was not accepted), ``OidcUnavailable`` (the provider or its setup is not working), ``OidcNotConfigured``."""
        config = self.config()
        if config is None:
            raise OidcNotConfigured("Sign-in with an identity provider is not turned on.")
        if not isinstance(code, str) or _CODE_RE.fullmatch(code) is None or not isinstance(state, str) or _STATE_RE.fullmatch(state) is None:
            raise OidcRefused("This sign-in could not be read. Start it again from the sign-in page.", kind="malformed")
        pending = self._consume_state(state, address, config, binding)
        if iss is not None and iss != config["issuer"]:       # RFC 9207: the answer must come from the issuer this sign-in was started with
            raise OidcRefused("The identity provider's answer could not be accepted. Start the sign-in again; if it keeps happening, tell an administrator.", kind="claims:iss")
        document = self.discovery(config)
        body = self._token_exchange(config, document, code, pending)
        claims = decode_id_token(body["id_token"])
        subject = validate_claims(claims, config, pending["nonce"], self._clock())
        groups = groups_of(claims, config["groups_claim"]) if config["groups_claim"] in claims else self._userinfo_groups(config, document, body.get("access_token"), subject)
        if groups is None:
            raise OidcRefused(f"{config['label']} did not say which groups you belong to, so you cannot sign in. Ask an administrator to check the groups setting.", kind="claims:groups")
        role = role_for(groups, config)
        return self._sign_in(config, claims, subject, role, remember=False, address=address, user_agent=user_agent)

    def _unique_name(self, connection: Any, wanted: str) -> str:
        name, count = wanted, 1
        while connection.execute("SELECT 1 FROM accounts WHERE name=?", (name,)).fetchone() is not None:
            count += 1
            name = f"{wanted}-{count}"
        return name

    def _sign_in(self, config: Mapping[str, Any], claims: Mapping[str, Any], subject: str, role: str | None, *, remember: bool, address: str, user_agent: Any) -> dict[str, Any]:
        now = _iso(self._clock())
        refusal: OidcRefused | None = None
        result: dict[str, Any] | None = None
        with self.db.transaction() as connection:
            link = connection.execute("SELECT * FROM oidc_identities WHERE issuer=? AND subject=?", (config["issuer"], subject)).fetchone()
            account = connection.execute("SELECT * FROM accounts WHERE account_id=?", (link["account_id"],)).fetchone() if link is not None else None
            gone = account is not None and connection.execute("SELECT 1 FROM account_removals WHERE account_id=?", (account["account_id"],)).fetchone() is not None
            if account is not None and (gone or account["state"] != "active"):
                refusal = OidcRefused(f"The account {account['name']} was removed, so it can no longer sign in." if gone else
                                      f"The account {account['name']} is disabled, so it cannot sign in. An administrator can enable it again.",
                                      kind="removed" if gone else "disabled", account=str(account["name"]), account_id=str(account["account_id"]), counted=False)
            elif role is None:
                if account is not None:      # no longer in a mapped group: refused now, and every sign-in of this person ends
                    acc.end_password_sessions(self.db, connection, account["account_id"], actor="controller",
                                              reason="the identity provider no longer lists the person in a group that may use ForgeCommand", now=now)
                refusal = OidcRefused(f"You signed in with {config['label']}, but your account there is not in a group that may use ForgeCommand. Ask an administrator to add you to one.",
                                      kind="not_in_group", account=None if account is None else str(account["name"]), account_id=None if account is None else str(account["account_id"]), counted=False)
            elif account is None and not acc.accounts_exist(self.db):
                refusal = OidcRefused("ForgeCommand has no accounts yet, so a first account must be created by an administrator at the workstation before people can sign in with "
                                      f"{config['label']} (for example: forgecommand account create Alex --role admin). Nothing was created.", kind="no_accounts", counted=False)
            else:
                session_id = self.credentials.new_session_id()      # (the person signing in made the account: recorded as the session they are about to get)
                if account is None:
                    account_id = "ac-" + secrets.token_hex(8)
                    name = self._unique_name(connection, account_name_from(claims, subject))
                    connection.execute("INSERT INTO accounts(account_id,name,role,state,created_at,created_by,changed_at,changed_by) VALUES(?,?,?,?,?,?,?,?)",
                                       (account_id, name, role, "active", now, "identity provider", now, "identity provider"))
                    connection.execute("INSERT INTO oidc_identities(account_id,issuer,subject,linked_at,last_sign_in_at) VALUES(?,?,?,?,?)", (account_id, config["issuer"], subject, now, now))
                    self.db.audit(connection, actor=SESSION_PREFIX + session_id, event_type="ACCOUNT_CREATED", reason="an account was created at a person's first sign-in with the identity provider",
                                  controller_version=__version__, policy_version=acc.POLICY,
                                  details={"account_id": account_id, "account_name": name, "role": role, "first_account": False, "source": "identity provider", "provider": str(config["label"])})
                    account = connection.execute("SELECT * FROM accounts WHERE account_id=?", (account_id,)).fetchone()
                else:
                    connection.execute("UPDATE oidc_identities SET last_sign_in_at=? WHERE account_id=?", (now, account["account_id"]))
                    if account["role"] != role:
                        connection.execute("UPDATE accounts SET role=?,changed_at=?,changed_by=? WHERE account_id=?", (role, now, "identity provider", account["account_id"]))
                        self.db.audit(connection, actor="controller", event_type="ACCOUNT_ROLE_CHANGED", reason="the identity provider's groups changed the person's role",
                                      controller_version=__version__, policy_version=acc.POLICY,
                                      details={"account_id": account["account_id"], "account_name": account["name"], "old_role": account["role"], "role": role, "source": "identity provider"})
                        account = connection.execute("SELECT * FROM accounts WHERE account_id=?", (account["account_id"],)).fetchone()
                result = self.credentials._new_session(connection, account, method="oidc", remember=remember, address=address, user_agent=user_agent, session_id=session_id)
        if refusal is not None:
            raise refusal
        assert result is not None
        return result

    # ---- testing and changing the setting (administrators)
    def test(self, raw: Any, *, origin: str | None = None) -> dict[str, Any]:
        """Check a provider setting without saving it: the secret can be read, the provider's settings are fetched over TLS and the token endpoint accepts this client.

        The token check sends a made-up code: a provider that knows this client answers "invalid grant" (the client id and secret were accepted and only the code is wrong).  Returns
        ``{ok, steps, summary}``; it never raises for a provider problem and never contains the secret."""
        steps: list[dict[str, Any]] = []

        def step(name: str, ok: bool, message: str) -> bool:
            steps.append({"name": name, "ok": ok, "message": message})
            return ok
        try:
            config = canonical_config(raw)
        except OidcConfigInvalid as exc:
            step("The setting", False, str(exc))
            return {"ok": False, "steps": steps, "summary": str(exc)}
        step("The setting", True, f"Sign in with {config['label']} at {config['issuer']}.")
        document: dict[str, Any] | None = None
        secret_ok = False
        try:
            self._secret(config)
            secret_ok = step("Client secret", True, f"The client secret was read from {config['client_secret_source']}.")
        except OidcError as exc:
            step("Client secret", False, str(getattr(exc, "detail", exc)))
        if config["ca_file"]:
            try:
                check_ca_file(config["ca_file"], self.directory)
                step("Certificate authority", True, f"The private certificate authority file {config['ca_file']} passed its checks.")
            except OidcError as exc:
                step("Certificate authority", False, str(getattr(exc, "detail", exc)))
        if all(item["ok"] for item in steps):
            try:
                document = self.discovery(config, fresh=True)
                step("Provider settings", True, f"Fetched the provider's settings over TLS from {urllib.parse.urlsplit(config['issuer']).netloc}; the issuer matches, "
                                               f"the authorization and token endpoints are on allowed hosts and PKCE (S256) is supported.")
            except OidcError as exc:
                step("Provider settings", False, str(getattr(exc, "detail", exc)))
        if document is not None and secret_ok and not origin:
            step("Dashboard address", False, "No dashboard address is allowed yet, so there is no return address (<dashboard address>/sign-in) to give the provider, and it would refuse the "
                                             "client whatever the secret is. Allow one first: start the controller with --api-allow-origin https://dashboard.example.test (your own dashboard address), "
                                             "then run this again. The client id and secret were not tested.")
        elif document is not None and secret_ok:
            try:
                form, headers = self._client_auth(config, document, {"grant_type": "authorization_code", "code": "forgecommand-connection-test", "code_verifier": secrets.token_urlsafe(48),
                                                                    "redirect_uri": (origin.rstrip("/") + "/sign-in") if origin else "https://forgecommand.invalid/sign-in"})
                status, body = fetch(document["token_endpoint"], config, form=form, headers=headers, context=self._context(config))
                error = str((body or {}).get("error", ""))[:60]
                if status == 400 and error == "invalid_grant":
                    step("Token exchange", True, "The provider's token endpoint answered and accepted this client (it rejected only the made-up test code, as it should).")
                elif status in {400, 401} and error in {"invalid_client", "unauthorized_client"}:
                    step("Token exchange", False, f"The provider refused this client ({error}). Check the client id and the client secret.")
                elif status == 200:
                    step("Token exchange", False, "The provider accepted a made-up code, which should never happen, so it cannot be trusted.")
                else:
                    step("Token exchange", False, f"The provider's token endpoint answered {status} {error or 'without an error code'}. Check the client id, the secret and the redirect address.")
            except OidcError as exc:
                step("Token exchange", False, str(getattr(exc, "detail", exc)))
        ok = all(item["ok"] for item in steps)
        if ok and not (config["admin_groups"] or config["operator_groups"]):
            ok = False
        summary = (f"Sign-in with {config['label']} works: the controller can reach the provider and the provider accepts this client." if ok else
                   next((item["message"] for item in steps if not item["ok"]), "The test did not pass."))
        return {"ok": ok, "steps": steps, "summary": summary, "redirect_address": (origin.rstrip("/") + "/sign-in") if origin else None, "config_digest": config_digest(config)}

    def configure(self, raw: Any, *, based_on: int, actor: str, reason: str, origin: str | None = None, report: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Save the provider setting after it passes the test.  A setting that does not pass is not saved.  ``report`` is a test of exactly this setting made a moment ago (the network
        work is then not repeated, so a caller can do it outside a lock and only save inside one)."""
        config = canonical_config(raw)
        if report is None or report.get("config_digest") != config_digest(config):
            report = self.test(config, origin=origin)
        if not report["ok"]:
            raise OidcUnavailable(f"The sign-in settings were not saved because the test did not pass: {str(report['summary']).rstrip('. ')}. Nothing was changed.")
        return self._save(config, based_on=based_on, actor=actor, reason=reason)

    def disable(self, *, based_on: int, actor: str, reason: str) -> dict[str, Any]:
        return self._save(None, based_on=based_on, actor=actor, reason=reason)

    def _save(self, config: dict[str, Any] | None, *, based_on: int, actor: str, reason: str) -> dict[str, Any]:
        from .settings_store import SIGN_IN_OIDC
        before = self.settings.current().oidc
        done = self.settings.change({SIGN_IN_OIDC: config}, based_on=based_on, actor=actor, reason=reason, may_remove_lock=False)
        ended = 0
        if not done["unchanged"] and before is not None and (config is None or config["issuer"] != before["issuer"]):
            ended = self.end_sessions(actor=actor, reason="sign-in with the identity provider was turned off" if config is None else "the identity provider's address changed",
                                      except_issuer=None if config is None else config["issuer"])
        return {**done, "sessions_ended": ended}

    def end_sessions(self, *, actor: str, reason: str, except_issuer: str | None = None) -> int:
        """End the live sign-ins that came through the identity provider (all of them, or all but those of ``except_issuer``'s people).  One audit row per account."""
        total = 0
        now = _iso(self._clock())
        with self.db.transaction() as connection:
            rows = connection.execute("SELECT DISTINCT s.account_id,i.issuer FROM password_sessions s JOIN oidc_identities i ON i.account_id=s.account_id "
                                      "WHERE s.method='oidc' AND s.ended_at IS NULL").fetchall()
            for row in rows:
                if except_issuer is not None and row["issuer"] == except_issuer:
                    continue
                total += acc.end_password_sessions(self.db, connection, row["account_id"], actor=actor, reason=reason, now=now)
        return total

    def sweep(self) -> int:
        """Housekeeping, run with the other sign-in sweeps: pending sign-ins past their ten minutes go, and provider sign-ins that should not exist end: all of them when the provider
        setting is off, and those of people linked to another issuer than the current one when it is on (so switching the provider off or to another one is complete even if the
        process stopped between saving the setting and ending the sign-ins).  A setting that cannot be read right now ends nothing (a read problem must not sign everybody out).
        Returns how many sign-ins ended."""
        with self.db.transaction() as connection:
            connection.execute("DELETE FROM oidc_pending_states WHERE expires_at<=?", (_iso(self._clock()),))
        record = self.settings.current()
        if not record.readable:
            return 0
        config = record.oidc
        if config is None:
            return self.end_sessions(actor="controller", reason="sign-in with the identity provider is off")
        return self.end_sessions(actor="controller", reason="the identity provider's address changed", except_issuer=config["issuer"])

    # ---- reads for the admin page
    def overview(self) -> dict[str, Any]:
        """The provider setting and who signed in through it, for the admin page (no secret: the secret source is named, never read)."""
        record = self.settings.current()
        config = record.oidc
        people = self.db.query("SELECT COUNT(*) FROM oidc_identities")[0][0]
        return {"configured": config is not None, "readable": record.readable, "version": record.version, "people": int(people),
                "config": None if config is None else {key: config[key] for key in CONFIG_FIELDS}, "secret_directory": None if self.directory is None else str(self.directory)}
