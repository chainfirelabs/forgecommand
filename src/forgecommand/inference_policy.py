"""Declared private inference targets (Stage 15b Part E, D-021).

By default every inference URL must be credential-free loopback HTTP (FR-31).  A controller configuration may add an
``inference_network_policy`` that declares the exact private addresses, CIDRs or DNS names its model servers live at:

    {"private_targets": ["10.42.0.0/16", "192.0.2.32", "models.example.svc"],
     "allow_plain_http": true, "acknowledgement": "<sha256 of the operator-written statement>", "insecure_network": true}

Nothing outside that declaration is reachable.  A DNS name is only a way to reach the declared addresses: it is resolved
when a connection is opened and *every* answer must fall inside a declared IP or CIDR, then the connection is made to the
checked address itself (never to the name again), so a changed or hostile DNS answer cannot redirect a connection.

A declared private target reached over ``https://`` needs a matching ``tls`` entry (SOL-MAX H-05).  The peer is verified before a single request
byte is written, against exactly one trust anchor and never the system certificate store:

    "tls": [{"address": "10.42.0.9", "port": 8443, "mode": "machine", "machine_id": "model-host"},
            {"address": "10.42.0.10", "port": 8443, "mode": "pinned", "pin_sha256": "<sha256 of the certificate's DER>"}]

``machine``: the certificate must chain to this controller's machine CA, carry the server's IP in its SAN and the URI SAN of the machine that holds
the endpoint's grant; TLS 1.3 only; the controller presents a client certificate (the one its own machine authority issues for that host and renews, unless the entry
names a ``client_certificate`` and ``client_key``); a ``grant_check`` seam must confirm the machine's active grant just before connecting (it yields the grant id);
and the certificate must be one this controller signed for that grant (its digest is recorded by the machine authority, so a certificate that outlives its grant is refused).
``pinned``: the only anchor is the pinned certificate (or an optional out-of-band CA certificate that replaces it); TLS 1.2 or later with AEAD suites.
Encrypted and verified traffic needs no plain-HTTP acknowledgement.  Plain ``http://`` off loopback needs ALL of ``allow_plain_http``, the acknowledgement and
``insecure_network: true`` (SOL-MAX H-05 h05b1): the last one says, knowingly, that the traffic is unencrypted and unauthenticated.  Without all three the
endpoint is refused at every connection (nothing is sent); the controller configuration still loads and Settings records which endpoint is disabled and why.

This module uses only the standard library plus ``errors`` so every outbound inference client can share it.
"""
from __future__ import annotations

import contextlib
import functools
import hashlib
import http.client
import ipaddress
import os
import re
import socket
import sqlite3
import ssl
import stat
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Mapping

from .errors import ConfigurationError

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
MAX_TARGETS = 64


class InferenceTargetRefused(ConfigurationError, OSError):
    """A connection was refused because its target is outside the declared policy.

    It is an ``OSError`` as well so every existing "endpoint unreachable" handler treats it as a failed connection (fail closed) instead of
    letting an unexpected exception type escape."""


_Network = ipaddress.IPv4Network | ipaddress.IPv6Network
_Address = ipaddress.IPv4Address | ipaddress.IPv6Address
# The private network ranges: RFC 1918, the shared address space 100.64.0.0/10 (some overlay VPNs hand out addresses there) and IPv6 unique-local.
# The setup wizard's offered addresses, this policy and the worker's front address all use this one list.
PRIVATE_RANGES: tuple[_Network, ...] = tuple(ipaddress.ip_network(value) for value in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"))
# The only ranges a declaration may sit inside: the private ranges plus IPv4 and IPv6 link-local.
ALLOWED_RANGES: tuple[_Network, ...] = PRIVATE_RANGES + tuple(ipaddress.ip_network(value) for value in ("169.254.0.0/16", "fe80::/10"))
_POLICY_KEYS = frozenset({"private_targets", "allow_plain_http", "acknowledgement", "insecure_network", "tls"})
_TLS_KEYS = frozenset({"address", "port", "mode", "machine_id", "pin_sha256", "ca_pem_sha256", "client_certificate", "client_key"})
_MACHINE_ID = re.compile(r"[a-z][a-z0-9-]{0,62}")
TRUST_DIRECTORY = "inference-trust"          # <state>/inference-trust/<sha256 of the certificate's DER>.pem
MAX_TRUST_FILE_BYTES = 65_536
_PINNED_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"   # TLS 1.2 suites: authenticated encryption only (TLS 1.3 suites always are)
_DIGEST = re.compile(r"[0-9a-f]{64}")
_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


def _normalise(address: _Address) -> _Address:
    """An IPv4-mapped IPv6 address is judged as the IPv4 address it carries."""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _inside_allowed_ranges(network: _Network) -> bool:
    return any(network.version == allowed.version and network.subnet_of(allowed) for allowed in ALLOWED_RANGES)  # type: ignore[arg-type]


def _dns_name(value: str) -> str | None:
    """A lowercase DNS name whose last label is not all digits (so it can never be read as an IPv4 form), or None."""
    name = value.strip().lower().rstrip(".")
    if not name or len(name) > 253:
        return None
    labels = name.split(".")
    if any(not _LABEL.fullmatch(label) for label in labels) or labels[-1].isdigit():
        return None
    return name


@dataclass(frozen=True)
class TlsEntry:
    """How the server at one (address, port) proves who it is.  ``machine`` or ``pinned``; see the module description."""

    address: str
    port: int
    mode: str
    machine_id: str | None = None
    pin_sha256: str | None = None
    ca_pem_sha256: str | None = None
    client_certificate: str | None = None      # machine mode: the controller's own certificate and key for this host (absolute paths)
    client_key: str | None = None

    def to_body(self) -> dict[str, Any]:
        body: dict[str, Any] = {"address": self.address, "port": self.port, "mode": self.mode}
        for key in ("machine_id", "pin_sha256", "ca_pem_sha256", "client_certificate", "client_key"):
            if getattr(self, key) is not None:
                body[key] = getattr(self, key)
        return body


GrantCheck = Callable[[str, str, int], "str | None"]     # (machine_id, address, port) -> the machine's active grant id, or None


def active_grant_check(database: str | Path, endpoint_urls: Mapping[str, str], *, clock: Callable[[], datetime] | None = None) -> GrantCheck:
    """The grant seam for machine mode, read from the controller database (opened read-only on every call, never written).

    It returns the grant id of the machine's open, unexpired telemetry grant (judged on the controller's clock) only when that grant's endpoint is configured
    with an ``https://`` URL whose host is the literal IP address, and whose port is the port, being connected to.  Anything else (no grant, an ended or
    expired grant, an unknown endpoint, a URL that is not https or names another address or port, an unreadable database) returns None: no grant."""
    now = clock or (lambda: datetime.now(UTC))

    def check(machine_id: str, address: str, port: int) -> str | None:
        try:
            wanted = _normalise(ipaddress.ip_address(address))
            stamp = now().astimezone(UTC).isoformat(timespec="seconds")     # the form the grant table stores (enrollment._iso)
            connection = sqlite3.connect(f"file:{urllib.parse.quote(str(database))}?mode=ro", uri=True, timeout=2.0)
            try:
                rows = connection.execute("SELECT grant_id,endpoint_id FROM machine_telemetry_grants WHERE machine_id=? AND ended_at IS NULL AND expires_at>?",
                                          (machine_id, stamp)).fetchall()
            finally:
                connection.close()
            for grant_id, endpoint_id in rows:
                url = urllib.parse.urlsplit(endpoint_urls.get(endpoint_id, ""))
                if url.scheme == "https" and url.hostname is not None and (url.port or 443) == port \
                        and _normalise(ipaddress.ip_address(url.hostname)) == wanted:
                    return grant_id if isinstance(grant_id, str) and grant_id else None
        except (OSError, ValueError, sqlite3.Error):
            return None
        return None

    def why(machine_id: str) -> str:
        """Why ``check`` yielded nothing, for the refusal text: ``unreadable``, ``mismatch`` (an open grant exists, but not for this endpoint address), ``expired`` (grants exist but all ran out or ended) or ``none``."""
        try:
            stamp = now().astimezone(UTC).isoformat(timespec="seconds")
            connection = sqlite3.connect(f"file:{urllib.parse.quote(str(database))}?mode=ro", uri=True, timeout=2.0)
            try:
                found = connection.execute("SELECT 1 FROM machine_telemetry_grants WHERE machine_id=? LIMIT 1", (machine_id,)).fetchone()
                live = connection.execute("SELECT 1 FROM machine_telemetry_grants WHERE machine_id=? AND ended_at IS NULL AND expires_at>? LIMIT 1", (machine_id, stamp)).fetchone()
            finally:
                connection.close()
        except (OSError, ValueError, sqlite3.Error):
            return "unreadable"
        return "none" if found is None else "mismatch" if live is not None else "expired"

    check.why = why     # type: ignore[attr-defined]
    return check


def _grant_refusal(machine_id: str, where: str, cause: str) -> str:
    """The grant refusal for one cause (``none``, ``expired``, ``unreadable``), naming the command and the certificate step that follows."""
    command = (f"`forgecommand machine telemetry-grant --machine-id {machine_id}` with --endpoint set to the model server's endpoint id, --actor your name and --reason in quotes "
               "(an administrator, at an interactive terminal; `forgecommand machine list` shows the machine)")
    after = ("After a new grant the model host's old certificate is no longer accepted: its worker fetches a new one from this controller on its next report "
             "(no command to run by hand; if it does not, restart the worker on that host), then retry.")
    if cause == "unreadable":
        return (f"This controller could not read its grant records, so it cannot tell whether machine {machine_id!r} holds a grant for {where}; "
                "the model server is not used and nothing was sent. Run `forgecommand doctor` to see whether the controller database is readable, fix that, then retry. "
                f"If doctor is clean and the machine has no grant, give one with {command}. {after}")
    if cause == "mismatch":
        return (f"Machine {machine_id!r} holds a telemetry grant, but not for the model server at {where} (its endpoint is configured with another address or port, or is not https), "
                f"so the model server is not used and nothing was sent. Check the endpoint's URL with `forgecommand setup endpoint list`, or give the machine a grant for the right endpoint with {command}. {after}")
    if cause == "expired":
        return (f"The telemetry grant for machine {machine_id!r} has expired or been ended, so the model server at {where} is not used and nothing was sent. "
                f"Give a new grant with {command}. {after}")
    return (f"Machine {machine_id!r} has never been given a telemetry grant for {where}, so the model server is not used and nothing was sent. "
            f"Give one with {command}. {after}")


def _tls_entries(value: Any, networks: Callable[[str], bool]) -> tuple[TlsEntry, ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_TARGETS:
        raise ConfigurationError(f"inference_network_policy.tls must list 1 to {MAX_TARGETS} entries such as {{\"address\": \"10.42.0.9\", \"port\": 8443, "
                                 "\"mode\": \"machine\", \"machine_id\": \"model-host\"}. Remove the key if no model server uses https://, then retry.")
    entries: list[TlsEntry] = []
    for raw in value:
        if not isinstance(raw, dict):
            raise ConfigurationError("each inference_network_policy.tls entry must be an object with address, port and mode. Correct it, then retry.")
        unknown = sorted(str(key) for key in set(raw) - _TLS_KEYS)
        if unknown:
            raise ConfigurationError(f"an inference_network_policy.tls entry has unknown field(s) {', '.join(unknown)}; remove them, then retry.")
        try:
            address = str(_normalise(ipaddress.ip_address(raw.get("address"))))
        except ValueError:
            raise ConfigurationError(f"inference_network_policy.tls address {raw.get('address')!r} must be the model server's literal IP address "
                                     "(its certificate is checked against that address). Write the IP address, then retry.") from None
        if not networks(address):
            raise ConfigurationError(f"inference_network_policy.tls address {address} is not inside inference_network_policy.private_targets. "
                                     "Declare the server's address there first, then retry.")
        port = raw.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ConfigurationError(f"inference_network_policy.tls entry for {address} needs a port from 1 to 65535.")
        mode = raw.get("mode")
        if mode not in ("machine", "pinned"):
            raise ConfigurationError(f"inference_network_policy.tls entry for {address}:{port} needs mode \"machine\" (a model host this controller enrolled) "
                                     "or \"pinned\" (a server you run yourself and pinned the certificate of).")
        for key in ("pin_sha256", "ca_pem_sha256"):
            if raw.get(key) is not None and (not isinstance(raw[key], str) or not _DIGEST.fullmatch(raw[key])):
                raise ConfigurationError(f"inference_network_policy.tls {key} for {address}:{port} must be 64 lowercase hex characters (sha256 of the certificate's DER).")
        if raw.get("pin_sha256") is not None and raw.get("ca_pem_sha256") is not None:
            raise ConfigurationError(f"inference_network_policy.tls entry for {address}:{port} has both pin_sha256 and ca_pem_sha256; keep exactly one "
                                     "(the server's own certificate, or the authority you obtained from the server's side), then retry.")
        for key in ("client_certificate", "client_key"):
            if raw.get(key) is not None and (not isinstance(raw[key], str) or not os.path.isabs(raw[key]) or "\x00" in raw[key]):
                raise ConfigurationError(f"inference_network_policy.tls {key} for {address}:{port} must be an absolute file path.")
        if mode == "machine":
            machine_id = raw.get("machine_id")
            if not isinstance(machine_id, str) or not _MACHINE_ID.fullmatch(machine_id):
                raise ConfigurationError(f"inference_network_policy.tls entry for {address}:{port} is machine mode and needs the enrolled machine_id that holds the endpoint's grant.")
            if raw.get("pin_sha256") is not None or raw.get("ca_pem_sha256") is not None:
                raise ConfigurationError(f"inference_network_policy.tls entry for {address}:{port} is machine mode, which trusts only this controller's own machine CA; remove pin_sha256/ca_pem_sha256.")
        else:
            if raw.get("pin_sha256") is None and raw.get("ca_pem_sha256") is None:
                raise ConfigurationError(f"inference_network_policy.tls entry for {address}:{port} is pinned mode and needs pin_sha256 (the server's certificate) "
                                         "or ca_pem_sha256 (a certificate authority you obtained from the server's own console).")
            if raw.get("machine_id") is not None or raw.get("client_certificate") is not None or raw.get("client_key") is not None:
                raise ConfigurationError(f"inference_network_policy.tls entry for {address}:{port} is pinned mode; machine_id and client certificates belong to machine mode.")
        entry = TlsEntry(address=address, port=port, mode=mode, machine_id=raw.get("machine_id"), pin_sha256=raw.get("pin_sha256"),
                         ca_pem_sha256=raw.get("ca_pem_sha256"), client_certificate=raw.get("client_certificate"), client_key=raw.get("client_key"))
        if any(other.address == address and other.port == port for other in entries):
            raise ConfigurationError(f"inference_network_policy.tls lists {address}:{port} twice; keep one entry.")
        entries.append(entry)
    return tuple(entries)


@dataclass(frozen=True)
class InferenceNetworkPolicy:
    """The operator's declaration of which non-loopback hosts inference traffic may reach."""

    targets: tuple[str, ...]
    networks: tuple[_Network, ...]
    names: tuple[str, ...]
    allow_plain_http: bool = False
    acknowledgement: str | None = None
    insecure_network: bool = False
    tls: tuple[TlsEntry, ...] = ()
    # Not part of the declaration (never written, never compared): where the trust files live, and the grant seam machine mode requires.
    state_root: Path | None = field(default=None, compare=False, repr=False)
    grant_check: GrantCheck | None = field(default=None, compare=False, repr=False)

    def bound_to(self, state_root: str | Path) -> "InferenceNetworkPolicy":
        """The same declaration, told which controller state folder holds ``machine-ca/`` and ``inference-trust/``."""
        return replace(self, state_root=Path(state_root))

    def with_grant_check(self, check: GrantCheck | None) -> "InferenceNetworkPolicy":
        """The same declaration with the callable ``check(machine_id, address, port) -> grant id or None`` that machine mode calls just before connecting."""
        return replace(self, grant_check=check)

    def tls_entry(self, address: str, port: int | None) -> TlsEntry | None:
        try:
            wanted = str(_normalise(ipaddress.ip_address(address)))
        except ValueError:
            return None
        return next((entry for entry in self.tls if entry.address == wanted and (port is None or entry.port == port)), None)

    # ------------------------------------------------------------------------------------------------ parsing
    @classmethod
    def from_body(cls, value: Any) -> "InferenceNetworkPolicy":
        if not isinstance(value, dict) or not value:
            raise ConfigurationError(
                "inference_network_policy must be an object such as {\"private_targets\": [\"10.42.0.0/16\"], \"allow_plain_http\": true, "
                "\"acknowledgement\": \"<sha256 of your written statement>\", \"insecure_network\": true}. Without it only loopback inference endpoints are allowed; "
                "run forgecommand setup setting repair (it shows what it changes first; it removes this section, which leaves loopback only), then restart the controller.")
        unknown = sorted(str(key) for key in set(value) - _POLICY_KEYS)
        if unknown:
            raise ConfigurationError(f"inference_network_policy has unknown field(s) {', '.join(unknown)}. Allowed fields are private_targets, "
                                     "allow_plain_http, acknowledgement, insecure_network and tls; remove the unknown field(s), then retry.")
        raw_targets = value.get("private_targets")
        if not isinstance(raw_targets, list) or not 1 <= len(raw_targets) <= MAX_TARGETS or any(not isinstance(item, str) for item in raw_targets):
            raise ConfigurationError(f"inference_network_policy.private_targets must list 1 to {MAX_TARGETS} addresses, CIDRs or DNS names as text. "
                                     "List only the model servers this controller may reach, then retry.")
        networks: list[_Network] = []
        names: list[str] = []
        canonical: list[str] = []
        for item in raw_targets:
            text = item.strip()
            if not text or len(text) > 253 or any(ord(char) <= 32 or ord(char) == 127 or char in "@?#%\\" for char in text):
                raise ConfigurationError(f"inference_network_policy target {item!r} is not an address, CIDR or DNS name. Remove it or write it plainly.")
            network: _Network | None = None
            try:
                network = ipaddress.ip_network(text, strict=True)
            except ValueError:
                if "/" in text or ":" in text or text.replace(".", "").isdigit():
                    raise ConfigurationError(f"inference_network_policy target {item!r} is not a valid IP address or CIDR (a CIDR must be written "
                                             "with its network address, such as 10.42.0.0/16). Correct it, then retry.") from None
            if network is not None:
                if not _inside_allowed_ranges(network):
                    raise ConfigurationError(
                        f"inference_network_policy target {item!r} is not a private range. Only RFC 1918 (10/8, 172.16/12, 192.168/16), link-local "
                        "(169.254/16, fe80::/10), CGNAT (100.64/10) and IPv6 unique-local (fc00::/7) addresses may be declared; a public or "
                        "all-addresses range would let this controller send prompts and code anywhere. Declare the exact private range instead.")
                if network not in networks:
                    networks.append(network)
                canonical.append(str(network) if network.num_addresses > 1 else str(network.network_address))
                continue
            name = _dns_name(text)
            if name is None:
                raise ConfigurationError(f"inference_network_policy target {item!r} is not an address, CIDR or DNS name. Use a plain host name such as "
                                         "models.example.svc.")
            if name in LOOPBACK_HOSTS:
                raise ConfigurationError("inference_network_policy does not list loopback names; loopback is always allowed and needs no declaration.")
            if name not in names:
                names.append(name)
            canonical.append(name)
        tls = _tls_entries(value["tls"], lambda candidate: any(ipaddress.ip_address(candidate).version == network.version and ipaddress.ip_address(candidate) in network
                                                                for network in networks)) if "tls" in value else ()
        allow_plain_http = value.get("allow_plain_http", False)
        if not isinstance(allow_plain_http, bool):
            raise ConfigurationError("inference_network_policy.allow_plain_http must be true or false.")
        acknowledgement = value.get("acknowledgement")
        if acknowledgement is not None and (not isinstance(acknowledgement, str) or not _DIGEST.fullmatch(acknowledgement)):
            raise ConfigurationError("inference_network_policy.acknowledgement must be the 64-character lowercase hex sha256 of the statement you wrote "
                                     "accepting that prompts and code cross the network unencrypted.")
        insecure_network = value.get("insecure_network", False)
        if not isinstance(insecure_network, bool):
            raise ConfigurationError("inference_network_policy.insecure_network must be true or false. Set it to true only to say, knowingly, that plain-HTTP "
                                     "inference traffic is unencrypted and unauthenticated.")
        return cls(targets=tuple(dict.fromkeys(canonical)), networks=tuple(networks), names=tuple(names),
                   allow_plain_http=allow_plain_http, acknowledgement=acknowledgement, insecure_network=insecure_network, tls=tls)

    def to_body(self) -> dict[str, Any]:
        """The policy as it is written in controller.json (and as it travels to the supervisor and into evidence)."""
        body: dict[str, Any] = {"private_targets": list(self.targets), "allow_plain_http": self.allow_plain_http, "acknowledgement": self.acknowledgement,
                                "insecure_network": self.insecure_network}
        if self.tls:
            body["tls"] = [entry.to_body() for entry in self.tls]
        return body

    @property
    def plain_http_acknowledged(self) -> bool:
        """Off-host plain HTTP is allowed only with the switch, the written acknowledgement AND ``insecure_network`` (h05b1)."""
        return self.allow_plain_http and self.acknowledgement is not None and self.insecure_network

    def describe(self) -> str:
        reach = ", ".join(self.targets)
        if self.plain_http_acknowledged:
            transport = ("Plain, unencrypted HTTP to them is allowed under the written acknowledgment "
                         f"{self.acknowledgement[:12]}... and insecure_network (prompts and code cross the network in clear text, unauthenticated).")
        elif self.allow_plain_http and self.acknowledgement is not None:
            transport = ("Plain HTTP is switched on and acknowledged but insecure_network is not set, so every plain-HTTP endpoint off loopback is disabled "
                         "(nothing is sent to it); set insecure_network to true knowingly, or use https:// with a tls entry.")
        elif self.allow_plain_http:
            transport = "Plain HTTP is switched on but has no valid acknowledgment, so every non-loopback endpoint is refused."
        else:
            transport = "Plain HTTP to them is not allowed, so no non-loopback endpoint can be used until it is acknowledged."
        if self.tls:
            transport += (" Over https:// these are reached with the server's certificate verified first: "
                          + ", ".join(f"{entry.address}:{entry.port} ({entry.mode})" for entry in self.tls) + ".")
        return f"Loopback plus the declared private targets: {reach}. {transport}"

    # ----------------------------------------------------------------------------------------------- matching
    def allows_address(self, address: str | _Address) -> bool:
        try:
            parsed = _normalise(ipaddress.ip_address(address) if isinstance(address, str) else address)
        except ValueError:
            return False
        return any(parsed.version == network.version and parsed in network for network in self.networks)  # type: ignore[arg-type]

    def declares_host(self, host: str) -> bool:
        """True when a URL host is a declared IP (inside a declared address or CIDR) or a declared DNS name."""
        if not host or "%" in host:
            return False
        try:
            return self.allows_address(ipaddress.ip_address(host))
        except ValueError:
            pass
        name = _dns_name(host)
        return name is not None and name in self.names


def is_loopback_host(host: str | None) -> bool:
    return host in LOOPBACK_HOSTS


def _literal_address(host: str) -> str:
    """The host when it is a literal IP address; otherwise SERVER-IP, because the guided command needs the literal address and only the person knows it."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "SERVER-IP"
    return host


def _server_url(scheme: str, host: str, port: int | None) -> str:
    address = _literal_address(host)
    if ":" in address:
        address = f"[{address}]"
    return f"{scheme}://{address}" + (f":{port}" if port else "") + "/v1"


def _add_command(scheme: str, host: str, port: int | None, flags: str) -> str:
    """The guided ``setup endpoint add`` plan command for this server (model-server-1 is an example name the person can change)."""
    return f"forgecommand setup endpoint add model-server-1 --url {_server_url(scheme, host, port)} {flags} --plan"


def _https_refusal(policy: InferenceNetworkPolicy, host: str, port: int | None) -> str | None:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return ("is an https:// URL with a host name; HTTPS endpoints are verified against the model server's IP address, so use its literal IP address in the URL instead. "
                f"Run `{_add_command('https', host, port, '--private-target SERVER-IP --fingerprint SHA256')}` (model-server-1 is an example name, use any short name; SERVER-IP is the server's address; "
                "read the fingerprint on the server's own console), then run it again with --confirm and the digest it prints")
    if policy.tls_entry(host, port) is None:
        return ("is an https:// URL but this controller has no recorded way to verify that server's HTTPS certificate, so it refuses it rather than trust whatever certificate answers. "
                f"To trust the server, run `{_add_command('https', host, port, f'--private-target {_literal_address(host)} --fingerprint SHA256')}` (read the fingerprint on the server's own console; "
                "--pem FILE or --ca-pem FILE also work), then run it again with --confirm and the digest it prints. "
                f"Plain http:// to it is possible only with your written statement and is unencrypted and unauthenticated: `{_add_command('http', host, port, f'--private-target {_literal_address(host)} --plain-http-statement TEXT')}`")
    return None


def _cleartext_refusal(host: str, port: int | None) -> str:
    return ("is plain HTTP off loopback, so it is disabled and nothing is sent to it: prompts and code would cross the network unencrypted and the server would be unauthenticated. "
            f"To use https:// instead, run `{_add_command('https', host, port, f'--private-target {_literal_address(host)} --fingerprint SHA256')}` (read the fingerprint on the server's own console). "
            f"To accept plain HTTP knowingly, run `{_add_command('http', host, port, f'--private-target {_literal_address(host)} --plain-http-statement TEXT')}` (TEXT is your written statement accepting it). "
            "Run `forgecommand setup endpoint network --show` to see what is recorded now")


def _static_refusal(policy: InferenceNetworkPolicy | None, host: str | None, scheme: str, port: int | None) -> tuple[str | None, bool]:
    """(reason, is the cleartext kind).  Only the final plain-HTTP branch is the cleartext kind."""
    if policy is None:
        return "must be loopback HTTP", False
    if scheme not in ("http", "https"):
        return "must be an http:// or https:// URL for a declared private target", False
    if not host or not policy.declares_host(host):
        target = _literal_address(host or "")
        return ("names a host that is not declared as a private target, so it is refused. If it should reach that model server, run "
                f"`{_add_command(scheme, target, port, f'--private-target {target}')}` (model-server-1 is an example name, use any short name), then run it again with --confirm and the digest it prints"), False
    if scheme == "https":
        return _https_refusal(policy, host, port), False
    if policy.tls_entry(host, port) is not None:
        return ("is an http:// URL for a server that inference_network_policy.tls says is reached over TLS; sending it in clear text would defeat that, "
                "so it is refused.  Change the URL to https://"), False
    if not policy.plain_http_acknowledged:
        return _cleartext_refusal(host, port), True
    return None, False


def is_cleartext_refusal(policy: InferenceNetworkPolicy | None, host: str | None, scheme: str, port: int | None = None) -> bool:
    """True when ``static_host_refusal`` for this URL is the cleartext kind: a declared host, plain HTTP, without the full plain-HTTP authorization.

    Destination and URL-shape refusals (undeclared host, https without a tls entry, a tls address reached over http, a wrong scheme) are False, so a caller
    can disable only the cleartext endpoint and still stop on a malformed one without matching message text."""
    return _static_refusal(policy, host, scheme, port)[1]


def static_host_refusal(policy: InferenceNetworkPolicy | None, host: str | None, scheme: str, port: int | None = None) -> str | None:
    """Why a non-loopback ``scheme://host`` is not allowed by ``policy`` (None when it is): the URL-shape half of the rule.

    Destination (the host is declared) and cleartext (plain HTTP is acknowledged) are separate questions: ``https://`` with a matching ``tls`` entry
    needs no acknowledgement.  ``port`` is the URL's port when the caller knows it; without it any ``tls`` entry for the address counts."""
    return _static_refusal(policy, host, scheme, port)[0]


# ------------------------------------------------------------------------------------------------ connecting
Resolver = Callable[[str, int], list[str]]


def _system_resolve(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def checked_addresses(host: str, port: int, policy: InferenceNetworkPolicy | None, *, resolver: Resolver | None = None, cleartext: bool = True) -> list[str]:
    """The addresses a connection to ``host`` may use; raises ``ConfigurationError`` if any one is outside the declaration.

    A literal IP must itself be declared.  A name must be declared and every address it resolves to must be inside a declared IP or CIDR:
    one stray answer refuses the connection, so a name that sometimes points elsewhere is never used.  Loopback hosts are not routed here.

    ``cleartext`` is whether this call needs the plain-HTTP acknowledgement; a caller that will verify TLS passes False and checks destination only.
    """
    if policy is None:
        raise InferenceTargetRefused("this controller has no inference_network_policy, so only loopback inference endpoints are allowed")
    if cleartext and not policy.plain_http_acknowledged:
        raise InferenceTargetRefused(f"plain HTTP off loopback is not allowed for {host!r}, so nothing was sent. Run `forgecommand setup endpoint network --show` to see what is recorded, or "
                                     f"`{_add_command('http', host, None, f'--private-target {_literal_address(host)} --plain-http-statement TEXT')}` to accept plain HTTP knowingly (TEXT is your written statement), "
                                     "or use an https:// URL with a pinned certificate")
    if not policy.declares_host(host):
        raise InferenceTargetRefused(f"inference host {host!r} is not declared as a private target, so nothing was sent. Run `forgecommand setup endpoint network --show` to see the declared servers, or "
                                     f"`{_add_command('https', host, None, f'--private-target {_literal_address(host)}')}` to add it")
    try:
        ipaddress.ip_address(host)
        literal = True
    except ValueError:
        literal = False
    if literal:
        return [str(_normalise(ipaddress.ip_address(host)))]
    try:
        answers = (resolver or _system_resolve)(host, port)
    except OSError as exc:
        raise InferenceTargetRefused(f"inference host {host!r} could not be resolved ({exc}); nothing was sent") from exc
    if not answers:
        raise InferenceTargetRefused(f"inference host {host!r} resolved to no address; nothing was sent")
    outside = [answer for answer in answers if not policy.allows_address(answer)]
    if outside:
        raise InferenceTargetRefused(
            f"inference host {host!r} resolved to {', '.join(outside)}, which is outside the declared private targets; the connection was refused. "
            "A DNS answer that leaves the declaration is treated as an attack or a mistake - fix the name's records or declare the range on purpose.")
    return [str(_normalise(ipaddress.ip_address(answer))) for answer in answers]


def _refused(message: str) -> InferenceTargetRefused:
    return InferenceTargetRefused(message)


def _read_trust_file(path: Path, what: str) -> str:
    """The text of one small certificate file, opened without following a link; anything unexpected refuses the connection."""
    unusable = (f"{what} ({path}) is not a plain file that only its owner can change, so it was not trusted and nothing was sent. "
                "Replace it from the certificate command or your backup, then retry.")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if stat.S_ISREG(info.st_mode) and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and info.st_size <= MAX_TRUST_FILE_BYTES:
                return handle.read(MAX_TRUST_FILE_BYTES + 1).decode("ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise _refused(f"{what} could not be read ({path}: {exc.__class__.__name__}), so the server's identity cannot be checked and nothing was sent. "
                       "Restore the file, then retry.") from exc
    raise _refused(unusable)


def single_certificate_digest(text: str, what: str) -> str:
    """The SHA-256 of the one certificate in `text` (DER), refusing anything but exactly one readable certificate; `what` names it in the refusal."""
    if text.count("-----BEGIN CERTIFICATE-----") != 1:
        raise _refused(f"{what} must hold exactly one certificate, so it was not trusted and nothing was sent. Replace the file, then retry.")
    try:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(text.strip())).hexdigest()
    except ValueError as exc:
        raise _refused(f"{what} is not a readable certificate, so it was not trusted and nothing was sent. Replace the file, then retry.") from exc


def _client_context(minimum: "ssl.TLSVersion") -> ssl.SSLContext:
    """A TLS client context that trusts nothing until one anchor is loaded into it: no default store, verification and host (IP) check on."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = minimum
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    return context


def _machine_authority(state_root: Path):
    """The controller's own machine authority for this state folder (a seam: tests give it a clock)."""
    from .machine_ca import MachineAuthority
    return MachineAuthority(state_root)


def _own_client_certificate(policy: InferenceNetworkPolicy, entry: TlsEntry, where: str) -> str:
    """The path of the controller's own client certificate (key and certificate in one private file) for the model host this entry names, issued or renewed by the product's
    machine authority.  An authority that does not exist, or cannot issue, refuses the connection: nothing is sent."""
    from .machine_ca import MachineAuthorityError
    assert policy.state_root is not None
    try:
        return str(_machine_authority(policy.state_root).inference_client_credentials(entry.machine_id or "").certificate)
    except MachineAuthorityError as exc:
        raise _refused(f"The controller cannot present its client certificate to the model host at {where} ({exc}), so nothing was sent. "
                       f"Check it with `forgecommand certificates list` (the inference-client:{entry.machine_id} row), renew it with `forgecommand certificates renew inference-client:{entry.machine_id} --plan`, then retry.") from exc


def tls_context(policy: InferenceNetworkPolicy, entry: TlsEntry) -> ssl.SSLContext:
    """The verifying context for one ``tls`` entry, or ``InferenceTargetRefused`` when the trust material it needs is missing or wrong."""
    where = f"{entry.address}:{entry.port}"
    if policy.state_root is None:
        raise _refused(f"The HTTPS trust folder for {where} is unknown to this client, so the server cannot be verified and nothing was sent.")
    if entry.mode == "machine":
        from .machine_ca import AUTHORITY_DIRECTORY
        context = _client_context(ssl.TLSVersion.TLSv1_3)
        authority = _read_trust_file(policy.state_root / AUTHORITY_DIRECTORY / "authority.crt", "This controller's machine certificate authority")
        single_certificate_digest(authority, "This controller's machine certificate authority")
        context.load_verify_locations(cadata=authority)
        if entry.client_certificate and entry.client_key:
            certificate, key = entry.client_certificate, entry.client_key       # explicit paths always win
        elif entry.client_certificate or entry.client_key:
            raise _refused(f"The tls entry for {where} sets only one of client_certificate and client_key, so the controller's client certificate cannot be loaded and nothing was sent. "
                           f"Run `forgecommand setup endpoint network --show` to see the entry, then set both with the model server's id (for example `forgecommand setup endpoint tls model-server-1 --client-certificate /etc/forgecommand/client.crt --client-key /etc/forgecommand/client.key --plan`), "
                           "or remove both (for example `forgecommand setup endpoint tls model-server-1 --clear-client-certificate --plan`); `forgecommand setup endpoint list` shows the ids.")
        else:
            certificate = key = _own_client_certificate(policy, entry, where)
        try:
            context.load_cert_chain(certificate, key)
        except (OSError, ssl.SSLError) as exc:
            raise _refused(f"The controller's client certificate for {where} could not be loaded ({exc.__class__.__name__}), so nothing was sent. "
                           f"Run `forgecommand certificates list` to see its state, then `forgecommand certificates renew inference-client:{entry.machine_id} --plan` to renew it, and retry.") from exc
        return context
    context = _client_context(ssl.TLSVersion.TLSv1_2)
    context.set_ciphers(_PINNED_CIPHERS)
    anchor = entry.ca_pem_sha256 or entry.pin_sha256
    what = f"The pinned {'authority ' if entry.ca_pem_sha256 else ''}certificate for {where}"
    text = _read_trust_file(policy.state_root / TRUST_DIRECTORY / f"{anchor}.pem", what)
    if single_certificate_digest(text, what) != anchor:
        raise _refused(f"{what} does not match the fingerprint recorded for it, so it was not trusted and nothing was sent. "
                       f"Replace it with what the server presents now (with your approval): run `forgecommand certificates replace pin:{anchor} --fingerprint SHA256 --plan` "
                       "(read the fingerprint on the server's own console; --discover --accept-first-use trusts it unverified), then run it again with --confirm and the digest it prints, and retry.")
    if entry.ca_pem_sha256 is None:
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN     # the pinned leaf itself is the anchor
    context.load_verify_locations(cadata=text)
    return context


def _verify_peer(entry: TlsEntry, connection: ssl.SSLSocket, policy: InferenceNetworkPolicy, grant_id: str, address: str, port: int) -> None:
    """The checks OpenSSL cannot make for us, run on the finished handshake before the socket is handed to a caller."""
    where = f"{entry.address}:{entry.port}"
    if entry.mode == "pinned":
        if entry.ca_pem_sha256 is None and hashlib.sha256(connection.getpeercert(binary_form=True) or b"").hexdigest() != entry.pin_sha256:
            raise _refused(f"The server at {where} presented a certificate other than the pinned one, so nothing was sent. If the certificate was "
                           "replaced on purpose, review and pin the new one; otherwise treat the server as untrusted.")
        return
    from .machine_ca import MACHINE_URI_PREFIX, machine_uri
    expected = machine_uri(entry.machine_id or "")
    peer = connection.getpeercert() or {}
    uris = [value for kind, value in peer.get("subjectAltName", ()) if kind == "URI" and value.startswith(MACHINE_URI_PREFIX)]
    if connection.version() != "TLSv1.3" or uris != [expected]:
        raise _refused(f"The server at {where} is not the machine {entry.machine_id!r} that holds this endpoint's grant (its certificate names "
                       f"{', '.join(uris) or 'no machine'}), so nothing was sent. Check the endpoint's address and the enrolled machine.")
    # Signed by this controller's machine authority is not enough: the front must be one this controller signed for THIS grant (a certificate outlives a grant; the grant ends it).
    assert policy.state_root is not None
    recorded = _machine_authority(policy.state_root).front_certificate_digests(entry.machine_id or "")
    digest = hashlib.sha256(connection.getpeercert(binary_form=True) or b"").hexdigest()
    if recorded is None or recorded[0] != grant_id or (recorded[1], recorded[2]) != (str(_normalise(ipaddress.ip_address(address))), port) or digest not in recorded[3]:
        raise _refused(f"The server at {where} presented a certificate this controller did not sign for machine {entry.machine_id!r} under its current grant, so nothing was sent. "
                       "The model host must fetch a new front certificate from this controller (its report route), or the grant must be issued again, then retry.")


def _connect_verified(policy: InferenceNetworkPolicy, entry: TlsEntry, address: str, port: int, timeout: float | None,
                      connect: Callable[..., socket.socket]) -> socket.socket:
    context = tls_context(policy, entry)
    grant_id: str | None = None
    if entry.mode == "machine":
        try:
            grant_id = None if policy.grant_check is None else policy.grant_check(entry.machine_id or "", address, port)
        except Exception:  # noqa: BLE001 - an unreadable grant store is a refusal, not a crash
            grant_id = None
        if not isinstance(grant_id, str) or not grant_id:
            why = getattr(policy.grant_check, "why", None)
            try:
                cause = why(entry.machine_id or "") if callable(why) else "none"
            except Exception:  # noqa: BLE001 - the cause is only wording
                cause = "unreadable"
            raise _refused(_grant_refusal(entry.machine_id or "", f"{address}:{port}", cause))
    raw = connect((address, port), timeout) if timeout is not None else connect((address, port))
    try:
        secured = context.wrap_socket(raw, server_hostname=address)   # the handshake finishes here, before any request byte
    except (OSError, ValueError) as exc:
        with contextlib.suppress(OSError):
            raw.close()
        raise _refused(f"The secure (TLS) handshake with {address}:{port} failed or the server's certificate was not accepted ({exc}); nothing was sent. "
                       "Check that the server speaks HTTPS with a certificate for this address, or replace the pinned certificate if it changed.") from exc
    try:
        _verify_peer(entry, secured, policy, grant_id or "", address, port)
    except InferenceTargetRefused:
        secured.close()
        raise
    return secured


def connect_checked(host: str, port: int, policy: InferenceNetworkPolicy | None, timeout: float | None, *,
                    resolver: Resolver | None = None, connector: Callable[..., socket.socket] | None = None, tls: bool | None = None) -> socket.socket:
    """Open a connection to ``host``: loopback as today, anything else only to an address that passed the policy (DNS-rebinding safe).

    An address with a ``tls`` entry is reached over TLS that is verified before this returns (so before any request byte), whatever the policy says
    about plain HTTP; an address without one is plain HTTP under the acknowledgement.  ``tls=True`` demands the TLS case (an ``https://`` caller),
    ``tls=False`` the plain case (an ``http://`` caller: a TLS address is then refused instead of spoken to in clear text), ``None`` follows the entry.
    """
    connect = connector or socket.create_connection
    if is_loopback_host(host):
        if tls:
            raise _refused("HTTPS is used only for a declared model server on another machine; loopback inference endpoints use http://.")
        return connect((host, port), timeout) if timeout is not None else connect((host, port))
    addresses = checked_addresses(host, port, policy, resolver=resolver, cleartext=False)
    assert policy is not None
    entries = [policy.tls_entry(address, port) for address in addresses]
    if any(entry is not None for entry in entries):
        if tls is False or any(entry is None for entry in entries):
            raise _refused(f"{host}:{port} is set up for TLS but this request would not use it, so it was refused and nothing was sent. Use an https:// URL, and check that every address "
                           "the name resolves to is trusted: run `forgecommand setup endpoint network --show` to list them.")
    elif tls:
        raise _refused(f"{host}:{port} has no recorded way to verify its HTTPS certificate, so the request was refused and nothing was sent. Run "
                       f"`{_add_command('https', host, port, f'--private-target {_literal_address(host)} --fingerprint SHA256')}` (read the fingerprint on the server's own console).")
    elif not policy.plain_http_acknowledged:
        raise _refused(f"plain HTTP to {host}:{port} is not allowed, so nothing was sent. Run `forgecommand setup endpoint network --show` to see what is recorded, or "
                       f"`{_add_command('http', host, port, f'--private-target {_literal_address(host)} --plain-http-statement TEXT')}` to accept plain HTTP knowingly (TEXT is your written statement), "
                       "or use an https:// URL with a pinned certificate")
    last: Exception | None = None
    for address, entry in zip(addresses, entries):
        try:
            if entry is not None:
                return _connect_verified(policy, entry, address, port, timeout, connect)
            return connect((address, port), timeout) if timeout is not None else connect((address, port))
        except OSError as exc:
            last = exc
    raise last if last is not None else OSError("no address could be reached")


class CheckedHTTPConnection(http.client.HTTPConnection):
    """An ``HTTPConnection`` that connects to the checked address, not to the name in the URL (the Host header keeps the name).

    It speaks TLS exactly when ``connect_checked`` finds a ``tls`` entry for the address (``tls=True``/``False`` makes that a requirement)."""

    def __init__(self, host: str, port: int | None = None, *, policy: InferenceNetworkPolicy | None, timeout: float = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[attr-defined]
                 resolver: Resolver | None = None, tls: bool | None = None) -> None:
        super().__init__(host, port, timeout=timeout)
        self._policy = policy
        self._resolver = resolver
        self._tls = tls

    def connect(self) -> None:
        timeout = None if self.timeout is socket._GLOBAL_DEFAULT_TIMEOUT else self.timeout  # type: ignore[attr-defined]
        self.sock = connect_checked(self.host, self.port, self._policy, timeout, resolver=self._resolver, tls=self._tls)


class CheckedHTTPSConnection(CheckedHTTPConnection):
    default_port = 443

    def __init__(self, host: str, port: int | None = None, *, policy: InferenceNetworkPolicy | None, timeout: float = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[attr-defined]
                 resolver: Resolver | None = None) -> None:
        super().__init__(host, port, policy=policy, timeout=timeout, resolver=resolver, tls=True)


class _CheckedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, policy: InferenceNetworkPolicy | None, resolver: Resolver | None) -> None:
        super().__init__()
        self._factory = functools.partial(CheckedHTTPConnection, policy=policy, resolver=resolver, tls=False)

    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(self._factory, req)


class _CheckedHTTPSHandler(urllib.request.HTTPSHandler):
    """``https://`` through the verified connect path only; the stock handler (system trust store) is never used."""

    def __init__(self, policy: InferenceNetworkPolicy | None, resolver: Resolver | None) -> None:
        super().__init__()
        self._factory = functools.partial(CheckedHTTPSConnection, policy=policy, resolver=resolver)

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(self._factory, req)  # type: ignore[arg-type]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def api_root(url: str) -> str:
    """The server address without a trailing slash or one trailing ``/v1``; callers append ``/v1/...`` themselves (so ``/v1`` is never doubled)."""
    base = url.rstrip("/")
    return base[:-3] if base.endswith("/v1") else base


def direct_opener() -> urllib.request.OpenerDirector:
    """A urllib opener with no proxy and no redirect, for loopback calls made without a declared policy (``HTTP_PROXY`` must never see local prompts)."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def checked_opener(policy: InferenceNetworkPolicy | None, *, resolver: Resolver | None = None) -> urllib.request.OpenerDirector:
    """A urllib opener for inference calls: no proxy (a proxy would connect to an unchecked address), no redirect, checked connect."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _CheckedHTTPHandler(policy, resolver), _CheckedHTTPSHandler(policy, resolver), _NoRedirect())


def checked_urlopen(policy: InferenceNetworkPolicy, *, resolver: Resolver | None = None) -> Callable[..., Any]:
    """A drop-in for ``urlopen`` used by the structured-agent adapters."""
    opener = checked_opener(policy, resolver=resolver)

    def open_url(request: Any, *args: Any, **kwargs: Any) -> Any:
        return opener.open(request, *args, **kwargs)

    return open_url
