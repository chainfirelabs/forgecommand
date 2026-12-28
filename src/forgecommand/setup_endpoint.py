"""``forgecommand setup endpoint add | list | telemetry | upgrade | remove`` (FC-41.1 slice d1): declare a model server without editing ``controller.json`` by hand.

* ``add`` writes ONE new entry into ``inference_endpoints`` and, only when the server is not on this machine, the smallest widening of
  ``inference_network_policy``: the server's exact address (never a range), the plain-HTTP switch and the sha256 of a statement the person wrote.
  Nothing else in the file changes.  The file is written by ``model_change``'s own reader, renderer and atomic replace, with a backup first.
* ``upgrade`` (FC-NOFILE NF3d2b) moves a legacy entry (the ``inference_primary_*`` keys, or a schema 1.0/1.1 pool) to a schema 1.3 entry built from the server's observed identity, with the
  same plan/confirm digest, backup (record folder ``endpoint-upgrade``) and load check; the plan shows where each value came from.  A server that cannot be read, or that serves a different model, is refused.
* ``--plan`` prints the exact before and after of the changed keys and a digest bound to the file as it is now and to every input.
  ``--confirm DIGEST`` recomputes everything from the file as it is and refuses on any difference (the file, an input, or the server's catalog).
* The entry claims only what was observed.  The model the server lists and the digest of its catalog are read from the server.  Everything
  else (provider, build, harness, configuration, resource profile) is written as ``unspecified`` (the two digests as the digest of the text
  ``unobserved:<part>``), and the capacity and risk settings are the most cautious ones.  ``model observe`` shows the real ones and ``model change`` records them
  from real sources later; the entry is also marked ``optional``.
* A server off this machine over plain ``http://`` needs the written statement; the command then also writes ``insecure_network: true``, because that
  traffic is unencrypted AND unauthenticated (SOL-MAX H-05).  An ``https://`` address off this machine is accepted when
  ``inference_network_policy.tls`` already has an entry for that exact address and port, or when ONE anchor flag pins the server it presents
  (``--fingerprint``, ``--pem``, ``--ca-pem`` or ``--discover --accept-first-use``): the plan reconnects with only that anchor trusted, shows the
  certificate, and writes nothing; ``--confirm`` reconnects again, refuses on any difference, then writes the certificate under
  ``<state>/inference-trust/`` and the configuration (h05e1).  Verification is off in exactly one place, ``discover_presented_certificate``.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import ssl
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
import urllib.error
import urllib.request
from urllib.parse import urlsplit, urlunsplit

from . import model_change as mc
from .config import InferenceEndpoint, Settings, reject_url_credentials
from .errors import ConductorError, ConfigurationError
from .file_names import create_person_path
from .inference_policy import (ALLOWED_RANGES, LOOPBACK_HOSTS, MAX_TARGETS, TRUST_DIRECTORY, InferenceNetworkPolicy, InferenceTargetRefused, active_grant_check,
                               connect_checked)
from .legacy_translation import LEGACY_SETTINGS_KEYS
from .machine_ca import MachineAuthorityError, parse_openssl_date, pem_to_der, run_openssl
from .terminal_input import terminal_ask

CODE = "SETUP_ENDPOINT"
ENDPOINT_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
DIGEST = re.compile(r"[0-9a-f]{64}")
RECORD_DIRECTORY = "endpoint-add"
RECORD_UPGRADE = "endpoint-upgrade"
UNSPECIFIED = "unspecified"
MAX_STATEMENT = 4000
# The most cautious values the schema accepts: the person (or `model change`) raises them once they are known.
# The context window, the output limit and developer-role support are not guessed: the person gives them (FC-46l), so they are not here.
CAUTIOUS: dict[str, Any] = {"model_roles": ["implementation"], "slots": 1, "capability_tier": "basic", "cost_rank": 10, "max_risk": "LOW",
            "optional": True, "supports_multiple_system_messages": False}
# The smallest context window the implementation job accepts; it is the `minimum_context` that `orchestration.py` plans the implementation task with
# (tests/test_fc46l_setup_limits.py pins the two together), named here once so the command and the wizard refuse a smaller one in the same words.
IMPLEMENTATION_MINIMUM_CONTEXT = 32768


def _unobserved(part: str) -> str:
    return hashlib.sha256(f"unobserved:{part}".encode()).hexdigest()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _normalised(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return mc.refuse(f"{CODE}_{code}", what + " Nothing was changed.", why, nxt)


# ------------------------------------------------------------------------------------------------ parsing
def normalise_server_url(url: str) -> tuple[str, str | None]:
    """``(url, note)``: an address typed as ``.../v1/models``, ``.../v1/models/`` or ``.../v1/`` is stored as ``.../v1`` (readers add ``/models`` themselves), with a note saying so; anything else is returned unchanged with no note."""
    text = (url or "").strip()
    try:
        parts = urlsplit(text)
    except ValueError:
        return url, None
    if parts.path.rstrip("/") not in {"/v1", "/v1/models"} or parts.path == "/v1" or parts.query or parts.fragment or not parts.netloc:
        return url, None
    fixed = f"{parts.scheme}://{parts.netloc}/v1"
    return fixed, f"You typed {text}; ForgeCommand will use {fixed}."


def parse_address(url: str) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address, bool]:
    """``(url, address, on_this_machine)`` for a URL whose host is a literal IP address; anything else is refused with the words to fix it."""
    text = (url or "").strip()
    try:
        parts = urlsplit(text)
        host, _port = parts.hostname, parts.port
    except ValueError:
        raise _no("URL", f"{text[:80]!r} is not a web address.", "It could not be read.", "write it like http://192.168.1.20:8000/v1.") from None
    if parts.scheme not in {"http", "https"} or not host:
        raise _no("URL", f"{text[:80]!r} is not an http:// address.", "A model server is reached over http:// and an address.", "write it like http://192.168.1.20:8000/v1.")
    if parts.query or parts.fragment:
        raise _no("URL", "The address has a query or a fragment.", "A model server address is a host, a port and at most a path.", "remove everything after the path.")
    try:
        reject_url_credentials(text, "The address")
    except ConfigurationError:
        raise _no("URL", "The address carries a user name or password.", "Credentials in an address are copied into backups and logs.", "remove them; keys are kept apart from the address.") from None
    try:
        address = _normalised(ipaddress.ip_address(host))
    except ValueError:
        raise _no("HOSTNAME", f"The address names a host ({host[:80]!r}), not an IP address.",
                  "ForgeCommand checks the exact address it will connect to, and a name can change what it points at.",
                  "look the name up yourself (for example `getent hosts NAME`), then use the IP address it gives, like http://192.168.1.20:8000/v1.") from None
    if "%" in host:
        raise _no("URL", "The address carries an interface name.", "It cannot be checked as one address.", "use the plain IP address.")
    if address.is_loopback:
        if host not in LOOPBACK_HOSTS:
            raise _no("LOOPBACK", f"{host} is a loopback address, but not the one spelled 127.0.0.1 or ::1.", "Only those two spellings are recognized as this machine.", "use http://127.0.0.1:PORT.")
        return text, address, True
    return text, address, False


def _declared_tls_entry(address: Any, port: int | None, raw_policy: Any) -> bool:
    """True when ``https://address:port`` already has a ``tls`` entry in the policy as written (nothing connects)."""
    try:
        policy = None if raw_policy is None else InferenceNetworkPolicy.from_body(raw_policy)
    except ConfigurationError:
        policy = None
    return policy is not None and port is not None and policy.tls_entry(str(address), port) is not None


# ------------------------------------------------------------------------------------------------ pinning a self-run server (SOL-MAX H-05 h05e1)
PIN_TIMEOUT_SECONDS = 10.0
MAX_PEM_BYTES = 65_536
ANCHOR_FLAGS = "--fingerprint SHA256 (read on the server's own console), --pem FILE (the server's certificate), --ca-pem FILE (the authority that signed it) or --discover --accept-first-use"
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class PinRequest:
    """The one anchor the person gave: ``kind`` is fingerprint, pem, ca-pem or discover; ``value`` is the fingerprint or the file path."""

    kind: str
    value: str | None = None
    accept_first_use: bool = False


def pin_request(fingerprint: str | None, pem: str | None, ca_pem: str | None, discover: bool, accept_first_use: bool) -> PinRequest | None:
    """The anchor request from the command-line values, or None when none was given; two anchors, or first use without its acknowledgement, are refused."""
    given = [(kind, value) for kind, value in (("fingerprint", fingerprint), ("pem", pem), ("ca-pem", ca_pem), ("discover", "" if discover else None)) if value is not None]
    if len(given) > 1:
        raise _no("PIN_ANCHOR", "More than one way of anchoring the server's certificate was given.", "Each pin has exactly one thing it trusts, and two would leave it unclear which one decides.", "give only one of --fingerprint, --pem, --ca-pem or --discover.")
    if accept_first_use and not discover:
        raise _no("PIN_ANCHOR", "--accept-first-use was given without --discover.", "It only applies to trusting the first certificate the server shows.", "remove it, or add --discover.")
    if not given:
        return None
    kind, value = given[0]
    if kind == "discover":
        if not accept_first_use:
            raise _no("PIN_FIRST_USE", "--discover would trust whatever certificate answers first, and that certificate is unverified.",
                      "Anything on the network between here and the server could answer in its place, and you would be pinning its certificate instead of the server's.",
                      "read the certificate's fingerprint on the server's own console and use --fingerprint instead, or run the plan with --discover --accept-first-use and check the "
                      "fingerprint it prints against the server's console before you confirm.")
        return PinRequest("discover", None, True)
    if kind == "fingerprint":
        cleaned = re.sub(r"[:\s]", "", str(value)).lower()
        if not _FINGERPRINT.fullmatch(cleaned):
            raise _no("PIN_ANCHOR", f"--fingerprint {str(value)[:80]!r} is not a sha256 fingerprint.", "It must be the 64 hex characters of the certificate's sha256, as the server's console shows them (colons are fine).",
                      "copy the SHA-256 fingerprint of the server's certificate.")
        return PinRequest("fingerprint", cleaned)
    return PinRequest(kind, str(value))


def discover_presented_certificate(address: str, port: int, *, timeout: float = PIN_TIMEOUT_SECONDS) -> bytes:
    """The DER of the certificate the server at ``address:port`` presents, read WITHOUT verifying it: connect, finish the handshake, read the certificate, close.

    This is the only place in ForgeCommand that talks TLS with verification off, and it is never used outside this module.  It sends no application bytes, so
    nothing a person or model wrote can reach an unverified server; the caller decides what to trust afterwards and then reconnects with verification on.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((address, port), timeout)
    try:
        with context.wrap_socket(raw, server_hostname=None) as secured:
            der = secured.getpeercert(binary_form=True)
    except BaseException:
        with contextlib.suppress(OSError):
            raw.close()
        raise
    if not der:
        raise OSError("the server presented no certificate")
    return der


@dataclass(frozen=True)
class Pin:
    """What the plan found: the certificate the server presents, the anchor that will be the only trust, and what the person is shown."""

    request: PinRequest
    mode: str                 # "leaf" (the presented certificate is the anchor) or "authority" (a CA you gave is the anchor)
    leaf_der: bytes
    anchor_der: bytes
    facts: dict[str, Any]

    @property
    def leaf_sha(self) -> str:
        return _sha(self.leaf_der)

    @property
    def anchor_sha(self) -> str:
        return _sha(self.anchor_der)

    def entry(self, address: str, port: int) -> dict[str, Any]:
        return {"address": address, "port": port, "mode": "pinned", ("ca_pem_sha256" if self.mode == "authority" else "pin_sha256"): self.anchor_sha}


def _read_certificate_file(path: str, flag: str) -> bytes:
    """The DER of the one certificate in a PEM file the person named (read-only, bounded); anything else is refused in plain words."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_PEM_BYTES + 1)
        if len(data) > MAX_PEM_BYTES:
            raise ValueError("too large")
        return pem_to_der(data.decode("ascii"))
    except (OSError, ValueError, MachineAuthorityError) as exc:
        raise _no("PIN_FILE", f"{flag} {path[:120]!r} is not a file holding exactly one certificate in PEM form ({exc.__class__.__name__}).", "Only a certificate you read from the server yourself can be trusted.",
                  "give the path of the PEM file of one certificate (the leaf for --pem, the authority for --ca-pem).") from None


def describe_certificate(der: bytes) -> dict[str, Any]:
    """Subject, alternative names and validity of a certificate, read with the OpenSSL tool (the standard library has no public reader for an unverified one)."""
    try:
        done = run_openssl(["x509", "-inform", "DER", "-noout", "-subject", "-startdate", "-enddate", "-ext", "subjectAltName"], der)
        text = done.stdout.decode("utf-8", "replace")
        lines = text.splitlines()
        subject = next((line.split("=", 1)[1].strip() for line in lines if line.startswith("subject=")), "")
        before = parse_openssl_date(next(line for line in lines if line.startswith("notBefore=")))
        after = parse_openssl_date(next(line for line in lines if line.startswith("notAfter=")))
    except (MachineAuthorityError, StopIteration) as exc:
        raise _no("PIN_READ", "The server's certificate could not be read.", f"Its subject and dates are shown so you can check it first. {str(exc)[:200]}", "check that the OpenSSL tool works (openssl version), and that the address is a model server's HTTPS port.") from None
    names: list[str] = []
    if "Subject Alternative Name" in text:
        names = [item.strip().replace("IP Address:", "IP:") for item in text.split("Subject Alternative Name:", 1)[1].replace("\n", " ").split(",") if item.strip()]
    return {"subject": subject, "subject_alt_names": names, "not_before": before.isoformat(timespec="seconds"), "not_after": after.isoformat(timespec="seconds"), "_before": before, "_after": after}


def _check_presented(der: bytes, address: str, now: datetime) -> dict[str, Any]:
    facts = describe_certificate(der)
    literal = ipaddress.ip_address(address)
    covered = False
    for name in facts["subject_alt_names"]:
        if name.startswith("IP:"):
            try:
                covered = covered or _normalised(ipaddress.ip_address(name[3:])) == literal
            except ValueError:
                continue
    shown = ", ".join(facts["subject_alt_names"]) or "none"
    if not covered:
        raise _no("PIN_SAN", f"The certificate the server presents does not name {address} (its alternative names: {shown}).",
                  "ForgeCommand checks the certificate against the exact IP address it connects to, so a certificate for another name or address could belong to any server.",
                  f"make a certificate whose subject alternative names include the IP address {address} (and install it on the server), then plan again.")
    if now < facts["_before"]:
        raise _no("PIN_NOT_YET_VALID", f"The certificate is not valid until {facts['not_before']}.", "A certificate outside its dates is refused, and it would not verify later either.", "check the server's clock, or issue a certificate that is already valid, then plan again.")
    if now >= facts["_after"]:
        raise _no("PIN_EXPIRED", f"The certificate expired on {facts['not_after']}.", "An expired certificate is never trusted, so the endpoint could not be used.", "issue a new certificate on the server, then plan again.")
    return facts


def inspect_presented(address: str, port: int, request: PinRequest, now: datetime) -> Pin:
    """Read what the server presents and check it against the anchor given; connects once (verification off, nothing sent).  Pure reads, no writes."""
    anchor_der: bytes | None = None
    given_leaf: str | None = request.value if request.kind == "fingerprint" else None
    if request.kind == "pem":
        anchor_der = _read_certificate_file(request.value or "", "--pem")
        given_leaf = _sha(anchor_der)
    elif request.kind == "ca-pem":
        anchor_der = _read_certificate_file(request.value or "", "--ca-pem")
    try:
        leaf = discover_presented_certificate(address, port)
    except (OSError, ValueError) as exc:     # ssl.SSLError is an OSError
        raise _no("PIN_CONNECT", f"No certificate could be read from {address}:{port} ({exc.__class__.__name__}: {str(exc)[:160]}).",
                  "The server must be listening for HTTPS there before its certificate can be pinned.", "start the server with HTTPS, check the address and port, then plan again.") from None
    if given_leaf is not None and _sha(leaf) != given_leaf:
        raise _no("PIN_MISMATCH", f"The server presents a certificate with fingerprint {_sha(leaf)}, not the {given_leaf} you gave.",
                  "Either the certificate on the server is not the one you read, or something else is answering at this address; nothing was trusted.",
                  "check the fingerprint on the server's own console; if the certificate was replaced on purpose, give the new one.")
    mode = "authority" if request.kind == "ca-pem" else "leaf"
    facts = _check_presented(leaf, address, now)
    return Pin(request, mode, leaf, anchor_der if anchor_der is not None and mode == "authority" else leaf, facts)


def pin_summary(pin: Pin) -> dict[str, Any]:
    facts = {key: value for key, value in pin.facts.items() if not key.startswith("_")}
    return {**facts, "sha256": pin.leaf_sha, "mode": "pin this certificate (it is the only trust)" if pin.mode == "leaf" else "trust only this authority (certificates it signs for the address pass)",
            "anchor_sha256": pin.anchor_sha, "anchored_by": {"fingerprint": "the fingerprint you gave", "pem": "the certificate file you gave", "ca-pem": "the authority file you gave",
                                                              "discover": "the first certificate the server showed (unverified until you check it on the server's console)"}[pin.request.kind]}


def _verified_leaf(policy: InferenceNetworkPolicy, address: str, port: int, pin: Pin) -> bytes:
    """Reconnect with verification ON and ONLY the anchor trusted (the policy's own checked connection); the DER the server presents, or a refusal."""
    try:
        secured = connect_checked(address, port, policy, PIN_TIMEOUT_SECONDS, tls=True)
    except (InferenceTargetRefused, OSError, ValueError) as exc:
        raise _no("PIN_VERIFY", f"The server's certificate did not verify against the anchor ({str(exc)[:300]}).",
                  "A certificate that does not verify against the only anchor, for this address and dates, is never trusted.",
                  "check the anchor you gave (the fingerprint, certificate or authority) and the server's certificate, then plan again.") from None
    try:
        der = secured.getpeercert(binary_form=True) if isinstance(secured, ssl.SSLSocket) else None
    finally:
        with contextlib.suppress(OSError):
            secured.close()
    if not der:
        raise _no("PIN_VERIFY", "The verified connection did not present a certificate.", "Nothing could be proven about the server.", "plan again.")
    if pin.mode == "leaf" and _sha(der) != pin.leaf_sha:
        raise _no("PIN_MISMATCH", f"The server now presents a different certificate ({_sha(der)}) than the one it showed a moment ago ({pin.leaf_sha}).", "A certificate that changes while it is being pinned is not one to trust.", "plan again and check the fingerprint.")
    return der


def verify_staged_pin(settings: Settings, policy_body: dict[str, Any], address: str, port: int, pin: Pin, now: datetime) -> Pin:
    """Reconnect to ``address:port`` with verification ON and ONLY ``pin``'s anchor trusted, under ``policy_body`` (nothing is written: the anchor is staged in a private temporary folder).

    Returns the pin; under a pinned authority the certificate the server presents now replaces the one first read (and is checked for the address and its dates again)."""
    try:
        policy = InferenceNetworkPolicy.from_body(policy_body)
    except ConfigurationError as exc:
        raise _no("POLICY", "The policy this would produce is not valid.", str(exc)[:300], "check the address and try again.") from None
    with tempfile.TemporaryDirectory(prefix="fc-pin-") as scratch:
        staged = mc.make_private_directory(Path(scratch) / TRUST_DIRECTORY)
        mc.write_new_file(staged / f"{pin.anchor_sha}.pem", ssl.DER_cert_to_PEM_cert(pin.anchor_der).encode("ascii"))
        known = {item.endpoint_id: item.url for item in settings.inference_endpoints}
        grants = active_grant_check(Path(settings.database).parent / "controller.sqlite3", known)      # a plan reads the real grants; only the anchor is staged
        verified = _verified_leaf(policy.bound_to(Path(scratch)).with_grant_check(grants), address, port, pin)
    if pin.mode == "authority" and _sha(verified) != pin.leaf_sha:
        return Pin(pin.request, pin.mode, verified, pin.anchor_der, _check_presented(verified, address, now))
    return pin


def install_pin(settings: Settings, plan: dict[str, Any]) -> Path | None:
    """Write the anchor certificate as ``<state>/inference-trust/<sha256>.pem`` (directory 0700, file 0600, never overwritten); the path made, or None when it already held it or there is no pin."""
    pin: Pin | None = plan.get("_pin")
    if pin is None:
        return None
    pem = ssl.DER_cert_to_PEM_cert(pin.anchor_der).encode("ascii")
    directory = mc.make_private_directory(Path(settings.database).parent / TRUST_DIRECTORY)
    target = directory / f"{pin.anchor_sha}.pem"
    if target.exists() or target.is_symlink():
        if target.is_symlink() or not target.is_file() or target.read_bytes() != pem:
            raise _no("PIN_FILE", f"{target} already exists and is not the certificate being pinned.", "A trust file is never replaced silently.", "inspect the file, move it aside if it is wrong, then confirm again.")
        return None
    temporary = directory / f".{pin.anchor_sha}.{secrets.token_hex(6)}.tmp"
    mc.write_new_file(temporary, pem)
    try:
        os.link(temporary, target)       # fails if the name appeared meanwhile: never an overwrite
    except FileExistsError:
        raise _no("PIN_FILE", f"{target} appeared while it was being written.", "A trust file is never replaced silently.", "confirm again.") from None
    finally:
        with contextlib.suppress(OSError):
            temporary.unlink()
    return target


def _refuse_class(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    kind = ("unspecified (all addresses)" if address.is_unspecified else "multicast" if address.is_multicast else "link-local" if address.is_link_local
            else None)
    if kind is not None:
        raise _no("ADDRESS", f"{address} is a {kind} address.", "It is not one machine you can name; it could reach anything on the link.",
                  "use the private address of the model server, such as one in 192.168.0.0/16, 10.0.0.0/8 or 172.16.0.0/12.")
    if not any(address.version == allowed.version and address in allowed for allowed in ALLOWED_RANGES):
        raise _no("ADDRESS", f"{address} is not a private address.", "A public address would let this controller send your prompts and code across the internet.",
                  "use the private address of the model server (RFC 1918 or similar), or put the server on your private network first.")


def _target(address: ipaddress.IPv4Address | ipaddress.IPv6Address, given: str | None) -> str:
    if given is None:
        raise _no("TARGET", f"{address} is not on this machine, so it must be declared.", "Only this machine is reachable until you name the exact address.", f"add --private-target {address}.")
    try:
        declared = _normalised(ipaddress.ip_address(given.strip()))
    except ValueError:
        raise _no("TARGET", f"--private-target {given[:80]!r} is not a single IP address.", "A range or a name would allow more than this one server.", f"write exactly {address}.") from None
    if declared != address:
        raise _no("TARGET", f"--private-target {declared} is not the server's address {address}.", "The declaration must be exactly the address in the URL, nothing wider or different.", f"use --private-target {address}.")
    return str(address)


def _statement_digest(statement: str | None) -> str:
    text = (statement or "").strip()
    if not text:
        raise _no("STATEMENT", "Plain HTTP to a server off this machine needs your written statement.",
                  "Prompts and code cross the network unencrypted, and the server is not authenticated, so anything on that network could answer in its place; a person has to say they accept that.",
                  "add --plain-http-statement \"<a sentence saying you accept it, for example: I accept unencrypted traffic to this server on my own network>\".")
    if len(text) > MAX_STATEMENT:
        raise _no("STATEMENT", "The statement is too long.", f"It is limited to {MAX_STATEMENT} characters.", "shorten it.")
    return _sha(text.encode("utf-8"))


# ------------------------------------------------------------------------------------------------ planning
def _policy_after(raw: Any, address_text: str | None, statement_sha: str | None, tls_entry: dict[str, Any] | None = None) -> tuple[dict[str, Any] | None, bool]:
    """``(policy body, whether the address was added)``; an existing policy is kept key for key and only extended.

    A ``tls_entry`` (a pinned self-run server) adds the exact address to ``private_targets`` when it is not covered and appends the entry; it touches no plain-HTTP key.
    """
    if tls_entry is not None:
        try:
            existing = None if raw is None else InferenceNetworkPolicy.from_body(raw)
        except ConfigurationError as exc:
            raise _no("POLICY", "The inference_network_policy in controller.json is not valid.", f"{str(exc)[:300]}", "run forgecommand setup setting repair (it shows what it changes first), restart the controller, then run this again.") from None
        body = {} if raw is None else dict(raw)
        targets = list(body.get("private_targets", []))
        covered = existing is not None and existing.allows_address(tls_entry["address"])
        if not covered:
            if len(targets) >= MAX_TARGETS:
                raise _no("POLICY", f"The policy already lists {MAX_TARGETS} targets.", "That is the most it can hold.", "see what is listed with: forgecommand setup endpoint network --show, then remove one you no longer use with: forgecommand setup endpoint network --remove-target ADDRESS --plan.")
            targets.append(tls_entry["address"])
        body["private_targets"] = targets
        body["tls"] = [*body.get("tls", []), tls_entry]
        return body, not covered
    if address_text is None:
        return (raw if raw is None else dict(raw)), False
    try:
        existing = None if raw is None else InferenceNetworkPolicy.from_body(raw)
    except ConfigurationError as exc:
        raise _no("POLICY", "The inference_network_policy in controller.json is not valid.", f"{str(exc)[:300]}", "run forgecommand setup setting repair (it shows what it changes first), restart the controller, then run this again.") from None
    body: dict[str, Any] = {} if raw is None else dict(raw)
    targets = list(body.get("private_targets", []))
    covered = existing is not None and existing.allows_address(address_text)
    if not covered:
        if len(targets) >= MAX_TARGETS:
            raise _no("POLICY", f"The policy already lists {MAX_TARGETS} targets.", "That is the most it can hold.", "see what is listed with: forgecommand setup endpoint network --show, then remove one you no longer use with: forgecommand setup endpoint network --remove-target ADDRESS --plan.")
        targets.append(address_text)
    body["private_targets"] = targets
    if existing is not None and existing.acknowledgement is not None and existing.acknowledgement != statement_sha:
        raise _no("ACKNOWLEDGEMENT", "The policy already holds a different acknowledgment.", "It is the sha256 of an earlier statement, and replacing it here would change what you agreed to without you noticing.",
                  "use the same statement as before, or replace the acknowledgment on purpose with: forgecommand setup endpoint network --statement \"TEXT\" --plan (read the plan, then confirm it).")
    body["allow_plain_http"] = True
    body["acknowledgement"] = statement_sha
    body["insecure_network"] = True       # the traffic is unencrypted AND unauthenticated; without this the endpoint loads disabled (h05b1)
    return body, not covered


def check_limits(context_capacity: Any, max_output_tokens: Any, supports_developer_role: Any) -> tuple[int, int, bool]:
    """The three limits the person gave, checked before anything is read or written; each refusal says what failed, why it matters and what to do."""
    def whole(value: Any, name: str, flag: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise _no("LIMIT", f"{flag} {str(value)[:40]!r} is not a whole number above zero.", f"The {name} is how the controller decides what work this server can take.",
                      f"read the {name} from your model server's own settings and give it as a number, for example {flag} 65536.")
        return value
    context = whole(context_capacity, "context window", "--context-capacity")
    output = whole(max_output_tokens, "output limit", "--max-output-tokens")
    if context < IMPLEMENTATION_MINIMUM_CONTEXT:
        raise _no("CONTEXT_TOO_SMALL", f"A context window of {context} is smaller than the {IMPLEMENTATION_MINIMUM_CONTEXT} the implementation job needs.",
                  "A server declared this small would be refused every implementation task, so setup could never finish with it.",
                  f"start the server with a context window of at least {IMPLEMENTATION_MINIMUM_CONTEXT}, then give the new size; or use a different server for this job.")
    if output >= context:
        raise _no("OUTPUT_TOO_LARGE", f"An output limit of {output} is not smaller than the context window of {context}.", "The reply has to fit inside the context window beside the prompt.",
                  "give the largest reply the server will produce, which is less than its context window.")
    if not isinstance(supports_developer_role, bool):
        raise _no("DEVELOPER_ROLE", "Whether the server accepts the developer role was not given as yes or no.", "The controller sends instructions in a form that depends on it, and guessing wrong makes replies fail.",
                  "give --developer-role yes or --developer-role no (the server's documentation says which).")
    return context, output, supports_developer_role


RISK_NAMES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
TIER_NAMES = ("basic", "standard", "advanced")


def check_server_limits(tier: Any, max_risk: Any, slots: Any) -> tuple[str, str, int]:
    """The capability tier, the highest risk and the number of requests at once the person chose for a new server; each refusal says what failed, why it matters and what to do."""
    tier_text = str(tier).strip().lower() if tier is not None else CAUTIOUS["capability_tier"]
    if tier_text not in TIER_NAMES:
        raise _no("TIER", f"{str(tier)[:40]!r} is not a capability tier.", "The tier is your own statement of what the model can do, and it decides which roles the server may take.",
                  "use --tier basic, --tier standard or --tier advanced.")
    risk_text = str(max_risk).strip().upper() if max_risk is not None else CAUTIOUS["max_risk"]
    if risk_text not in RISK_NAMES:
        raise _no("MAX_RISK", f"{str(max_risk)[:40]!r} is not a risk level.", "The highest risk is the riskiest request this server may be given; a request above it waits for another server.",
                  "use --max-risk LOW, MEDIUM, HIGH or CRITICAL. Requests default to MEDIUM, so LOW holds them.")
    count = CAUTIOUS["slots"] if slots is None else slots
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise _no("SLOTS", f"--slots {str(slots)[:40]!r} is not a whole number above zero.", "The slot count is how many requests the controller sends this server at the same time.",
                  "give a number such as --slots 2, and make sure the model server itself allows that many requests at once.")
    return tier_text, risk_text, count


ROLE_ORDER = ("implementation", "test", "documentation", "refactor", "verification", "planner", "reviewer", "approval_recommender", "answer")   # (bounded_repair joins only at tier advanced)
ROLE_ORDER_ADVANCED = ("implementation", "test", "documentation", "refactor", "bounded_repair", "verification", "planner", "reviewer", "approval_recommender", "answer")


def roles_for(extra: Any, tier: str = "basic") -> list[str]:
    """`implementation` plus the given roles, de-duplicated, in the fixed order; an unknown role is refused in plain words.  `bounded_repair` is allowed only at tier advanced."""
    order = ROLE_ORDER_ADVANCED if tier == "advanced" else ROLE_ORDER
    given = [str(role).strip() for role in (extra or [])]
    unknown = [role for role in given if role not in order]
    if unknown:
        extra_note = " bounded_repair needs --tier advanced." if unknown[0] == "bounded_repair" else ""
        raise _no("ROLE", f"{unknown[0][:60]!r} is not a role this command can declare.{extra_note}", "A role is what the server is qualified for; only the qualification suite's roles can be tested.",
                  "use one of: " + ", ".join(order) + ".")
    return [role for role in order if role == "implementation" or role in given]


def draft_endpoint(endpoint_id: str, url: str, served_model_id: str | None, roles: list[str], context: int, output: int, developer_role: bool | None) -> InferenceEndpoint:
    """The placeholder entry the server is read through: it claims nothing the server did not show (every identity part is ``unspecified`` or the digest of ``unobserved:<part>``)."""
    return InferenceEndpoint(endpoint_id=endpoint_id, url=url, harness=UNSPECIFIED, model_identity=f"{UNSPECIFIED}/{served_model_id or 'pending'}",
                             served_model_id=served_model_id or "pending", model_roles=tuple(roles), context_capacity=context,
                             slots=1, capability_tier="basic", cost_rank=10, max_risk="LOW", optional=True, supports_developer_role=developer_role,
                             supports_multiple_system_messages=False, max_output_tokens=output, schema_version="1.3", provider=UNSPECIFIED, build=UNSPECIFIED,
                             catalog_digest=_unobserved("catalog"), config_digest=_unobserved("configuration"), harness_digest=_unobserved("harness"), resource_profile=UNSPECIFIED)


def bind_policy(policy_body: Any, trust_root: Path, state: Path, urls: dict[str, str]) -> InferenceNetworkPolicy | None:
    """H-05 h05d2c: the policy as it will be, bound to the trust root and the machine-grant seam the controller's own settings give (config.py), over the controller's state folder and every
    endpoint it knows; without them a machine or pinned TLS target is refused here although the controller would reach it.  ``None`` when no policy is declared."""
    if policy_body is None:
        return None
    return InferenceNetworkPolicy.from_body(policy_body).bound_to(trust_root).with_grant_check(active_grant_check(state / "controller.sqlite3", urls))


def read_identity(draft: InferenceEndpoint, seams: mc.Seams, *, model: str | None, policy: InferenceNetworkPolicy | None,
                  missing_model: Callable[[str], mc.ModelChangeRefusal] | None = None) -> dict[str, Any]:
    """The server's OBSERVED identity (its model list and the digest of that list); a server that cannot be read ends the plan in plain words and nothing is invented."""
    observation = mc.observe(draft, {}, seams, model=model, policy=policy, declared_only=True)
    if observation.identity is None:
        reasons = "; ".join(f"{item['reason']}" for item in observation.problems)
        if missing_model is not None and mc.NOT_IN_CATALOG in reasons:
            raise missing_model(reasons)       # the server answered, but it does not list the model that was named
        raise _no("UNREACHABLE", "The model server could not be read.", f"Its model list is how its identity is recorded, and nothing is invented. Reason: {reasons[:400]}",
                  "start the server, check the address and port, and pass --served-model-id if it lists more than one model." if model is None
                  else "start the server and check its address and port, then run this again.")
    return observation.identity


def build(settings: Settings, *, endpoint_id: str, url: str, served_model_id: str | None, private_target: str | None, statement: str | None,
          reason: str | None, seams: mc.Seams, context_capacity: Any, max_output_tokens: Any, supports_developer_role: Any,
          roles: Any = None, pin: PinRequest | None = None, tier: Any = None, max_risk: Any = None, slots: Any = None) -> dict[str, Any]:
    """The full plan: pure reads (the file and the server's catalog), no write.  Every refusal names what failed, why it matters and what to do."""
    tier_value, risk_value, slot_count = check_server_limits(tier, max_risk, slots)
    role_list = roles_for(roles, tier_value)
    context_limit, output_limit, developer_role = check_limits(context_capacity, max_output_tokens, supports_developer_role)
    if not ENDPOINT_ID.fullmatch(endpoint_id or ""):
        raise _no("ID", f"{(endpoint_id or '')[:80]!r} is not a usable endpoint id.", "An id is a short lower-case name used in later commands.", "use letters, digits, dots, dashes or underscores, for example model-server-1.")
    clean_url, address, here = parse_address(url)
    clean_url, url_note = normalise_server_url(clean_url)
    secure = urlsplit(clean_url).scheme == "https"
    statement_sha: str | None = None
    address_text: str | None = None
    path = mc.controller_config_path(settings)
    before, body, _status = mc.read_config(path)
    found: Pin | None = None
    tls_entry: dict[str, Any] | None = None
    https_port = urlsplit(clean_url).port
    if pin is not None and not secure:
        raise _no("PIN_NOT_NEEDED", "A certificate anchor was given for an http:// address.", "Only an https:// address has a certificate to pin.", "remove the anchor flag, or use an https:// address.")
    if secure:
        declared = not here and _declared_tls_entry(address, https_port, body.get("inference_network_policy"))
        if declared and pin is not None:
            raise _no("PIN_EXISTS", f"{address} port {https_port} already has a TLS entry in inference_network_policy.", "Replacing a pinned certificate is a separate, reviewed step so it never happens by accident.", "remove the anchor flag to use the existing entry, or replace the pin with `forgecommand certificates replace`.")
        if not declared:
            if here:
                raise _no("HTTPS", "An https:// address on this machine is not used.", "A model server on this machine is reached over http:// on loopback; https:// is for a server on another machine.", "use http://127.0.0.1:PORT.")
            if https_port is None:
                raise _no("HTTPS", f"The https:// address for {address} has no port.", "The certificate is pinned for one address and port.", f"write the port, for example https://{address}:8443/v1.")
            if pin is None:
                raise _no("HTTPS", f"An https:// address for {address} port {https_port} needs a TLS pin first, and none is declared.",
                          "ForgeCommand connects to a server off this machine over https:// only after checking its certificate against a pin for that exact address and port; without one it would not use the server.",
                          f"give exactly one anchor with --plan: {ANCHOR_FLAGS}. (Or use the http:// address knowingly: it is unencrypted AND unauthenticated, and this command then also sets insecure_network.)")
        if private_target is not None or statement is not None:
            raise _no("NOT_NEEDED", "An https:// address needs no private target or statement." if not declared else "This https:// address already has a TLS pin, so no private target or statement is needed.",
                      "Declaring one would widen the network policy for no reason.", "remove --private-target and --plain-http-statement.")
        if not declared:
            _refuse_class(address)
            assert pin is not None and https_port is not None
            found = inspect_presented(str(address), https_port, pin, seams.clock())
            tls_entry = found.entry(str(address), https_port)
    elif here:
        if private_target is not None or statement is not None:
            raise _no("NOT_NEEDED", "This server is on this machine, so no private target or statement is needed.", "Declaring one would widen the network policy for no reason.", "remove --private-target and --plain-http-statement.")
    else:
        _refuse_class(address)
        address_text = _target(address, private_target)
        statement_sha = _statement_digest(statement)
    pool = body.get("inference_endpoints")
    legacy = any(key.startswith("inference_primary_") for key in body)
    if pool is None and legacy:
        raise _no("LEGACY", "This configuration describes one model with the older inference_primary_* keys.", "Adding a second entry beside them would leave two answers to which model is primary.",
                  f"move that model into inference_endpoints first with: forgecommand setup endpoint upgrade --endpoint {settings.inference_primary_endpoint_id} (it reads the server and shows the entry before it writes), then run this again.")
    if pool is not None:
        if not isinstance(pool, dict) or pool.get("schema_version") not in {"1.2", "1.3"} or not isinstance(pool.get("endpoints"), list):
            raise _no("POOL", "The existing inference_endpoints is not in a form this command can extend.", "Only entries that carry a full identity (schema 1.2 or 1.3) can be qualified, and mixing forms is refused.", "upgrade the existing entries first with: forgecommand setup endpoint upgrade --endpoint ENDPOINT_ID (once for each entry, or --endpoint repeated for all of them), then run this again.")
        if any(isinstance(item, dict) and item.get("endpoint_id") == endpoint_id and item.get("retired") is True for item in pool["endpoints"]):
            raise _no("RETIRED", f"The id {endpoint_id!r} belongs to a model server that was retired.", "Stored records (qualification, holds, reviews) still name that id, so it is kept for them and cannot be reused for a different server.",
                      "choose another id for the new server (this release has no command to bring a retired server back).")
        if any(isinstance(item, dict) and item.get("endpoint_id") == endpoint_id for item in pool["endpoints"]):
            raise _no("EXISTS", f"An endpoint called {endpoint_id!r} already exists.", "Replacing it here could hide a change of model.", "use another id, or change the existing one with `forgecommand model change`.")
    policy_after, added = _policy_after(body.get("inference_network_policy"), address_text, statement_sha, tls_entry)
    # Observe the server through the policy as it will be, so a LAN server is reached only through the checked connection.
    draft = draft_endpoint(endpoint_id, clean_url, served_model_id, role_list, context_limit, output_limit, developer_role)
    with contextlib.ExitStack() as stack:
        try:
            observation_policy = None
            if policy_after is not None:
                known = {item["endpoint_id"]: item["url"] for item in (pool or {}).get("endpoints", []) if isinstance(item, dict)
                         and isinstance(item.get("endpoint_id"), str) and isinstance(item.get("url"), str)}
                state = Path(settings.database).parent
                trust_root = state
                if found is not None:
                    # A plan writes nothing: the anchor is staged in a private temporary state folder, for this observation only (the grant check still reads the real database).
                    scratch = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="fc-pin-")))
                    staged = mc.make_private_directory(scratch / TRUST_DIRECTORY)
                    mc.write_new_file(staged / f"{found.anchor_sha}.pem", ssl.DER_cert_to_PEM_cert(found.anchor_der).encode("ascii"))
                    trust_root = scratch
                observation_policy = bind_policy(policy_after, trust_root, state, {**known, endpoint_id: clean_url})
        except ConfigurationError as exc:
            raise _no("POLICY", "The policy this would produce is not valid.", str(exc)[:300], "check the address and try again.") from None
        if found is not None:
            assert observation_policy is not None and https_port is not None
            verified = _verified_leaf(observation_policy, str(address), https_port, found)
            if found.mode == "authority" and _sha(verified) != found.leaf_sha:
                found = Pin(found.request, found.mode, verified, found.anchor_der, _check_presented(verified, str(address), seams.clock()))
        identity = read_identity(draft, seams, model=served_model_id, policy=observation_policy)
    served = str(identity["served_model_id"])
    entry = {"endpoint_id": endpoint_id, "url": clean_url, "harness": UNSPECIFIED, "model_identity": f"{UNSPECIFIED}/{served}", "served_model_id": served,
             "model_roles": list(role_list), "context_capacity": context_limit, "slots": slot_count,
             "capability_tier": tier_value, "cost_rank": CAUTIOUS["cost_rank"], "max_risk": risk_value, "optional": True,
             "supports_developer_role": developer_role, "supports_multiple_system_messages": False, "max_output_tokens": output_limit,
             "provider": UNSPECIFIED, "build": UNSPECIFIED, "catalog_digest": identity["catalog_digest"], "config_digest": _unobserved("configuration"),
             "harness_digest": _unobserved("harness"), "resource_profile": UNSPECIFIED}
    new_body = json.loads(before.decode("utf-8"))
    changed: dict[str, Any] = {}
    if pool is None:
        new_body["inference_endpoints"] = {"schema_version": "1.3", "endpoints": [entry]}
        new_body["inference_primary_endpoint_id"] = endpoint_id
        changed["inference_endpoints"] = {"before": None, "after": new_body["inference_endpoints"]}
        changed["inference_primary_endpoint_id"] = {"before": None, "after": endpoint_id}
    else:
        new_body["inference_endpoints"]["endpoints"] = [*pool["endpoints"], entry]
        changed["inference_endpoints.endpoints"] = {"before": f"{len(pool['endpoints'])} endpoint(s)", "after": f"{len(pool['endpoints']) + 1} endpoint(s), adding {json.dumps(entry, sort_keys=True)}"}
    if policy_after is not None and policy_after != body.get("inference_network_policy"):
        new_body["inference_network_policy"] = policy_after
        changed["inference_network_policy"] = {"before": body.get("inference_network_policy"), "after": policy_after}
    after = mc.render_config(new_body)
    try:
        Settings.from_body(Path(settings.root), json.loads(after.decode("utf-8")))
    except ConfigurationError as exc:
        raise _no("INVALID", "The configuration this would write does not load.", str(exc)[:400], "nothing is wrong with your file yet; check the address, id and policy, or report this message.") from None
    inputs = {"endpoint_id": endpoint_id, "url": clean_url, "served_model_id": served, "private_target": address_text, "statement_sha256": statement_sha, "reason": reason, "model_roles": role_list,
              "context_capacity": context_limit, "max_output_tokens": output_limit, "supports_developer_role": developer_role}
    chosen = {key: value for key, value in (("capability_tier", tier_value), ("max_risk", risk_value), ("slots", slot_count)) if value != CAUTIOUS[key]}
    inputs.update(chosen)       # only a value that differs from the cautious default, so a plan made with the defaults keeps its digest
    if found is not None:
        # A pinned leaf is bound by its digest; under a pinned authority the leaf may be renewed between plan and confirm, so only the authority is (the leaf is shown, not bound).
        inputs["pin"] = {"mode": found.mode, "anchor_sha256": found.anchor_sha, "leaf_sha256": found.leaf_sha if found.mode == "leaf" else None}
    digest = _sha(_canonical({"before_sha256": _sha(before), "after_sha256": _sha(after), "inputs": inputs}))
    return {"endpoint_id": endpoint_id, "url": clean_url, "url_note": url_note, "served_model_id": served, "on_this_machine": here, "address_added_to_policy": added,
            "changed_keys": changed, "before_sha256": _sha(before), "after_sha256": _sha(after), "inputs": inputs, "digest": digest, "_after": after, "_before": before,
            "unobserved": ["provider", "build", "harness", "configuration", "resource_profile"],
            "model_roles": role_list, "certificate": None if found is None else pin_summary(found), "_pin": found,
            "network_notice": ("This server is off this machine over plain http://: the traffic is unencrypted AND unauthenticated (prompts and code cross the network in clear text), "
                               "so anything on that network could answer in its place. Confirming writes insecure_network: true beside your statement.") if address_text is not None
            else ("This certificate is UNVERIFIED: it is the first one the server showed, and nothing proves it is the server's. Check its sha256 fingerprint against the server's own console BEFORE you confirm; "
                  "confirming trusts it from then on.") if found is not None and found.request.kind == "discover" else None,
            "given_settings": {"context_capacity": context_limit, "max_output_tokens": output_limit, "supports_developer_role": developer_role, **chosen},
            "cautious_settings": {**{key: CAUTIOUS[key] for key in ("slots", "capability_tier", "max_risk", "optional") if key not in chosen}, "model_roles": role_list}}


def public(plan: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in plan.items() if not key.startswith("_")}


# ------------------------------------------------------------------------------------------------ applying
def apply(settings: Settings, plan: dict[str, Any], *, actor: str, now: datetime | None = None, action: str = "setup endpoint add",
          record_directory: str | None = None, check: Callable[[Settings], None] | None = None, before_replace: Callable[[], None] | None = None) -> dict[str, Any]:
    """Backup first, then one atomic replace of controller.json, then a check that it loads; the backup is put back if it does not."""
    path = mc.controller_config_path(settings)
    current, _body, status = mc.read_config(path)
    if _sha(current) != plan["before_sha256"]:
        raise _no("CHANGED", "config/controller.json changed while this was being applied.", "The plan is bound to the file as it was.", "make a new plan with --plan.")
    if before_replace is not None:
        before_replace()       # a last check of anything outside the file that the plan relied on; a refusal leaves nothing written
    moment = now or datetime.now(UTC)
    folder = record_directory or (RECORD_TELEMETRY if action.endswith("telemetry") else RECORD_DIRECTORY)
    mc.make_private_directory(Path(settings.runtime_dir) / folder)
    directory = create_person_path(Path(settings.runtime_dir) / folder, folder, moment.astimezone(), folder=True)      # <folder>_YYYY-MM-DD_HH-MM-SS; the digest is inside record.json
    backup = directory / "controller.json.before"
    mc.write_new_file(backup, current)
    if _sha(backup.read_bytes()) != plan["before_sha256"]:
        raise _no("BACKUP", "The backup of controller.json could not be verified.", "A change is never made without a verified backup.", f"inspect {directory}.")
    record = {"action": action, "at": moment.isoformat(timespec="seconds"), "actor": actor, "plan_digest": plan["digest"], "inputs": plan["inputs"],
              "before_sha256": plan["before_sha256"], "after_sha256": plan["after_sha256"], "backup": str(backup)}
    mc.write_new_file(directory / "record.json", (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    mc.replace_config(path, plan["_after"], status)
    try:
        loaded = Settings.from_root(Path(settings.root))
        if check is None:
            loaded.endpoint(plan["endpoint_id"])
        else:
            check(loaded)
    except ConductorError as exc:
        mc.replace_config(path, current, status)
        raise _no("WRITE_CHECK", "The written configuration did not load, so the previous file was put back.", str(exc)[:300], f"the backup is {backup}.") from None
    return {"backup": str(backup), "record": str(directory / "record.json")}


# ------------------------------------------------------------------------------------------------ upgrading a legacy entry (FC-NOFILE NF3d2b)
CAUTIOUS_OUTPUT_LIMIT = 4096          # the reply size written for an entry that records none: small, so no reply is cut by a limit the server never gave; shown in the plan and set with --max-output-tokens
FROM_ENTRY, GIVEN, CAUTIOUS_DEFAULT = "from your entry", "given with the command", "cautious default"
OBSERVED, NOT_OBSERVED = "observed from the server", "not observed (recorded as unspecified)"
LEGACY_PRIMARY_SPELLINGS = tuple(value for key, value in LEGACY_SETTINGS_KEYS.items() if key != "utility_url")


def _values_by_source(fields: list[dict[str, Any]]) -> dict[str, str]:
    """The plan's fields grouped by where each value came from, one line per source (``name=value; name=value``, each value as JSON), so a person reads the sources first."""
    grouped: dict[str, list[str]] = {}
    for item in fields:
        grouped.setdefault(item["source"], []).append(f"{item['field']}={json.dumps(item['value'])}")
    return {source: "; ".join(parts) for source, parts in grouped.items()}


def _upgrade_command(fc: str, endpoint_ids: list[str], reason: str | None, output: int | None, developer: bool | None, tail: str, carry_retired: bool = False) -> str:
    command = f"{fc} setup endpoint upgrade" + "".join(f" --endpoint {item}" for item in endpoint_ids) + (" --carry-retired" if carry_retired else "")
    if output is not None:
        command += f" --max-output-tokens {output}"
    if developer is not None:
        command += f" --developer-role {'yes' if developer else 'no'}"
    if reason:
        command += ' --reason "<the same reason>"'
    return f"{command} {tail}".strip()


def _upgrade_entry(endpoint: InferenceEndpoint, identity: dict[str, Any], output: int | None, developer: bool | None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The schema 1.3 entry for a legacy ``endpoint`` and, for each field, where its value came from.  Identity is the server's own (the model it lists and the digest of that list);
    the parts nothing can read stay ``unspecified``; the values the entry already holds are kept; only a value the entry lacks is a cautious default (or what the person gave)."""
    served = str(identity["served_model_id"])
    fields: list[dict[str, Any]] = []

    def put(name: str, value: Any, source: str) -> Any:
        fields.append({"field": name, "value": value, "source": source})
        return value
    entry: dict[str, Any] = {"endpoint_id": put("endpoint_id", endpoint.endpoint_id, FROM_ENTRY), "url": put("url", endpoint.url, FROM_ENTRY),
                             "harness": put("harness", UNSPECIFIED, NOT_OBSERVED), "model_identity": put("model_identity", f"{UNSPECIFIED}/{served}", NOT_OBSERVED),
                             "served_model_id": put("served_model_id", served, OBSERVED), "model_roles": put("model_roles", list(endpoint.model_roles), FROM_ENTRY),
                             "context_capacity": put("context_capacity", endpoint.context_capacity, FROM_ENTRY), "slots": put("slots", endpoint.slots, FROM_ENTRY),
                             "capability_tier": put("capability_tier", endpoint.capability_tier, FROM_ENTRY), "cost_rank": put("cost_rank", endpoint.cost_rank, FROM_ENTRY),
                             "max_risk": put("max_risk", endpoint.max_risk, FROM_ENTRY), "optional": put("optional", endpoint.optional, FROM_ENTRY)}
    if developer is not None:
        entry["supports_developer_role"] = put("supports_developer_role", developer, GIVEN)
    elif endpoint.supports_developer_role is not None:
        entry["supports_developer_role"] = put("supports_developer_role", endpoint.supports_developer_role, FROM_ENTRY)
    else:
        entry["supports_developer_role"] = put("supports_developer_role", False, CAUTIOUS_DEFAULT)
    if endpoint.supports_multiple_system_messages is not None:
        entry["supports_multiple_system_messages"] = put("supports_multiple_system_messages", endpoint.supports_multiple_system_messages, FROM_ENTRY)
    else:
        entry["supports_multiple_system_messages"] = put("supports_multiple_system_messages", False, CAUTIOUS_DEFAULT)
    if output is not None:
        entry["max_output_tokens"] = put("max_output_tokens", output, GIVEN)
    elif endpoint.max_output_tokens is not None:
        entry["max_output_tokens"] = put("max_output_tokens", endpoint.max_output_tokens, FROM_ENTRY)
    else:
        entry["max_output_tokens"] = put("max_output_tokens", max(1, min(CAUTIOUS_OUTPUT_LIMIT, endpoint.context_capacity // 2)), CAUTIOUS_DEFAULT)
    entry.update({"provider": put("provider", UNSPECIFIED, NOT_OBSERVED), "build": put("build", UNSPECIFIED, NOT_OBSERVED),
                  "catalog_digest": put("catalog_digest", identity["catalog_digest"], OBSERVED), "config_digest": put("config_digest", _unobserved("configuration"), NOT_OBSERVED),
                  "harness_digest": put("harness_digest", _unobserved("harness"), NOT_OBSERVED), "resource_profile": put("resource_profile", UNSPECIFIED, NOT_OBSERVED)})
    if endpoint.accepts_images or endpoint.max_pictures != 1:
        entry["accepts_images"] = put("accepts_images", endpoint.accepts_images, FROM_ENTRY)
        entry["max_pictures"] = put("max_pictures", endpoint.max_pictures, FROM_ENTRY)
    return entry, fields


def carry_retired_entry(endpoint: InferenceEndpoint) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The schema 1.3 form of a retired legacy ``endpoint`` (NF3d3c), written without contacting it: the served model is the one the entry records, the parts nothing read stay
    unspecified, ``retired`` stays true and the id and address are unchanged."""
    entry, fields = _upgrade_entry(endpoint, {"served_model_id": endpoint.served_model_id, "catalog_digest": _unobserved("catalog")}, None, None)
    for item in fields:
        if item["field"] == "served_model_id":
            item["source"] = FROM_ENTRY
        elif item["field"] == "catalog_digest":
            item["source"] = NOT_OBSERVED
    entry["retired"] = True
    fields.append({"field": "retired", "value": True, "source": FROM_ENTRY})
    return entry, fields


def build_upgrade(settings: Settings, *, endpoint_ids: list[str], reason: str | None, seams: mc.Seams, max_output_tokens: Any = None, developer_role: Any = None, carry_retired: bool = False) -> dict[str, Any]:
    """The plan that moves each named legacy model-server entry (the older ``inference_primary_*`` keys, or an ``inference_endpoints`` pool of schema 1.0 or 1.1) to a schema 1.3 pool entry
    built from what the server shows.  Pure reads: the file and each server's model list.  ``unchanged`` is true when every named entry already has a full identity."""
    ids = list(dict.fromkeys(endpoint_ids or []))
    if not ids:
        raise _no("ID", "No endpoint was named.", "The upgrade changes the entries you name and no others.", "give --endpoint ENDPOINT_ID (see: forgecommand setup endpoint list).")
    for item in ids:
        if not ENDPOINT_ID.fullmatch(item or ""):
            raise _no("ID", f"{(item or '')[:80]!r} is not a usable endpoint id.", "An id is a short lower-case name used in later commands.", "use the id of a configured model server (see: forgecommand setup endpoint list).")
    if max_output_tokens is not None and (isinstance(max_output_tokens, bool) or not isinstance(max_output_tokens, int) or max_output_tokens < 1):
        raise _no("LIMIT", f"--max-output-tokens {str(max_output_tokens)[:40]!r} is not a whole number above zero.", "It is the most the server will write in one reply, which the controller uses to plan work.",
                  "read it from your model server's own settings and give it as a number, for example --max-output-tokens 8192.")
    if developer_role is not None and not isinstance(developer_role, bool):
        raise _no("DEVELOPER_ROLE", "Whether the server accepts the developer role was not given as yes or no.", "The controller sends instructions differently to a server that does not.", "give --developer-role yes or --developer-role no.")
    path = mc.controller_config_path(settings)
    before, body, _status = mc.read_config(path)
    pool = body.get("inference_endpoints")
    if pool is None and not settings.inference_primary_configured:
        raise _no("NONE", "No model server is configured.", "The upgrade changes an entry that exists.", "add one with: forgecommand setup endpoint add (for example my-server --url http://example.test/v1 --plan).")
    if pool is not None and (not isinstance(pool, dict) or not isinstance(pool.get("endpoints"), list)):
        raise _no("POOL", "The existing inference_endpoints is not in a form this command can read.", "Its entries could not be matched to the endpoints the controller loads.", "run: forgecommand doctor, which names the part that is wrong.")
    configured = {item.endpoint_id: item for item in settings.inference_endpoints}
    chosen: list[InferenceEndpoint] = []
    for item in ids:
        if item in configured:
            chosen.append(configured[item])
        elif any(retired.endpoint_id == item for retired in settings.retired_endpoints):
            raise _no("RETIRED", f"The model server {item!r} was retired.", "A retired server is kept only so stored records that name it still resolve, and it is never contacted, so there is nothing to read.",
                      "choose a server that is in use (see: forgecommand setup endpoint list).")
        else:
            raise _no("UNKNOWN", f"No model server called {item!r} is configured.", "Only an existing entry can be upgraded.", f"use one of: {', '.join(sorted(configured)) or 'none is configured'} (see: forgecommand setup endpoint list).")
    legacy = [item for item in chosen if not item.environment_eligible]
    base: dict[str, Any] = {"endpoint_id": ids[0], "endpoint_ids": ids, "unchanged": not legacy, "inputs": {}}
    if not legacy:
        return {**base, "note": "Already in the full form (schema 1.2 or 1.3); nothing to change. `model observe` shows what the server really runs, and `model change` records it."}
    if pool is None:
        form = "the older inference_primary_* keys"
    else:
        form = f"an inference_endpoints pool of schema {pool.get('schema_version')}"
        leftovers = [str(item.get("endpoint_id")) for item in pool["endpoints"] if isinstance(item, dict) and item.get("endpoint_id") not in ids]
        if leftovers:
            retired_ids = {item.endpoint_id for item in settings.retired_endpoints}
            live = [item for item in leftovers if item not in retired_ids]
            if carry_retired:
                missing = [item for item in live]
                if missing:
                    raise _no("OTHERS", f"The same list still holds older entries you did not name: {', '.join(missing)[:300]}.",
                              "A list has one form for all its entries, so it moves to the full form only when every entry does; a list with some entries in each form would not load.",
                              "upgrade them together: forgecommand setup endpoint upgrade" + "".join(f" --endpoint {item}" for item in [*ids, *live]) + " --carry-retired.")
            else:
                together = "upgrade them together: forgecommand setup endpoint upgrade" + "".join(f" --endpoint {item}" for item in [*ids, *live]) + (" --carry-retired" if len(live) != len(leftovers) else "") + "."
                raise _no("OTHERS", f"The same list still holds older entries you did not name: {', '.join(leftovers)[:300]}.",
                          "A list has one form for all its entries, so it moves to the full form only when every entry does; a list with some entries in each form would not load."
                          + (" Retired entries are kept for the stored records that name them, so they are carried over in the new form (never contacted), not deleted." if len(live) != len(leftovers) else ""),
                          together)
    state = Path(settings.database).parent
    try:
        policy = bind_policy(body.get("inference_network_policy"), state, state, settings.endpoint_urls())
    except ConfigurationError as exc:
        raise _no("POLICY", "The network policy in the configuration is not valid.", str(exc)[:300], "run forgecommand doctor, which names the part that is wrong.") from None
    entries: dict[str, dict[str, Any]] = {}
    details: list[dict[str, Any]] = []
    carried: list[dict[str, Any]] = []
    if carry_retired and pool is not None:
        for retired in settings.retired_endpoints:
            if retired.endpoint_id in ids or retired.environment_eligible:
                continue
            entries[retired.endpoint_id], fields = carry_retired_entry(retired)
            carried.append({"endpoint_id": retired.endpoint_id, "url": retired.url, "served_model_id": retired.served_model_id, "retired": True, "contacted": False, "fields": fields})
    for endpoint in legacy:
        draft = draft_endpoint(endpoint.endpoint_id, endpoint.url, endpoint.served_model_id, list(endpoint.model_roles), endpoint.context_capacity,
                               max(1, min(CAUTIOUS_OUTPUT_LIMIT, endpoint.context_capacity // 2)), endpoint.supports_developer_role)

        def differs(reason_text: str, endpoint: InferenceEndpoint = endpoint) -> mc.ModelChangeRefusal:
            return _no("MODEL_DIFFERS", f"The server at {endpoint.url} does not serve {endpoint.served_model_id!r}, the model your entry for {endpoint.endpoint_id!r} records.",
                       f"Recording a different model under the same endpoint id would change what the stored records that name it mean, without anyone noticing. The server said: {reason_text[:300]}",
                       "check that the address is the right server. A different model is a separate step: add it as a new endpoint with `forgecommand setup endpoint add NEW_ID --url ADDRESS ...`, then retire this one.")
        identity = read_identity(draft, seams, model=endpoint.served_model_id, policy=policy, missing_model=differs)
        if identity["served_model_id"] != endpoint.served_model_id:
            raise differs("it served " + str(identity["served_model_id"]))
        if max_output_tokens is not None and max_output_tokens >= endpoint.context_capacity:
            raise _no("OUTPUT_TOO_LARGE", f"An output limit of {max_output_tokens} is not smaller than the context window of {endpoint.context_capacity} recorded for {endpoint.endpoint_id!r}.",
                      "The reply has to fit in the window beside the prompt.", "give the largest reply the server will produce, which is less than its context window.")
        entries[endpoint.endpoint_id], fields = _upgrade_entry(endpoint, identity, max_output_tokens, developer_role)
        details.append({"endpoint_id": endpoint.endpoint_id, "url": endpoint.url, "served_model_id": endpoint.served_model_id,
                        "observed": {"served_model_id": identity["served_model_id"], "catalog_digest": identity["catalog_digest"]}, "fields": fields})
    new_body = json.loads(before.decode("utf-8"))
    primary = body.get("inference_primary_endpoint_id", settings.inference_primary_endpoint_id)
    if pool is None:
        entry = entries[ids[0]]
        for key in LEGACY_PRIMARY_SPELLINGS:
            new_body.pop(key, None)
        # The primary-model keys the controller's status and doctor still read stay as an alias of the new entry (as `model change` and activation keep them), so they never disagree with it.
        new_body.update({"inference_primary_endpoint_id": entry["endpoint_id"], "inference_primary_url": entry["url"], "inference_primary_harness": entry["harness"],
                         "inference_primary_model_identity": entry["model_identity"], "inference_primary_served_model_id": entry["served_model_id"],
                         "inference_primary_model_roles": entry["model_roles"], "inference_primary_context_capacity": entry["context_capacity"]})
        new_body["inference_endpoints"] = {"schema_version": "1.3", "endpoints": [entry]}
    else:
        new_body["inference_endpoints"] = {**pool, "schema_version": "1.3", "endpoints": [entries.get(str(item.get("endpoint_id")), item) for item in pool["endpoints"]]}
        if primary in entries:
            for key, field in (("inference_primary_model_identity", "model_identity"), ("inference_primary_harness", "harness")):
                if key in new_body:
                    new_body[key] = entries[primary][field]
    after = mc.render_config(new_body)
    try:
        loaded = Settings.from_body(Path(settings.root), json.loads(after.decode("utf-8")))
        not_full = [item for item in ids if not loaded.endpoint(item).environment_eligible]
    except ConfigurationError as exc:
        raise _no("INVALID", "The configuration this would write does not load.", str(exc)[:400], "nothing is wrong with your file yet; check the entry with `forgecommand setup endpoint list`, or report this message.") from None
    if not_full:
        raise _no("INVALID", f"The entry for {not_full[0]!r} would not be in the full form.", "The upgrade must produce an entry that can be qualified.", "report this message.")
    changed = {key: {"before": body.get(key), "after": new_body.get(key)} for key in sorted({*body, *new_body}) if body.get(key) != new_body.get(key)}
    inputs = {"endpoint_ids": ids, "form": form, "reason": reason, "max_output_tokens": max_output_tokens, "developer_role": developer_role,
              "observed": {item["endpoint_id"]: item["observed"] for item in details}, "entries": entries,
              "carry_retired": bool(carry_retired), "carried_retired": [item["endpoint_id"] for item in carried]}
    digest = _sha(_canonical({"action": "upgrade", "before_sha256": _sha(before), "after_sha256": _sha(after), "inputs": inputs}))
    return {**base, "form": form, "endpoints": details, "changed_keys": changed, "before_sha256": _sha(before), "after_sha256": _sha(after), "inputs": inputs, "digest": digest,
            "unobserved": ["provider", "build", "harness", "configuration", "resource_profile"], "carried_retired": carried, "_after": after, "_before": before}


def apply_upgrade(settings: Settings, plan: dict[str, Any], *, actor: str, now: datetime | None = None) -> dict[str, Any]:
    """Backup first (the ``endpoint-upgrade`` record folder), one atomic replace, a check that every named entry loads in the full form; the previous file is put back if it does not."""
    def full_form(loaded: Settings) -> None:
        for item in plan["endpoint_ids"]:
            if not loaded.endpoint(item).environment_eligible:
                raise ConfigurationError(f"the entry for {item} is not in the full form")
    return apply(settings, plan, actor=actor, now=now, action="setup endpoint upgrade", record_directory=RECORD_UPGRADE, check=full_form)


def _run_upgrade(args: argparse.Namespace, settings: Settings, confirm: str | None, seams: mc.Seams) -> int:
    from . import cli
    output = args.max_output_tokens
    developer = None if args.developer_role is None else args.developer_role == "yes"
    plan = build_upgrade(settings, endpoint_ids=args.endpoint, reason=args.reason, seams=seams, max_output_tokens=output, developer_role=developer, carry_retired=args.carry_retired)
    fc = f"forgecommand --root {os.path.abspath(os.path.expanduser(args.root))}" if args.root else "forgecommand"      # the root the person gave is carried into the commands named next
    if plan["unchanged"]:
        cli.emit({"status": "NO_CHANGE", "endpoint_ids": plan["endpoint_ids"], "note": plan["note"],
                  "next": [f"See what the server really runs with: {fc} model observe --endpoint {plan['endpoint_ids'][0]}."]})
        return cli.EXIT_OK
    shown = [{key: value for key, value in item.items() if key != "fields"} | {"values": _values_by_source(item["fields"])} for item in plan["endpoints"]]
    base = {"endpoint_ids": plan["endpoint_ids"], "from": plan["form"], "endpoints": shown, "changes": plan["changed_keys"], "recorded_as_unobserved": plan["unobserved"]}
    if plan["carried_retired"]:
        base["carried_retired"] = [{key: value for key, value in item.items() if key != "fields"} | {"values": _values_by_source(item["fields"])} for item in plan["carried_retired"]]
    if confirm is None:
        command = _upgrade_command(fc, plan["endpoint_ids"], args.reason, output, developer, f"--confirm {plan['digest']}", args.carry_retired)
        cli.emit({"status": "PLAN", **base, "digest": plan["digest"], "next": [f"Nothing was changed. To make this change run: {command}"]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    if confirm != plan["digest"]:
        raise _no("PLAN_STALE", "That digest is not this change's digest.", "The file, an input or the server's model list is not what the plan described, or this is a different command.", "make a new plan (run the command without --confirm) and read it again.")
    from .intents import recorded_local_actor
    done = apply_upgrade(settings, plan, actor=recorded_local_actor(Path(settings.database).parent))
    first = plan["endpoint_ids"][0]
    cli.emit({"status": "UPGRADED", **base, **done,
              "next": ["The running controller reads the configuration again before it starts new work, once no worker is running; a restart is only needed to be sure it has.",
                       f"The entry names only what the server showed; its provider, build, harness and configuration are recorded as unspecified. See what it really runs: {fc} model observe --endpoint {first}; "
                       f"record it with {fc} model change --endpoint {first} (for example --actor alice --reason reviewed).",
                       "Qualification is bound to the new identity, so qualify the server again and activate a Fleet that includes it."]})
    return cli.EXIT_OK


# ------------------------------------------------------------------------------------------------ telemetry source (FC-46g)
RECORD_TELEMETRY = "endpoint-telemetry"
MACHINE_ID = re.compile(r"[a-z][a-z0-9-]{0,62}")      # the same shapes config.py accepts for the machine form
SERVICE_NAME = re.compile(r"[a-z][a-z0-9-]{0,47}")


def build_telemetry(settings: Settings, *, endpoint_id: str, machine: str, service: str, reason: str | None) -> dict[str, Any]:
    """The plan that names the enrolled machine and service whose restarts, memory kills and swap use qualify ``endpoint_id``.  Pure reads; contacts nothing."""
    if not ENDPOINT_ID.fullmatch(endpoint_id or ""):
        raise _no("ID", f"{(endpoint_id or '')[:80]!r} is not a usable endpoint id.", "An id is a short lower-case name used in later commands.", "use the id of a configured model server (see: forgecommand setup endpoint list).")
    if not MACHINE_ID.fullmatch(machine or ""):
        raise _no("MACHINE", f"{(machine or '')[:80]!r} is not a usable machine id.", "A machine id is the lower-case name the machine was enrolled with.", "use letters, digits and dashes, starting with a letter, for example example-machine.")
    if not SERVICE_NAME.fullmatch(service or ""):
        raise _no("SERVICE", f"{(service or '')[:80]!r} is not a usable service name.", "It must be the name that machine lists for the model server, not a systemd unit file name.", "use lower-case letters, digits and dashes, starting with a letter, for example model-a.")
    return _telemetry_plan(settings, endpoint_id, {"machine": machine, "service": service}, {"endpoint_id": endpoint_id, "machine": machine, "service": service, "reason": reason},
                           {"machine": machine, "service": service})


def _telemetry_plan(settings: Settings, endpoint_id: str, entry: dict[str, Any], inputs: dict[str, Any], extra: dict[str, Any], *, local_url: bool = False) -> dict[str, Any]:
    """The shared half of the telemetry plans: the endpoint must exist (and, for the local form, be on this machine); ``entry`` replaces its ``qualification_service_units`` entry."""
    path = mc.controller_config_path(settings)
    before, body, _status = mc.read_config(path)
    pool = body.get("inference_endpoints")
    rows = [item for item in pool.get("endpoints", []) if isinstance(item, dict) and item.get("retired") is not True] if isinstance(pool, dict) and isinstance(pool.get("endpoints"), list) else []
    found = next((item for item in rows if item.get("endpoint_id") == endpoint_id), None)
    if found is None:
        raise _no("UNKNOWN", f"No model server called {endpoint_id!r} is configured.", "The telemetry source can only be set for a model server that exists.", "add it first with: forgecommand setup endpoint add, or check the id with: forgecommand setup endpoint list.")
    if local_url and urlsplit(str(found.get("url"))).hostname not in LOOPBACK_HOSTS:
        raise _no("NOT_LOCAL", f"The model server {endpoint_id!r} is not at an address on this machine.", "--local detects the service that listens on this machine, so it only fits a server whose address is this machine's own.",
                  "for a server on another machine use: forgecommand setup endpoint telemetry ENDPOINT_ID --machine MACHINE --service SERVICE.")
    units = body.get("qualification_service_units")
    if units is not None and not isinstance(units, dict):
        raise _no("UNITS", "qualification_service_units in the configuration is not an object.", "This command only replaces one entry of that object.", "run forgecommand setup and choose the qualification step, which replaces the entry.")
    new_units = dict(units or {})
    previous = new_units.get(endpoint_id)
    new_units[endpoint_id] = entry
    new_body = json.loads(before.decode("utf-8"))
    new_body["qualification_service_units"] = new_units
    after = mc.render_config(new_body)
    try:
        Settings.from_body(Path(settings.root), json.loads(after.decode("utf-8")))
    except ConfigurationError as exc:
        raise _no("INVALID", "The configuration this would write does not load.", str(exc)[:400], "check the ids and try again, or report this message.") from None
    changed = {"qualification_service_units": {"before": previous, "after": entry}}
    digest = _sha(_canonical({"action": "telemetry", "before_sha256": _sha(before), "after_sha256": _sha(after), "inputs": inputs}))
    return {"endpoint_id": endpoint_id, **extra, "changed_keys": changed, "before_sha256": _sha(before), "after_sha256": _sha(after), "unchanged": previous == entry,
            "inputs": inputs, "digest": digest, "_after": after, "_before": before}


def detect_service(address: str, port: int) -> Any:
    """The seam tests replace: the one service that owns the listener at ``address``:``port`` (``worker.service_lookup.find_service``)."""
    from .worker.service_lookup import find_service
    return find_service(address, port)


def _lookup_next() -> str:
    from .worker.service_lookup import SERVICE_COMMAND
    return (f"a model server on this machine must be run by one systemd service. Fix what that says; for a server started in a terminal, stop it and start it again with `{SERVICE_COMMAND}` "
            "(<command> is the line you start it with), or run forgecommand setup, which offers to write a user service unit for it at the model server step. Then choose the qualification step again.")


LOOKUP_NEXT = _lookup_next()


# ------------------------------------------------------------------------------------------------ the model server's own user unit (USE-06)
MODEL_UNIT_PREFIX = "forgecommand-model-"
MODEL_UNIT_MARKER = "# Written by `forgecommand setup`"
_SERVER_WORD = re.compile(r"[A-Za-z0-9._/:=,@+-]+")


class ModelUnitRefused(Exception):
    """The model server's unit cannot be written or started as asked (the plain reason is the message; nothing more was changed)."""


@dataclass(frozen=True)
class ModelServiceSeam:
    """What the setup wizard's model server step uses to find the service that runs a server on this machine and to write and start its user unit.
    The command line passes the real ones; tests pass a fake lookup and a ``worker.user_unit.UnitTarget`` with a scratch home and a fake service manager."""
    find: Callable[[str, int], Any] = lambda address, port: detect_service(address, port)   # noqa: E731 - resolved at call time, so the module's seam stays the one tests replace
    target: Any = None


def model_unit_name(endpoint_id: str) -> str:
    if not ENDPOINT_ID.fullmatch(endpoint_id or ""):
        raise ModelUnitRefused(f"{(endpoint_id or '')[:80]!r} is not a usable endpoint id, so no unit name can be made from it.")
    return f"{MODEL_UNIT_PREFIX}{endpoint_id}.service"


def server_command(text: str) -> list[str]:
    """The words of the command that starts the model server, or a refusal for anything a unit file cannot hold without special quoting."""
    try:
        words = shlex.split(text or "")
    except ValueError:
        raise ModelUnitRefused("The command has an unclosed quote. Nothing was changed. Give the command as you type it in a terminal.") from None
    if not words:
        raise ModelUnitRefused("No command was given, so there is nothing for the service to run. Nothing was changed.")
    if not words[0].startswith("/"):
        raise ModelUnitRefused(f"The command must start with the program's full path (for example /usr/local/bin/model-server; `command -v {words[0][:40]}` prints it), "
                               "because a service does not search your PATH. Nothing was changed.")
    unsafe = next((word for word in words if _SERVER_WORD.fullmatch(word) is None), None)
    if unsafe is not None:
        raise ModelUnitRefused(f"{unsafe[:80]!r} has characters a unit file cannot hold safely without special quoting (only letters, digits and . _ / : = , @ + - are used). "
                               "Nothing was changed. Write the unit yourself, or start the server with `systemd-run --user`.")
    return words


def model_unit_text(endpoint_id: str, words: list[str]) -> str:
    """The unit exactly as setup writes it; a unit on disk counts as setup's own only while it is byte for byte this text for its own ExecStart line."""
    name = model_unit_name(endpoint_id)
    return (f"{MODEL_UNIT_MARKER} for the model server {endpoint_id}. Setup replaces it only while it is unchanged; stop it with `systemctl --user disable --now {name}`.\n"
            f"[Unit]\nDescription=Model server {endpoint_id} (written by forgecommand setup)\nAfter=network-online.target\n\n"
            f"[Service]\nExecStart={' '.join(words)}\nRestart=on-failure\nRestartSec=10\n\n[Install]\nWantedBy=default.target\n")


def model_unit_untouched(endpoint_id: str, data: bytes) -> bool:
    """True when ``data`` is a unit setup wrote for ``endpoint_id`` and nobody changed since (only the command may differ from what setup writes now)."""
    text = data.decode("utf-8", "replace")
    line = next((line.split("=", 1)[1] for line in text.splitlines() if line.startswith("ExecStart=")), "")
    try:
        words = server_command(line)
    except ModelUnitRefused:
        return False
    return data == model_unit_text(endpoint_id, words).encode()


def _unit_target(target: Any) -> Any:
    from .worker.user_unit import UnitTarget
    return target if target is not None else UnitTarget()


def _model_unit_state(path: Path, endpoint_id: str, wanted: bytes) -> str:
    from .worker.user_unit import UnitRefused, _read_existing
    try:
        data = _read_existing(path)
    except UnitRefused as exc:
        raise ModelUnitRefused(str(exc)) from None
    if data is None:
        return "absent"
    if data == wanted:
        return "same"
    if model_unit_untouched(endpoint_id, data):
        return "ours"
    raise ModelUnitRefused(f"A different file is already at {path}, and setup did not write it (or it was changed since), so setup will not replace it. Nothing was changed. "
                           f"Look at it: if it runs the model server, start it with `systemctl --user enable --now {path.name}` and choose retry; otherwise move it aside and choose retry.")


def plan_model_unit(endpoint_id: str, command_text: str, target: Any = None) -> dict[str, Any]:
    """The unit setup would write for the model server, where it goes, and what is there now (``absent``, ``same`` or ``ours``); nothing is written or run."""
    from .worker.user_unit import unit_folder
    target = _unit_target(target)
    if target.uid() == 0:
        raise ModelUnitRefused("Setup writes the model server's unit for your own account and will not do it as root. Run setup as the ordinary user that runs the model server.")
    name = model_unit_name(endpoint_id)
    text = model_unit_text(endpoint_id, server_command(command_text))
    folder = unit_folder(target)
    path = folder / name
    return {"endpoint_id": endpoint_id, "name": name, "folder": str(folder), "path": str(path), "text": text, "state": _model_unit_state(path, endpoint_id, text.encode())}


def start_model_unit(plan: dict[str, Any], target: Any = None) -> None:
    """Write the planned unit (only when nothing is there, or setup's own unchanged unit is) and start it through the account's service manager."""
    from .worker.user_unit import _write_unit
    target = _unit_target(target)
    path, data, name = Path(plan["path"]), str(plan["text"]).encode(), str(plan["name"])
    state = _model_unit_state(path, str(plan["endpoint_id"]), data)       # read again just before writing: a file put there since is never replaced
    code, output = target.run(["systemctl", "--user", "show-environment"], True)
    if code != 0:
        raise ModelUnitRefused("Your account's service manager (`systemctl --user`) is not available" + (f" ({output.strip()[:200]})" if output.strip() else "")
                               + ", so nothing was written. Log in normally (not with `su`), or start the server as a system service, then choose retry.")
    if state != "same":
        _write_unit(path.parent, path, data)
    for step in (["daemon-reload"], ["enable", "--now", name]):
        code, output = target.run(["systemctl", "--user", *step], True)
        if code != 0:
            raise ModelUnitRefused(f"`systemctl --user {' '.join(step)}` failed ({output.strip()[:200] or 'exit ' + str(code)}). The unit is in place at {path}, but the service is not running. "
                                   f"Fix what that says, run `systemctl --user {' '.join(step)}` yourself, then choose retry.")


def local_sentence(found: Any) -> str:
    scope = "system" if found.scope == "system" else "user"
    if found.container:
        return f"runs in the container {found.container}, which the {scope} service {found.unit} runs in the foreground"
    return f"is run by the {scope} service {found.unit}"


def build_telemetry_local(settings: Settings, *, endpoint_id: str, reason: str | None, find: Callable[[str, int], Any] | None = None) -> dict[str, Any]:
    """FC-49r4c R11: the plan that records the service on this machine (unit, scope and container) that runs the model server at ``endpoint_id``'s address and port.
    The service is found, never typed; a lookup that refuses ends the plan in its own words and nothing is written."""
    from .worker.service_lookup import LookupRefused
    if not ENDPOINT_ID.fullmatch(endpoint_id or ""):
        raise _no("ID", f"{(endpoint_id or '')[:80]!r} is not a usable endpoint id.", "An id is a short lower-case name used in later commands.", "use the id of a configured model server (see: forgecommand setup endpoint list).")
    endpoint = next((item for item in settings.inference_endpoints if item.endpoint_id == endpoint_id), None)
    if endpoint is None:
        raise _no("UNKNOWN", f"No model server called {endpoint_id!r} is configured.", "The telemetry source can only be set for a model server that exists.", "add it first with: forgecommand setup endpoint add, or check the id with: forgecommand setup endpoint list.")
    parts = urlsplit(endpoint.url)
    if parts.hostname not in LOOPBACK_HOSTS:
        raise _no("NOT_LOCAL", f"The model server {endpoint_id!r} is not at an address on this machine.", "--local detects the service that listens on this machine, so it only fits a server whose address is this machine's own.",
                  "for a server on another machine use: forgecommand setup endpoint telemetry ENDPOINT_ID --machine MACHINE --service SERVICE.")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
        found = (find or detect_service)(parts.hostname or "", port)
    except LookupRefused as exc:
        raise _no("LOOKUP", f"Setup could not tell which service runs the model server {endpoint_id!r}: {' '.join(str(exc.reason).split())[:700]}", "Without it the model server's restarts and memory cannot be read, so nothing was recorded.",
                  LOOKUP_NEXT) from None
    except ValueError:
        raise _no("LOOKUP", f"The address of the model server {endpoint_id!r} has no usable port.", "The service is found by the port it listens on, so nothing was recorded.", "correct the endpoint's address (forgecommand setup endpoint add), then run this again.") from None
    unit, system, container = str(found.unit), found.scope == "system", getattr(found, "container", None)
    entry: dict[str, Any] = {"unit": unit, "system": system, **({"container": container} if container else {})}
    inputs = {"endpoint_id": endpoint_id, "local": True, "unit": unit, "system": system, "container": container, "reason": reason}
    return _telemetry_plan(settings, endpoint_id, entry, inputs, {"unit": unit, "system": system, "container": container, "sentence": local_sentence(found), "form": "local"}, local_url=True)


# ------------------------------------------------------------------------------------------------ listing
def listing(settings: Settings) -> dict[str, Any]:
    policy = settings.inference_network_policy
    rows = []
    for endpoint in settings.inference_endpoints:
        host = urlsplit(endpoint.url).hostname
        rows.append({"endpoint_id": endpoint.endpoint_id, "url": endpoint.url, "served_model_id": endpoint.served_model_id, "model_identity": endpoint.model_identity,
                     "where": "this machine" if host in LOOPBACK_HOSTS else "a declared private address",
                     "identity": "partly unobserved (see it with model observe, record it with model change)" if endpoint.config_digest in {_unobserved("configuration")} or endpoint.harness_digest == _unobserved("harness") else "recorded",
                     "model_roles": list(endpoint.model_roles), "capability_tier": endpoint.capability_tier, "max_risk": endpoint.max_risk, "slots": endpoint.slots, "primary": endpoint.endpoint_id == settings.inference_primary_endpoint_id,
                     "context_capacity": endpoint.context_capacity, "max_output_tokens": endpoint.max_output_tokens, "supports_developer_role": endpoint.supports_developer_role})
    retired = [{"endpoint_id": item.endpoint_id, "url": item.url, "served_model_id": item.served_model_id, "status": "retired",
                "note": "kept so stored records that name it still resolve; it is never contacted or chosen"} for item in settings.retired_endpoints]
    return {"endpoints": rows, "retired_endpoints": retired, "network_policy": None if policy is None else {"private_targets": list(policy.targets), "plain_http_acknowledged": policy.plain_http_acknowledged},
            "note": "No model server is configured. Add one with: forgecommand setup endpoint add (for example my-server --url http://example.test/v1 --plan)" if not rows else
            "These are the endpoints in config/controller.json" + (f" ({len(retired)} retired one{'s' if len(retired) != 1 else ''} listed separately)" if retired else "") + ". Nothing was contacted."}


# ------------------------------------------------------------------------------------------------ command line
def add_parser(setup_sub: Any) -> None:
    endpoint = setup_sub.add_parser("endpoint", help="declare a local model server (on this machine or on your private network) without editing controller.json",
                                    description="`add` writes one endpoint entry, and only for a server off this machine the smallest network-policy change. `list` shows what is configured. "
                                                "Run add with --plan first, read it, then run it again with --confirm and the digest it printed.")
    endpoint_sub = endpoint.add_subparsers(dest="setup_endpoint_command", required=True)
    add = endpoint_sub.add_parser("add", help="add one model server endpoint (plan, then confirm)")
    add.add_argument("endpoint_id", metavar="ENDPOINT_ID", help="a short name for this server, for example model-server-1")
    add.add_argument("--url", required=True, help="the server's address with a literal IP, for example http://127.0.0.1:8000/v1 or http://192.168.1.20:8000/v1 (a host name is refused)")
    add.add_argument("--served-model-id", help="which model the server serves, when it lists more than one (the server's own list is read and must contain it)")
    add.add_argument("--private-target", metavar="ADDR", help="a server off this machine: its exact IP address, the same as in --url (never a range)")
    add.add_argument("--plain-http-statement", metavar="TEXT", help="a server off this machine: your written statement that prompts and code may cross the network unencrypted and that the server is not authenticated (only its sha256 is kept; this also sets insecure_network)")
    anchor = add.add_mutually_exclusive_group()
    anchor.add_argument("--fingerprint", metavar="SHA256", help="an https:// server you run yourself: the sha256 fingerprint of its certificate (64 hex characters), read on the server's own console; "
                                                              "the plan reconnects with only that certificate trusted")
    anchor.add_argument("--pem", metavar="FILE", help="an https:// server you run yourself: a file with its certificate (PEM), copied from the server; it becomes the only trust")
    anchor.add_argument("--ca-pem", metavar="FILE", help="an https:// server you run yourself: a file with the certificate authority that signs its certificate (PEM), copied from the server; it becomes the only trust, "
                                                       "so a renewed certificate from that authority still passes")
    anchor.add_argument("--discover", action="store_true", help="an https:// server you run yourself: trust the first certificate it shows (UNVERIFIED; needs --accept-first-use). "
                                                              "Prefer --fingerprint, read on the server's console")
    add.add_argument("--accept-first-use", action="store_true", help="with --discover: you accept that the first certificate is unverified and you will check its fingerprint on the server's console before confirming")
    add.add_argument("--context-capacity", type=int, default=None, metavar="TOKENS",
                     help=f"the server's context window in tokens, from its own settings (at least {IMPLEMENTATION_MINIMUM_CONTEXT}, which the implementation job needs), for example 65536")
    add.add_argument("--max-output-tokens", type=int, default=None, metavar="TOKENS",
                     help="the most tokens the server will produce in one reply, from its own settings (below the context window), for example 8192")
    add.add_argument("--developer-role", choices=("yes", "no"), default=None,
                     help="whether the server accepts the developer message role: yes or no (its documentation says which). If any of the three limits is left out, a terminal asks for it; without a terminal the command stops and names each one")
    add.add_argument("--tier", choices=TIER_NAMES, default=None,
                     help="your own statement of what the model can do (qualification does not test it): basic is routine implementation, tests and docs (the default); standard adds analysis, diagnosis, planning and review; "
                          "advanced adds bounded repair and complex implementation")
    add.add_argument("--max-risk", choices=RISK_NAMES, type=str.upper, default=None, metavar="RISK",
                     help="the riskiest request this server may take: LOW (the default), MEDIUM, HIGH or CRITICAL. Requests default to MEDIUM, so a server left at LOW holds them")
    add.add_argument("--slots", type=int, default=None, metavar="N",
                     help="how many requests the controller sends this server at once (default 1); the model server itself must allow that many")
    add.add_argument("--role", action="append", default=None, metavar="ROLE",
                     help="also declare a role for this server (repeatable): test, documentation, refactor, verification, planner, reviewer, approval_recommender or answer; implementation is always declared. "
                          "Each declared role is qualified with the server, which takes longer, and setup is not complete until each one passes.")
    add.add_argument("--reason", help="why, recorded beside the backup")
    choice = add.add_mutually_exclusive_group(required=True)
    choice.add_argument("--plan", action="store_true", help="show the exact change and the digest that confirms it, then stop; nothing changes")
    choice.add_argument("--confirm", metavar="DIGEST", help="make the change the plan showed; refused if the file, an input or the server's model list differ from the plan")
    telemetry = endpoint_sub.add_parser("telemetry", help="name the machine and service, or with --local the service on this machine, whose restarts qualification reads (plan, then confirm)",
                                        description="Sets qualification_service_units for one endpoint to an enrolled machine's service. It contacts nothing and grants nothing: "
                                                    "the administrator still makes the telemetry grant with `forgecommand machine telemetry-grant`.")
    telemetry.add_argument("endpoint_id", metavar="ENDPOINT_ID", help="the configured model server")
    form = telemetry.add_mutually_exclusive_group(required=True)
    form.add_argument("--machine", help="the enrolled machine id that runs the model server, for example example-machine (with --service)")
    form.add_argument("--local", action="store_true", help="a model server on this machine: find the service (and container) that runs it from its address and record that; nothing is typed")
    telemetry.add_argument("--service", help="with --machine: the service name that machine lists for the model server, for example model-a")
    telemetry.add_argument("--reason", help="why, recorded beside the backup")
    tchoice = telemetry.add_mutually_exclusive_group(required=True)
    tchoice.add_argument("--plan", action="store_true", help="show the exact change and the digest that confirms it, then stop; nothing changes")
    tchoice.add_argument("--confirm", metavar="DIGEST", help="make the change the plan showed; refused if the file or an input differs from the plan")
    upgrade = endpoint_sub.add_parser("upgrade", help="move an older model-server entry (the inference_primary_* settings, or a schema 1.0/1.1 list) to the full form from what the server shows (plan, then confirm)",
                                      description="Reads the model server (its model list only), then writes a schema 1.3 entry that claims only what was observed: the model it serves and the digest of its list. "
                                                  "Values the entry already holds are kept; a value it lacks is written as a cautious default and shown as one. Provider, build, harness and configuration are recorded as "
                                                  "unspecified until `model change` records them from real sources. The endpoint id and address stay as they are, and a server that serves a different model is refused.")
    upgrade.add_argument("--endpoint", action="append", required=True, metavar="ENDPOINT_ID",
                         help="the entry to upgrade (repeat it to upgrade every entry of an older list together; see: forgecommand setup endpoint list)")
    upgrade.add_argument("--max-output-tokens", type=int, default=None, metavar="TOKENS", help="only if the entry records no output limit: the most tokens the server writes in one reply, from its own settings (otherwise a cautious default is written and shown)")
    upgrade.add_argument("--developer-role", choices=("yes", "no"), default=None, help="only if the entry records no answer: whether the server accepts the developer message role (otherwise the cautious answer, no, is written and shown)")
    upgrade.add_argument("--carry-retired", action="store_true", help="a list that also holds retired entries: write each retired entry in the full form too, from what it records (it is never contacted and stays retired)")
    upgrade.add_argument("--reason", help="why, recorded beside the backup")
    uchoice = upgrade.add_mutually_exclusive_group()
    uchoice.add_argument("--plan", action="store_true", help="show the exact change and the digest that confirms it, then stop; nothing changes (this is also what the command does without --confirm)")
    uchoice.add_argument("--confirm", metavar="DIGEST", help="make the change the plan showed; refused if the file, an input or the server's model list differ from the plan")
    endpoint_sub.add_parser("list", help="list the configured model server endpoints (read-only, contacts nothing)")
    probe = endpoint_sub.add_parser("probe-role", help="test whether a model server accepts the developer message role: one tiny request, no repository data (changes nothing)")
    probe.add_argument("--url", required=True, help="the server's address, for example http://127.0.0.1:8000/v1")
    probe.add_argument("--served-model-id", default=None, help="the model to name in the test request; needed only when the server lists several")
    from . import setup_endpoint_remove
    setup_endpoint_remove.add_parser(endpoint_sub)
    from . import setup_endpoint_roles
    setup_endpoint_roles.add_parser(endpoint_sub)
    from . import setup_endpoint_add_roles
    setup_endpoint_add_roles.add_parser(endpoint_sub)
    from . import setup_endpoint_network
    setup_endpoint_network.add_parser(endpoint_sub)
    from . import setup_endpoint_pictures
    setup_endpoint_pictures.add_parser(endpoint_sub)
    from . import setup_endpoint_tls
    setup_endpoint_tls.add_parser(endpoint_sub)


def _run_telemetry(args: argparse.Namespace, settings: Settings, confirm: str | None) -> int:
    from . import cli
    if args.local:
        if args.service:
            raise _no("FORM", "--service goes with --machine, and --local finds the service itself.", "Two ways of naming the service at once could disagree, so nothing was changed.", "give either --machine and --service, or --local.")
        return _run_telemetry_local(args, settings, confirm)
    if not args.service:
        raise _no("FORM", "--machine needs --service.", "A machine form names the machine and the service that machine lists.", "add --service SERVICE, or use --local for a model server on this machine.")
    plan = build_telemetry(settings, endpoint_id=args.endpoint_id, machine=args.machine, service=args.service, reason=args.reason)
    base = {"endpoint_id": plan["endpoint_id"], "machine": plan["machine"], "service": plan["service"], "changes": plan["changed_keys"], "unchanged": plan["unchanged"]}
    if confirm is None:
        command = f"forgecommand --root {cli._root(args.root)} setup endpoint telemetry {args.endpoint_id} --machine {args.machine} --service {args.service}"
        cli.emit({"status": "PLAN", **base, "digest": plan["digest"], "next": [f"Nothing was changed. To make this change run: {command} --confirm {plan['digest']}"]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    if confirm != plan["digest"]:
        raise _no("PLAN_STALE", "That digest is not this change's digest.", "The file or an input is not what the plan described, or this is a different command.", "make a new plan with --plan and read it again.")
    from .intents import recorded_local_actor
    done = apply(settings, plan, actor=recorded_local_actor(Path(settings.database).parent), action="setup endpoint telemetry")
    fc = f"forgecommand --root {os.path.abspath(os.path.expanduser(args.root))}" if args.root else "forgecommand"      # the root the person gave is carried into the commands named next
    cli.emit({"status": "TELEMETRY_SET", **base, **done,
              "next": [f"Nothing was contacted and no access was granted. The administrator still makes the grant: {fc} machine telemetry-grant --machine-id {args.machine} --endpoint {args.endpoint_id} (with an actor and a reason).",
                       f"Then qualify: {fc} qualification run --endpoint {args.endpoint_id} --telemetry-machine {args.machine} --machine-service {args.service} (with the Fleet id, actor and reason)."]})
    return cli.EXIT_OK


def _run_telemetry_local(args: argparse.Namespace, settings: Settings, confirm: str | None) -> int:
    from . import cli
    plan = build_telemetry_local(settings, endpoint_id=args.endpoint_id, reason=args.reason)
    base = {"endpoint_id": plan["endpoint_id"], "unit": plan["unit"], "system": plan["system"], "container": plan["container"], "sentence": f"The model server {plan['sentence']}.",
            "changes": plan["changed_keys"], "unchanged": plan["unchanged"]}
    flags = f"--service-unit {plan['unit']}{' --system-service' if plan['system'] else ''}{' --container ' + plan['container'] if plan['container'] else ''}"
    fc = f"forgecommand --root {os.path.abspath(os.path.expanduser(args.root))}" if args.root else "forgecommand"      # the root the person gave is carried into the commands named next
    qualify = f"Then qualify: {fc} qualification run --endpoint {args.endpoint_id} {flags} (with the Fleet id, actor and reason), or run forgecommand setup and choose the qualification step."
    if confirm is None:
        command = f"forgecommand --root {cli._root(args.root)} setup endpoint telemetry {args.endpoint_id} --local"
        nxt = ["Already recorded; nothing to change. " + qualify] if plan["unchanged"] else [f"Nothing was changed. To record this run: {command} --confirm {plan['digest']}"]
        cli.emit({"status": "PLAN", **base, "digest": plan["digest"], "next": nxt})
        return cli.EXIT_CONFIRMATION_REQUIRED
    if confirm != plan["digest"]:
        raise _no("PLAN_STALE", "That digest is not this change's digest.", "The file, the service found for the model server, or an input is not what the plan described.", "make a new plan with --plan and read it again.")
    from .intents import recorded_local_actor
    done = apply(settings, plan, actor=recorded_local_actor(Path(settings.database).parent), action="setup endpoint telemetry")
    cli.emit({"status": "TELEMETRY_SET", **base, **done, "next": ["No access was granted and no check was run. " + qualify]})
    return cli.EXIT_OK


ROLE_PROBE_TIMEOUT_SECONDS = 10.0
ROLE_PROBE_MAX_BYTES = 65_536
ROLE_ACCEPTED_LINE = "The server accepts the developer message role, so the agent tool may use it."
ROLE_REFUSED_LINE = "The server does not accept the developer message role, so the agent tool will not use it."
ROLE_UNSURE_LINE = ("The developer message role is a kind of instruction message some servers accept beside the system message. "
                    "The test could not decide; if unsure answer no, which is always safe.")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_arguments: Any) -> None:      # a redirect is answered with its own status and never followed
        return None


def _post_chat(url: str, payload: bytes, timeout: float) -> tuple[int, bytes]:
    """One POST with no proxy and no redirect.  Returns ``(status, body)`` for any answer the server gives, 3xx and 4xx and 5xx included; raises OSError when there is none."""
    request = urllib.request.Request(url, data=payload, method="POST", headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "forgecommand-role-probe/1"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    try:
        with opener.open(request, timeout=timeout) as response:
            return int(response.status), response.read(ROLE_PROBE_MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        try:
            return int(exc.code), exc.read(ROLE_PROBE_MAX_BYTES + 1)
        except OSError:
            return int(exc.code), b""
    except urllib.error.URLError as exc:
        raise OSError(str(exc.reason)) from None


def _catalog_ids(url: str) -> list[str]:
    from .endpoints import MAX_PROBE_BYTES, PROBE_TIMEOUT_SECONDS, _catalog_url, _model_ids
    return _model_ids(mc.default_seams().fetch(_catalog_url(url), PROBE_TIMEOUT_SECONDS, MAX_PROBE_BYTES))


def probe_developer_role(url: str, served_model_id: str | None = None, *, catalog: Callable[[str], list[str]] | None = None,
                         post: Callable[[str, bytes, float], tuple[int, bytes]] | None = None) -> tuple[str, str]:
    """``(result, reason)`` for whether the server takes the developer message role: ``yes`` when it answers one tiny test message normally, ``no`` when it answers with an error status,
    ``unknown`` for anything else.  Only the address checks of ``add`` apply (a literal private address, no credentials); no repository data is sent and a redirect is never followed.  A bad address is refused as in ``add``."""
    clean_url, address, here = parse_address(url)
    clean_url, _note = normalise_server_url(clean_url)
    if not here:
        _refuse_class(address)
    if urlsplit(clean_url).scheme != "http":
        return "unknown", "The test runs over http:// only, because an https:// server needs its certificate pinned first."
    model = served_model_id
    if model is None:
        try:
            ids = (catalog or _catalog_ids)(clean_url)
        except Exception:  # noqa: BLE001 - any failure to read the list means the model is not known
            return "unknown", "The server's model list could not be read, so the test could not name a model."
        if len(ids) != 1:
            return "unknown", "The server lists several models and none was named, so the test could not pick one."
        model = ids[0]
    chat = urlunsplit(("http", urlsplit(clean_url).netloc, "/v1/chat/completions", "", ""))
    payload = json.dumps({"model": model, "messages": [{"role": "developer", "content": "Reply with the word ok."}], "max_tokens": 8}).encode("utf-8")
    try:
        status, body = (post or _post_chat)(chat, payload, ROLE_PROBE_TIMEOUT_SECONDS)
    except (TimeoutError, socket.timeout):
        return "unknown", "The server did not answer within 10 seconds."
    except OSError:
        return "unknown", "The server could not be reached, so the test could not run."
    if 300 <= status < 400:
        return "unknown", "The server redirected the request, which is never followed."
    if status >= 400:
        return "no", f"The server answered the test message with an error (status {status})."
    try:
        answer = json.loads(body.decode("utf-8")) if len(body) <= ROLE_PROBE_MAX_BYTES else None
    except (UnicodeDecodeError, ValueError):
        answer = None
    if status == 200 and isinstance(answer, dict) and isinstance(answer.get("choices"), list):
        return "yes", "The server answered the test message normally."
    return "unknown", "The server's answer to the test message could not be read."


role_probe = probe_developer_role      # a test replaces this name so nothing touches a network


def _run_probe_role(args: argparse.Namespace) -> int:
    from . import cli
    result, reason = role_probe(args.url, args.served_model_id)
    cli.emit({"result": result, "reason": reason})
    return cli.EXIT_OK


_LIMIT_OPTIONS = (
    ("context_capacity", "--context-capacity", "65536", "the context window: the most tokens the model server holds at once"),
    ("max_output_tokens", "--max-output-tokens", "8192", "the output limit: the most tokens the server writes in one reply"),
    ("developer_role", "--developer-role", "yes", "whether the server accepts the developer message role (yes or no)"),
)


def _at_a_terminal() -> bool:
    import sys
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except (AttributeError, ValueError):
        return False


def _complete_limits(args: argparse.Namespace) -> None:
    """The three limits are not guessed.  When any is missing: ask for each at a terminal, or (no terminal) refuse once naming every missing option."""
    missing = [item for item in _LIMIT_OPTIONS if getattr(args, item[0], None) is None]
    if not missing:
        return
    if _at_a_terminal() and getattr(args, "developer_role", None) is None:
        result, _reason = role_probe(args.url, getattr(args, "served_model_id", None))
        if result == "unknown":
            print(ROLE_UNSURE_LINE, file=sys.stderr)
        else:
            print(ROLE_ACCEPTED_LINE if result == "yes" else ROLE_REFUSED_LINE, file=sys.stderr)
            args.developer_role = result
            missing = [item for item in missing if item[0] != "developer_role"]
            if not missing:
                return
    if not _at_a_terminal():
        names = ", ".join(f"{flag} {example}" for _attr, flag, example, _what in missing)
        raise _no("LIMITS_MISSING", f"These options were not given: {', '.join(flag for _attr, flag, _example, _what in missing)}.",
                  "The controller does not guess a model server's limits; it uses them to decide what work the server can take, and a wrong guess makes replies fail.",
                  f"read each from your model server's own settings and add it to the command, for example {names}; or run the command at a terminal, which asks for the limits and tests the developer role itself.")
    for attr, flag, example, what in missing:
        try:
            answer = terminal_ask(f"{flag}: {what}. Read it from your model server's own settings (for example {example}): ").strip()
        except (EOFError, KeyboardInterrupt):
            raise _no("LIMITS_MISSING", f"No answer was given for {flag}.", "The controller does not guess a model server's limits, so nothing was changed.",
                      f"run the command again and answer, or add {flag} {example} to it.") from None
        if attr == "developer_role":
            answer = answer.lower()
            if answer not in ("yes", "no"):
                raise _no("DEVELOPER_ROLE", "Whether the server accepts the developer role was not given as yes or no.", "The controller sends instructions in a form that depends on it, and guessing wrong makes replies fail.",
                          "run the command again and answer yes or no (the server's documentation says which).")
            setattr(args, attr, answer)
        else:
            try:
                setattr(args, attr, int(answer))
            except ValueError:
                raise _no("LIMIT", f"{flag} {answer[:40]!r} is not a whole number above zero.", "The controller uses it to decide what work this server can take.",
                          f"read it from your model server's own settings and give it as a number, for example {flag} {example}.") from None


def run(args: argparse.Namespace, seams: mc.Seams | None = None) -> int:
    from . import cli
    try:
        settings = Settings.from_root(cli._root(args.root))
        if args.setup_endpoint_command == "probe-role":
            return _run_probe_role(args)
        if args.setup_endpoint_command == "list":
            cli.emit(listing(settings))
            return cli.EXIT_OK
        confirm = args.confirm.strip().lower() if args.confirm else None
        if confirm is not None and not DIGEST.fullmatch(confirm):
            raise _no("DIGEST", "--confirm needs the 64-character digest that --plan printed.", "It binds the change to what you read.", "run the same command with --plan and copy the digest.")
        if args.setup_endpoint_command == "telemetry":
            return _run_telemetry(args, settings, confirm)
        if args.setup_endpoint_command == "upgrade":
            return _run_upgrade(args, settings, confirm, seams or mc.default_seams())
        if args.setup_endpoint_command == "remove":
            from . import setup_endpoint_remove
            return setup_endpoint_remove.run(args, settings, confirm)
        if args.setup_endpoint_command == "roles":
            from . import setup_endpoint_roles
            return setup_endpoint_roles.run(args, settings, confirm)
        if args.setup_endpoint_command == "add-roles":
            from . import setup_endpoint_add_roles
            return setup_endpoint_add_roles.run(args, settings, confirm)
        if args.setup_endpoint_command == "network":
            from . import setup_endpoint_network
            return setup_endpoint_network.run(args, settings, confirm)
        if args.setup_endpoint_command == "pictures":
            from . import setup_endpoint_pictures
            return setup_endpoint_pictures.run(args, settings, confirm)
        if args.setup_endpoint_command == "tls":
            from . import setup_endpoint_tls
            return setup_endpoint_tls.run(args, settings, confirm)
        _complete_limits(args)
        request = pin_request(args.fingerprint, args.pem, args.ca_pem, args.discover, args.accept_first_use)
        plan = build(settings, endpoint_id=args.endpoint_id, url=args.url, served_model_id=args.served_model_id, private_target=args.private_target,
                     statement=args.plain_http_statement, reason=args.reason, seams=seams or mc.default_seams(), roles=args.role,
                     context_capacity=args.context_capacity, max_output_tokens=args.max_output_tokens, supports_developer_role=args.developer_role == "yes", pin=request,
                     tier=getattr(args, "tier", None), max_risk=getattr(args, "max_risk", None), slots=getattr(args, "slots", None))
        base = {"endpoint_id": plan["endpoint_id"], "url": plan["url"], **({"url_note": plan["url_note"]} if plan["url_note"] else {}), **({"network_notice": plan["network_notice"]} if plan["network_notice"] else {}),
                **({"certificate": plan["certificate"]} if plan["certificate"] else {}), "served_model_id": plan["served_model_id"], "changes": plan["changed_keys"],
                "recorded_as_unobserved": plan["unobserved"], "given_settings": plan["given_settings"], "cautious_settings": plan["cautious_settings"]}
        if confirm is None:
            command = (f"forgecommand --root {cli._root(args.root)} setup endpoint add {args.endpoint_id} --url {plan['url']} --context-capacity {args.context_capacity} "
                       f"--max-output-tokens {args.max_output_tokens} --developer-role {args.developer_role}")
            for flag, key in (("--tier", "capability_tier"), ("--max-risk", "max_risk"), ("--slots", "slots")):
                if key in plan["given_settings"]:
                    command += f" {flag} {plan['given_settings'][key]}"
            for role in args.role or []:
                command += f" --role {role}"
            if args.private_target:
                command += f" --private-target {args.private_target}"
            if args.plain_http_statement:
                command += " --plain-http-statement \"<the same statement>\""
            if request is not None:
                command += {"fingerprint": f" --fingerprint {request.value}", "pem": f" --pem {request.value}", "ca-pem": f" --ca-pem {request.value}", "discover": " --discover --accept-first-use"}[request.kind]
            cli.emit({"status": "PLAN", **base, "digest": plan["digest"], "next": [f"Nothing was changed. To make this change run: {command} --confirm {plan['digest']}"]})
            return cli.EXIT_CONFIRMATION_REQUIRED
        if confirm != plan["digest"]:
            presented = plan["certificate"]["sha256"] if plan["certificate"] else None
            raise _no("PLAN_STALE", "That digest is not this change's digest.",
                      "The file, an input or the server's model list is not what the plan described, or this is a different command."
                      + (f" The certificate the server presents now has sha256 {presented}; if it is not the one the plan showed, the certificate changed and nothing was trusted." if presented else ""),
                      "make a new plan with --plan and read it again (check the certificate's fingerprint on the server's console).")
        from .intents import recorded_local_actor
        actor = recorded_local_actor(Path(settings.database).parent)      # before the pin is installed, so a refused folder leaves nothing behind
        created = install_pin(settings, plan)
        try:
            done = apply(settings, plan, actor=actor)
        except BaseException:
            if created is not None:
                with contextlib.suppress(OSError):
                    created.unlink()
            raise
        cli.emit({"status": "ADDED", **base, **done,
                  "next": ["The running controller reads config/controller.json again before it starts new work, once no worker is running; a restart is only needed to be sure it has.",
                           f"Nothing is sent to {args.endpoint_id} yet. Next: forgecommand models add (for example local-model --kind local-model --endpoint {args.endpoint_id}), then qualify it and activate a Fleet that includes it.",
                           f"Its provider, build, harness and configuration are recorded as unspecified. See what the server really runs with: forgecommand model observe --endpoint {args.endpoint_id}; record it with forgecommand model change --endpoint {args.endpoint_id} (for example --actor alice --reason reviewed)."]})
        return cli.EXIT_OK
    except mc.ModelChangeRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))
