"""SOL-MAX H-05 slice h05d2b1: the model host's TLS front gets its server key and the certificate the controller signs for it.

The front's key is made here with the OpenSSL command-line tool, once, in a folder only this user can use (mode 0700) and a file only this user can read (mode 0600); only the
*request* leaves the machine.  The request names nothing (the controller adds the address and this machine's name itself and refuses any other name).  What the controller sends back is
kept only when it is a server certificate for this key, for this address, that chains to the authority it came with; a certificate that fails any of those is refused whole and the
certificate already kept stays as it was.

This is separate from the worker's own client identity (``identity.py``): that key proves who the worker is to the controller, this key proves who the model server's front is.

``parse_front_reply`` reads the three front facts out of the controller's answer to a report.  The answer comes from the network, so anything malformed is dropped (never raised).
"""
from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..errors import ConfigurationError
from ..machine_ca import (FRONT_LIFETIME_DAYS, FRONT_RENEW_FRACTION, MachineAuthorityError, canonical_pem, fingerprint_of, literal_address, parse_openssl_date,
                          require_modern_openssl, run_openssl)
from ..worker_protocol import ProtocolError, validate
from .tls_front import normal_serial

MAX_FILE_BYTES = 65536
MAX_REFUSED_CHARACTERS = 300
MAX_ACCEPTED_DIGESTS = 8      # the controller keeps the newest two; a longer list is not one it sent
_DIGEST = re.compile(r"[0-9a-f]{64}")
_FRONT_FIELDS = ("certificate_pem", "authority_pem", "serial", "sha256", "not_after")
_IP_NAME = re.compile(r"IP Address:([0-9A-Fa-f:.]+)")


@dataclass(frozen=True)
class FrontReply:
    """The front facts of one controller answer: the certificate item (exactly the protocol's ``frontCertificate``), or the controller's plain reason for not sending one (length-capped),
    and the controller's current client-certificate serial (lower-case hex).  Each is ``None`` when the answer had none or it was malformed."""
    certificate: dict[str, str] | None
    refused: str | None
    client_serial: str | None
    staged_serial: str | None = None      # the controller's staged (next) client serial; dropped when malformed or equal to the active one
    accepted: frozenset[str] | None = None      # P5-02: the digests of the front certificates the controller accepts under the current grant; None when the key is absent or malformed
    accepted_malformed: bool = False      # the key was present but not a short list of sha256 digests (it is ignored)


@dataclass(frozen=True)
class _Facts:
    serial: str
    not_before: datetime
    not_after: datetime
    addresses: frozenset[str]
    public_key: str


def parse_front_reply(answer: object) -> FrontReply:
    """The front certificate, the controller's reason for sending none, and the current client serial from a report answer.  Never raises: a malformed item is dropped on its own."""
    if not isinstance(answer, Mapping):
        return FrontReply(None, None, None)
    certificate: dict[str, str] | None = None
    item = answer.get("front_certificate")
    if isinstance(item, Mapping):
        try:
            certificate = {key: str(validate("frontCertificate", dict(item))[key]) for key in _FRONT_FIELDS}
        except (ProtocolError, KeyError, TypeError, ValueError, RecursionError):
            certificate = None
    refused: str | None = None
    reason = answer.get("front_certificate_refused")
    if isinstance(reason, str):
        text = " ".join("".join(char if char.isprintable() else " " for char in reason[:MAX_REFUSED_CHARACTERS * 4]).split())[:MAX_REFUSED_CHARACTERS]
        refused = text or None
    client_serial: str | None = None
    serial = answer.get("inference_client_serial")
    if isinstance(serial, str):
        try:
            client_serial = normal_serial(serial)
        except ConfigurationError:
            client_serial = None
    staged_serial: str | None = None
    staged = answer.get("inference_client_staged_serial")
    if isinstance(staged, str):
        try:
            staged_serial = normal_serial(staged)
        except ConfigurationError:
            staged_serial = None
    if staged_serial == client_serial:
        staged_serial = None
    accepted: frozenset[str] | None = None
    malformed = False
    listed = answer.get("front_certificate_accepted")
    if "front_certificate_accepted" in answer:
        if isinstance(listed, list) and len(listed) <= MAX_ACCEPTED_DIGESTS and all(isinstance(item, str) and _DIGEST.fullmatch(item) for item in listed):
            accepted = frozenset(listed)
        else:
            malformed = True
    return FrontReply(certificate, refused, client_serial, staged_serial, accepted, malformed)


class FrontIdentity:
    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)

    @property
    def key_path(self) -> Path:
        return self.directory / "front.key"

    @property
    def certificate_path(self) -> Path:
        return self.directory / "front.crt"

    @property
    def authority_path(self) -> Path:
        return self.directory / "front-authority.crt"

    # ---- the request
    def make_request(self, address: str) -> dict[str, str]:
        """The body of a report's ``front_certificate_request`` for this address.  The key is made on the first call and kept; the request carries a plain subject and no names."""
        wanted = self._address(address)
        self._need_openssl()
        self._private_directory()
        if not self.key_path.exists() and not self.key_path.is_symlink():
            self._make_key()
        elif self._public_key_of_key() is None:
            raise ConfigurationError(f"The front's key ({self.key_path}) cannot be read as a key, so no certificate request was made. Move that file away and try again; "
                                     "a new key and a new certificate are made for the front.")
        os.chmod(self.key_path, 0o600)
        with tempfile.TemporaryDirectory(dir=self.directory) as scratch:
            config = Path(scratch) / "request.cnf"
            config.write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=forgecommand-front\n", encoding="utf-8")
            request = self._openssl(["req", "-new", "-config", str(config), "-key", str(self.key_path)])
        text = request.stdout.decode("ascii", "replace")
        if request.returncode != 0 or "BEGIN CERTIFICATE REQUEST" not in text:
            raise ConfigurationError("The front's certificate request could not be made (" + self._reason(request) + "). Nothing was sent.")
        body = {"certificate_request": text, "address": wanted}
        try:
            validate("frontCertificateRequest", body)
        except ProtocolError as exc:
            raise ConfigurationError("The front's certificate request does not fit the protocol, so nothing was sent. " + str(exc)) from exc
        return body

    def _make_key(self) -> None:
        old = os.umask(0o077)
        try:
            descriptor, name = tempfile.mkstemp(prefix=".front-key-", dir=self.directory)
            os.close(descriptor)
            temporary = Path(name)
            try:
                made = self._openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(temporary)])
                if made.returncode != 0 or temporary.stat().st_size == 0:
                    raise ConfigurationError("The front's key could not be made (" + self._reason(made) + "). Nothing was sent.")
                os.chmod(temporary, 0o600)
                try:
                    os.link(temporary, self.key_path)      # (never replaces a key another start made at the same moment)
                except FileExistsError:
                    pass
            finally:
                temporary.unlink(missing_ok=True)
        finally:
            os.umask(old)

    # ---- is a new certificate wanted
    def needs_certificate(self, address: str, now: datetime) -> bool:
        """Should the next report carry a certificate request?  Yes when there is no certificate kept, it is unreadable, is not for this key or this address, does not chain to the kept
        authority, or has a third of its life or less left (the controller's own renewal rule).  ``now`` is this machine's clock."""
        try:
            wanted = self._address(address)
            self._need_openssl()
            kept, key = self._read(self.certificate_path), self._public_key_of_key()
            if kept is None or key is None or self._read(self.authority_path) is None:
                return True
            facts = self._facts(kept)
            if facts is None or facts.public_key != key or facts.addresses != {wanted}:
                return True
            if (facts.not_after - self._aware(now)).total_seconds() <= FRONT_LIFETIME_DAYS * 86_400 / FRONT_RENEW_FRACTION:
                return True
            return not self._chains(self.certificate_path, self.authority_path)
        except (ConfigurationError, MachineAuthorityError):
            return True

    def kept_digest(self) -> str | None:
        """P5-02: the sha256 of the kept certificate's DER bytes (the digest the controller records), read the same way as every kept file (no link followed); None when there is none."""
        kept = self._read(self.certificate_path)
        if kept is None:
            return None
        try:
            return fingerprint_of(kept)
        except MachineAuthorityError:
            return None

    # ---- keeping what came back
    def store(self, front_certificate: Mapping[str, Any], address: str, *, authority_sha256: str | None = None, now: datetime | None = None) -> None:
        """Keep the controller's certificate and authority, but only when all of these hold: the item fits the protocol; the certificate is the one the item names; it is for the key
        made here and the address given; it has not ended; it is a server certificate that chains to the authority in the item; and, when ``authority_sha256`` is given, that
        authority is the one this machine already trusts.  Otherwise a plain ``ConfigurationError`` is raised and what was kept stays as it was."""
        wanted = self._address(address)
        try:
            item = validate("frontCertificate", dict(front_certificate))
        except (ProtocolError, TypeError, ValueError) as exc:
            raise ConfigurationError("The front certificate the controller sent does not follow the protocol, so it was not kept. " + str(exc)) from exc
        try:
            certificate, authority = canonical_pem(item["certificate_pem"]), canonical_pem(item["authority_pem"])
            digest, authority_digest = fingerprint_of(certificate), fingerprint_of(authority)
        except MachineAuthorityError as exc:
            raise ConfigurationError("The front certificate the controller sent is not a single certificate in PEM form, so it was not kept.") from exc
        if digest != item["sha256"]:
            raise ConfigurationError("The front certificate the controller sent is not the one it described, so it was not kept.")
        if authority_sha256 is not None and authority_digest != authority_sha256:
            raise ConfigurationError("The front certificate came with an authority this machine does not trust, so it was not kept.")
        self._need_openssl()
        key = self._public_key_of_key()
        if key is None:
            raise ConfigurationError("This machine has no front key to match the certificate with, so it was not kept. Make a certificate request first.")
        facts = self._facts(certificate)
        if facts is None:
            raise ConfigurationError("The front certificate the controller sent could not be read, so it was not kept.")
        if facts.public_key != key:
            raise ConfigurationError("The front certificate the controller sent is not for this machine's front key, so it was not kept.")
        if wanted not in facts.addresses:
            raise ConfigurationError("The front certificate the controller sent is not for the address this front uses, so it was not kept.")
        if format(int(item["serial"], 16), "x") != facts.serial:
            raise ConfigurationError("The front certificate the controller sent does not have the serial it described, so it was not kept.")
        if facts.not_after <= self._aware(now or datetime.now(UTC)):
            raise ConfigurationError("The front certificate the controller sent has already ended, so it was not kept. Check the clock on this machine.")
        self._private_directory()
        with tempfile.TemporaryDirectory(dir=self.directory) as scratch:
            candidate, anchor = Path(scratch) / "front.crt", Path(scratch) / "authority.crt"
            candidate.write_text(certificate, encoding="ascii")
            anchor.write_text(authority, encoding="ascii")
            if not self._chains(candidate, anchor):
                raise ConfigurationError("The front certificate the controller sent is not a server certificate signed by the authority it came with, so it was not kept.")
        self._write(self.authority_path, authority.encode("ascii"), 0o644)      # (the authority first: a stop between the two files is seen by needs_certificate as a chain that fails)
        self._write(self.certificate_path, certificate.encode("ascii"), 0o644)

    # ---- helpers
    @staticmethod
    def _address(address: object) -> str:
        wanted = literal_address(address)
        if wanted is None:
            raise ConfigurationError("The front's address must be a literal IP address (for example 192.0.2.10), so no certificate request was made.")
        return wanted

    @staticmethod
    def _aware(moment: datetime) -> datetime:
        return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)

    @staticmethod
    def _need_openssl() -> None:
        try:
            require_modern_openssl()
        except MachineAuthorityError as exc:
            raise ConfigurationError(str(exc)) from exc

    @staticmethod
    def _openssl(arguments: list[str], data: bytes | None = None):
        try:
            return run_openssl(arguments, data)
        except MachineAuthorityError as exc:
            raise ConfigurationError(str(exc)) from exc

    @staticmethod
    def _reason(done) -> str:
        return " ".join(done.stderr.decode("utf-8", "replace").split())[:160] or "no reason given"

    def _private_directory(self) -> None:
        self.directory.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.directory.mkdir(mode=0o700, exist_ok=True)
        if self.directory.is_symlink() or not self.directory.is_dir():
            raise ConfigurationError(f"{self.directory} must be a real folder so the front's key stays private.")
        os.chmod(self.directory, 0o700)

    @staticmethod
    def _read(path: Path) -> str | None:
        """A kept file's text, or None when it is missing, a link, not a plain file or too large."""
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(descriptor, "rb") as handle:
                data = handle.read(MAX_FILE_BYTES + 1)
        except OSError:
            return None
        return data.decode("ascii", "replace") if len(data) <= MAX_FILE_BYTES else None

    def _public_key_of_key(self) -> str | None:
        if self._read(self.key_path) is None:
            return None
        done = self._openssl(["pkey", "-in", str(self.key_path), "-pubout"])
        return done.stdout.decode("ascii", "replace").strip() if done.returncode == 0 and done.stdout else None

    def _facts(self, pem: str) -> _Facts | None:
        data = pem.encode("ascii", "replace")
        described = self._openssl(["x509", "-noout", "-serial", "-startdate", "-enddate", "-ext", "subjectAltName"], data)
        public = self._openssl(["x509", "-noout", "-pubkey"], data)
        if described.returncode != 0 or public.returncode != 0 or not public.stdout:
            return None
        text = described.stdout.decode("utf-8", "replace")
        lines = text.splitlines()
        try:
            serial = next(line.split("=", 1)[1] for line in lines if line.startswith("serial="))
            before = parse_openssl_date(next(line for line in lines if line.startswith("notBefore=")))
            after = parse_openssl_date(next(line for line in lines if line.startswith("notAfter=")))
            addresses = frozenset(name for name in (literal_address(found) for found in _IP_NAME.findall(text)) if name is not None)
            return _Facts(format(int(serial, 16), "x"), before, after, addresses, public.stdout.decode("ascii", "replace").strip())
        except (StopIteration, ValueError, MachineAuthorityError):
            return None

    def _chains(self, certificate: Path, authority: Path) -> bool:
        done = self._openssl(["verify", "-CAfile", str(authority), "-purpose", "sslserver", "-no_check_time", str(certificate)])
        return done.returncode == 0

    @staticmethod
    def _write(path: Path, data: bytes, mode: int) -> None:
        descriptor, temporary = tempfile.mkstemp(prefix=".front-", dir=path.parent)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, mode)
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
