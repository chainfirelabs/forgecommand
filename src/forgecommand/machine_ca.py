"""The machine certificate authority (Stage 18a, D-037, D-043).

ForgeCommand's own small authority for the machines that connect out to the controller.  It is created on first use in ``<state>/machine-ca/`` (directory 0700, key 0600; the
key is never part of a backup's copied files and is never logged) and uses the OpenSSL command-line tool, version 3.0 or later, as a separate program: no library is embedded.

What it signs, and what it does not:

* It signs **only the public key** of a request whose proof of possession checks out.  The subject (``CN=<machine id>``), a URI subject alternative name, the serial, the
  client-authentication usage and the 30-day lifetime are set here, by the controller; nothing else in the request is read, so a request that asks for another name, another
  usage or a longer life gets exactly the same certificate as an honest one.
* It also issues the worker listener's own server certificate for the names an administrator configured.
* It issues the controller's own client certificate for each model host it talks to (SOL-MAX H-05 h05c): one certificate per host, named for that host, generated here, never signed from
  a request, and renewed before it runs out.  It never creates the authority to do so.
* It signs a model host's server certificate for the host's TLS front (SOL-MAX H-05 h05d1a), again only from the public key of a request that proves possession: the names
  (the one address the controller read from its own configuration, and the machine's URI) and the server-authentication usage are set here, a request that asks for any other name
  is refused, and the sha256 of every certificate signed is recorded so a later connection can refuse any other.
* The authority is the product's own.  The gateway or any other authority a deployment may run is never used.

A machine proves who it is on every later request by presenting that certificate over mutual TLS; the controller pins the certificate's sha256 in its database, so a revoked
certificate is refused on its next request (the controller is the only relying party, so no revocation list is needed).
"""
from __future__ import annotations

import binascii
import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Iterable, Sequence

from .database import make_private_folders
from .errors import ConductorError

MIN_OPENSSL_VERSION = (3, 0, 0)
CLIENT_LIFETIME_DAYS = 30
JOB_LIFETIME_DAYS = 1
SERVER_LIFETIME_DAYS = 90
SERVER_RENEW_BEFORE_DAYS = 14
AUTHORITY_LIFETIME_DAYS = 3650
MAX_REQUEST_BYTES = 8192
MACHINE_URI_PREFIX = "forgecommand://machine/"
AUTHORITY_DIRECTORY = "machine-ca"
INFERENCE_CLIENT_DIRECTORY = "inference-clients"
INFERENCE_CLIENT_URI_PREFIX = "forgecommand:controller:inference:"
INFERENCE_CLIENT_COMMON_NAME = "ForgeCommand controller inference"
INFERENCE_CLIENT_RENEW_FRACTION = 3       # renewed when a third of the certificate's life is left (10 of its 30 days)
FRONT_DIRECTORY = "inference-fronts"
FRONT_LIFETIME_DAYS = 30
FRONT_RENEW_FRACTION = 3                  # a front certificate is signed afresh when a third of its life is left (10 of its 30 days)
FRONT_CERTIFICATES_KEPT = 2               # the newest two stay trusted, so a renewal does not cut a connection that is using the older one
OPENSSL_TIMEOUT_SECONDS = 30
_MACHINE_ID = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
_JOB_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_HOST_NAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_HEX_SERIAL = re.compile(r"^[0-9a-f]{1,40}$")
_HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_PEM_REQUEST = re.compile(r"^-----BEGIN CERTIFICATE REQUEST-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE REQUEST-----\n?$")
_PEM_CERTIFICATE = re.compile(r"^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?$")
_VERSION = re.compile(r"^OpenSSL\s+(\d+)\.(\d+)\.(\d+)")
_OPENSSL_DATE = re.compile(r"^(?:notBefore|notAfter)=(.+)$")
_CONFIG = "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=ForgeCommand machine authority\n"



def _new_serial() -> str:
    """A fresh random certificate serial in the one form every caller stores and compares: lower-case hex, no prefix, no leading zeros (``format(int(s, 16), 'x')``),
    which is also how a serial read back from a certificate is written.  A raw ``token_hex`` value starts with ``0`` about one time in sixteen, and was then stored in a
    form that differed from the form read back."""
    return format(int(secrets.token_hex(15), 16) or 1, "x")

class MachineAuthorityError(ConductorError):
    """A plain refusal from the authority; nothing was signed."""


class RequestRefusal(MachineAuthorityError):
    """The refusal is about the request itself (its form, its proof of possession, its key or its names); the words are safe to send back to the machine that made it."""


@dataclass(frozen=True)
class SignedCertificate:
    """A certificate the authority signed, with the facts the controller records about it."""

    pem: str
    serial: str          # lower-case hex, no prefix
    sha256: str          # of the certificate's DER bytes: what the machine presents on every request
    public_key_sha256: str
    not_before: str      # ISO 8601 UTC, whole seconds
    not_after: str


@dataclass(frozen=True)
class FrontIssue:
    """What the controller hands a model host for its TLS front: the certificate, the authority that signed it, and whether it is the one already recorded (re-delivered)."""

    certificate_pem: str
    authority_pem: str
    serial: str
    sha256: str
    not_after: str
    reused: bool


@dataclass(frozen=True)
class StoredCertificate:
    """One stored certificate as read from disk, for the operator's listing.  ``pem`` is the file's text (a client file also holds its key; only the first certificate is read), or None
    with ``problem`` saying plainly why it is not available."""

    id: str
    what: str
    path: Path | None
    pem: str | None
    problem: str | None
    staged_pem: str | None = None        # an inference client's good staged renewal (the file's certificate), waiting for the model host
    staged_problem: str | None = None    # a staged file is there but is not a good one (it is replaced by the next renewal)


@dataclass(frozen=True)
class CertificateFacts:
    subject: str
    sha256: str
    not_before: datetime
    not_after: datetime


Runner = Callable[[Sequence[str], bytes | None], "subprocess.CompletedProcess[bytes]"]


def _default_runner(argv: Sequence[str], data: bytes | None) -> "subprocess.CompletedProcess[bytes]":
    return subprocess.run(list(argv), input=data, capture_output=True, timeout=OPENSSL_TIMEOUT_SECONDS,
                          env={"PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null", "LC_ALL": "C"}, stdin=None if data is not None else subprocess.DEVNULL)


def run_openssl(arguments: Sequence[str], data: bytes | None = None, *, runner: Runner | None = None) -> "subprocess.CompletedProcess[bytes]":
    """Run the OpenSSL command-line tool (no shell, a fixed environment, a time limit).  Raises ``MachineAuthorityError`` when it cannot run at all."""
    try:
        return (runner or _default_runner)(["openssl", *arguments], data)
    except FileNotFoundError as exc:
        raise MachineAuthorityError("The OpenSSL command-line tool is not installed, and machine certificates need version 3.0 or later. Install the openssl package, then run this again.") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise MachineAuthorityError(f"The OpenSSL command-line tool could not be run ({type(exc).__name__}). Check that it works (openssl version), then run this again.") from exc


def openssl_version(*, runner: Runner | None = None) -> tuple[int, int, int]:
    completed = run_openssl(["version"], runner=runner)
    text = completed.stdout.decode("utf-8", "replace").strip()
    match = _VERSION.match(text)
    if completed.returncode != 0 or match is None:
        raise MachineAuthorityError("The OpenSSL command-line tool did not report a version this controller understands. Machine certificates need OpenSSL 3.0 or later.")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def require_modern_openssl(*, runner: Runner | None = None) -> tuple[int, int, int]:
    """Refuse plainly when the OpenSSL tool is older than 3.0 (its options differ before that, so a certificate could silently come out wrong)."""
    version = openssl_version(runner=runner)
    if version < MIN_OPENSSL_VERSION:
        found = ".".join(str(part) for part in version)
        raise MachineAuthorityError(f"Machine certificates need OpenSSL 3.0 or later, and this machine has {found}. Nothing was created. Install OpenSSL 3.0 or later (or run this on a newer system), then run this again.")
    return version


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def parse_openssl_date(text: str) -> datetime:
    match = _OPENSSL_DATE.fullmatch(text.strip())
    stamp = match.group(1) if match else text.strip()
    for form in ("%b %d %H:%M:%S %Y GMT", "%b  %d %H:%M:%S %Y GMT"):
        try:
            return datetime.strptime(stamp, form).replace(tzinfo=UTC)
        except ValueError:
            continue
    raise MachineAuthorityError("A certificate date could not be read.")


_PEM_BLOCK = re.compile(r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]*?)\s*-----END CERTIFICATE-----")


def pem_to_der(pem: str) -> bytes:
    """The DER bytes of a PEM text that holds **exactly one** certificate and nothing else.  The loose reader in the standard library stops at the first padding and ignores whatever
    follows, so a text with a second certificate appended would have the first one's fingerprint but be trusted as two; this reader refuses such a text."""
    if not isinstance(pem, str):
        raise MachineAuthorityError("That is not a certificate in PEM form.")
    blocks = _PEM_BLOCK.findall(pem)
    leftover = _PEM_BLOCK.sub("", pem)
    if len(blocks) != 1 or leftover.strip() or pem.count("-----BEGIN") != 1:
        raise MachineAuthorityError("That is not a single certificate in PEM form.")
    try:
        der = binascii.a2b_base64("".join(blocks[0].split()), strict_mode=True)
    except (binascii.Error, ValueError) as exc:
        raise MachineAuthorityError("That is not a certificate in PEM form.") from exc
    if not der:
        raise MachineAuthorityError("That is not a certificate in PEM form.")
    return der


def certificate_facts(text: str, *, runner: Runner | None = None) -> CertificateFacts:
    """Subject, sha256 and dates of the first certificate in ``text`` (a file that also holds a private key is fine; the key is never read).  Raises ``MachineAuthorityError`` when it is not
    a certificate OpenSSL can read."""
    found = _PEM_BLOCK.search(text) if isinstance(text, str) else None
    if found is None:
        raise MachineAuthorityError("That is not a certificate in PEM form.")
    pem = ssl.DER_cert_to_PEM_cert(pem_to_der(found.group(0)))
    done = run_openssl(["x509", "-noout", "-subject", "-startdate", "-enddate"], pem.encode("ascii"), runner=runner)
    lines = done.stdout.decode("utf-8", "replace").splitlines()
    subject = next((line.split("=", 1)[1].strip() for line in lines if line.startswith("subject=")), "")
    before, after = (next((line for line in lines if line.startswith(key)), "") for key in ("notBefore=", "notAfter="))
    if done.returncode != 0 or not before or not after:
        raise MachineAuthorityError("The certificate's dates could not be read.")
    return CertificateFacts(subject, fingerprint_of(pem), parse_openssl_date(before), parse_openssl_date(after))


def read_certificate_file(identifier: str, what: str, path: Path) -> StoredCertificate:
    """A certificate file read without following links (at most 64 KiB, ASCII).  Never raises: a file that cannot be read is returned with the reason."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as handle:
            text = handle.read(65_536).decode("ascii")
    except (OSError, UnicodeDecodeError) as exc:
        return StoredCertificate(identifier, what, path, None, f"the file could not be read ({type(exc).__name__})")
    return StoredCertificate(identifier, what, path, text, None)


def canonical_pem(pem: str) -> str:
    """The one certificate in ``pem`` written in its canonical form (nothing but the certificate is ever stored or trusted)."""
    return ssl.DER_cert_to_PEM_cert(pem_to_der(pem))


def fingerprint_of(pem: str) -> str:
    """The sha256 of a certificate's DER bytes, in lower-case hex."""
    return hashlib.sha256(pem_to_der(pem)).hexdigest()


def check_machine_id(machine_id: object) -> str:
    if not isinstance(machine_id, str) or _MACHINE_ID.fullmatch(machine_id) is None or machine_id == "local":
        raise MachineAuthorityError("A machine ID is lower-case letters, digits and dashes, starting with a letter (for example example-machine). The ID local is reserved for the controller's own machine.")
    return machine_id


def database_has_issued(database: object) -> Callable[[], bool]:
    """A check for ``MachineAuthority(has_issued=...)``: does this database record a CURRENT certificate of an enrolled machine?  A database that cannot say (an older schema) says no.

    A pod's job certificate (a row with a ``job_id``) is not counted.  It lives for one job's lease, and every new pod learns the authority's fingerprint when it is launched, so a
    missing authority with only pod certificates outstanding is not a restore that forgot the folder: a new authority is made, and running old pods fail to reach it and are retried.
    """
    def check() -> bool:
        try:
            return bool(database.query("SELECT 1 FROM machine_certificates WHERE state='CURRENT' AND job_id IS NULL LIMIT 1"))     # type: ignore[attr-defined]
        except Exception:      # noqa: BLE001 - no table yet, or unreadable: the authority is created as it always was
            return False
    return check


def machine_uri(machine_id: str) -> str:
    return MACHINE_URI_PREFIX + machine_id


def inference_client_uri(machine_id: str) -> str:
    """The one URI name the controller's inference client certificate for a model host carries (a model host's front accepts exactly this)."""
    return INFERENCE_CLIENT_URI_PREFIX + check_machine_id(machine_id)


@dataclass(frozen=True)
class InferenceClientCredentials:
    """The controller's client certificate for one model host.  ``certificate`` and ``key`` are the same private file (the key and the certificate in one PEM, replaced as one
    piece, so a reader never sees a new certificate with an old key); pass both to ``load_cert_chain``."""

    certificate: Path
    key: Path
    serial: str          # lower-case hex, no prefix, no leading zeros
    not_after: datetime


@dataclass(frozen=True)
class StagedInferenceClient:
    """A renewal staged beside the active certificate of one model host: not in use until it is activated."""

    machine_id: str
    serial: str          # lower-case hex, no prefix, no leading zeros
    sha256: str          # of the certificate's DER bytes
    not_after: datetime
    path: Path


@dataclass(frozen=True)
class InferenceClientActivation:
    """What an activation changed: the certificate that was active (None when there was none usable to read) and the one that is active now."""

    machine_id: str
    old_serial: str | None
    old_sha256: str | None
    new_serial: str
    new_sha256: str
    not_after: datetime
    reason: str


@dataclass(frozen=True)
class PendingActivation:
    """The activation journal of one host (written before the rename, removed by ``finish_activation`` once the machine event exists).  ``applied``: the new certificate is the active one."""

    machine_id: str
    old_serial: str | None
    old_sha256: str | None
    new_serial: str
    new_sha256: str
    reason: str
    at: str
    applied: bool


@dataclass(frozen=True)
class _ClientFacts:
    serial: str
    not_before: datetime
    not_after: datetime
    uris: tuple[str, ...]
    key_matches: bool


_CLIENT_FACTS_CACHE: dict[tuple[str, int, int, int], _ClientFacts | None] = {}
_CLIENT_CHAIN_CACHE: dict[tuple[str, int, int, int, str, int, int, int], bool] = {}
_AUTHORITY_WINDOW_CACHE: dict[tuple[str, int, int, int], tuple[datetime, datetime] | None] = {}
_CACHE_LIMIT = 256


class MachineAuthority:
    """The authority for one controller state directory."""

    def __init__(self, state_dir: str | Path, *, runner: Runner | None = None, clock: Callable[[], datetime] | None = None,
                 has_issued: Callable[[], bool] | None = None) -> None:
        self.root = Path(state_dir) / AUTHORITY_DIRECTORY
        self._runner = runner
        self._clock = clock or (lambda: datetime.now(UTC))
        self._has_issued = has_issued       # whether the database records a current certificate: then a missing authority is a restore that forgot it, never a reason to make a new one

    # ---- files
    @property
    def key_path(self) -> Path:
        return self.root / "authority.key"

    @property
    def certificate_path(self) -> Path:
        return self.root / "authority.crt"

    def exists(self) -> bool:
        return self.certificate_path.is_file() and self.key_path.is_file()

    def _openssl(self, arguments: Sequence[str], data: bytes | None = None) -> "subprocess.CompletedProcess[bytes]":
        return run_openssl(arguments, data, runner=self._runner)

    def _private_directory(self, path: Path) -> None:
        make_private_folders(path)      # (missing folders above it are 0700 too, so a new state folder is never group-writable)
        if path.is_symlink() or not path.is_dir():
            raise MachineAuthorityError(f"{path} must be a real directory so the authority's key stays private. Move it away, then run this again.")
        os.chmod(path, 0o700)

    @contextlib.contextmanager
    def _locked(self):
        self._private_directory(self.root)
        descriptor = os.open(self.root / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    def exclusive(self):
        """The authority's lock, for a caller that must make a change and its checks one step beside the authority's own writes (certificate renew and replace)."""
        return self._locked()

    @contextlib.contextmanager
    def _scratch(self):
        """A private temporary directory inside the authority's own directory, removed afterwards."""
        self._private_directory(self.root)
        work = Path(tempfile.mkdtemp(prefix="work-", dir=self.root))
        try:
            os.chmod(work, 0o700)
            yield work
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _write_private(self, path: Path, data: bytes) -> None:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            os.write(descriptor, data)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    # ---- creating the authority
    def ensure(self) -> str:
        """Create the authority on first use (and refuse plainly when OpenSSL is too old); return its fingerprint."""
        with self._locked():
            if self.exists():
                return self.fingerprint()
            if self._has_issued is not None and self._has_issued():
                raise MachineAuthorityError(
                    "The database records certificates this controller issued to machines, but the machine authority that signed them is missing from this state directory. "
                    f"A new authority would not be trusted by any enrolled machine, and every one of them would have to be enrolled again. Copy the {AUTHORITY_DIRECTORY}/ folder "
                    "(authority.key and authority.crt) from the old state directory into this one, keeping it private (folder 0700, key 0600), then run this again. "
                    "If the old folder is really gone and you want a new authority, revoke the machines first (forgecommand machine revoke) and enroll them again. Nothing was created.")
            require_modern_openssl(runner=self._runner)
            with self._scratch() as work:
                key, certificate, config = work / "authority.key", work / "authority.crt", work / "request.cnf"
                config.write_text(_CONFIG, encoding="utf-8")
                made = self._openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key)])
                if made.returncode != 0 or not key.is_file():
                    raise MachineAuthorityError("The authority's key could not be created (" + self._reason(made) + "). Nothing was created.")
                os.chmod(key, 0o600)
                signed = self._openssl([
                    "req", "-new", "-x509", "-config", str(config), "-key", str(key), "-sha256", "-days", str(AUTHORITY_LIFETIME_DAYS),
                    "-set_serial", "0x" + _new_serial(),
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", str(certificate),
                ])
                if signed.returncode != 0 or not certificate.is_file():
                    raise MachineAuthorityError("The authority's certificate could not be created (" + self._reason(signed) + "). Nothing was created.")
                pem = certificate.read_text(encoding="ascii")
                if _PEM_CERTIFICATE.fullmatch(pem) is None:
                    raise MachineAuthorityError("The authority's certificate came out malformed. Nothing was created.")
                # the certificate first, then the key last: the authority "exists" only when both are in place
                self._write_private(self.certificate_path, pem.encode("ascii"))
                os.chmod(self.certificate_path, 0o644)
                os.replace(key, self.key_path)
                os.chmod(self.key_path, 0o600)
            return self.fingerprint()

    @staticmethod
    def _reason(completed: "subprocess.CompletedProcess[bytes]") -> str:
        return " ".join(completed.stderr.decode("utf-8", "replace").split())[:160] or "the tool gave no reason"

    def certificate_pem(self) -> str:
        if not self.exists():
            raise MachineAuthorityError("No machine authority exists yet. Create an enrollment code first (forgecommand machine code create).")
        return self.certificate_path.read_text(encoding="ascii")

    def fingerprint(self) -> str:
        return fingerprint_of(self.certificate_pem())

    # ---- reading what OpenSSL reports
    def _public_key(self, work: Path, csr: Path) -> tuple[Path, str]:
        checked = self._openssl(["req", "-in", str(csr), "-noout", "-verify"])
        # (the tool exits 0 even when the signature does not verify: its words are the verdict)
        said = (checked.stdout + checked.stderr).decode("utf-8", "replace")
        if checked.returncode != 0 or "verify OK" not in said:
            raise RequestRefusal("The certificate request does not prove that the sender holds its private key, so nothing was signed.")
        public = self._openssl(["req", "-in", str(csr), "-noout", "-pubkey"])
        text = public.stdout.decode("ascii", "replace")
        if public.returncode != 0 or "BEGIN PUBLIC KEY" not in text:
            raise RequestRefusal("The public key in the certificate request could not be read, so nothing was signed.")
        key_file = work / "request.pub"
        key_file.write_text(text, encoding="ascii")
        described = self._openssl(["pkey", "-pubin", "-in", str(key_file), "-noout", "-text"]).stdout.decode("utf-8", "replace")
        if "ASN1 OID: prime256v1" in described or "ASN1 OID: secp384r1" in described:
            pass
        elif "Modulus:" in described:
            size = re.search(r"Public-Key: \((\d+) bit\)", described)
            if size is None or int(size.group(1)) < 3072:
                raise RequestRefusal("The request's key is too small. Use an elliptic-curve key (P-256 or P-384) or an RSA key of 3072 bits or more, so nothing was signed.")
        else:
            raise RequestRefusal("The request's key type is not accepted. Use an elliptic-curve key (P-256 or P-384) or an RSA key of 3072 bits or more, so nothing was signed.")
        der = self._openssl(["pkey", "-pubin", "-in", str(key_file), "-outform", "DER"])
        if der.returncode != 0 or not der.stdout:
            raise RequestRefusal("The request's public key could not be fingerprinted, so nothing was signed.")
        return key_file, hashlib.sha256(der.stdout).hexdigest()

    def _describe(self, certificate: Path) -> tuple[str, str, str, str]:
        """(pem, sha256, not_before, not_after) of a certificate file."""
        pem = certificate.read_text(encoding="ascii")
        if _PEM_CERTIFICATE.fullmatch(pem) is None:
            raise MachineAuthorityError("A certificate came out malformed. Nothing was recorded.")
        dates = self._openssl(["x509", "-in", str(certificate), "-noout", "-startdate", "-enddate"]).stdout.decode("utf-8", "replace").splitlines()
        if len(dates) != 2:
            raise MachineAuthorityError("A certificate's dates could not be read. Nothing was recorded.")
        return pem, fingerprint_of(pem), _iso(parse_openssl_date(dates[0])), _iso(parse_openssl_date(dates[1]))

    def _key_is_rsa(self, public: Path) -> bool:
        return "Modulus:" in self._openssl(["pkey", "-pubin", "-in", str(public), "-noout", "-text"]).stdout.decode("utf-8", "replace")

    def _require_front_names(self, csr: Path, uri: str, address: str) -> None:
        """A front certificate request may name nothing but ``IP:<address>`` and the machine's URI (and may name nothing at all): any other name, of any kind, refuses."""
        shown = self._openssl(["req", "-in", str(csr), "-noout", "-text"])
        lines = [line.strip() for line in shown.stdout.decode("utf-8", "replace").splitlines()]
        unreadable = RequestRefusal("The names in the certificate request could not be read, so nothing was signed.")
        if shown.returncode != 0:
            raise unreadable
        headers = [index for index, line in enumerate(lines) if "Subject Alternative Name" in line]
        if not headers:
            return
        # exactly one list of names, printed on the line after its heading (a second heading, anywhere, is refused rather than guessed at)
        if len(headers) != 1 or not lines[headers[0]].startswith("X509v3 Subject Alternative Name:") or headers[0] + 1 >= len(lines) or not lines[headers[0] + 1]:
            raise unreadable
        for entry in lines[headers[0] + 1].split(", "):
            kind, _, value = entry.partition(":")
            if kind == "IP Address" and literal_address(value) == address:
                continue
            if kind == "URI" and value == uri:
                continue
            raise RequestRefusal("The certificate request asks for a name other than the model host's own address, so nothing was signed.")

    # ---- signing
    def sign_client(self, request_pem: str, machine_id: str, *, lifetime_days: int = CLIENT_LIFETIME_DAYS) -> SignedCertificate:
        """Sign a machine's certificate from the public key of its request.  Everything else in the request is ignored."""
        machine_id = check_machine_id(machine_id)
        return self._sign(request_pem, machine_id, machine_uri(machine_id), lifetime_days)

    def sign_job(self, request_pem: str, machine_id: str, job_id: str, *, lifetime_days: int = JOB_LIFETIME_DAYS) -> SignedCertificate:
        """Sign the certificate of one job (a Kubernetes pod's): the cluster's identity, and a name that carries the one job it is good for.  The controller records the job beside the
        certificate and refuses the certificate for every other job and for every machine route, so the certificate's lifetime here is only an outer limit."""
        machine_id = check_machine_id(machine_id)
        if not isinstance(job_id, str) or _JOB_ID.fullmatch(job_id) is None:
            raise MachineAuthorityError("A job certificate needs a plain job identifier, so nothing was signed.")
        return self._sign(request_pem, machine_id, machine_uri(machine_id) + "/job/" + job_id, lifetime_days)

    def sign_front(self, request_pem: str, machine_id: str, address: str) -> SignedCertificate:
        """Sign a model host's server certificate for its TLS front from the public key of its request (SOL-MAX H-05 h05d1a).  The certificate is not a CA, is good for server
        authentication only and carries exactly the address and the machine's URI; both come from the controller, never from the request, which may ask for no other name (a request
        for any other name is refused).  It lasts 30 days.  This only signs: ``issue_front`` is what records, re-delivers and renews."""
        machine_id = check_machine_id(machine_id)
        return self._sign(request_pem, machine_id, machine_uri(machine_id), FRONT_LIFETIME_DAYS, front_address=_front_address(address))

    def _sign(self, request_pem: str, machine_id: str, uri: str, lifetime_days: int, *, front_address: str | None = None) -> SignedCertificate:
        if not isinstance(request_pem, str) or len(request_pem.encode("utf-8")) > MAX_REQUEST_BYTES or _PEM_REQUEST.fullmatch(request_pem) is None:
            raise RequestRefusal("That is not a certificate request in PEM form (or it is too large), so nothing was signed.")
        if not self.exists():
            raise MachineAuthorityError("No machine authority exists yet. Create an enrollment code first (forgecommand machine code create).")
        self._require_authority_valid("certificate")
        require_modern_openssl(runner=self._runner)
        serial = _new_serial()
        with self._scratch() as work:
            csr = work / "request.csr"
            csr.write_text(request_pem if request_pem.endswith("\n") else request_pem + "\n", encoding="ascii")
            public, public_digest = self._public_key(work, csr)
            extensions = work / "extensions.cnf"
            if front_address is None:
                extensions.write_text(
                    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"
                    f"subjectAltName=URI:{uri}\n", encoding="ascii")
            else:
                self._require_front_names(csr, uri, front_address)
                usage = "digitalSignature,keyEncipherment" if self._key_is_rsa(public) else "digitalSignature"
                extensions.write_text(
                    f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,{usage}\nextendedKeyUsage=serverAuth\n"
                    f"subjectAltName=IP:{front_address},URI:{uri}\n", encoding="ascii")
            out = work / "machine.crt"
            made = self._openssl([
                "x509", "-new", "-force_pubkey", str(public), "-subj", f"/CN={machine_id}", "-CA", str(self.certificate_path), "-CAkey", str(self.key_path),
                "-set_serial", "0x" + serial, "-days", str(int(lifetime_days)), "-sha256", "-extfile", str(extensions), "-out", str(out),
            ])
            if made.returncode != 0 or not out.is_file():
                raise MachineAuthorityError("The certificate could not be signed (" + self._reason(made) + "). Nothing was recorded.")
            pem, digest, not_before, not_after = self._describe(out)
        return SignedCertificate(pem, serial, digest, public_digest, not_before, not_after)

    def server_credentials(self, names: Iterable[str], *, force: bool = False, under_lock: Callable[[], None] | None = None) -> tuple[Path, Path]:
        """The listener's own server certificate and key for ``names`` (host names or addresses), issued on first use and again before it runs out or when the names change
        (``force`` issues a new one now, whatever the old one's remaining life; ``renew_listener`` is its operator entry).
        ``under_lock`` runs once the lock is held and before anything is written; it may raise to stop the issue."""
        wanted = sorted({str(name).strip() for name in names if str(name).strip()})
        if not wanted:
            raise MachineAuthorityError("The worker listener needs at least one name it answers to (for example worker.example.test). Nothing was started.")
        entries: list[str] = []
        for name in wanted:
            if _NAME_CHARACTERS.fullmatch(name) is None:
                raise MachineAuthorityError(f"{name[:80]!r} is not a host name or address the listener's certificate can carry (letters, digits, dots, dashes and colons only; no scope ids). Nothing was started.")
            if _is_address(name):
                entries.append(f"IP:{ipaddress_text(name)}")
            elif _HOST_NAME.fullmatch(name):
                entries.append(f"DNS:{name}")
            else:
                raise MachineAuthorityError(f"{name[:80]!r} is not a host name or address the listener's certificate can carry. Nothing was started.")
        self.ensure()
        certificate, key, names_file = self.root / "listener.crt", self.root / "listener.key", self.root / "listener.names"
        with self._locked():
            self._recover_listener_pair()
            if under_lock is not None:
                under_lock()
            if not force and certificate.is_file() and key.is_file() and names_file.is_file() and names_file.read_text(encoding="utf-8").split() == wanted and self._still_good(certificate):
                return certificate, key
            self._require_authority_valid("listener certificate")
            require_modern_openssl(runner=self._runner)
            with self._scratch() as work:
                new_key, request, signed, extensions = work / "listener.key", work / "listener.csr", work / "listener.crt", work / "extensions.cnf"
                config = work / "request.cnf"
                config.write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=ForgeCommand worker listener\n", encoding="utf-8")
                made = self._openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(new_key)])
                if made.returncode != 0:
                    raise MachineAuthorityError("The listener's key could not be created (" + self._reason(made) + "). Nothing was started.")
                os.chmod(new_key, 0o600)
                made = self._openssl(["req", "-new", "-config", str(config), "-key", str(new_key), "-out", str(request)])
                if made.returncode != 0:
                    raise MachineAuthorityError("The listener's certificate request could not be made (" + self._reason(made) + "). Nothing was started.")
                extensions.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
                                      f"subjectAltName={','.join(entries)}\n", encoding="ascii")
                made = self._openssl(["x509", "-req", "-in", str(request), "-CA", str(self.certificate_path), "-CAkey", str(self.key_path), "-set_serial", "0x" + _new_serial(),
                                      "-days", str(SERVER_LIFETIME_DAYS), "-sha256", "-extfile", str(extensions), "-out", str(signed)])
                if made.returncode != 0 or not signed.is_file():
                    raise MachineAuthorityError("The listener's certificate could not be signed (" + self._reason(made) + "). Nothing was started.")
                self._swap_listener_pair(new_key.read_bytes(), signed.read_bytes())
                names_file.write_text("\n".join(wanted) + "\n", encoding="utf-8")
        return certificate, key

    # ---- the listener's key and certificate change as one pair (SOL-MAX H-05 R1)
    def _sync_directory(self) -> None:
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _listener_pair_matches(self, certificate: Path, key: Path) -> bool:
        """Do the stored certificate and key carry the same public key?  False when either is missing or unreadable."""
        if not certificate.is_file() or not key.is_file():
            return False
        public = self._openssl(["x509", "-in", str(certificate), "-noout", "-pubkey"])
        own = self._openssl(["pkey", "-in", str(key), "-pubout"])
        return public.returncode == 0 and own.returncode == 0 and bool(public.stdout.strip()) and public.stdout.strip() == own.stdout.strip()

    def _swap_listener_pair(self, key_pem: bytes, certificate_pem: bytes) -> None:
        """Replace listener.key and listener.crt together: both new files are written and flushed first, the old pair is kept as ``.old`` links until both are in place,
        and any failure after the first replacement puts the old pair back.  A crash in between is finished or undone by ``_recover_listener_pair``.  Lock held by the caller."""
        key, certificate = self.root / "listener.key", self.root / "listener.crt"
        key_new, certificate_new = self.root / "listener.key.new", self.root / "listener.crt.new"
        key_old, certificate_old = self.root / "listener.key.old", self.root / "listener.crt.old"
        for stale in (key_new, certificate_new, key_old, certificate_old):
            with contextlib.suppress(FileNotFoundError):
                stale.unlink()
        self._write_private(key_new, key_pem)
        self._write_private(certificate_new, certificate_pem)
        os.chmod(certificate_new, 0o644)
        try:
            for live, old in ((key, key_old), (certificate, certificate_old)):
                if live.is_file():
                    os.link(live, old)
            self._sync_directory()
            os.replace(key_new, key)
            os.replace(certificate_new, certificate)
            self._sync_directory()
        except BaseException:
            for live, old in ((key, key_old), (certificate, certificate_old)):
                with contextlib.suppress(OSError):
                    if old.is_file() and live.is_file() and os.path.samefile(old, live):
                        old.unlink()                      # this one was never replaced
                    elif old.is_file():
                        os.replace(old, live)
            for leftover in (key_new, certificate_new):
                with contextlib.suppress(OSError):
                    leftover.unlink()
            with contextlib.suppress(OSError):
                self._sync_directory()
            raise
        for leftover in (key_old, certificate_old):
            with contextlib.suppress(OSError):
                leftover.unlink()
        with contextlib.suppress(OSError):
            self._sync_directory()

    def _recover_listener_pair(self) -> None:
        """Finish or undo a swap that a crash left half done (lock held): a matching live pair keeps the new files and drops the leftovers; otherwise the old pair is put back."""
        names = ("listener.key.new", "listener.crt.new", "listener.key.old", "listener.crt.old")
        left = [self.root / name for name in names if (self.root / name).exists() or (self.root / name).is_symlink()]
        if not left:
            return
        key, certificate = self.root / "listener.key", self.root / "listener.crt"
        old = [(self.root / "listener.key.old", key), (self.root / "listener.crt.old", certificate)]
        if any(path.exists() for path, _ in old) and not self._listener_pair_matches(certificate, key):
            for path, live in old:
                if path.is_file():
                    os.replace(path, live)
            if not self._listener_pair_matches(certificate, key):
                raise MachineAuthorityError("The worker listener's key and certificate do not match and the earlier pair could not be restored. Nothing was started. Remove "
                                            f"{key} and {certificate} and start the listener again to issue a new pair.")
        for path in left:
            with contextlib.suppress(OSError):
                path.unlink()
        with contextlib.suppress(OSError):
            self._sync_directory()

    # ---- the controller's inference client certificate (SOL-MAX H-05 h05c)
    def _client_directory(self) -> Path:
        return self.root / INFERENCE_CLIENT_DIRECTORY

    def _client_file(self, machine_id: str) -> Path:
        return self._client_directory() / f"{check_machine_id(machine_id)}.pem"

    def _staged_file(self, machine_id: str) -> Path:
        return self._client_directory() / f"{check_machine_id(machine_id)}.pem.staged"

    def _journal_file(self, machine_id: str) -> Path:
        return self._client_directory() / f"{check_machine_id(machine_id)}.activation.json"

    @staticmethod
    def _stat_key(path: Path) -> tuple[str, int, int, int] | None:
        try:
            info = os.lstat(path)
        except OSError:
            return None
        return (str(path), info.st_mtime_ns, info.st_ino, info.st_size)

    def _client_facts(self, path: Path) -> _ClientFacts | None:
        """What the combined file says (read through OpenSSL once per version of the file, cached by its identity), or None when it is missing, a link, or not a certificate and key."""
        stamp = self._stat_key(path)
        if stamp is None or path.is_symlink() or not path.is_file():
            return None
        if stamp in _CLIENT_FACTS_CACHE:
            return _CLIENT_FACTS_CACHE[stamp]
        facts: _ClientFacts | None = None
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(descriptor, "rb") as handle:
                data = handle.read(65536)
            described = self._openssl(["x509", "-noout", "-serial", "-startdate", "-enddate", "-ext", "subjectAltName"], data)
            from_cert = self._openssl(["x509", "-noout", "-pubkey"], data)
            from_key = self._openssl(["pkey", "-pubout"], data)
            if described.returncode == 0 and from_cert.returncode == 0 and from_key.returncode == 0:
                lines = described.stdout.decode("utf-8", "replace").splitlines()
                serial = next((line.split("=", 1)[1] for line in lines if line.startswith("serial=")), "")
                before = next((line for line in lines if line.startswith("notBefore=")), "")
                after = next((line for line in lines if line.startswith("notAfter=")), "")
                uris = tuple(re.findall(r"URI:([^,\s]+)", described.stdout.decode("utf-8", "replace")))
                facts = _ClientFacts(format(int(serial, 16), "x"), parse_openssl_date(before), parse_openssl_date(after), uris,
                                     bool(from_cert.stdout) and from_cert.stdout == from_key.stdout)
        except (OSError, ValueError, MachineAuthorityError):
            facts = None
        if len(_CLIENT_FACTS_CACHE) >= _CACHE_LIMIT:
            _CLIENT_FACTS_CACHE.clear()
        _CLIENT_FACTS_CACHE[stamp] = facts
        return facts

    def _client_chain_ok(self, path: Path) -> bool:
        """Does the certificate chain to this authority as a client certificate?  (Checked once per version of the file and of the authority; dates are judged by the caller's clock.)"""
        file_stamp, authority_stamp = self._stat_key(path), self._stat_key(self.certificate_path)
        if file_stamp is None or authority_stamp is None:
            return False
        stamp = (*file_stamp, *authority_stamp)
        if stamp not in _CLIENT_CHAIN_CACHE:
            checked = self._openssl(["verify", "-CAfile", str(self.certificate_path), "-purpose", "sslclient", "-no_check_time", str(path)])
            if len(_CLIENT_CHAIN_CACHE) >= _CACHE_LIMIT:
                _CLIENT_CHAIN_CACHE.clear()
            _CLIENT_CHAIN_CACHE[stamp] = checked.returncode == 0
        return _CLIENT_CHAIN_CACHE[stamp]

    def inference_client_serial(self, machine_id: str) -> str | None:
        """The serial (lower-case hex) of the controller certificate now stored for this model host, or None when there is none.  Read-only: it never issues or renews."""
        facts = self._client_facts(self._client_file(machine_id))
        return facts.serial if facts is not None and facts.key_matches else None

    # ---- what is usable now: the authority's own dates, the certificate's name, pair, chain and dates (SOL-MAX H-05 R2a, S5/S6/S7)
    def _authority_window(self) -> tuple[datetime, datetime] | None:
        """The authority certificate's own not-before and not-after (read through OpenSSL once per version of the file), or None when they cannot be read."""
        stamp = self._stat_key(self.certificate_path)
        if stamp is None or self.certificate_path.is_symlink():
            return None
        if stamp not in _AUTHORITY_WINDOW_CACHE:
            window: tuple[datetime, datetime] | None = None
            try:
                done = self._openssl(["x509", "-noout", "-startdate", "-enddate"], self.certificate_path.read_bytes()[:65536])
                lines = done.stdout.decode("utf-8", "replace").splitlines()
                before, after = (next((line for line in lines if line.startswith(key)), "") for key in ("notBefore=", "notAfter="))
                if done.returncode == 0 and before and after:
                    window = (parse_openssl_date(before), parse_openssl_date(after))
            except (OSError, MachineAuthorityError):
                window = None
            if len(_AUTHORITY_WINDOW_CACHE) >= _CACHE_LIMIT:
                _AUTHORITY_WINDOW_CACHE.clear()
            _AUTHORITY_WINDOW_CACHE[stamp] = window
        return _AUTHORITY_WINDOW_CACHE[stamp]

    def _authority_valid(self, now: datetime) -> bool:
        """Is the authority's own certificate valid at ``now`` by this controller's clock?  Judged here, outside the chain cache (which passes ``-no_check_time``)."""
        window = self._authority_window()
        return window is not None and window[0] <= now < window[1]

    def _require_authority_valid(self, what: str = "client certificate") -> None:
        window = self._authority_window()
        now = self._clock()
        if window is None or not window[0] <= now < window[1]:
            span = "its dates could not be read" if window is None else f"it is valid from {_iso(window[0])} to {_iso(window[1])}, and this controller's clock says {_iso(now)}"
            raise MachineAuthorityError(f"This controller's machine authority certificate is not valid now ({span}), so no " + what + " was issued, staged or activated. "
                                        "Check this machine's clock, then retry.")

    def _client_standing(self, machine_id: str, path: Path) -> tuple[_ClientFacts | None, bool]:
        """(the stored file's facts when it is usable now, whether it still has more than a third of its life left).  Usable means: the right name, a matching key, a sane 30-day
        life, a chain to this authority, the authority itself valid now, and ``not_before <= now < not_after`` for the certificate."""
        facts = self._client_facts(path)
        if facts is None or not facts.key_matches or facts.uris != (inference_client_uri(machine_id),):
            return None, False
        lifetime = (facts.not_after - facts.not_before).total_seconds()
        if not 0 < lifetime <= CLIENT_LIFETIME_DAYS * 86_400 + 3_600:
            return None, False
        now = self._clock()
        if not facts.not_before <= now < facts.not_after or not self._authority_valid(now) or not self._client_chain_ok(path):
            return None, False
        return facts, (facts.not_after - now).total_seconds() > lifetime / INFERENCE_CLIENT_RENEW_FRACTION

    def _client_written(self, machine_id: str, path: Path) -> _ClientFacts | None:
        """What a file just written holds, read back: the right name, a matching key and a chain to this authority.  The dates come from OpenSSL's own clock, so they are not judged here."""
        facts = self._client_facts(path)
        if facts is None or not facts.key_matches or facts.uris != (inference_client_uri(machine_id),) or not self._client_chain_ok(path):
            return None
        return facts

    def _client_current(self, machine_id: str, path: Path) -> InferenceClientCredentials | None:
        """The stored credentials when they are good now (usable, and more than a third of their life left), else None.  This is also the test of a *good* staged file."""
        facts, current = self._client_standing(machine_id, path)
        return InferenceClientCredentials(path, path, facts.serial, facts.not_after) if facts is not None and current else None

    @staticmethod
    def _file_fingerprint(path: Path) -> str | None:
        """The sha256 of the first certificate in a stored file, or None when it cannot be read."""
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(descriptor, "rb") as handle:
                text = handle.read(65536).decode("ascii")
            found = _PEM_BLOCK.search(text)
            return fingerprint_of(found.group(0)) if found else None
        except (OSError, UnicodeDecodeError, MachineAuthorityError):
            return None

    def _sync_client_directory(self) -> None:
        descriptor = os.open(self._client_directory(), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def inference_client_staged_serial(self, machine_id: str) -> str | None:
        """The serial (lower-case hex) of the good staged renewal waiting for this model host, or None.  Read-only; a staged file that is not good (unreadable, wrong name, not this
        authority's, key mismatch, not yet valid, expired, or under a third of its life left) is not reported."""
        credentials = self._client_current(machine_id, self._staged_file(machine_id))
        return credentials.serial if credentials is not None else None

    def _staged_waiting_words(self, machine_id: str, serial: str) -> str:
        return (f"A renewal is already waiting for the model host {machine_id} (serial {serial}): it becomes active when the model host's front confirms it at its next report, so nothing was "
                f"changed. Check it with: forgecommand certificates list (the inference-client:{machine_id} row says renewal staged) and forgecommand machine show {machine_id} "
                "(is its worker reporting?). If that worker is not running, start it; the waiting renewal is activated when the old certificate can no longer be used.")

    def inference_client_credentials(self, machine_id: str, *, under_lock: Callable[[], None] | None = None) -> InferenceClientCredentials:
        """The controller's client certificate for the model host ``machine_id``.  The first one is issued on first use, straight to the active file.  Afterwards the active certificate is
        returned for as long as it is usable; once a third of its 30 days is left a renewal is *staged* beside it (one staged file per host, never a second while a good one waits) and the
        active one stays in use until the host's front is known to accept the new one (``activate_inference_client``).  When the active one is no longer usable (missing, unreadable,
        expired, for another host, not signed by this authority) a good staged renewal is activated, else a new certificate is issued to the active file.  One certificate per host: its
        name is ``forgecommand:controller:inference:<machine id>``, it is good for client authentication only, and its key is generated here, fresh each time.  This never creates the
        authority: without one nothing is issued."""
        machine_id = check_machine_id(machine_id)
        if not self.exists():
            raise MachineAuthorityError("This controller has no machine authority yet, so it cannot issue its client certificate for the model host and nothing was sent. "
                                        "Create an enrollment code first (forgecommand machine code create), which creates the authority, then retry.")
        path, staged = self._client_file(machine_id), self._staged_file(machine_id)
        facts, current = self._client_standing(machine_id, path)
        if facts is not None and (current or self._client_current(machine_id, staged) is not None):
            return InferenceClientCredentials(path, path, facts.serial, facts.not_after)
        with self._locked():
            if under_lock is not None:
                under_lock()
            facts, current = self._client_standing(machine_id, path)         # another process may have changed it while this one waited
            if facts is not None:
                active = InferenceClientCredentials(path, path, facts.serial, facts.not_after)
                if not current and self._client_current(machine_id, staged) is None:
                    with contextlib.suppress(MachineAuthorityError, OSError):       # the active one is still good: a failed staging is retried on the next call, never a refusal
                        self._stage_locked(machine_id)
                return active
            if self._client_current(machine_id, staged) is not None:
                self._activate_locked(machine_id, "active certificate unusable")
                activated = self._client_current(machine_id, path)
                if activated is None:
                    raise MachineAuthorityError("The controller's staged inference client certificate did not check out after it was made active, so nothing was sent. Run this again; if it repeats, check that OpenSSL works (openssl version).")
                return activated
            self._require_authority_valid()
            require_modern_openssl(runner=self._runner)
            self._private_directory(self._client_directory())
            self._issue_pair(machine_id, path, f"{machine_id}.pem.new")        # first issue (or nothing usable and nothing staged): straight to the active file
            facts = self._client_written(machine_id, path)           # what was just written, read back
            if facts is None:
                raise MachineAuthorityError("The controller's new inference client certificate did not check out after it was written, so nothing was sent. Run this again; if it repeats, check that OpenSSL works (openssl version).")
            return InferenceClientCredentials(path, path, facts.serial, facts.not_after)

    def _issue_pair(self, machine_id: str, destination: Path, temporary_name: str) -> None:
        """Make a fresh key and a certificate for this host and put both into ``destination`` as one file (written under ``temporary_name`` first, then replaced in one step).  Lock held."""
        directory = self._client_directory()
        with self._scratch() as work:
            key, request, signed, extensions, config = (work / "client.key", work / "client.csr", work / "client.crt", work / "extensions.cnf", work / "request.cnf")
            config.write_text(f"[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN={INFERENCE_CLIENT_COMMON_NAME}\n", encoding="utf-8")
            made = self._openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key)])
            if made.returncode != 0 or not key.is_file():
                raise MachineAuthorityError("The controller's inference client key could not be created (" + self._reason(made) + "). Nothing was sent. Check that OpenSSL works (openssl version), then retry.")
            os.chmod(key, 0o600)
            made = self._openssl(["req", "-new", "-config", str(config), "-key", str(key), "-out", str(request)])
            if made.returncode != 0:
                raise MachineAuthorityError("The controller's inference client certificate request could not be made (" + self._reason(made) + "). Nothing was sent.")
            extensions.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"
                                  f"subjectAltName=URI:{inference_client_uri(machine_id)}\n", encoding="ascii")
            made = self._openssl(["x509", "-req", "-in", str(request), "-CA", str(self.certificate_path), "-CAkey", str(self.key_path), "-set_serial", "0x" + _new_serial(),
                                  "-days", str(CLIENT_LIFETIME_DAYS), "-sha256", "-extfile", str(extensions), "-out", str(signed)])
            if made.returncode != 0 or not signed.is_file():
                raise MachineAuthorityError("The controller's inference client certificate could not be signed (" + self._reason(made) + "). Nothing was sent.")
            pem = signed.read_text(encoding="ascii")
            if _PEM_CERTIFICATE.fullmatch(pem) is None:
                raise MachineAuthorityError("The controller's inference client certificate came out malformed. Nothing was sent.")
            temporary = directory / temporary_name
            with contextlib.suppress(FileNotFoundError):
                temporary.unlink()
            self._write_private(temporary, key.read_bytes() + pem.encode("ascii"))
            os.chmod(temporary, 0o600)
            os.replace(temporary, destination)           # the key and the certificate change together, in one step
            self._sync_client_directory()

    # ---- staging, and activating a staged renewal (SOL-MAX H-05 R2a)
    def _stage_locked(self, machine_id: str) -> StagedInferenceClient:
        """Issue a new key and certificate for this host into the staged file (replacing a staged file that is not good).  The active file is not touched.  Lock held."""
        self._require_authority_valid()
        require_modern_openssl(runner=self._runner)
        self._private_directory(self._client_directory())
        staged = self._staged_file(machine_id)
        self._issue_pair(machine_id, staged, f"{machine_id}.pem.staged.tmp")
        facts, fingerprint = self._client_written(machine_id, staged), self._file_fingerprint(staged)
        if facts is None or fingerprint is None:
            with contextlib.suppress(OSError):
                staged.unlink()
            raise MachineAuthorityError("The controller's new inference client certificate did not check out after it was written, so it was not kept and the one in use is unchanged. "
                                        "Run this again; if it repeats, check that OpenSSL works (openssl version).")
        return StagedInferenceClient(machine_id, facts.serial, fingerprint, facts.not_after, staged)

    def stage_inference_client(self, machine_id: str, *, under_lock: Callable[[], None] | None = None) -> StagedInferenceClient:
        """Make a new client certificate for this model host and keep it beside the active one, whatever the active one's remaining life.  The certificate in use does not change.
        Refused in plain words while a good staged renewal already waits (a staged file that is not good is replaced).  ``under_lock`` runs once the authority lock is held."""
        machine_id = check_machine_id(machine_id)
        if not self.exists():
            raise MachineAuthorityError("This controller has no machine authority yet, so it cannot issue its client certificate for the model host and nothing was changed. "
                                        "Create an enrollment code first (forgecommand machine code create), which creates the authority, then retry.")
        with self._locked():
            if under_lock is not None:
                under_lock()
            waiting = self._client_current(machine_id, self._staged_file(machine_id))
            if waiting is not None:
                raise MachineAuthorityError(self._staged_waiting_words(machine_id, waiting.serial))
            return self._stage_locked(machine_id)

    def _write_journal(self, machine_id: str, record: dict[str, str | None]) -> None:
        journal, temporary = self._journal_file(machine_id), self._client_directory() / f"{machine_id}.activation.json.tmp"
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()
        self._write_private(temporary, (json.dumps(record, sort_keys=True) + "\n").encode("utf-8"))
        os.replace(temporary, journal)
        self._sync_client_directory()

    def _activate_locked(self, machine_id: str, reason: str) -> InferenceClientActivation:
        """Make the staged file the active one: the journal is written first (durably), then the staged file is renamed over the active one and the directory is flushed.  A crash leaves
        the old active file with the staged file still there (activation is retried), or the new active file and no staged file, never a mix.  Lock held; the caller checked that the
        staged file is good."""
        staged, active = self._staged_file(machine_id), self._client_file(machine_id)
        credentials = self._client_current(machine_id, staged)
        new_sha = self._file_fingerprint(staged)
        if credentials is None or new_sha is None:
            raise MachineAuthorityError(f"There is no good staged renewal for the model host {machine_id}, so nothing was activated.")
        old_facts = self._client_facts(active)
        old_serial = old_facts.serial if old_facts is not None else None
        old_sha = self._file_fingerprint(active)
        self._write_journal(machine_id, {"machine_id": machine_id, "old_serial": old_serial, "old_sha256": old_sha, "new_serial": credentials.serial, "new_sha256": new_sha,
                                         "reason": reason, "at": _iso(self._clock())})
        os.replace(staged, active)
        self._sync_client_directory()
        return InferenceClientActivation(machine_id, old_serial, old_sha, credentials.serial, new_sha, credentials.not_after, reason)

    def activate_inference_client(self, machine_id: str, serial: str, *, reason: str = "acknowledged by the front") -> InferenceClientActivation:
        """Make the good staged renewal the active certificate, when ``serial`` is exactly the staged file's serial; any other serial, or no good staged file, is refused and nothing
        changes.  Returns the old and new facts (the caller records the machine event; ``pending_activation`` and ``finish_activation`` carry the file half of that record)."""
        machine_id = check_machine_id(machine_id)
        wanted = serial.strip().lower().removeprefix("0x").lstrip("0") if isinstance(serial, str) else ""
        if not self.exists():
            raise MachineAuthorityError("This controller has no machine authority yet, so nothing was activated.")
        with self._locked():
            waiting = self._client_current(machine_id, self._staged_file(machine_id))
            if waiting is None or not wanted or waiting.serial != wanted:
                raise MachineAuthorityError(f"That serial is not the renewal waiting for the model host {machine_id} (there is none, or it is another certificate), so nothing was activated. "
                                            f"Check with: forgecommand certificates list.")
            return self._activate_locked(machine_id, str(reason)[:200])

    def pending_activation(self, machine_id: str) -> PendingActivation | None:
        """The activation journal of this host, or None when there is none or it cannot be read safely.  ``applied`` says whether the new certificate is the active one now (the rename
        happened); a journal that is not applied belongs to an activation that never completed.  Read-only."""
        machine_id = check_machine_id(machine_id)
        try:
            descriptor = os.open(self._journal_file(machine_id), os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(descriptor, "rb") as handle:
                body = json.loads(handle.read(65536).decode("utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(body, dict) or body.get("machine_id") != machine_id:
            return None
        new_serial, new_sha = body.get("new_serial"), body.get("new_sha256")
        old_serial, old_sha = body.get("old_serial"), body.get("old_sha256")
        if not isinstance(new_serial, str) or not _HEX_SERIAL.fullmatch(new_serial) or not isinstance(new_sha, str) or not _HEX_SHA256.fullmatch(new_sha):
            return None
        if (old_serial is not None and (not isinstance(old_serial, str) or not _HEX_SERIAL.fullmatch(old_serial))) or (old_sha is not None and (not isinstance(old_sha, str) or not _HEX_SHA256.fullmatch(old_sha))):
            return None
        if not isinstance(body.get("reason"), str) or not isinstance(body.get("at"), str):
            return None
        return PendingActivation(machine_id, old_serial, old_sha, new_serial, new_sha, body["reason"], body["at"], self.inference_client_serial(machine_id) == new_serial)

    def finish_activation(self, machine_id: str, new_serial: str | None = None) -> bool:
        """Remove the activation journal once its record has been made (or the activation never happened).  With ``new_serial`` only a journal for that serial is removed, so a newer
        activation's journal is never lost.  Returns whether a journal was removed."""
        machine_id = check_machine_id(machine_id)
        if not self.exists():
            return False
        with self._locked():
            if new_serial is not None:
                pending = self.pending_activation(machine_id)
                if pending is None or pending.new_serial != new_serial:
                    return False
            try:
                self._journal_file(machine_id).unlink()
            except FileNotFoundError:
                return False
            with contextlib.suppress(OSError):
                self._sync_client_directory()
            return True

    # ---- operator listing and renewal (SOL-MAX H-05 h05f1): read-only listing, and a forced renewal under the same lock and write order as the first issue
    def listener_names(self) -> list[str]:
        """The names the listener's current certificate was issued for (empty when it was never issued).  Read-only."""
        try:
            return (self.root / "listener.names").read_text(encoding="utf-8").split()
        except (OSError, UnicodeDecodeError):
            return []

    def renew_listener(self, *, under_lock: Callable[[], None] | None = None) -> None:
        """Issue the listener's server certificate and key afresh for the names it already carries.  Never creates the authority, and refuses when the listener was never issued."""
        names = self.listener_names()
        if not self.exists() or not names:
            raise MachineAuthorityError("The worker listener has no certificate from this controller's authority yet, so there is nothing to renew. Nothing was changed. Start the worker listener once, then run this again.")
        self.server_credentials(names, force=True, under_lock=under_lock)

    def renew_inference_client(self, machine_id: str, *, under_lock: Callable[[], None] | None = None) -> StagedInferenceClient:
        """Stage a new client certificate for this model host, whatever the old one's remaining life; the one in use is not replaced (``stage_inference_client``)."""
        return self.stage_inference_client(machine_id, under_lock=under_lock)

    def stored_certificates(self) -> list[StoredCertificate]:
        """Every certificate this authority holds, read as written and never issued, repaired or created: the authority's own, the listener's, each inference client's and the newest front
        certificate of each model host.  A file that cannot be read safely is listed with the reason, never skipped."""
        entries: list[StoredCertificate] = []
        if not self.certificate_path.exists() and not self.certificate_path.is_symlink():
            entries.append(StoredCertificate("machine-ca", "the machine authority that signs every machine certificate", None, None, "not created yet"))
        else:
            entries.append(read_certificate_file("machine-ca", "the machine authority that signs every machine certificate", self.certificate_path))
        listener = self.root / "listener.crt"
        if listener.exists() or listener.is_symlink():
            entries.append(read_certificate_file("listener", "the worker listener's server certificate", listener))
        directory = self._client_directory()
        for path in sorted(directory.glob("*.pem")) if directory.is_dir() else []:
            found = read_certificate_file(f"inference-client:{path.stem}", f"this controller's client certificate for the model host {path.stem}", path)
            staged = path.with_name(path.name + ".staged")
            if staged.exists() or staged.is_symlink():
                waiting = self._client_current(path.stem, staged) if _MACHINE_ID.fullmatch(path.stem) else None
                if waiting is not None:
                    read = read_certificate_file(found.id, found.what, staged)
                    found = StoredCertificate(found.id, found.what, found.path, found.pem, found.problem, read.pem, read.problem)
                else:
                    found = StoredCertificate(found.id, found.what, found.path, found.pem, found.problem, None, "a staged renewal file is there but is not usable")
            entries.append(found)
        fronts = self.root / FRONT_DIRECTORY
        for path in sorted(fronts.glob("*.json")) if fronts.is_dir() else []:
            what = f"the TLS front certificate of the model host {path.stem}"
            record = self._read_front_file(path)
            if record is None or not record["certificates"]:
                entries.append(StoredCertificate(f"front:{path.stem}", what, path, None, "the record is missing, empty or not one this controller wrote"))
            else:
                entries.append(StoredCertificate(f"front:{path.stem}", what, path, record["certificates"][-1]["certificate_pem"], None))
        return entries

    # ---- the model host's front certificate (SOL-MAX H-05 h05d1a)
    def _front_file(self, machine_id: str) -> Path:
        return self.root / FRONT_DIRECTORY / f"{check_machine_id(machine_id)}.json"

    def _read_front(self, machine_id: str) -> dict | None:
        """The record for this model host as written, or None when it is missing, a link, or not a record this code wrote (a record that cannot be trusted is no record)."""
        return self._read_front_file(self._front_file(machine_id))

    @staticmethod
    def _read_front_file(path: Path) -> dict | None:
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(descriptor, "rb") as handle:
                record = json.loads(handle.read(1_000_000).decode("utf-8"))
        except (OSError, ValueError):
            return None
        certificates = record.get("certificates") if isinstance(record, dict) else None
        if (not isinstance(certificates, list) or not isinstance(record.get("grant_id"), str) or not isinstance(record.get("address"), str) or literal_address(record["address"]) != record["address"]
                or isinstance(record.get("port"), bool) or not isinstance(record.get("port"), int)):
            return None
        for item in certificates:
            if not isinstance(item, dict) or any(not isinstance(item.get(key), str) for key in ("sha256", "serial", "public_key_sha256", "not_after", "certificate_pem")) \
                    or re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is None:
                return None
        return record

    def _write_front(self, machine_id: str, record: dict) -> None:
        directory = self.root / FRONT_DIRECTORY
        self._private_directory(directory)
        path = self._front_file(machine_id)
        staged = directory / f"{machine_id}.json.new"
        with contextlib.suppress(FileNotFoundError):
            staged.unlink()
        self._write_private(staged, json.dumps(record, sort_keys=True, indent=1).encode("utf-8"))
        os.chmod(staged, 0o600)
        os.replace(staged, path)
        descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def front_certificate_digests(self, machine_id: str) -> tuple[str, str, int, frozenset[str]] | None:
        """Read-only (it never signs, writes or locks): ``(grant_id, address, port, the sha256 of each front certificate signed for this host and still kept)``, or None when nothing is
        recorded.  A front presenting any other certificate is not one this controller signed."""
        try:
            record = self._read_front(machine_id)
        except MachineAuthorityError:
            return None
        if record is None or not record["certificates"]:
            return None
        return record["grant_id"], record["address"], record["port"], frozenset(item["sha256"] for item in record["certificates"])

    def front_record_state(self, machine_id: str) -> str:
        """Read-only: ``"absent"`` when there is no front record file for this host, ``"untrusted"`` when a file (or a link, or something unreadable) is there but is not a record
        this code wrote, and ``"trusted"`` when it reads as one (it may still list no certificate).  Unlike ``front_certificate_digests`` it never calls an untrusted record "none"."""
        try:
            path = self._front_file(machine_id)
            os.lstat(path)
        except FileNotFoundError:
            return "absent"
        except (OSError, MachineAuthorityError):
            return "untrusted"
        return "trusted" if self._read_front_file(path) is not None else "untrusted"

    def _front_chains(self, pem: str) -> bool:
        with self._scratch() as work:
            file = work / "front.crt"
            file.write_text(pem, encoding="ascii")
            return self._openssl(["verify", "-CAfile", str(self.certificate_path), "-purpose", "sslserver", "-no_check_time", str(file)]).returncode == 0

    def issue_front(self, request_pem: str, machine_id: str, address: str, port: int, grant_id: str) -> FrontIssue:
        """The front certificate for this model host under this grant: the newest recorded one again while it is for this grant, this address and this public key and more than a third of
        its 30 days is left; otherwise a new one is signed.  The digest is recorded (the newest two kept; a new grant drops the old list, and so does a new address) BEFORE the
        certificate is returned, and a record that cannot be written means no certificate.  Raises ``MachineAuthorityError`` with a plain reason when nothing was issued."""
        machine_id = check_machine_id(machine_id)
        address = _front_address(address)
        if not self.exists():
            raise MachineAuthorityError("This controller has no machine authority yet, so it cannot sign a certificate.")
        with self._locked():
            record = self._read_front(machine_id)
            if record is None or record["grant_id"] != grant_id or record["address"] != address:
                record = {"grant_id": grant_id, "address": address, "port": port, "certificates": []}
            newest = record["certificates"][-1] if record["certificates"] else None
            if newest is not None and self._front_reusable(request_pem, machine_id, address, newest):
                if record["port"] != port:
                    self._write_front(machine_id, {**record, "port": port})
                return FrontIssue(newest["certificate_pem"], self.certificate_pem(), newest["serial"], newest["sha256"], newest["not_after"], True)
            signed = self.sign_front(request_pem, machine_id, address)
            kept = [*record["certificates"], {"sha256": signed.sha256, "serial": signed.serial, "public_key_sha256": signed.public_key_sha256, "not_after": signed.not_after,
                                              "certificate_pem": signed.pem}][-FRONT_CERTIFICATES_KEPT:]
            self._write_front(machine_id, {**record, "port": port, "certificates": kept})
            return FrontIssue(signed.pem, self.certificate_pem(), signed.serial, signed.sha256, signed.not_after, False)

    def _front_reusable(self, request_pem: str, machine_id: str, address: str, newest: dict) -> bool:
        """Is the newest recorded certificate to be handed again?  The request is checked as for signing (proof of possession, key, names); it must carry the same public key; more than
        a third of the life must be left on the controller's clock; and the certificate must still chain to this authority."""
        try:
            remaining = (datetime.fromisoformat(newest["not_after"]) - self._clock()).total_seconds()
        except ValueError:
            return False
        if remaining <= FRONT_LIFETIME_DAYS * 86_400 / FRONT_RENEW_FRACTION:
            return False
        if not isinstance(request_pem, str) or len(request_pem.encode("utf-8")) > MAX_REQUEST_BYTES or _PEM_REQUEST.fullmatch(request_pem) is None:
            raise RequestRefusal("That is not a certificate request in PEM form (or it is too large), so nothing was signed.")
        require_modern_openssl(runner=self._runner)
        with self._scratch() as work:
            csr = work / "request.csr"
            csr.write_text(request_pem if request_pem.endswith("\n") else request_pem + "\n", encoding="ascii")
            _, digest = self._public_key(work, csr)
            self._require_front_names(csr, machine_uri(machine_id), address)
        try:
            return digest == newest["public_key_sha256"] and fingerprint_of(newest["certificate_pem"]) == newest["sha256"] and self._front_chains(newest["certificate_pem"])
        except MachineAuthorityError:
            return False

    def _still_good(self, certificate: Path) -> bool:
        try:
            ended = self._openssl(["x509", "-in", str(certificate), "-noout", "-enddate"]).stdout.decode("utf-8", "replace")
            remaining = parse_openssl_date(ended.strip()) - self._clock()
        except (MachineAuthorityError, ValueError):
            return False
        return remaining.total_seconds() > SERVER_RENEW_BEFORE_DAYS * 86_400


_NAME_CHARACTERS = re.compile(r"[A-Za-z0-9.:-]{1,253}")


def ipaddress_text(value: str) -> str:
    import ipaddress
    return str(ipaddress.ip_address(value))


def literal_address(value: object) -> str | None:
    """The canonical text of a literal IP address (an IPv4-mapped IPv6 address as the IPv4 address it carries, as the model-server policy judges it), else None."""
    import ipaddress
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def _front_address(value: object) -> str:
    address = literal_address(value)
    if address is None:
        raise RequestRefusal("A front certificate is for a literal IP address (for example 192.0.2.10), so nothing was signed.")
    return address


def _is_address(value: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
