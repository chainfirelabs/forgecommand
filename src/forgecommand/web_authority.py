"""The web authority: ForgeCommand's own certificate authority for the controller's browser address (FC-WEB-HTTPS, mode ``own``).

It is **not** the machine authority.  It has its own folder (``<state>/web-tls/``, directory 0700, keys 0600, never part of a backup and never logged), its own key, and it signs
nothing but the web listener's own server certificate.  A browser is asked to trust it once, so it is built to be safe to trust (contract r1, section 4a S4):

* the authority is ``CA:TRUE, pathlen:0`` (critical), ``keyUsage keyCertSign, cRLSign`` only, ``extendedKeyUsage serverAuth`` only, valid 730 days;
* its ``nameConstraints`` are critical and permit exactly the confirmed names (a DNS name also admits the names under it; an address is exactly that address, /32 or /128), and exclude
  every name of the kinds the admin did not give, so a leaked authority key cannot speak for any other site; a stored authority is used only when its constraints equal the configured names
  exactly (a restored authority made for other names is refused, never trusted for them);
* a leaf is ``CA:FALSE``, ``keyUsage digitalSignature`` (critical), ``extendedKeyUsage serverAuth`` only, carries exactly the confirmed names (no wildcards), lives at most 90 days and is
  renewed when a third of its life is left.

The pair (leaf certificate and key) is one file, replaced as one piece, so a reader never sees a new certificate with an old key.  A new pair replaces the live one only after it was
issued, verified against the authority, loaded into a TLS context and found to carry the names; otherwise the old one stays and a plain warning says why.  Nothing here falls back
to plain HTTP: a pair that cannot be loaded raises ``WebAuthorityError`` and the caller starts no listener.
"""
from __future__ import annotations

import contextlib
import fcntl
import functools
import ipaddress
import logging
import os
import re
import shutil
import ssl
import stat
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Iterable, Sequence

from .errors import ConductorError
from .machine_ca import (
    MachineAuthorityError, _HOST_NAME, _NAME_CHARACTERS, _PEM_CERTIFICATE, Runner, _new_serial, fingerprint_of, parse_openssl_date, require_modern_openssl, run_openssl,
)

LOG = logging.getLogger(__name__)
WEB_DIRECTORY = "web-tls"
MAX_FILE_BYTES = 65536                 # no authority or pair file is anywhere near this; a larger one is not read
AUTHORITY_LIFETIME_DAYS = 730
LEAF_LIFETIME_DAYS = 90
LEAF_RENEW_FRACTION = 3                # renewed when a third of the leaf's life is left (30 of its 90 days)
AUTHORITY_WARN_DAYS = (90, 30)         # the days left at which the Admin page and `health` start to say the authority is ending (read by the settings slice)
MAX_NAMES = 16
MODES = ("off", "own")
_NO_DNS_NAME = "no-dns-name.invalid"   # a DNS constraint that nothing can match: an address-only authority must not be able to speak for any DNS name
_ALL_IPV4 = "IP:0.0.0.0/0.0.0.0"
_ALL_IPV6 = "IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0"
_FULL_V4 = "255.255.255.255"
_FULL_V6 = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
_SAN_ENTRY = re.compile(r"^(DNS|IP Address):(.+)$")


class WebAuthorityError(ConductorError):
    """A plain refusal about the web authority or its certificate; nothing was changed (or the earlier certificate was kept) and no listener was made less safe."""


def normalize_names(value: object) -> tuple[str, ...]:
    """The confirmed names in their one form: host names in lower case, addresses in their canonical text, no wildcards, no repeats, at most ``MAX_NAMES``.  A plain refusal otherwise."""
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise WebAuthorityError("The web address names must be a list of host names or addresses, for example forgecommand.example.test or 192.0.2.10.")
    found: list[str] = []
    for item in value:
        text = item.strip() if isinstance(item, str) else ""
        if not text or _NAME_CHARACTERS.fullmatch(text) is None:
            raise WebAuthorityError(f"{str(item)[:80]!r} is not a host name or address the web certificate can carry (letters, digits, dots and dashes, or an address; no wildcards, no scope ids). Nothing was changed.")
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            if _HOST_NAME.fullmatch(text) is None:
                raise WebAuthorityError(f"{text[:80]!r} is not a host name or address the web certificate can carry. Nothing was changed.") from None
            name = text.lower()
        else:
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
                raise WebAuthorityError(f"{text[:80]!r} is an IPv4 address written in IPv6 form. Give the IPv4 address itself. Nothing was changed.")
            name = str(address)
        if name in found:
            raise WebAuthorityError(f"The web address names list {name!r} twice. Nothing was changed.")
        found.append(name)
    if not found:
        raise WebAuthorityError("The web address needs at least one name or address (for example forgecommand.example.test) because its certificate must carry it. Nothing was started.")
    if len(found) > MAX_NAMES:
        raise WebAuthorityError(f"The web address lists more than {MAX_NAMES} names. Keep only the names people will type.")
    return tuple(sorted(found))


def _is_ip(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def _san_entries(names: Sequence[str]) -> str:
    return ",".join(f"IP:{name}" if _is_ip(name) else f"DNS:{name}" for name in names)


def _constraints(names: Sequence[str]) -> str:
    """The critical ``nameConstraints`` value for exactly ``names``: each one permitted, and every kind of name the admin did not give excluded (or, for DNS, permitted only an impossible name)."""
    items: list[str] = []
    have_dns = have_v4 = have_v6 = False
    for name in names:
        if not _is_ip(name):
            items.append(f"permitted;DNS:{name}")
            have_dns = True
        elif ipaddress.ip_address(name).version == 4:
            items.append(f"permitted;IP:{name}/{_FULL_V4}")
            have_v4 = True
        else:
            items.append(f"permitted;IP:{name}/{_FULL_V6}")
            have_v6 = True
    if not have_dns:
        items.append(f"permitted;DNS:{_NO_DNS_NAME}")
    if not have_v4 and not have_v6:
        items += [f"excluded;{_ALL_IPV4}", f"excluded;{_ALL_IPV6}"]
    elif not have_v4:
        items.append(f"excluded;{_ALL_IPV4}")
    elif not have_v6:
        items.append(f"excluded;{_ALL_IPV6}")
    return ",".join(items)


@dataclass(frozen=True)
class WebCredentials:
    """The web listener's current pair: one private file holding the leaf certificate and its key, the names the leaf carries and its dates.  ``stamp`` changes whenever the file is replaced."""

    path: Path
    names: tuple[str, ...]
    serial: str
    not_before: datetime
    not_after: datetime
    stamp: tuple[int, int]


def build_server_context(pem_path: str | Path) -> ssl.SSLContext:
    """A TLS 1.3 server context that serves the pair in ``pem_path`` (a refusal in plain words when it does not load).  No client certificate is asked for."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    try:
        context.load_cert_chain(str(pem_path))
    except (ssl.SSLError, OSError, ValueError) as exc:
        raise WebAuthorityError(f"The web address's certificate and key could not be loaded ({type(exc).__name__}). No listener was started. Restore {Path(pem_path).parent}/ from the old state directory, "
                                "or remove its leaf.pem so a new one is issued.") from exc
    return context


def _guarded(method):      # noqa: ANN001, ANN202
    """Every failure to read, decode or run the checking tool surfaces as a plain ``WebAuthorityError`` (never a bare OSError, UnicodeDecodeError or timeout)."""
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):      # noqa: ANN001, ANN002, ANN003, ANN202
        try:
            return method(self, *args, **kwargs)
        except WebAuthorityError:
            raise
        except MachineAuthorityError as exc:
            raise WebAuthorityError(str(exc)) from exc
        except (OSError, UnicodeError, ValueError, IndexError, KeyError, subprocess.SubprocessError) as exc:
            raise WebAuthorityError(f"The web authority's files in {self.root} could not be read or checked ({type(exc).__name__}), so nothing was changed and nothing is served over https. "
                                    "Put the web-tls folder back from the old state directory, or remove authority.key, authority.crt and leaf.pem so a new authority is made "
                                    "(each browser must then trust it).") from exc
    return wrapper


def _certificate_text(data: bytes) -> str:
    """The certificate bytes as PEM text, or a plain refusal (non-ASCII or oversized data is never a certificate this controller made)."""
    try:
        return data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise WebAuthorityError("The web authority's certificate holds bytes that a PEM certificate never has, so nothing is served over https. Put the whole web-tls folder back from the old state "
                                "directory, or remove authority.key, authority.crt and leaf.pem so a new authority is made (each browser must then trust it).") from exc


def _profile_problem(text: str, not_before: datetime, not_after: datetime, wanted: Sequence[str]) -> str | None:
    """What is wrong with an authority certificate's ``openssl x509 -ext`` text against the frozen profile, or None when it is exactly that profile.  The constraints are checked for
    shape (critical, only whole names or single addresses permitted, every kind not permitted shut out) and the permitted set must equal exactly the configured names ``wanted`` (each DNS
    name, each address as /32 or /128, the impossible-name sentinel exactly when no DNS name is configured, nothing else).  Every section is parsed totally: a missing, empty or oddly
    shaped value is a problem string, never an exception."""
    sections: dict[str, tuple[bool, list[str]]] = {}
    current: list[str] | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.startswith("X509v3 "):
            title, _, tail = line.partition(":")
            current = sections.setdefault(title, ("critical" in tail, []))[1]
        elif line.startswith(("notBefore=", "notAfter=", "serial=")):
            current = None
        elif current is not None and line.strip():
            current.append(line.strip())
    basic, usage, extended, limits = (sections.get(f"X509v3 {name}") for name in ("Basic Constraints", "Key Usage", "Extended Key Usage", "Name Constraints"))
    if basic is None or not basic[0] or len(basic[1]) != 1 or [item.strip() for item in basic[1][0].split(",")] != ["CA:TRUE", "pathlen:0"]:
        return "it is not a critical CA:TRUE, pathlen:0 authority"
    if usage is None or not usage[0] or sorted(part.strip() for part in " ".join(usage[1]).split(",")) != ["CRL Sign", "Certificate Sign"]:
        return "its key usage is not certificate signing only"
    if extended is None or [part.strip() for part in " ".join(extended[1]).split(",")] != ["TLS Web Server Authentication"]:
        return "it is not limited to server authentication"
    if limits is None or not limits[0]:
        return "it has no critical name limits, so it could vouch for any site"
    permitted: list[str] = []
    excluded: list[str] = []
    bucket: list[str] | None = None
    for item in limits[1]:
        if item == "Permitted:":
            bucket = permitted
        elif item == "Excluded:":
            bucket = excluded
        elif bucket is not None:
            bucket.append(item)
        else:
            return "its name limits are not readable"
    have = {"dns": False, "v4": False, "v6": False}
    allowed_dns: set[str] = set()
    allowed_ips: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for item in permitted:
        kind, _, value = item.partition(":")
        if kind == "DNS" and _HOST_NAME.fullmatch(value) is not None:
            have["dns"] = True
            allowed_dns.add(value.lower())
        elif kind == "IP" and "/" in value:
            address, _, mask = value.partition("/")
            try:
                ip, netmask = ipaddress.ip_address(address), ipaddress.ip_address(mask)
            except ValueError:
                return "its name limits are not readable"
            if ip.version != netmask.version or int(netmask) != (1 << ip.max_prefixlen) - 1:
                return "its name limits permit a whole range of addresses, not single addresses"
            have["v4" if ip.version == 4 else "v6"] = True
            allowed_ips.add(ip)
        else:
            return "its name limits permit something other than the confirmed names"
    if not have["dns"]:
        return "its name limits permit no host name"
    want_dns = {name.lower() for name in wanted if not _is_ip(name)}
    want_ips = {ipaddress.ip_address(name) for name in wanted if _is_ip(name)}
    if allowed_dns != (want_dns or {_NO_DNS_NAME}) or allowed_ips != want_ips or len(permitted) != len(allowed_dns) + len(allowed_ips):
        raise WebAuthorityError(
            "The web authority was made for other names than the configured ones. "
            f"It permits: {', '.join(sorted(allowed_dns - {_NO_DNS_NAME}) + sorted(str(ip) for ip in allowed_ips)) or 'no names'}. "
            f"Configured: {', '.join(sorted(want_dns) + sorted(str(ip) for ip in want_ips))}. "
            "Set the names back to the ones the authority was made for, or remove authority.key, authority.crt and leaf.pem so a new authority is made (each browser must then trust it again).")
    for version, flag in ((4, "v4"), (6, "v6")):
        if have[flag]:
            continue
        shut = False
        for item in excluded:
            kind, _, value = item.partition(":")
            address, _, mask = value.partition("/")
            try:
                if kind == "IP" and ipaddress.ip_address(address).version == version and int(ipaddress.ip_address(mask)) == 0:
                    shut = True
            except ValueError:
                continue
        if not shut:
            return f"its name limits do not shut out IPv{version} addresses it was not made for"
    if (not_after - not_before).total_seconds() > (AUTHORITY_LIFETIME_DAYS + 1) * 86_400:
        return "it is valid for longer than the authority's fixed life"
    return None


class WebAuthority:
    """The web authority for one controller state directory."""

    def __init__(self, state_dir: str | Path, *, runner: Runner | None = None, clock: Callable[[], datetime] | None = None) -> None:
        self.root = Path(state_dir) / WEB_DIRECTORY
        self._runner = runner
        self._clock = clock or (lambda: datetime.now(UTC))

    # ---- files
    @property
    def key_path(self) -> Path:
        return self.root / "authority.key"

    @property
    def certificate_path(self) -> Path:
        return self.root / "authority.crt"

    @property
    def pair_path(self) -> Path:
        return self.root / "leaf.pem"

    def exists(self) -> bool:
        """Whether both authority files are there (a link counts as there, so that loading it is refused instead of silently starting a new authority)."""
        return os.path.lexists(self.certificate_path) and os.path.lexists(self.key_path)

    def _openssl(self, arguments: Sequence[str], data: bytes | None = None) -> "subprocess.CompletedProcess[bytes]":
        try:
            return run_openssl(arguments, data, runner=self._runner)
        except MachineAuthorityError as exc:
            raise WebAuthorityError(str(exc)) from exc

    def _modern_openssl(self) -> None:
        try:
            require_modern_openssl(runner=self._runner)
        except MachineAuthorityError as exc:
            raise WebAuthorityError(str(exc)) from exc

    def _read_file(self, path: Path, *, private: bool) -> tuple[bytes, os.stat_result]:
        """One file of the web-tls folder, read through one descriptor opened without following links: it must be a regular file of this user, small, not writable by others and (a key) not
        readable by anyone else.  A plain refusal otherwise, so a link or a swapped-in file can never lead the controller to read, sign with or trust something outside this folder."""
        fix = "Put the web-tls folder back from the old state directory, keeping it private (folder 0700, keys 0600), or remove authority.key, authority.crt and leaf.pem so a new authority is made (each browser must then trust it)."
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as exc:
            raise WebAuthorityError(f"{path} could not be opened as a plain file ({type(exc).__name__}; a link is never followed), so nothing was signed and nothing is served over https. {fix}") from exc
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                raise WebAuthorityError(f"{path} is not a regular file owned by the user the controller runs as, so it is not trusted and nothing is served over https. {fix}")
            if stat.S_IMODE(info.st_mode) & (0o177 if private else 0o022):
                raise WebAuthorityError(f"{path} can be {'read' if private else 'changed'} by other users (mode {stat.S_IMODE(info.st_mode):04o}), which a {'private key' if private else 'certificate'} must not be, "
                                        f"so it is not trusted and nothing is served over https. Run chmod {'600' if private else '644'} on it, or {fix[0].lower()}{fix[1:]}")
            data = handle.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES or not data:
            raise WebAuthorityError(f"{path} is empty or far larger than any certificate or key, so it is not trusted and nothing is served over https. {fix}")
        return data, info

    def _load_authority(self, wanted: Sequence[str]) -> tuple[bytes, bytes]:
        """The authority certificate and key, read safely, matching each other and following the frozen profile (a restored or carried-over folder is judged exactly as a new one is)."""
        certificate, _ = self._read_file(self.certificate_path, private=False)
        key, _ = self._read_file(self.key_path, private=True)
        self._check_authority(certificate, key, wanted)
        return certificate, key

    def _check_authority(self, certificate: bytes, key: bytes, wanted: Sequence[str]) -> None:
        fix = ("Put the whole web-tls folder back from the old state directory, or remove authority.key, authority.crt and leaf.pem so a new authority is made (each browser must then trust it).")
        _certificate_text(certificate)
        if _PEM_CERTIFICATE.fullmatch(certificate.decode("ascii")) is None:
            raise WebAuthorityError(f"The web authority's certificate {self.certificate_path} is not one certificate in PEM form, so nothing is served over https. {fix}")
        public = self._openssl(["x509", "-noout", "-pubkey"], certificate)
        own = self._openssl(["pkey", "-pubout"], key)
        if public.returncode != 0 or own.returncode != 0 or not public.stdout.strip() or public.stdout.strip() != own.stdout.strip():
            raise WebAuthorityError(f"The web authority's certificate and key in {self.root} are not a matching pair, so nothing was signed and nothing is served over https. {fix}")
        shown = self._openssl(["x509", "-noout", "-startdate", "-enddate", "-ext", "basicConstraints,keyUsage,extendedKeyUsage,nameConstraints"], certificate)
        if shown.returncode != 0:
            raise WebAuthorityError(f"The web authority's certificate {self.certificate_path} could not be read ({self._reason(shown)}), so nothing is served over https. {fix}")
        text = shown.stdout.decode("utf-8", "replace")
        try:
            before = parse_openssl_date(next(line for line in text.splitlines() if line.startswith("notBefore=")))
            after = parse_openssl_date(next(line for line in text.splitlines() if line.startswith("notAfter=")))
        except (StopIteration, ValueError) as exc:
            raise WebAuthorityError(f"The web authority's dates could not be read, so nothing is served over https. {fix}") from exc
        problem = _profile_problem(text, before, after, wanted)
        if problem is not None:
            raise WebAuthorityError(f"The web authority in {self.root} does not follow the profile a browser can safely be asked to trust ({problem}), so it was not used and nothing is served over https. {fix}")

    def _private_directory(self, path: Path) -> None:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.is_symlink() or not path.is_dir():
            raise WebAuthorityError(f"{path} must be a real directory so the web authority's key stays private. Move it away, then run this again.")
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

    @contextlib.contextmanager
    def _scratch(self):
        self._private_directory(self.root)
        work = Path(tempfile.mkdtemp(prefix="work-", dir=self.root))
        try:
            os.chmod(work, 0o700)
            yield work
        finally:
            shutil.rmtree(work, ignore_errors=True)

    @staticmethod
    def _write_private(path: Path, data: bytes) -> None:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            os.write(descriptor, data)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _sync_directory(self) -> None:
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @staticmethod
    def _reason(completed: "subprocess.CompletedProcess[bytes]") -> str:
        return " ".join(completed.stderr.decode("utf-8", "replace").split())[:160] or "the tool gave no reason"

    # ---- the authority
    @_guarded
    def ensure(self, names: Iterable[str]) -> str:
        """Create the authority for exactly ``names`` on first use; return its sha256 fingerprint.  An authority that exists is never replaced here (a name outside what it covers is refused at
        issue), but it is read safely and judged against the frozen profile every time."""
        wanted = normalize_names(list(names))
        with self._locked():
            if self.exists():
                self._load_authority(wanted)
                return self.fingerprint()
            if os.path.lexists(self.pair_path):
                raise WebAuthorityError(f"The web address's certificate {self.pair_path} is there, but the web authority that signed it is missing from this state directory. A new authority would not be trusted by "
                                        "any browser that trusted the old one. Copy the web-tls folder (authority.key, authority.crt) back from the old state directory, keeping it private (folder 0700, keys 0600), "
                                        "or remove leaf.pem to start a new authority. Nothing was created.")
            if os.path.lexists(self.certificate_path) or os.path.lexists(self.key_path):
                raise WebAuthorityError(f"The web authority folder {self.root} holds only half of an authority (authority.key and authority.crt must both be there). Copy the whole folder back from the "
                                        "old state directory, or remove both files so a new authority is made (browsers must then trust the new one). Nothing was created.")
            self._modern_openssl()
            with self._scratch() as work:
                key, certificate, config = work / "authority.key", work / "authority.crt", work / "request.cnf"
                config.write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=ForgeCommand web authority\n", encoding="utf-8")
                made = self._openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key)])
                if made.returncode != 0 or not key.is_file():
                    raise WebAuthorityError("The web authority's key could not be created (" + self._reason(made) + "). Nothing was created.")
                os.chmod(key, 0o600)
                signed = self._openssl([
                    "req", "-new", "-x509", "-config", str(config), "-key", str(key), "-sha256", "-days", str(AUTHORITY_LIFETIME_DAYS), "-set_serial", "0x" + _new_serial(),
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "extendedKeyUsage=serverAuth",
                    "-addext", "nameConstraints=critical," + _constraints(wanted), "-out", str(certificate),
                ])
                if signed.returncode != 0 or not certificate.is_file():
                    raise WebAuthorityError("The web authority's certificate could not be created (" + self._reason(signed) + "). Nothing was created.")
                pem = _certificate_text(certificate.read_bytes())
                if _PEM_CERTIFICATE.fullmatch(pem) is None:
                    raise WebAuthorityError("The web authority's certificate came out malformed. Nothing was created.")
                self._check_authority(pem.encode("ascii"), key.read_bytes(), wanted)      # what was just made must itself follow the profile before it is put in place
                try:
                    os.chmod(certificate, 0o644)      # everything is prepared before the first rename; a rename is the commit
                    # the certificate first, then the key last: the authority "exists" only when both are in place
                    os.replace(certificate, self.certificate_path)
                    try:
                        os.replace(key, self.key_path)
                    except OSError:
                        with contextlib.suppress(OSError):
                            os.unlink(self.certificate_path)      # never leave half an authority behind
                        raise
                except OSError as exc:
                    raise WebAuthorityError(f"The web authority could not be put in place ({type(exc).__name__}). Nothing was created. Check that {self.root} is writable and has free space, then run this again.") from exc
                self._sync_directory_quietly()
            return self.fingerprint()

    @_guarded
    def certificate_pem(self) -> str:
        if not os.path.lexists(self.certificate_path):
            raise WebAuthorityError("No web authority exists yet. It is made the first time the web address is turned on.")
        return _certificate_text(self._read_file(self.certificate_path, private=False)[0])

    @_guarded
    def fingerprint(self) -> str:
        """The authority certificate's SHA-256 fingerprint (lower-case hex): what a person compares before trusting it in a browser."""
        try:
            return fingerprint_of(self.certificate_pem())
        except MachineAuthorityError as exc:
            raise WebAuthorityError(f"The web authority's certificate {self.certificate_path} is not one certificate in PEM form, so nothing is served over https. "
                                    "Put the whole web-tls folder back from the old state directory, or remove authority.key, authority.crt and leaf.pem so a new authority is made "
                                    "(each browser must then trust it).") from exc

    @_guarded
    def authority_not_after(self) -> datetime:
        data, _ = self._read_file(self.certificate_path, private=False)
        return self._not_after_of(data)

    def _not_after_of(self, certificate: bytes) -> datetime:
        ended = self._openssl(["x509", "-noout", "-enddate"], certificate)
        if ended.returncode != 0:
            raise WebAuthorityError("The web authority's end date could not be read (" + self._reason(ended) + ").")
        return parse_openssl_date(ended.stdout.decode("utf-8", "replace").strip())

    def authority_days_left(self) -> int:
        return int((self.authority_not_after() - self._clock()).total_seconds() // 86_400)

    # ---- the leaf: one private file, replaced as one piece
    def _facts_with_data(self, path: Path) -> tuple[WebCredentials, bytes] | None:
        """The pair file's dates and names (read through OpenSSL from the bytes of one safely opened descriptor), or None when it is missing, a link, not ours or too open, not a certificate with a
        key, or the key does not match."""
        try:
            data, info = self._read_file(path, private=True)
            shown = self._openssl(["x509", "-noout", "-serial", "-startdate", "-enddate", "-ext", "subjectAltName,basicConstraints,extendedKeyUsage"], data)
            from_cert = self._openssl(["x509", "-noout", "-pubkey"], data)
            from_key = self._openssl(["pkey", "-pubout"], data)
        except (OSError, WebAuthorityError):
            return None
        if shown.returncode != 0 or from_cert.returncode != 0 or from_key.returncode != 0 or not from_cert.stdout or from_cert.stdout != from_key.stdout:
            return None
        text = shown.stdout.decode("utf-8", "replace")
        if "CA:TRUE" in text or "TLS Web Server Authentication" not in text or "Client Authentication" in text:
            return None      # only an end-entity certificate for server authentication is ever served (never a CA, never one that also names client authentication)
        try:
            serial = next(line.split("=", 1)[1] for line in text.splitlines() if line.startswith("serial="))
            before = parse_openssl_date(next(line for line in text.splitlines() if line.startswith("notBefore=")))
            after = parse_openssl_date(next(line for line in text.splitlines() if line.startswith("notAfter=")))
            serial = format(int(serial, 16), "x")
        except (StopIteration, ValueError):
            return None
        found: list[str] = []
        for line in text.splitlines():
            if "DNS:" in line or "IP Address:" in line:
                for entry in line.split(","):
                    match = _SAN_ENTRY.fullmatch(entry.strip())
                    if match:
                        try:
                            found.append(match.group(2).strip().lower() if match.group(1) == "DNS" else str(ipaddress.ip_address(match.group(2).strip())))
                        except ValueError:
                            return None
        return WebCredentials(path, tuple(sorted(found)), serial, before, after, (info.st_ino, info.st_mtime_ns)), data

    def _facts(self, path: Path) -> WebCredentials | None:
        found = self._facts_with_data(path)
        return None if found is None else found[0]

    @_guarded
    def credentials(self) -> WebCredentials | None:
        """The pair now stored, or None.  Read-only: it never issues or renews."""
        return self._facts(self.pair_path)

    def _fresh_enough(self, facts: WebCredentials, wanted: tuple[str, ...]) -> bool:
        now = self._clock()
        total = (facts.not_after - facts.not_before).total_seconds()
        remaining = (facts.not_after - now).total_seconds()
        return facts.names == wanted and facts.not_before <= now and remaining > total / LEAF_RENEW_FRACTION

    def _sync_directory_quietly(self) -> None:
        """After the rename the new file is the committed one; a failed directory flush only means the rename might not survive a power cut, so it is logged, not reported as a failure."""
        try:
            self._sync_directory()
        except OSError as exc:
            LOG.warning("the web-tls folder could not be flushed to disk after a certificate was put in place (%s); the new certificate is in use", type(exc).__name__)

    @_guarded
    def server_credentials(self, names: Iterable[str], *, force: bool = False) -> WebCredentials:
        """The web listener's pair for ``names``: issued on first use (making the authority too, when there is none) and again when the names change or a third of its life is left.
        The new pair is checked and fully prepared (mode, flush) before one rename puts it in place; the rename is the commit.  On any failure before it the earlier pair is untouched and a
        plain refusal is raised."""
        wanted = normalize_names(list(names))
        self.ensure(wanted)
        with self._locked():
            authority_certificate, authority_key = self._load_authority(wanted)      # read safely and judged against the profile on every use
            with self._scratch() as work:
                ca_certificate, ca_key = work / "authority.crt", work / "authority.key"
                self._write_private(ca_certificate, authority_certificate)
                self._write_private(ca_key, authority_key)
                found = self._facts_with_data(self.pair_path)
                current = found[0] if found is not None else None
                if current is None and os.path.lexists(self.pair_path):
                    raise WebAuthorityError(f"The web address's certificate file {self.pair_path} is damaged (it is not one server certificate with its own matching key, or it is a link or open to other users), "
                                            "so nothing is served over https. Put the web-tls folder back from the old state directory, or remove leaf.pem so a new certificate is issued, then start the controller again.")
                if found is not None:
                    existing = work / "existing.pem"
                    self._write_private(existing, found[1])
                    if self._openssl(["verify", "-CAfile", str(ca_certificate), "-purpose", "sslserver", "-x509_strict", "-no_check_time", str(existing)]).returncode != 0:
                        raise WebAuthorityError(f"The web address's certificate {self.pair_path} was not signed by this web authority (or breaks its name limits), so nothing is served over https. "
                                                "Put the web-tls folder back from the old state directory, or remove leaf.pem so a new certificate is issued, then start the controller again.")
                if current is not None and not force and self._fresh_enough(current, wanted):
                    return current
                self._modern_openssl()
                left = int((self._not_after_of(authority_certificate) - self._clock()).total_seconds() // 86_400)
                if left <= 0:
                    raise WebAuthorityError("The web authority has ended, so it cannot sign a new certificate. A new web authority must be made and trusted in each browser (the earlier certificate was kept). Nothing was changed.")
                days = min(LEAF_LIFETIME_DAYS, left)
                key, request, signed, extensions, config = work / "leaf.key", work / "leaf.csr", work / "leaf.crt", work / "extensions.cnf", work / "request.cnf"
                config.write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=ForgeCommand web address\n", encoding="utf-8")
                made = self._openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key)])
                if made.returncode != 0:
                    raise WebAuthorityError("The web address's key could not be created (" + self._reason(made) + "). The earlier certificate was kept.")
                os.chmod(key, 0o600)
                made = self._openssl(["req", "-new", "-config", str(config), "-key", str(key), "-out", str(request)])
                if made.returncode != 0:
                    raise WebAuthorityError("The web address's certificate request could not be made (" + self._reason(made) + "). The earlier certificate was kept.")
                extensions.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
                                      f"subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\nsubjectAltName={_san_entries(wanted)}\n", encoding="ascii")
                made = self._openssl(["x509", "-req", "-in", str(request), "-CA", str(ca_certificate), "-CAkey", str(ca_key), "-set_serial", "0x" + _new_serial(),
                                      "-days", str(days), "-sha256", "-extfile", str(extensions), "-out", str(signed)])
                if made.returncode != 0 or not signed.is_file():
                    raise WebAuthorityError("The web address's certificate could not be signed (" + self._reason(made) + "). The earlier certificate was kept.")
                # the authority's own constraints are the judge of the names: a name it does not cover makes the chain fail here, before anything is put in place
                checked = self._openssl(["verify", "-CAfile", str(ca_certificate), "-purpose", "sslserver", "-x509_strict", str(signed)])
                if checked.returncode != 0:
                    raise WebAuthorityError("The web authority does not cover every one of these names (" + ", ".join(wanted) + "), so no certificate was made. A name outside what the authority was made for "
                                            "needs a new web authority, which each browser must trust again. The earlier certificate was kept.")
                pem = _certificate_text(signed.read_bytes())
                if _PEM_CERTIFICATE.fullmatch(pem) is None:
                    raise WebAuthorityError("The web address's certificate came out malformed. The earlier certificate was kept.")
                combined = work / "leaf.pem"
                self._write_private(combined, pem.encode("ascii") + key.read_bytes())
                build_server_context(combined)      # it must load as a TLS 1.3 server pair before it replaces anything
                candidate = self._facts(combined)
                if candidate is None or candidate.names != wanted:
                    raise WebAuthorityError("The new web certificate does not carry exactly the confirmed names, so it was not used. The earlier certificate was kept.")
                try:
                    os.chmod(combined, 0o600)      # all preparation (mode, content flush) is done before the rename; the rename is the commit point
                    os.replace(combined, self.pair_path)
                except OSError as exc:
                    raise WebAuthorityError(f"The new web certificate could not be put in place ({type(exc).__name__}). The earlier certificate was kept. "
                                            f"Check that {self.root} is writable and has free space.") from exc
                self._sync_directory_quietly()
            stored = self._facts(self.pair_path)
            if stored is None:
                raise WebAuthorityError("The new web certificate was put in place but could not be read back, so no listener is started from it. Check the web-tls folder (leaf.pem must be a private file of "
                                        "the controller's user), or remove leaf.pem so a new certificate is issued.")
            return stored


class WebTlsState:
    """The live TLS context of the authenticated listener when the web address is ``own``.  ``load`` runs before anything binds and raises when the pair does not load (the caller then
    starts no listener, never a plain one); ``refresh`` renews and reloads, replacing the context only after the new pair loaded and carries the names (otherwise the old context stays
    and ``warning`` says why).  A connection already open keeps the context it started with."""

    def __init__(self, authority: WebAuthority, names: Iterable[str]) -> None:
        self.authority = authority
        self.names = normalize_names(list(names))
        self._lock = threading.Lock()
        self._context: ssl.SSLContext | None = None
        self._stamp: tuple[int, int] | None = None
        self.warning: str | None = None

    def load(self) -> None:
        credentials = self.authority.server_credentials(self.names)
        context = build_server_context(credentials.path)
        with self._lock:
            self._context, self._stamp, self.warning = context, credentials.stamp, None

    @property
    def loaded(self) -> bool:
        return self._context is not None

    def context(self) -> ssl.SSLContext:
        with self._lock:
            if self._context is None:
                raise WebAuthorityError("The web address's certificate is not loaded, so nothing is served.")
            return self._context

    def refresh(self) -> bool:
        """Renew when due and load the new pair.  True when the live context was replaced."""
        try:
            credentials = self.authority.server_credentials(self.names)
            if credentials.names != self.names:
                raise WebAuthorityError("The stored web certificate does not carry the confirmed names.")
            with self._lock:
                unchanged = credentials.stamp == self._stamp and self._context is not None
            if unchanged:
                return False
            context = build_server_context(credentials.path)
        except Exception as exc:      # noqa: BLE001 - nothing may take the maintenance loop down, and the live context stays as it is
            if not isinstance(exc, WebAuthorityError):
                LOG.warning("the web address's certificate renewal failed unexpectedly (%s)", type(exc).__name__)
            self.warning = ("The web address's certificate could not be renewed or reloaded, so the earlier one is still in use by the running listener until it ends: "
                            + (str(exc) if isinstance(exc, WebAuthorityError) else f"the web-tls folder could not be read or checked ({type(exc).__name__}). Check its files before the next restart."))
            return False
        with self._lock:
            self._context, self._stamp, self.warning = context, credentials.stamp, None
        return True
