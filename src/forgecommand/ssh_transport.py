"""The SSH client, run as a separate program (Stage 18c, D-037, D-040, D-046): the command line, the host key pinned before the first connection, and the private key's trip to ``ssh``.

The controller never speaks SSH itself: it runs the system's OpenSSH client (8.2 or later) as a child process and talks the worker protocol over the client's standard input and output.  That
keeps the runtime dependencies at ``jsonschema`` alone, and puts all the cryptography in a program that is maintained for it.

* **The host key is pinned before the first connection; there is no trust on first use.**  An administrator gives the machine's full public host key line, or a ``SHA256:`` fingerprint, in
  which case ``ssh-keyscan`` is asked for the machine's keys and its answer is *untrusted* until one key's fingerprint equals the one given; only that key is pinned.  If none matches,
  nothing is pinned.  The database is the authority; a per-machine ``known_hosts`` file is written from it before each connection.
* **The private key never reaches settings, logs or disk.**  It is a stored key (purpose ``ssh``).  It reaches ``ssh`` through a memory file (``memfd_create``, mode 0600) named by the
  controller's own ``/proc/PID/fd/N`` (``ssh`` closes every descriptor it inherits, so a descriptor number alone would not survive).  If memory files are not available, a fallback file
  (mode 0600, in a 0700 folder) is written and removed as soon as the worker's hello shows authentication finished; a sweep at start-up removes any a crash left behind.  ``ssh-agent`` is never used.
* **The command line is fixed.**  Nothing from a machine's record is ever placed where it could be read as an option.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import ipaddress
import os
import re
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from .errors import ConductorError
from .key_rules import ssh_key_file_text

MIN_OPENSSH = (8, 2)
CLIENT_DIRECTORIES = ("/usr/bin", "/bin")
SSH_DIRECTORY = "ssh"
MAX_STDERR_BYTES = 4096
CONNECT_SECONDS = 10
SCAN_SECONDS = 15
KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
_ALGORITHMS = {"ssh-rsa": "rsa-sha2-512,rsa-sha2-256"}         # (an RSA host key is accepted only with a SHA-2 signature, never SHA-1)
_HOST = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,8}$")
_USER = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_FINGERPRINT = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
_VERSION = re.compile(r"OpenSSH_(\d+)\.(\d+)")


class SshProblem(ConductorError):
    """A plain refusal about an SSH machine or its connection.  ``code`` is a short stable word for the caller."""

    def __init__(self, message: str, code: str = "ssh_problem") -> None:
        super().__init__(message)
        self.code = code


# ================================================================================================= checks of what an administrator typed
def checked_host(value: Any) -> str:
    text = value.strip().lower() if isinstance(value, str) else ""
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if "%" in text:
        raise SshProblem(f"{str(value)[:80]!r} has a scope after a % sign, which the controller does not accept (the SSH client would read it as part of the name). Give the plain address or name "
                         "(example: ssh.example.test). Nothing was changed.", "bad_host")
    try:
        address = ipaddress.ip_address(text)
        return address.compressed
    except ValueError:
        pass
    if not text or len(text) > 253 or not _HOST.fullmatch(text) or text.startswith("-"):
        raise SshProblem(f"{str(value)[:80]!r} is not a host name or an address. Give the name or address the controller reaches the machine at, with no user, port or path "
                         "(example: ssh.example.test). Nothing was changed.", "bad_host")
    return text


def checked_user(value: Any) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not _USER.fullmatch(text):
        raise SshProblem(f"{str(value)[:60]!r} is not an account name. Use the lower-case name of the worker's own account on the machine (letters, digits, - and _; example: forgecommand-worker). "
                         "Nothing was changed.", "bad_user")
    return text


def checked_port(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)) or not str(value).isdigit() or not 1 <= int(value) <= 65535:
        raise SshProblem(f"{str(value)[:20]!r} is not a port. Use a number from 1 to 65535 (SSH is usually 22). Nothing was changed.", "bad_port")
    return int(value)


# ================================================================================================= host keys
@dataclass(frozen=True)
class HostKey:
    key_type: str
    blob_b64: str

    @property
    def fingerprint(self) -> str:
        return fingerprint_of(self.blob_b64)

    @property
    def line(self) -> str:
        return f"{self.key_type} {self.blob_b64}"

    @property
    def algorithms(self) -> str:
        return _ALGORITHMS.get(self.key_type, self.key_type)

    def public(self) -> dict[str, str]:
        return {"type": self.key_type, "key": self.blob_b64, "fingerprint": self.fingerprint}


def fingerprint_of(blob_b64: str) -> str:
    """The ``SHA256:`` fingerprint of a public key, as ``ssh-keygen -l`` prints it (computed here: no program is run, and nothing a machine sent is used)."""
    blob = base64.b64decode(blob_b64.encode("ascii"), validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def _blob_type(blob: bytes) -> str:
    if len(blob) < 4:
        raise ValueError("short")
    length = int.from_bytes(blob[:4], "big")
    if length > 64 or 4 + length > len(blob):
        raise ValueError("short")
    return blob[4:4 + length].decode("ascii")


def parse_host_key(text: Any) -> HostKey:
    """A public host key from the line an administrator gives (``ssh-ed25519 AAAA...``, a trailing comment and a leading host name are allowed).  Raises ``SshProblem`` in plain words."""
    bad = SshProblem("That is not a public host key line. Give the whole line the machine's host key file holds, for example the contents of /etc/ssh/ssh_host_ed25519_key.pub "
                     "(it starts with ssh-ed25519 or ecdsa-sha2-... or ssh-rsa), or its SHA256 fingerprint. Nothing was changed.", "bad_host_key")
    parts = text.split() if isinstance(text, str) else []
    for index in (0, 1):
        if len(parts) > index + 1 and parts[index] in KEY_TYPES:
            kind, blob_b64 = parts[index], parts[index + 1]
            break
    else:
        raise bad
    try:
        blob = base64.b64decode(blob_b64.encode("ascii"), validate=True)
        if _blob_type(blob) != kind:
            raise bad
    except (ValueError, UnicodeError):
        raise bad from None
    return HostKey(kind, blob_b64)


def parse_fingerprint(text: Any) -> str | None:
    value = text.strip() if isinstance(text, str) else ""
    return value if _FINGERPRINT.fullmatch(value) else None


def _tool(name: str, explicit: str | None = None) -> str:
    if explicit:
        return explicit
    for directory in CLIENT_DIRECTORIES:
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise SshProblem(f"The OpenSSH program `{name}` is not installed on the controller's machine (looked in {', '.join(CLIENT_DIRECTORIES)}). Install the OpenSSH client package "
                     "(on Debian-based systems: apt install openssh-client), then try again.", "no_client")


def client_path(explicit: str | None = None) -> str:
    return _tool("ssh", explicit)


def client_version(path: str, *, run: Callable[..., Any] = subprocess.run) -> tuple[int, int]:
    try:
        done = run([path, "-V"], capture_output=True, timeout=10, stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError) as exc:
        raise SshProblem(f"The SSH client {path} could not be run ({type(exc).__name__}), so no connection was tried.", "no_client") from None
    text = (done.stderr + done.stdout).decode("utf-8", "replace")
    found = _VERSION.search(text)
    if found is None:
        raise SshProblem(f"The SSH client {path} did not say which OpenSSH version it is, so no connection was tried. ForgeCommand needs OpenSSH {MIN_OPENSSH[0]}.{MIN_OPENSSH[1]} or later.", "old_client")
    return int(found.group(1)), int(found.group(2))


def require_modern_client(path: str, *, run: Callable[..., Any] = subprocess.run) -> tuple[int, int]:
    version = client_version(path, run=run)
    if version < MIN_OPENSSH:
        raise SshProblem(f"The SSH client on this machine is OpenSSH {version[0]}.{version[1]}, which is older than the {MIN_OPENSSH[0]}.{MIN_OPENSSH[1]} ForgeCommand needs for its fixed, safe "
                         f"settings, so no connection was tried. Update the OpenSSH client package on the controller's machine, then check again.", "old_client")
    return version


def scan_host_keys(host: str, port: int, *, scanner: str | None = None, run: Callable[..., Any] = subprocess.run) -> list[HostKey]:
    """Ask the machine for its public host keys with ``ssh-keyscan``.  **Untrusted**: the answer is only ever compared with a fingerprint an administrator gave."""
    program = _tool("ssh-keyscan", scanner)
    try:
        done = run([program, "-T", str(CONNECT_SECONDS), "-p", str(port), "-t", "ed25519,ecdsa,rsa", "--", host], capture_output=True, timeout=SCAN_SECONDS + CONNECT_SECONDS,
                   stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        raise SshProblem(f"{host} port {port} did not answer ssh-keyscan in time. Check the address and port, and that SSH is running there, then try again. Nothing was pinned.", "unreachable") from None
    except (OSError, subprocess.SubprocessError) as exc:
        raise SshProblem(f"ssh-keyscan could not be run ({type(exc).__name__}). Nothing was pinned.", "no_client") from None
    keys: list[HostKey] = []
    for line in done.stdout.decode("utf-8", "replace").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        try:
            keys.append(parse_host_key(line))
        except SshProblem:
            continue
    return keys[:8]


def pin_by_fingerprint(host: str, port: int, fingerprint: str, *, scanner: str | None = None, run: Callable[..., Any] = subprocess.run) -> HostKey:
    """The one key of ``host`` whose fingerprint is ``fingerprint``.  If none matches, nothing is pinned (and the words say what was seen)."""
    seen = scan_host_keys(host, port, scanner=scanner, run=run)
    for key in seen:
        if key.fingerprint == fingerprint:
            return key
    if not seen:
        raise SshProblem(f"{host} port {port} showed no host key (SSH may not be running there, or it is not reachable from this machine). Nothing was pinned.", "no_key")
    raise SshProblem(f"None of the host keys {host} showed has the fingerprint you gave ({fingerprint}). It showed: {', '.join(item.fingerprint for item in seen)}. "
                     "Nothing was pinned, because pinning a key you did not check would trust whatever answered. Check the fingerprint on the machine "
                     "(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) and give the right one, or give the whole public key line instead.", "fingerprint_mismatch")


# ================================================================================================= files in the controller's state
def ssh_directory(state_dir: str | Path) -> Path:
    base = Path(state_dir) / SSH_DIRECTORY
    for path in (base, base / "known_hosts", base / "keys", base / "home"):
        if path.is_symlink():
            raise SshProblem(f"{path} is a link, so the SSH folder was not used.", "unsafe_folder")
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
    return base


def write_known_hosts(state_dir: str | Path, machine_id: str, key: HostKey) -> Path:
    """The machine's ``known_hosts`` file, written from the database before each connection (so the file can never disagree with the pinned key)."""
    base = ssh_directory(state_dir) / "known_hosts"
    target = base / machine_id
    text = f"{alias_of(machine_id)} {key.key_type} {key.blob_b64}\n"
    descriptor, temporary = tempfile.mkstemp(prefix=".kh-", dir=base)
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            handle.write(text)
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise
    return target


def alias_of(machine_id: str) -> str:
    return f"fc-{machine_id}"


def sweep_key_files(state_dir: str | Path, *, older_than: float | None = None) -> int:
    """Remove any fallback key file a crash left behind (with ``older_than`` seconds: only those no connection in progress can still be using).  Returns how many were removed."""
    folder = Path(state_dir) / SSH_DIRECTORY / "keys"
    removed = 0
    if folder.is_dir() and not folder.is_symlink():
        for item in folder.iterdir():
            with contextlib.suppress(OSError):
                if item.is_file() or item.is_symlink():
                    if older_than is not None and time.time() - item.lstat().st_mtime < older_than:
                        continue
                    item.unlink()
                    removed += 1
    return removed


class KeyFile:
    """The private key as a file ``ssh`` can read, without it ever touching disk when memory files are available.  ``path`` is what goes on the command line; ``remove`` takes the fallback
    file away (a memory file has nothing to remove); ``close`` ends it either way."""

    def __init__(self, text: str, state_dir: str | Path, *, use_memory: bool = True, pid: int | None = None) -> None:
        self._fd: int | None = None
        self._file: Path | None = None
        self.in_memory = False
        data = text.encode("ascii")
        if use_memory and hasattr(os, "memfd_create"):
            try:
                descriptor = os.memfd_create("forgecommand-ssh-key", os.MFD_CLOEXEC)
            except OSError:
                descriptor = None
            if descriptor is not None:
                try:
                    os.write(descriptor, data)
                    os.fchmod(descriptor, 0o600)
                    candidate = f"/proc/{pid or os.getpid()}/fd/{descriptor}"
                    with open(candidate, "rb") as probe:        # (ssh opens it by this name: it has to be readable by us, the same user)
                        probe.read(1)
                    self._fd, self.path, self.in_memory = descriptor, candidate, True
                except OSError:
                    os.close(descriptor)
        if not self.in_memory:
            folder = ssh_directory(state_dir) / "keys"
            descriptor, name = tempfile.mkstemp(prefix="k-", dir=folder)
            try:
                os.write(descriptor, data)
                os.fchmod(descriptor, 0o600)
            finally:
                os.close(descriptor)
            self._file, self.path = Path(name), name

    def remove(self) -> None:
        """Authentication has finished (the worker said hello): the key is taken away now - a fallback file is removed and a memory file is closed, so ``/proc/PID/fd/N`` cannot be opened
        for as long as the session lasts."""
        if self._file is not None:
            with contextlib.suppress(OSError):
                self._file.unlink()
            self._file = None
        if self._fd is not None:
            with contextlib.suppress(OSError):
                os.close(self._fd)
            self._fd = None

    def close(self) -> None:
        self.remove()
        if self._fd is not None:
            with contextlib.suppress(OSError):
                os.close(self._fd)
            self._fd = None

    def __enter__(self) -> "KeyFile":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


# ================================================================================================= the command line
def _value(text: str) -> str:
    if any(char in text for char in ('"', "\n", "\r", "\0", "%")) or text.startswith("~"):          # (the client expands % tokens and a leading ~ in paths)
        raise SshProblem("A path contains a character the SSH client's settings cannot carry, so no connection was tried.", "unsafe_path")
    return f'"{text}"' if any(char.isspace() for char in text) else text


def ssh_command(client: str, *, host: str, port: int, user: str, known_hosts: str | Path, alias: str, algorithms: str, identity: str, remote_command: str = "stdio") -> list[str]:
    """The fixed command line.  ``host``, ``user`` and ``port`` were checked; they follow ``-l``/``-p`` or ``--``, so none can be read as an option.  The remote command is the one word the
    machine's ``authorized_keys`` line also forces; it is passed so the line is the same either way."""
    options = [
        ("BatchMode", "yes"), ("StrictHostKeyChecking", "yes"), ("UserKnownHostsFile", _value(str(known_hosts))), ("GlobalKnownHostsFile", "/dev/null"), ("HostKeyAlias", alias),
        ("HostKeyAlgorithms", algorithms), ("CheckHostIP", "no"), ("UpdateHostKeys", "no"), ("VerifyHostKeyDNS", "no"), ("IdentitiesOnly", "yes"), ("IdentityFile", _value(identity)),
        ("IdentityAgent", "none"), ("PreferredAuthentications", "publickey"), ("PubkeyAuthentication", "yes"), ("PasswordAuthentication", "no"), ("KbdInteractiveAuthentication", "no"),
        ("GSSAPIAuthentication", "no"), ("HostbasedAuthentication", "no"), ("NumberOfPasswordPrompts", "0"), ("ForwardAgent", "no"), ("ForwardX11", "no"), ("ClearAllForwardings", "yes"),
        ("PermitLocalCommand", "no"), ("ProxyCommand", "none"), ("ProxyJump", "none"), ("ControlMaster", "no"), ("ControlPath", "none"), ("ConnectTimeout", str(CONNECT_SECONDS)),
        ("ConnectionAttempts", "1"), ("ServerAliveInterval", "15"), ("ServerAliveCountMax", "4"), ("LogLevel", "ERROR"), ("RequestTTY", "no"), ("EscapeChar", "none"),
    ]
    command = [client, "-F", "/dev/null", "-T", "-x", "-a", "-k", "-e", "none", "-p", str(port), "-l", user]
    for name, value in options:
        command += ["-o", f"{name}={value}"]
    command += ["--", host, remote_command]
    return command


def minimal_environment(state_dir: str | Path) -> dict[str, str]:
    return {"PATH": "/usr/bin:/bin", "HOME": str(ssh_directory(state_dir) / "home"), "LANG": "C", "LC_ALL": "C"}


class SshProcess:
    """One running ``ssh``: its standard input and output are the session; its standard error is kept (bounded, and only ever shown after redaction) to say why a connection failed."""

    def __init__(self, command: list[str], environment: Mapping[str, str], *, popen: Callable[..., Any] = subprocess.Popen) -> None:
        self.process = popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(environment), close_fds=True, start_new_session=True, bufsize=0)
        self.stdin, self.stdout = self.process.stdin, self.process.stdout
        self._err = bytearray()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._collect, name="ssh-stderr", daemon=True)
        self._thread.start()

    def _collect(self) -> None:
        try:
            while True:
                chunk = self.process.stderr.read(512)
                if not chunk:
                    return
                with self._lock:
                    self._err += chunk
                    del self._err[:-MAX_STDERR_BYTES]
        except (OSError, ValueError):
            return

    def stderr_text(self) -> str:
        self._thread.join(timeout=2.0)
        with self._lock:
            return bytes(self._err).decode("utf-8", "replace")

    def poll(self) -> int | None:
        return self.process.poll()

    def terminate(self) -> None:
        if self.process.returncode is None:
            with contextlib.suppress(OSError, ProcessLookupError):
                os.killpg(self.process.pid, 15)

    def kill(self) -> None:
        if self.process.returncode is None:
            with contextlib.suppress(OSError, ProcessLookupError):
                os.killpg(self.process.pid, 9)

    def wait(self, timeout: float = 5.0) -> int | None:
        try:
            return self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.kill()
            try:
                return self.process.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                return None

    def close(self) -> None:
        for stream in (self.stdin, self.stdout, self.process.stderr):
            with contextlib.suppress(OSError, ValueError):
                stream.close()
        self.terminate()
        self.wait(3.0)


# ================================================================================================= what went wrong, in plain words
def explain_failure(stderr: str, *, host: str, port: int, user: str, key_name: str, exit_code: int | None, machine_id: str = "example-machine") -> tuple[str, str]:
    """``(code, plain words)`` for a connection that did not become a session, from the SSH client's own message.  The words say what failed, why it matters and what to do next."""
    text = " ".join(stderr.split())
    low = text.lower()
    where = f"{host} port {port}"
    local = exit_code in (255, None)           # (the client exits 255 when it is the client that failed; a remote program's own text is not read as the client's)
    if local and ("remote host identification has changed" in low or "host key verification failed" in low or "offending" in low or "no matching host key" in low or "no matching host key type" in low):
        return ("host_key_changed", f"{where} showed a different host key than the one pinned for it, so the controller refused to connect and will not try again. This is what happens if the machine was "
                f"reinstalled or someone is answering in its place, so nothing was sent to it. If you know why the key changed, pin the new one: forgecommand ssh-machine change --machine-id {machine_id} "
                "--host-key 'ssh-ed25519 AAAA...' (the machine is checked and tested again before it gets work).")
    if local and ("permission denied" in low or "no more authentication methods" in low or "too many authentication failures" in low):
        return ("key_refused", f"{where} did not accept the key `{key_name}` for the account {user}. The controller connects only with that key and never asks for a password. "
                f"Print the line the machine needs: forgecommand ssh-machine authorized-key --print --machine-id {machine_id}, add it to that account's authorized_keys on the machine, then check again.")
    if local and "connection refused" in low:
        return ("unreachable", f"{where} refused the connection, so SSH is probably not running there or is on another port. Start it (or correct the port: forgecommand ssh-machine change), then check again.")
    if local and ("timed out" in low or "no route to host" in low or "network is unreachable" in low or "could not resolve" in low or "name or service not known" in low or "temporary failure" in low):
        return ("unreachable", f"{where} could not be reached from the controller's machine ({text[:120] or 'no answer'}). Check the address, the network between the two machines and any firewall, then check again.")
    if "already has a session open" in low:
        return ("busy", f"The worker on {where} already has a session open (the controller's service holds it, or an earlier one is still ending), so this one was refused: a worker serves one session at a time. "
                "If the controller's service is running, the machine is already connected (see: forgecommand ssh-machine show); otherwise wait a few seconds and try again.")
    if local and ("connection closed" in low or "connection reset" in low or "broken pipe" in low):
        return ("closed", f"The connection to {where} was closed before the worker said hello. Look at the machine's log for the reason, check that the worker program is installed there and that the "
                "authorized_keys line is the one that ssh-machine authorized-key --print prints when --worker-program gives the worker program's full path, which the worker's install prints "
                "(for example `forgecommand ssh-machine authorized-key --print --worker-program PATH`), then check again.")
    if exit_code in (127, 126) or "command not found" in low or "not found" in low:
        return ("no_worker", f"The worker program could not be started on {where}. Install it there. The authorized_keys line must name the worker program by its full path, which the worker's install and `forgecommand-worker setup` print; "
                "give that path with --worker-program to `forgecommand ssh-machine authorized-key --print`, and use the exact line it prints.")
    return ("failed", f"The connection to {where} did not become a session" + (f" ({text[:160]})" if text else "") + ". Check the machine, its SSH service and the authorized_keys line, then check again.")
