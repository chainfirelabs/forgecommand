"""Shared fixtures for the Stage 18c tests: a real OpenSSH server on 127.0.0.1 started by the test itself (its own configuration, throwaway host and user keys, the forced command, ``restrict``
and ``from=``, running as the current user), the real worker code behind it, and the controller's real SSH sessions in front of it.

Nothing here touches the system's SSH service, the user's keys or any other account: the server is ``sshd -f <test configuration>`` on an ephemeral port in a private temporary folder, and it
is skipped plainly when OpenSSH is not installed.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path


def sshd_path(environ=os.environ) -> str | None:
    """FORGECOMMAND_SSHD_PATH if set, else /usr/sbin/sshd if it exists, else sshd on PATH."""
    return environ.get("FORGECOMMAND_SSHD_PATH") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else shutil.which("sshd"))


SSHD = sshd_path()
SSH_KEYGEN = shutil.which("ssh-keygen")
SSH_CLIENT = shutil.which("ssh")
SOURCE = Path(__file__).resolve().parents[1] / "src"
NEEDS_SSH = bool(SSHD and SSH_KEYGEN and SSH_CLIENT)
FORCED_COMMAND = Path(__file__).with_name("ssh_forced_command.py")
FAKE_SYSTEMCTL = Path(__file__).with_name("fake_systemctl.py")


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def generate_key(path: Path, comment: str = "") -> str:
    """An unencrypted Ed25519 key pair at ``path``; returns the public key line."""
    subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)], check=True, capture_output=True)
    return Path(str(path) + ".pub").read_text(encoding="utf-8").strip()


class TestSshd:
    """``sshd -f`` on 127.0.0.1 with an ephemeral port: throwaway host key, one authorized user key, a forced command and ``restrict``/``from=``, as the current user."""

    def __init__(self, directory: Path, *, forced_command: str, from_pattern: str = "127.0.0.1", password_login: bool = False, extra_options: str = "") -> None:
        self.directory = directory
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        self.host_public = generate_key(directory / "host_key", "host")
        self.user_public = generate_key(directory / "user_key", "user")
        self.other_public = generate_key(directory / "other_key", "other")
        self.port = free_port()
        self.forced_command = forced_command
        self.from_pattern = from_pattern
        (directory / "authorized_keys").write_text(f'restrict,command="{forced_command}",from="{from_pattern}" {self.user_public}\n', encoding="utf-8")
        (directory / "sshd_config").write_text(
            f"ListenAddress 127.0.0.1\nHostKey {directory}/host_key\nPidFile {directory}/sshd.pid\nAuthorizedKeysFile {directory}/authorized_keys\nStrictModes no\nUsePAM no\n"
            f"PasswordAuthentication {'yes' if password_login else 'no'}\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nLogLevel ERROR\nMaxAuthTries 3\n{extra_options}\n", encoding="utf-8")
        self.process: subprocess.Popen | None = None

    @property
    def user(self) -> str:
        import getpass
        return getpass.getuser()

    def start(self) -> "TestSshd":
        self.process = subprocess.Popen([SSHD, "-D", "-e", "-f", str(self.directory / "sshd_config"), "-p", str(self.port)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise unittest.SkipTest("the test OpenSSH server could not start here: " + (self.process.stderr.read().decode("utf-8", "replace")[:200] if self.process.stderr else ""))
            with socket.socket() as probe:
                probe.settimeout(0.3)
                if probe.connect_ex(("127.0.0.1", self.port)) == 0:
                    return self
            time.sleep(0.1)
        raise unittest.SkipTest("the test OpenSSH server did not start in time")

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
        if self.process is not None and self.process.stderr:
            self.process.stderr.close()


def private_key_body(path: Path) -> str:
    """The stored form of a key file: its base64 body on one line."""
    from forgecommand.key_rules import ssh_key_body
    return ssh_key_body(path.read_text(encoding="utf-8"))


class FakeSystemd:
    """A fake ``systemctl`` and the unit-state file it keeps, for a test folder: ``argv_log`` lines are the exact arguments (and environment variable names) of every call."""

    def __init__(self, directory: Path, units: dict[str, int] | None = None, *, delay: float = 0.0) -> None:
        import json
        import shutil as _shutil
        directory.mkdir(parents=True, exist_ok=True)
        self.directory = directory
        self.systemctl = directory / "systemctl"
        _shutil.copy(FAKE_SYSTEMCTL, self.systemctl)
        self.systemctl.chmod(0o755)
        self.state = directory / "units.json"
        self.log = directory / "argv.log"
        self.log.write_text("", encoding="utf-8")
        self.state.write_text(json.dumps({unit: {"active": "active", "main_pid": pid, "since": "2026-10-14T00:00:00"} for unit, pid in (units or {}).items()}), encoding="utf-8")
        (directory / "fake-systemctl.json").write_text(json.dumps({"log": str(self.log), "state": str(self.state), "delay": delay}), encoding="utf-8")

    def calls(self) -> list[dict]:
        import json
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines() if line.strip()]

    def fail_next_calls(self, failing: bool = True) -> None:
        marker = Path(str(self.state) + ".fails")
        if failing:
            marker.write_text("x", encoding="utf-8")
        else:
            marker.unlink(missing_ok=True)

    def unit_state(self, unit: str) -> dict:
        import json
        return json.loads(self.state.read_text(encoding="utf-8"))[unit]


def write_services_file(directory: Path, services: list[dict]) -> Path:
    """A services file in a folder the test owns (the worker's rule is owner root; the test passes its own user as the trusted owner)."""
    import json
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o755)
    path = directory / "services.json"
    path.write_text(json.dumps({"schema_version": "1.0", "services": services}), encoding="utf-8")
    os.chmod(path, 0o644)
    return path
