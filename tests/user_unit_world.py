"""A pretend account for the worker's user unit (FC-44i): a temp home, an executable that stands for the worker program, and a runner that answers systemctl and loginctl from a script.
Nothing here runs a real systemctl, loginctl or sudo."""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest
import weakref
from collections.abc import Callable
from pathlib import Path

from forgecommand.worker.user_unit import UnitTarget


class FakeAccount:
    def __init__(self, *, uid: int = 1000, user: str = "example-user", linger: str | None = "yes") -> None:
        self.base = Path(tempfile.mkdtemp(prefix="fc-unit-world-"))
        weakref.finalize(self, shutil.rmtree, str(self.base), True)
        self.home = self.base / "home"
        self.home.mkdir()
        self.bin = self.base / "venv" / "bin"
        self.bin.mkdir(parents=True)
        self.executable = self.bin / "forgecommand-worker"
        self.executable.write_text("#!/bin/sh\n", encoding="utf-8")
        self.executable.chmod(0o755)
        self.env: dict[str, str] = {}
        self.uid, self.user = uid, user
        self.linger = linger                       # what loginctl reports; None means loginctl fails
        self.enable_linger_works = True
        self.calls: list[list[str]] = []
        self.captures: list[bool] = []
        self.sleeps: list[float] = []
        self.states: list[str] = ["active"]       # successive answers of `systemctl --user is-active`
        self.fail: dict[str, tuple[int, str]] = {}     # a command's argv[1:3] joined by space (or argv[0]) -> exit code, output
        self.on: dict[str, Callable[[list[str]], None]] = {}
        self.delegate, self.kill_mode, self.slice = "yes", "mixed", "app.slice/"      # (PX-R8 S3: what `systemctl --user show` reports for the unit)

    def cleanup(self) -> None:
        shutil.rmtree(self.base, ignore_errors=True)

    @property
    def target(self) -> UnitTarget:
        return UnitTarget(home=lambda: self.home, env=self.env, uid=lambda: self.uid, user=lambda: self.user, executable=lambda: self.executable, run=self.run, sleep=self.sleeps.append)

    def unit_path(self, machine_id: str = "example-machine") -> Path:
        return self.home / ".config" / "systemd" / "user" / f"forgecommand-worker-{machine_id}.service"

    def run(self, argv: list[str], capture: bool) -> tuple[int, str]:
        self.calls.append(list(argv))
        self.captures.append(capture)
        assert argv[0] in ("systemctl", "loginctl"), argv
        key = " ".join(argv[:3]) if argv[0] == "systemctl" else " ".join(argv[:2])
        if key in self.on:
            self.on[key](argv)
        if key in self.fail:
            return self.fail[key]
        if argv[0] == "loginctl" and argv[1] == "show-user":
            return (0, f"{self.linger}\n") if self.linger is not None else (127, "loginctl: not found")
        if argv[0] == "loginctl" and argv[1] == "enable-linger":
            if self.enable_linger_works:
                self.linger = "yes"
                return 0, ""
            return 1, "Access denied"
        if key == "systemctl --user show":
            group = f"/user.slice/user-{self.uid}.slice/user@{self.uid}.service/{self.slice}{argv[3]}"
            return 0, f"Delegate={self.delegate}\nKillMode={self.kill_mode}\nControlGroup={group}\n"
        if key == "systemctl --user is-active":
            state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
            return (0 if state == "active" else 3), f"{state}\n"
        return 0, ""

    def commands(self) -> list[str]:
        return [" ".join(call) for call in self.calls]


def fake_account(case: unittest.TestCase, **kw: object) -> FakeAccount:
    account = FakeAccount(**kw)      # type: ignore[arg-type]
    if hasattr(case, "addCleanup"):
        case.addCleanup(account.cleanup)
    return account


STARTED_UNIT = {"name": "forgecommand-worker-example-machine.service", "sha256": "0" * 64}
