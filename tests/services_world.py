"""A pretend system root for the services-list write (FC-44h3b): a folder that stands for / (owned by the test's own account) and a runner that carries out sudo's install, sha256sum, mv and rm
inside it.  Nothing here runs a real sudo or touches /etc.  A folder of empty programs stands for /usr/bin: the commands setup builds are ``<sudo> -- <env> -i PATH=... <tool> ... -- <operands>``
by absolute path, and the runner checks that shape before it carries a command out."""
from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import unittest
import weakref
from collections.abc import Callable
from pathlib import Path

from forgecommand.worker.config import load_config
from forgecommand.worker.services import machine_services_path
from forgecommand.worker.services_write import ServicesTarget, planned_bytes


class FakeSystem:
    def __init__(self, sudo: bool = True) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="fc-services-world-"))
        weakref.finalize(self, shutil.rmtree, str(self.base), True)
        self.etc = self.base / "etc" / "forgecommand-worker"
        self.machines = self.etc / "machines"
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.bin.chmod(0o755)
        self.calls: list[list[str]] = []
        self.after: dict[str, Callable[[list[str]], None]] = {}      # run after the named command (install, sha256sum, mv, rm) has done its work
        self.before: dict[str, Callable[[list[str]], None]] = {}     # run before it
        self._sudo = sudo
        self.modes: dict[str, int] = {}      # the temp copy's mode at the moment sha256sum / mv ran
        self.install_tools()

    def install_tools(self) -> None:
        for name in ("env", "install", "sha256sum", "chmod", "mv", "rm", "sudo"):
            tool = self.bin / name
            if name == "sudo" and not self._sudo:
                tool.unlink(missing_ok=True)
                continue
            tool.write_text("#!/bin/sh\n", encoding="utf-8")
            tool.chmod(0o755)

    @property
    def sudo(self) -> bool:
        return self._sudo

    @sudo.setter
    def sudo(self, present: bool) -> None:
        self._sudo = present
        self.install_tools()

    def cleanup(self) -> None:
        shutil.rmtree(self.base, ignore_errors=True)

    @property
    def target(self) -> ServicesTarget:
        return ServicesTarget(machines_root=str(self.machines), owner_uid=os.getuid(), anchor=str(self.base), run=self.run, trusted_dirs=(str(self.bin),))

    def dest(self, machine_id: str = "example-machine") -> Path:
        return self.machines / machine_id / "services.json"

    def make_dirs(self, machine_id: str = "example-machine") -> None:
        for folder in (self.etc.parent, self.etc, self.machines, self.machines / machine_id):
            folder.mkdir(exist_ok=True)
            folder.chmod(0o755)

    def names(self) -> list[str]:
        return [Path(call[5]).name for call in self.calls]

    def run(self, argv: list[str], capture: bool) -> tuple[int, str]:
        self.calls.append(list(argv))
        assert argv[:2] == [str(self.bin / "sudo"), "--"], argv
        assert argv[2:5] == [str(self.bin / "env"), "-i", "PATH=/usr/bin:/bin"], argv
        name = Path(argv[5]).name
        assert argv[5] == str(self.bin / name), argv
        args = argv[6:]
        assert "--" in args, argv                  # operands always follow a `--`
        args = [item for item in args if item != "--"]
        if name in self.before:
            self.before[name](argv)
        out = ""
        if name == "install" and args[0] == "-d":
            rest = args[1:]
            while rest[0] in ("-o", "-g", "-m"):
                rest = rest[2:]
            for folder in rest:
                for step in reversed([Path(folder), *Path(folder).parents]):
                    if self.base in step.parents or step == Path(folder):
                        step.mkdir(exist_ok=True)
                        step.chmod(0o755)
        elif name == "install":
            rest, mode = args, 0o755
            while rest[0] in ("-o", "-g", "-m"):
                if rest[0] == "-m":
                    mode = int(rest[1], 8)
                rest = rest[2:]
            shutil.copyfile(rest[0], rest[1])
            Path(rest[1]).chmod(mode)
        elif name == "chmod":
            Path(args[1]).chmod(int(args[0], 8))
        elif name == "sha256sum":
            self.modes["sha256sum"] = Path(args[0]).stat().st_mode & 0o777
            out = f"{hashlib.sha256(Path(args[0]).read_bytes()).hexdigest()}  {args[0]}\n"
        elif name == "mv":
            self.modes["mv"] = Path(args[1]).stat().st_mode & 0o777
            os.replace(args[1], args[2])
        elif name == "rm":
            Path(args[1]).unlink(missing_ok=True)
        else:
            raise AssertionError(argv)
        if name in self.after:
            self.after[name](argv)
        return 0, out if capture else ""


def fake_system(case: unittest.TestCase, sudo: bool = True) -> FakeSystem:
    system = FakeSystem(sudo)
    if hasattr(case, "addCleanup"):
        case.addCleanup(system.cleanup)
    return system


def place_services_list(system: FakeSystem, root: Path, machine_id: str = "example-machine", endpoint: str = "example-model", service: dict[str, str] | None = None) -> None:
    """The state a finished services step leaves: this machine's list in place (0644, in the pretend root) and worker.json naming it - what a resume from a later step now checks."""
    system.make_dirs(machine_id)
    path = system.dest(machine_id)
    path.write_bytes(planned_bytes(endpoint, service or {"unit": "example-model.service", "scope": "system"}))
    path.chmod(0o644)
    load_config(root).with_changes(services_file=machine_services_path(machine_id)).save()
