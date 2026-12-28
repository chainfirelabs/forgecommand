"""The agent program's folder on the service PATH when ``setup inspect`` is run without ``--omp-executable``.  Real commands in a scratch HOME; no unit is ever started."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import cli
from forgecommand import workstation_setup as ws

PLACEHOLDER = "/full/path/to/agent-program"


class AgentProgramPathTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.home = self.base / "home"
        self.agent = self.base / "agent" / "bin" / "agent-tool"
        self.agent_config = self.base / "agent-config"
        for folder in (self.home, self.agent.parent, self.agent_config, self.base / "tools"):
            folder.mkdir(parents=True)
            folder.chmod(0o755)
        (self.base / "agent").chmod(0o755)
        self._program(self.agent)
        self._program(self.base / "tools" / "git")
        self.env = {"HOME": str(self.home), "XDG_CONFIG_HOME": str(self.base / "xdg-config"), "XDG_STATE_HOME": str(self.base / "xdg-state"),
                    "PATH": str(self.base / "tools")}
        self.config = self.base / "xdg-state" / "forgecommand" / "config"
        self.unit = self.base / "xdg-config" / "systemd" / "user" / ws.UNIT_NAME

    @staticmethod
    def _program(path: Path) -> None:
        path.write_text("#!/bin/sh\nexit 0\n")
        path.chmod(0o755)

    def _run(self, *words: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(cli, "_OUTPUT", type(cli.output_state())()), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(words))
        return code, out.getvalue(), err.getvalue()

    def _inspect(self, *options: str) -> tuple[dict, str]:
        code, out, err = self._run("setup", "inspect", *options, "--json")
        self.assertEqual(0, code, out + err)
        return json.loads(out), err

    def _plan(self, inspection: dict, *options: str) -> tuple[int, str, str]:
        path = self.base / "inspection.json"
        path.write_text(json.dumps(inspection, sort_keys=True, separators=(",", ":")) + "\n")
        return self._run("setup", "plan", "--inspection", str(path), *options, "--json")

    def _apply(self, planned: dict) -> None:
        path = self.base / "plan.json"
        path.write_text(json.dumps(planned, sort_keys=True, separators=(",", ":")) + "\n")
        ids = [word for item in planned["payload"]["confirmations"] for word in ("--confirm-id", item)]
        code, out, err = self._run("setup", "apply", "--plan", str(path), "--confirm", planned["payload_sha256"], *ids, "--json")
        self.assertEqual(0, code, out + err)

    def _install(self) -> None:
        inspection, _ = self._inspect("--omp-executable", str(self.agent), "--omp-configuration-root", str(self.agent_config))
        code, out, err = self._plan(inspection, "--mode", "CLEAN")
        self.assertEqual(0, code, out + err)
        self._apply(json.loads(out))

    def _path_line(self, text: str) -> str:
        return next(line for line in text.splitlines() if line.startswith("Environment=PATH="))

    def _configured(self, body: object) -> Path:
        self.config.mkdir(parents=True, exist_ok=True)
        path = self.config / "controller.json"
        path.write_text(body if isinstance(body, str) else json.dumps(body))
        path.chmod(0o600)
        return path

    def _command(self, text: str) -> list[str]:
        """The inspect command a note prints, as the words after ``forgecommand`` and before the redirection."""
        line = next(line.strip() for line in text.splitlines() if line.strip().startswith("forgecommand setup inspect"))
        words = shlex.split(line)
        return words[1:words.index(">")]

    def test_a_service_repair_inspected_without_the_option_keeps_the_configured_programs_folder(self) -> None:
        self._install()
        installed = self.unit.read_text()
        self.assertIn(str(self.agent.parent), self._path_line(installed))
        kept = {path: path.read_bytes() for path in self.config.rglob("*") if path.is_file()}
        self.unit.unlink()
        inspection, said = self._inspect()
        self.assertEqual(str(self.agent), inspection["payload"]["inputs"]["omp_executable"], "inspect left the agent program out")
        self.assertEqual("", said)
        code, out, err = self._plan(inspection, "--mode", "REPAIR", "--only", "service")
        self.assertEqual((0, ""), (code, err), out)
        self._apply(json.loads(out))                       # apply inspects again with the plan's inputs and must agree
        self.assertEqual(self._path_line(installed), self._path_line(self.unit.read_text()))
        self.assertEqual(kept, {path: path.read_bytes() for path in self.config.rglob("*") if path.is_file()})

    def test_a_value_taken_from_the_configuration_never_lets_a_plan_write_the_configuration(self) -> None:
        self._configured({"omp_executable": str(self.agent), "omp_configuration_root": str(self.agent_config)})
        inspection, _ = self._inspect()
        code, out, err = self._plan(inspection, "--mode", "REPAIR")
        self.assertNotEqual(0, code)
        self.assertIn("needs both omp_executable", out + err)
        inspection, said = self._inspect("--omp-configuration-root", str(self.agent_config))
        self.assertIsNone(inspection["payload"]["inputs"]["omp_executable"])
        self.assertIn("setup does not take the program from the controller configuration when --omp-configuration-root is given", said)

    def test_with_no_configuration_inspect_says_what_is_missing_and_its_command_runs(self) -> None:
        inspection, said = self._inspect()
        self.assertIsNone(inspection["payload"]["inputs"]["omp_executable"])
        self.assertIn("will not have the agent program's folder on its PATH", said)
        self.assertIn(f"there is no controller configuration at {self.config / 'controller.json'}", said)
        words = [str(self.agent) if word == PLACEHOLDER else str(self.agent_config) if word == "/full/path/to/agent-configuration" else word
                 for word in self._command(said)]
        code, out, err = self._run(*words)
        self.assertEqual((0, ""), (code, err), out)
        self.assertEqual(str(self.agent), json.loads(out)["payload"]["inputs"]["omp_executable"])

    def test_the_printed_command_keeps_the_options_that_were_given(self) -> None:
        launcher = self.home / "bin" / "start"
        unit = self.base / "xdg-config" / "systemd" / "user" / "other.service"
        first, said = self._inspect("--launcher-path", str(launcher), "--unit-path", str(unit), "--config-root", str(self.base / "c" / "config"),
                                    "--state-root", str(self.base / "s"), "--api-listen", "127.0.0.1:18766", "--api-allow-origin", "https://console.example.test",
                                    "--dashboard-port", "18765")
        words = [str(self.agent) if word == PLACEHOLDER else str(self.agent_config) if word == "/full/path/to/agent-configuration" else word
                 for word in self._command(said)]
        code, out, err = self._run(*words)
        self.assertEqual(0, code, out + err)
        again = json.loads(out)["payload"]["inputs"]
        expected = {**first["payload"]["inputs"], "omp_executable": str(self.agent), "omp_configuration_root": str(self.agent_config)}
        self.assertEqual(expected, again)

    def test_a_configured_program_that_cannot_be_trusted_is_not_taken_over(self) -> None:
        def gone() -> str:
            return str(self.agent.parent / "removed-tool")

        def writable_program() -> str:
            self.agent.chmod(0o757)
            return str(self.agent)

        def writable_folder() -> str:
            self.agent.parent.chmod(0o777)
            return str(self.agent)

        def link_into_a_writable_folder() -> str:
            target = self.base / "open" / "real-tool"
            target.parent.mkdir()
            self._program(target)
            target.parent.chmod(0o777)
            link = self.agent.parent / "linked-tool"
            link.symlink_to(target)
            return str(link)

        def colon() -> str:
            program = self.base / "a:b" / "tool"
            program.parent.mkdir()
            program.parent.chmod(0o755)
            self._program(program)
            return str(program)

        cases = ((gone, "is not there or cannot be run"), (writable_program, "can be written by others"), (writable_folder, "can be written by others"),
                 (link_into_a_writable_folder, "can be written by others"), (colon, "cannot go on a service PATH"), (lambda: "bin/agent-tool", "not a full path"))
        for make, why in cases:
            with self.subTest(why=why, make=make.__name__):
                self.agent.chmod(0o755)
                self.agent.parent.chmod(0o755)
                self._configured({"omp_executable": make()})
                inspection, said = self._inspect()
                self.assertIsNone(inspection["payload"]["inputs"]["omp_executable"])
                self.assertIn(why, said)
                self.assertIn(PLACEHOLDER, self._command(said))
        self.agent.parent.chmod(0o755)

    def test_a_configuration_others_can_write_or_that_cannot_be_read_gives_nothing(self) -> None:
        path = self._configured({"omp_executable": str(self.agent)})
        path.chmod(0o666)
        inspection, said = self._inspect()
        self.assertIsNone(inspection["payload"]["inputs"]["omp_executable"])
        self.assertIn("can be written by others", said)
        for body, why in (("{not json", "cannot be read"), ("[]", "names no agent program"), ("{}", "names no agent program")):
            with self.subTest(body=body):
                self._configured(body)
                inspection, said = self._inspect()
                self.assertIsNone(inspection["payload"]["inputs"]["omp_executable"])
                self.assertIn(why, said)

    def test_where_nothing_is_taken_over_the_inspection_is_what_it_was_before(self) -> None:
        self._configured({})
        inspection, _ = self._inspect()
        with mock.patch.dict(os.environ, self.env, clear=True):
            plain = ws.inspect(ws.deployment_profile(), recorded_at=inspection["payload"]["recorded_at"])
        self.assertEqual(plain["payload_sha256"], inspection["payload_sha256"])

    def test_a_service_plan_from_an_inspection_without_the_program_says_so_beside_the_plan(self) -> None:
        self._install()
        self._configured({})
        self.unit.unlink()
        inspection, _ = self._inspect()
        code, out, err = self._plan(inspection, "--mode", "REPAIR", "--only", "service")
        self.assertEqual(0, code, out + err)
        json.loads(out)                                    # standard output stays the plan alone
        self.assertIn("will not have the agent program's folder on its PATH", err)
        self.assertIn("forgecommand setup plan --inspection setup-inspection.json --mode REPAIR --only service --json > setup-service-plan.json", err)
        self.assertEqual("setup", self._command(err)[0])


if __name__ == "__main__":
    unittest.main()
