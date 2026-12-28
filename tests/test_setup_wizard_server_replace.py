"""The model-server step does what the person chose in it, or says plainly that it did not (R16-WIZARD-SERVERS).

An Upgrade at a terminal: the person chooses change, retires one server, tries to retire the primary (refused), and adds a new one.  A new server
at an address another server already declares is refused, naming that server.  The model-connection step that follows uses the server just added
and labels the others instead of asking.

Fake runner, scratch directories, neutral names, OS-chosen ports, no network, no live controller.
"""
from __future__ import annotations

import io
import socket
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_models import FakeRunner, fake_resolver, outcome


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


PRIMARY, SECOND, NEW = "example-primary", "example-second", "example-new"
PORTS = {name: _free_port() for name in (PRIMARY, SECOND, NEW)}


class Runner(FakeRunner):
    """Two declared servers (the primary cannot be retired); also answers the model-connection and Fleet reads with nothing found."""

    def __init__(self) -> None:
        super().__init__()
        for name in (PRIMARY, SECOND):
            self.endpoints.append({"endpoint_id": name, "url": f"http://127.0.0.1:{PORTS[name]}/v1", "served_model_id": "example-model", "model_roles": ["implementation"]})
        self.refuse_removal.add(PRIMARY)
        self.connections: list[dict[str, str]] = []
        self.terminal: list[list[str]] = []

    def capture(self, args: Sequence[str], **kwargs):      # type: ignore[no-untyped-def]
        command = list(args)
        if command[:2] == ["models", "list"]:
            self.argv.append(command)
            return outcome(0, {"connections": self.connections})
        if command[:2] == ["models", "test"]:
            self.argv.append(command)
            return outcome(0, {"ok": True})
        if command[:2] == ["fleet", "list"]:
            self.argv.append(command)
            return outcome(0, {"fleets": [], "active_fleet_id": None})
        return super().capture(args, **kwargs)

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        command = list(args)
        self.terminal.append(command)
        if command[:2] == ["models", "add"]:
            self.connections.append({"id": command[2], "kind": "local-model", "endpoint_id": command[command.index("--endpoint") + 1]})
            return outcome(0, {})
        raise AssertionError(f"unexpected terminal command {command}")


class ServerReplaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_terminal(self, replies: list[tuple[str, str]], *, choice: str = "upgrade", runner: Runner | None = None) -> tuple[str, Runner, list[str]]:
        """Both steps at a terminal.  Each prompt is answered by the first reply whose words it contains; an unexpected prompt stops the run."""
        runner = runner or Runner()
        out = io.StringIO()
        asked: list[str] = []

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            if len(asked) > 60:
                raise EOFError("too many prompts")
            for words, reply in replies:
                if words in prompt:
                    return reply
            return "x"          # anything not expected: leave setup
        session = sw.Session(steps=steps_module.local_model_steps(fake_resolver([]))[:2], look=sw.Look(styled=False), out=out, err=io.StringIO(),
                             state_root=self.root, runner=runner, answers=None, interactive=True, read_line=read_line, existing_choice=choice)
        try:
            sw.run_wizard(session)
        except (EOFError, StopIteration):
            pass
        return out.getvalue(), runner, asked

    LIMITS = [("Context window", "65536"), ("Most tokens", "8192"), ("Max risk", ""), ("Slots", ""), ("Capability tier", "")]      # the developer role is tested, not asked

    def replace_answers(self, address: str) -> list[tuple[str, str]]:
        return [("Keep it, or change it", "change"), (f"Retire the model server '{PRIMARY}'", "yes"), (f"Retire the model server '{SECOND}'", "yes"),
                (f"Retire '{SECOND}'?", "yes"), ("Add a new model server in this step", "yes"), ("A short name for this model server", NEW),
                ("Type change to edit one of these names", ""), ("Also use this server for the jobs", "no"), ("Address of the model server", address),
                *self.LIMITS, ("Type the number of your choice", "2"), ("Add this model server?", "yes")]

    def test_an_upgrade_change_retires_what_it_can_says_what_it_did_not_and_adds_the_new_server(self) -> None:
        text, runner, asked = self.run_terminal(self.replace_answers(f"127.0.0.1:{PORTS[NEW]}"))
        declared = [row["endpoint_id"] for row in runner.endpoints]
        self.assertNotIn(SECOND, declared, text)                                  # retired, with its own plan and yes
        self.assertIn(f"Retired '{SECOND}'.", text)
        self.assertIn(f"'{PRIMARY}' was NOT retired and is still declared", text)    # refused: said plainly, with how
        self.assertIn(NEW, declared, text)
        self.assertEqual(f"http://127.0.0.1:{PORTS[NEW]}/v1", next(row["url"] for row in runner.endpoints if row["endpoint_id"] == NEW))
        self.assertIn("recorded as unspecified", text)
        self.assertIn("forgecommand model change --endpoint example-new", text)
        # the model-connection step uses the server just added, labels the other, and asks nothing
        self.assertFalse(any("Which model server is this step about" in line or "Type its number" in line for line in asked), asked)
        self.assertIn(f"This step is about the model server '{NEW}', added just now.", text)
        self.assertIn(f"{PRIMARY} (not the primary; not in any Fleet)", text)     # the fixture rows carry no primary flag
        self.assertEqual([["models", "add", NEW, "--kind", "local-model", "--endpoint", NEW]], runner.terminal)

    def test_the_upgrade_says_it_keeps_the_servers_and_how_to_change_them_before_it_asks(self) -> None:
        text, runner, asked = self.run_terminal([("Keep it, or change it", "keep")])
        before_question = text[:text.index("Keep leaves it")]
        self.assertIn("Upgrade keeps the declared model servers as they are", before_question)
        self.assertIn("Choose change to retire or replace one in this step", before_question)
        self.assertEqual([PRIMARY, SECOND], [row["endpoint_id"] for row in runner.endpoints])

    def test_a_second_declaration_of_a_declared_address_is_refused_naming_the_server(self) -> None:
        for choice, address in (("repair", f"http://127.0.0.1:{PORTS[PRIMARY]}/v1/"), ("upgrade", f"http://127.0.0.1:{PORTS[PRIMARY]}")):
            replies = [(f"Retire the model server '{PRIMARY}'", "no"), (f"Retire the model server '{SECOND}'", "no"), *self.replace_answers(address)]
            if choice == "repair":
                replies = [("A short name for this model server", NEW), *replies]
            text, runner, _asked = self.run_terminal(replies, choice=choice)
            self.assertEqual([PRIMARY, SECOND], [row["endpoint_id"] for row in runner.endpoints], f"{choice}: {text}")
            self.assertIn(f"is already declared as the model server '{PRIMARY}'", text)
            self.assertIn("forgecommand model change --endpoint example-primary", text)

    def test_retire_answers_on_an_unattended_upgrade_are_named_as_not_done(self) -> None:
        out = io.StringIO()
        answers = sw.Answers(confirmations={"model-server": True}, inputs={"model-server": {f"retire_{SECOND}": True}})
        runner = Runner()
        session = sw.Session(steps=steps_module.local_model_steps(fake_resolver([]))[:1], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root,
                             runner=runner, answers=answers, interactive=False, existing_choice="upgrade")
        sw.run_wizard(session)
        self.assertIn(f"'{SECOND}' was NOT retired", out.getvalue())
        self.assertEqual([PRIMARY, SECOND], [row["endpoint_id"] for row in runner.endpoints])


if __name__ == "__main__":
    unittest.main()
