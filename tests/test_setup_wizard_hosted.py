"""FC-41.1d2b: the setup wizard's optional hosted API steps, and the served-model choice of the model-server step.

Fake-runner tests pin the arguments the steps build and the skip path; the real-command tests run the installed commands in a scratch controller
root (never the live controller, no outside network) to pin that a forged record or answers file cannot make a hosted step look done, that a
key's value is typed only at the command's own hidden prompt, and that it appears nowhere else.
"""
from __future__ import annotations

import fcntl
import io
import json
import os
import pty
import shutil
import subprocess
import sys
import termios
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from forgecommand.adapter_builtins import HOSTED_APIS
from tests.test_setup_wizard_models import DIGEST, RealWorld, FakeRunner, ModelServer, Terminal, outcome

SENTINEL_ONE = "sentinel-key-AAAA1111zzzz"
SENTINEL_TWO = "sentinel-key-BBBB2222yyyy"
HOSTED_ANSWERS = {"hosted": True, "key_name": "hosted-1", "host": "api.example.test", "connection_id": "hosted-1", "api": "openai-chat",
                  "base_url": "https://api.example.test/v1", "model": "example-model"}
DRIVER = ("import shutil, sys\nfrom forgecommand import setup_wizard as sw\nsw.CommandRunner.executable = lambda self: [shutil.which('forgecommand', path=self.environment.get('PATH'))]   # FC-49b: the test's fake on its PATH\nfrom forgecommand import setup_wizard_steps as st\n"
          "chosen = {'all': st.hosted_steps(), 'cloud': st.hosted_steps()[:1], 'key': st.hosted_steps()[1:2], 'conn': st.hosted_steps()[2:],\n"
          "          'keyconn': st.hosted_steps()[1:], 'server': st.local_model_steps()[:1]}[sys.argv[4]]\n"
          "sys.exit(sw.run_from_arguments(resume=sys.argv[2] == 'resume', answers_path=sys.argv[3] or None, plain=True, state_root=sys.argv[1], steps=chosen))\n")


LIMITS = {"context_capacity": 65536, "output_limit": 8192, "developer_role": "yes"}      # the server's limits are always asked (FC-46l)


class SettingsRunner(FakeRunner):
    """Adds ``settings show`` and a terminal-run ``settings set`` to the fake runner."""

    def __init__(self) -> None:
        super().__init__()
        self.cloud = "off"
        self.terminal: list[list[str]] = []

    def capture(self, args: Sequence[str], **kwargs: Any) -> sw.CommandOutcome:
        if list(args)[:2] == ["settings", "show"]:
            self.argv.append(list(args))
            return outcome(0, {"cloud": {"state": self.cloud}})
        return super().capture(args, **kwargs)

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        self.terminal.append(list(args))
        self.cloud = "on"
        return outcome(0)


class ModelsAreSeveral(FakeRunner):
    def capture(self, args: Sequence[str], **kwargs: Any) -> sw.CommandOutcome:
        command = list(args)
        if command[:3] == ["setup", "endpoint", "add"] and "--plan" in command and "--served-model-id" not in command:
            self.argv.append(command)
            return outcome(1, {"error": {"code": "SETUP_ENDPOINT_UNREACHABLE", "message": "The model server could not be read.",
                                         "why": "Reason: the server lists 2 models (model-a, model-b) and the endpoint serves one of them; pass --model ID"}})
        if command[:3] == ["setup", "endpoint", "add"] and "--plan" in command:
            self.argv.append(command)
            chosen = command[command.index("--served-model-id") + 1]
            entry = {"endpoint_id": command[3], "url": command[command.index("--url") + 1], "served_model_id": chosen, "model_roles": ["implementation"]}
            return outcome(4, {"status": "PLAN", "digest": DIGEST, "changes": {"inference_endpoints": {"before": None, "after": {"endpoints": [entry]}}}})
        return super().capture(args, **kwargs)


class FakeRunTests(unittest.TestCase):
    def run_steps(self, steps: Sequence[sw.Step], runner: sw.CommandRunner, *, answers: sw.Answers | None = None, replies: list[str] | None = None) -> tuple[str, int]:
        import tempfile
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as root:
            lines = iter(replies or [])
            session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=Path(root), runner=runner, answers=answers,
                                 interactive=answers is None, read_line=None if answers is not None else (lambda prompt: (out.write(prompt), next(lines))[1]))
            code = sw.run_wizard(session)
            return out.getvalue(), code

    def test_the_apis_the_wizard_offers_are_exactly_the_commands(self) -> None:
        self.assertEqual(tuple(HOSTED_APIS), steps_module.HOSTED_APIS)

    def test_without_the_hosted_choice_every_hosted_step_passes_saying_it_was_skipped_and_no_command_runs(self) -> None:
        for label, answers, replies in (("default in a file", sw.Answers(confirmations={}, inputs={}), None),
                                        ("false in a file", sw.Answers(confirmations={}, inputs={"cloud-on": {"hosted": False}}), None),
                                        ("interactive no", None, [""])):
            runner = SettingsRunner()
            text, code = self.run_steps(steps_module.hosted_steps(), runner, answers=answers, replies=replies)
            self.assertEqual(4, text.count("Done: Skipped by your choice"), label)
            self.assertNotIn("Not done", text, label)
            self.assertEqual([], runner.argv + runner.terminal, label)

    def test_the_question_is_asked_once_for_all_three_steps_and_says_no_by_default(self) -> None:
        runner = SettingsRunner()
        text, _code = self.run_steps(steps_module.hosted_steps(), runner, replies=["1"])
        self.assertEqual(1, text.count("Also use a cloud model for planning and review?"))

    def test_cloud_on_says_what_leaves_the_machine_and_hands_the_terminal_to_the_command_without_yes(self) -> None:
        runner = SettingsRunner()
        text, _code = self.run_steps(steps_module.hosted_steps()[:1], runner, replies=["3"])
        self.assertIn("send code and prompts away from this machine, to the cloud model's host", text)
        self.assertEqual([["settings", "set", "cloud.connections", "on", "--reason", "turned on by the setup wizard to connect a cloud model"]], runner.terminal)
        self.assertIn("Done: Cloud connections are on.", text)
        self.assertTrue(steps_module.hosted_steps()[0].never_in_answers)
        for step in steps_module.hosted_steps()[1:]:
            self.assertFalse(step.never_in_answers)

    def test_the_air_gapped_lock_is_not_removed_by_the_wizard(self) -> None:
        runner = SettingsRunner()
        runner.cloud = "locked"
        text, _code = self.run_steps(steps_module.hosted_steps()[:1], runner, replies=["3", "3"])
        self.assertEqual([], runner.terminal)
        self.assertIn("air-gapped lock", text)

    def test_a_server_that_lists_several_models_is_asked_which_and_planned_again_with_the_flag(self) -> None:
        for reply, label in (("model-b", "by name"), ("2", "by number")):
            runner = ModelsAreSeveral()
            answers = sw.Answers(confirmations={"model-server": True}, inputs={"model-server": {"endpoint_id": "local-1", "server": "127.0.0.1:8123", "served_model_id": reply, **LIMITS}})
            text, _code = self.run_steps(steps_module.local_model_steps()[:1], runner, answers=answers)
            plans = [command for command in runner.argv if "--plan" in command]
            self.assertEqual(2, len(plans), label)
            self.assertNotIn("--served-model-id", plans[0], label)
            self.assertEqual("model-b", plans[1][plans[1].index("--served-model-id") + 1], label)
            confirm = next(command for command in runner.argv if "--confirm" in command)
            self.assertEqual("model-b", confirm[confirm.index("--served-model-id") + 1], label)
            self.assertIn("  1) model-a", text)
            self.assertIn("  2) model-b", text)

    def test_a_server_that_lists_several_models_stops_for_a_person_when_the_file_does_not_choose(self) -> None:
        runner = ModelsAreSeveral()
        answers = sw.Answers(confirmations={"model-server": True}, inputs={"model-server": {"endpoint_id": "local-1", "server": "127.0.0.1:8123", **LIMITS}})
        text, code = self.run_steps(steps_module.local_model_steps()[:1], runner, answers=answers)
        self.assertNotEqual(0, code)
        self.assertIn("no answer 'served_model_id'", text)
        self.assertEqual([], [command for command in runner.argv if "--confirm" in command])


class TwoModelServer(ModelServer):
    def do_GET(self) -> None:       # noqa: N802
        body = json.dumps({"data": [{"id": "model-a"}, {"id": "model-b"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class HostedWorld(RealWorld):
    def setUp(self) -> None:
        super().setUp()
        self.init_database()

    def init_database(self) -> None:
        from forgecommand.config import Settings
        from forgecommand.database import Database
        Database(Settings.from_root(self.controller_root).database).migrate(explicit_upgrade=False)

    def wizard(self, answers: Path | None, which: str, *, resume: bool = True) -> tuple[int, str]:
        done = subprocess.run([sys.executable, "-c", DRIVER, str(self.state_root), "resume" if resume else "start", str(answers or ""), which], env=self.env(), cwd=self.base,
                              capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
        return done.returncode, done.stdout + done.stderr

    def forge_hosted_record(self) -> None:
        self.state_root.mkdir(exist_ok=True, mode=0o700)
        record = {"schema_version": "1.0", "reached_step": "hosted-connection", "steps": {name: {"input_digest": "0" * 64} for name in ("cloud-on", "hosted-key", "hosted-connection")}}
        (self.state_root / "wizard.json").write_text(json.dumps(record))
        (self.state_root / "wizard.json").chmod(0o600)

    def cloud_state(self) -> str:
        return str(self.command("settings", "show")[1]["cloud"]["state"])


class RealServedModelTests(HostedWorld):
    handler = TwoModelServer

    def test_the_real_refusal_for_several_models_is_read_and_the_chosen_model_is_declared(self) -> None:
        self.forge_record()
        answers = self.write_answers({"model-server": {"endpoint_id": "local-1", "server": f"127.0.0.1:{self.port}", "served_model_id": "model-b", **LIMITS}}, {"model-server": True})
        code, text = self.wizard(answers, "server")
        self.assertNotEqual(0, code)         # only one step ran, so the run is not complete
        self.assertIn("Done: The model server 'local-1' is declared", text)
        self.assertEqual(["model-b"], [item["served_model_id"] for item in self.endpoints()])
        plans = [command for command in self.argv_words() if "--plan" in command]
        self.assertEqual([False, True], ["--served-model-id" in command for command in plans])
        self.assert_no_yes_flag()


class ForgedHostedStateTests(HostedWorld):
    def test_an_answers_file_asking_for_hosted_stops_at_cloud_on_with_the_resume_command_and_cloud_stays_off(self) -> None:
        self.forge_hosted_record()
        answers = self.write_answers({"cloud-on": HOSTED_ANSWERS, "hosted-key": HOSTED_ANSWERS, "hosted-connection": HOSTED_ANSWERS},
                                     {"cloud-on": True, "hosted-key": True, "hosted-connection": True})
        code, text = self.wizard(answers, "all")
        self.assertNotEqual(0, code)
        self.assertIn("Not done: Cloud connections are off", text)
        self.assertIn("Needs you: this step is never run from an answers file", text)
        self.assertIn("setup wizard --resume", text)
        self.assertNotIn("Step 2 of 3", text)
        self.assertEqual("off", self.cloud_state())
        self.assertEqual([], [command for command in self.argv_words() if command[:1] == ["settings"] and "set" in command])
        self.assert_no_yes_flag()

    def test_a_forged_record_cannot_make_the_key_or_the_connection_look_done_and_a_file_never_supplies_a_key(self) -> None:
        self.forge_hosted_record()
        answers = self.write_answers({"hosted-key": HOSTED_ANSWERS}, {"hosted-key": True})
        code, text = self.wizard(answers, "key")
        self.assertNotEqual(0, code)
        self.assertIn("Not done: No stored key called 'hosted-1' exists yet.", text)
        self.assertIn("typed at a hidden prompt at a terminal and never read from a file", text)
        self.assertEqual([], [command for command in self.argv_words() if command[:2] == ["secrets", "add"]])
        answers = self.write_answers({"hosted-connection": HOSTED_ANSWERS}, {"hosted-connection": True})
        code, text = self.wizard(answers, "conn")
        self.assertNotEqual(0, code)
        self.assertIn("Not done: No model connection called 'hosted-1' exists yet.", text)
        self.assertIn("Needs you: the answers file does not confirm adding the model connection 'hosted-1'", text)
        self.assertIn('"confirm_connection": "hosted-1"', text)
        self.assertEqual([], [command for command in self.argv_words() if command[:2] == ["models", "add"]])
        self.assertFalse((self.command("models", "list")[1] or {}).get("connections"))
        self.assert_no_yes_flag()


def ctty() -> None:
    """Make the pseudo-terminal the child's controlling terminal, so a hidden prompt is a real one."""
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


class KeyTerminal(Terminal):
    def __init__(self, argv: list[str], env: dict[str, str], cwd: Path) -> None:
        self.master, slave = pty.openpty()
        self.process = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=env, cwd=cwd, close_fds=True, preexec_fn=ctty)
        os.close(slave)
        self.text = ""


class SecretNeverHeldTests(HostedWorld):
    def type_key(self, sentinel: str, host: str) -> tuple[int, str]:
        script = [(r"Your choice \(1, 2 or 3\) \[1\]: $", "3"),
                  (r"short name for the stored key.*: $", ""),
                  (r"Type its number.*: $", "1"),
                  (r"https address, for example.*: $", f"https://{host}/v1"),
                  (r"Value of the key `hosted-1` \(it is not shown\): $", sentinel),
                  (r"\[y/N\] $", "y") if host == "api.example.test" else (r"Choose R, C, X or S: $", "3")]
        terminal = KeyTerminal([sys.executable, "-c", DRIVER, str(self.state_root), "start", "", "key"], self.env(), self.base)
        return terminal.run(script)

    def files_with(self, sentinel: str) -> list[str]:
        found = []
        for path in self.base.rglob("*"):
            if path.is_file() and sentinel.encode() in path.read_bytes() and path != self.argv_log.with_name("never"):
                found.append(str(path.relative_to(self.base)))
        return found

    def test_two_runs_that_differ_only_in_the_key_give_identical_records_and_the_key_is_held_nowhere_but_the_store(self) -> None:
        records: list[bytes] = []
        for sentinel in (SENTINEL_ONE, SENTINEL_TWO):
            code, text = self.type_key(sentinel, "api.example.test")
            self.assertNotEqual(0, code, text[-600:])          # only the key step ran; the run is not complete
            self.assertIn("Done: The stored key 'hosted-1' exists and may be sent only to api.example.test.", text)
            self.assertNotIn(sentinel, text)
            record = json.loads((self.state_root / "wizard.json").read_bytes())
            record.pop("install_started_at")                    # QF-1: when this install began (a time, not the key)
            records.append(json.dumps(record, sort_keys=True).encode())
            shown = self.command("secrets", "list")[1]["keys"]
            self.assertEqual([("hosted-1", ["api.example.test"], "encrypted")], [(item["name"], item["hosts"], item["source"]) for item in shown])
            self.assertNotIn(sentinel, json.dumps(shown))
            for command in self.argv_words():
                self.assertNotIn(sentinel, " ".join(command))
            self.assertEqual([], self.files_with(sentinel))     # not in the record, the wizard's files, the configuration, or the key store's database (which is ciphertext)
            self.assertEqual([["secrets", "add", "hosted-1", "--source", "encrypted", "--host", "api.example.test"]], [c for c in self.argv_words() if c[:2] == ["secrets", "add"]])
            shutil.rmtree(self.state_root)
            shutil.rmtree(self.controller_root / ".runtime")
            (self.controller_root / ".runtime" / "state").mkdir(parents=True, mode=0o700)
            self.init_database()
            self.argv_log.unlink()
        self.assertEqual(records[0], records[1])
        self.assertNotIn(SENTINEL_ONE.encode(), records[0])

    def test_a_refused_key_command_shows_and_records_nothing_of_the_value(self) -> None:
        code, text = self.type_key(SENTINEL_ONE, "not a host")       # the command reads the value, then refuses the host
        self.assertNotEqual(0, code)
        self.assertIn("Failed:", text)
        self.assertNotIn(SENTINEL_ONE, text)
        for command in self.argv_words():
            self.assertNotIn(SENTINEL_ONE, " ".join(command))
        self.assertEqual([], self.files_with(SENTINEL_ONE))
        self.assertEqual([], (self.command("secrets", "list")[1] or {}).get("keys"))


if __name__ == "__main__":
    unittest.main()
