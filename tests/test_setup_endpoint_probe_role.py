"""RC-SERVER-LIMITS (issue 174): the developer message role is tested, not asked.

``probe_developer_role`` sends one tiny request and reads the answer; ``setup endpoint probe-role`` says the result; ``setup endpoint add`` at a terminal and the
wizard's model server step use it and ask only when it cannot decide.  Every request here goes through an injected ``post`` and ``catalog``: no socket is opened.
"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from forgecommand import cli, model_change as mc
from forgecommand import setup_endpoint as se
from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from forgecommand.model_change import ModelChangeRefusal
from tests.test_setup_endpoint import World, seams
from tests.test_setup_wizard_models import FakeRunner, fake_resolver, outcome

URL = "http://127.0.0.1:8000/v1"
GOOD = json.dumps({"choices": [{"message": {"role": "assistant", "content": "ok"}}]}).encode()


class Posts:
    """A fake ``post``: records what was sent and answers with a fixed status, a fixed body or an exception."""

    def __init__(self, status: int = 200, body: bytes = GOOD, error: Exception | None = None) -> None:
        self.status, self.body, self.error = status, body, error
        self.calls: list[tuple[str, dict[str, Any], float]] = []

    def __call__(self, url: str, payload: bytes, timeout: float) -> tuple[int, bytes]:
        self.calls.append((url, json.loads(payload), timeout))
        if self.error is not None:
            raise self.error
        return self.status, self.body


def one_model(_url: str) -> list[str]:
    return ["example-model"]


class TheProbe(unittest.TestCase):
    def probe(self, post: Posts, *, models: tuple[str, ...] = ("example-model",), url: str = URL, served: str | None = None) -> tuple[str, str]:
        return se.probe_developer_role(url, served, catalog=lambda _u: list(models), post=post)

    def test_a_normal_answer_is_yes_and_the_request_is_one_tiny_developer_message(self) -> None:
        post = Posts()
        result, reason = self.probe(post)
        self.assertEqual("yes", result)
        self.assertTrue(reason)
        (target, sent, timeout), = post.calls
        self.assertEqual("http://127.0.0.1:8000/v1/chat/completions", target)
        self.assertEqual("example-model", sent["model"])
        self.assertEqual(["developer"], [message["role"] for message in sent["messages"]])
        self.assertEqual({"model", "messages", "max_tokens"}, set(sent))
        self.assertLessEqual(timeout, 10.0)

    def test_a_refusal_with_a_client_error_is_no(self) -> None:
        result, reason = self.probe(Posts(400, b'{"error": "unknown role"}'))
        self.assertEqual("no", result)
        self.assertIn("400", reason)

    def test_a_server_error_is_no(self) -> None:
        result, reason = self.probe(Posts(500, b"boom"))
        self.assertEqual("no", result)
        self.assertIn("500", reason)

    def test_a_timeout_is_unknown(self) -> None:
        self.assertEqual("unknown", self.probe(Posts(error=TimeoutError()))[0])

    def test_no_answer_at_all_is_unknown(self) -> None:
        self.assertEqual("unknown", self.probe(Posts(error=ConnectionRefusedError()))[0])

    def test_a_redirect_is_unknown_and_not_followed(self) -> None:
        post = Posts(302, b"")
        self.assertEqual("unknown", self.probe(post)[0])
        self.assertEqual(1, len(post.calls), "one request, never a second to the redirect target")

    def test_an_answer_that_is_not_a_chat_reply_is_unknown(self) -> None:
        self.assertEqual("unknown", self.probe(Posts(200, b"<html>hello</html>"))[0])
        self.assertEqual("unknown", self.probe(Posts(200, b'{"detail": "fine"}'))[0])

    def test_several_models_and_none_named_is_unknown_without_a_request(self) -> None:
        post = Posts()
        result, reason = self.probe(post, models=("model-a", "model-b"))
        self.assertEqual("unknown", result)
        self.assertIn("several", reason)
        self.assertEqual([], post.calls)

    def test_a_named_model_is_used_when_the_server_lists_several(self) -> None:
        post = Posts()
        result, _reason = self.probe(post, models=("model-a", "model-b"), served="model-b")
        self.assertEqual("yes", result)
        self.assertEqual("model-b", post.calls[0][1]["model"])

    def test_an_unreadable_model_list_is_unknown_without_a_request(self) -> None:
        def broken(_url: str) -> list[str]:
            raise OSError("no list")
        post = Posts()
        self.assertEqual("unknown", se.probe_developer_role(URL, None, catalog=broken, post=post)[0])
        self.assertEqual([], post.calls)

    def test_https_is_unknown_without_a_request(self) -> None:
        post = Posts()
        result, reason = self.probe(post, url="https://127.0.0.1:8443/v1")
        self.assertEqual("unknown", result)
        self.assertIn("https", reason)
        self.assertEqual([], post.calls)

    def test_a_public_address_is_refused_as_in_add_and_nothing_is_sent(self) -> None:
        post = Posts()
        with self.assertRaises(ModelChangeRefusal):
            self.probe(post, url="http://8.8.8.8:8000/v1")
        self.assertEqual([], post.calls)


class TheCommand(World):
    def test_probe_role_prints_the_result_and_reason_and_changes_nothing(self) -> None:
        before = self.config.read_bytes()
        with patch.object(se, "role_probe", lambda url, served=None: ("yes", "The server answered the test message normally.")):
            status, result = self.run_cli("setup", "endpoint", "probe-role", "--url", URL)
        self.assertEqual(0, status, result)
        self.assertEqual({"result": "yes", "reason": "The server answered the test message normally."}, result)
        self.assertEqual(before, self.config.read_bytes())

    def test_the_named_model_reaches_the_probe(self) -> None:
        seen: list[tuple[str, str | None]] = []

        def fake(url: str, served: str | None = None) -> tuple[str, str]:
            seen.append((url, served))
            return "no", "The server answered the test message with an error (status 400)."
        with patch.object(se, "role_probe", fake):
            status, result = self.run_cli("setup", "endpoint", "probe-role", "--url", URL, "--served-model-id", "model-b")
        self.assertEqual(0, status, result)
        self.assertEqual("no", result["result"])
        self.assertEqual([(URL, "model-b")], seen)


class AddAtATerminal(World):
    def add_at(self, *extra: str, terminal: bool, answers: tuple[str, ...] = (), probe: tuple[str, str] = ("yes", "ok")) -> tuple[int, dict, list[str], str, list[str]]:
        asked: list[str] = []
        probed: list[str] = []

        def ask(prompt: str) -> str:
            asked.append(prompt)
            return answers[len(asked) - 1]

        def fake(url: str, served: str | None = None) -> tuple[str, str]:
            probed.append(url)
            return probe
        out, err = io.StringIO(), io.StringIO()       # run_cli keeps its own stderr, so the command runs here to read what it says
        with (patch.object(mc, "default_seams", lambda: seams()), patch.object(se, "_at_a_terminal", lambda: terminal), patch("builtins.input", ask),
              patch.object(se, "role_probe", fake), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            status = cli.main(["--root", str(self.root), "--json", "setup", "endpoint", "add", "m1", "--url", URL, *extra, "--plan"])
        return status, json.loads(out.getvalue()), asked, err.getvalue(), probed

    def test_a_yes_is_said_and_the_role_is_not_asked(self) -> None:
        status, plan, asked, said, probed = self.add_at("--context-capacity", "65536", "--max-output-tokens", "8192", terminal=True)
        self.assertEqual(4, status, plan)
        self.assertEqual([], asked)
        self.assertEqual([URL], probed)
        self.assertIn(se.ROLE_ACCEPTED_LINE, said)

    def test_a_no_is_said_and_recorded(self) -> None:
        status, plan, asked, said, _probed = self.add_at("--context-capacity", "65536", "--max-output-tokens", "8192", terminal=True, probe=("no", "refused"))
        self.assertEqual(4, status, plan)
        self.assertEqual([], asked)
        self.assertIn(se.ROLE_REFUSED_LINE, said)
        _s, given = self.add("m1", URL, "--context-capacity", "65536", "--max-output-tokens", "8192", "--developer-role", "no", "--plan")
        self.assertEqual(given["digest"], plan["digest"], "the tested answer gives the same plan as the flag")

    def test_unknown_explains_the_role_and_asks_only_that_question(self) -> None:
        status, plan, asked, said, _probed = self.add_at("--context-capacity", "65536", "--max-output-tokens", "8192", terminal=True, answers=("no",), probe=("unknown", "no answer"))
        self.assertEqual(4, status, plan)
        self.assertEqual(1, len(asked))
        self.assertIn("--developer-role", asked[0])
        self.assertIn(se.ROLE_UNSURE_LINE, said)
        self.assertIn("no, which is always safe", said)

    def test_the_flag_wins_and_no_test_runs(self) -> None:
        status, plan, asked, said, probed = self.add_at("--context-capacity", "65536", "--max-output-tokens", "8192", "--developer-role", "no", terminal=True)
        self.assertEqual(4, status, plan)
        self.assertEqual([], probed)
        self.assertEqual([], asked)
        self.assertEqual("", said)

    def test_without_a_terminal_nothing_is_tested_and_the_refusal_names_the_option(self) -> None:
        status, result, asked, _said, probed = self.add_at(terminal=False)
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_LIMITS_MISSING", result["error"]["code"])
        self.assertIn("--developer-role", json.dumps(result))
        self.assertEqual([], probed)
        self.assertEqual([], asked)


class ProbeRunner(FakeRunner):
    """The model step's fake runner, with the probe's answer set by the test."""

    def __init__(self, result: str) -> None:
        super().__init__()
        self.result = result

    def capture(self, args: Any, **kwargs: Any) -> sw.CommandOutcome:
        command = list(args)
        if command[:3] == ["setup", "endpoint", "probe-role"]:
            self.argv.append(command)
            return outcome(0, {"result": self.result, "reason": "test"})
        return super().capture(args, **kwargs)


class TheWizardStep(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_step(self, result: str, **extra: str | int) -> tuple[int, str, ProbeRunner]:
        runner = ProbeRunner(result)
        out = io.StringIO()
        inputs: dict[str, str | int | bool] = {"endpoint_id": "local-1", "server": "127.0.0.1:8123", "context_capacity": 65536, "output_limit": 8192, **extra}
        answers = sw.Answers(confirmations={"model-server": True}, inputs={"model-server": inputs})
        session = sw.Session(steps=steps_module.local_model_steps(fake_resolver([]))[:1], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root,
                             runner=runner, answers=answers, interactive=False)
        return sw.run_wizard(session), out.getvalue(), runner

    @staticmethod
    def probes(runner: ProbeRunner) -> list[list[str]]:
        return [command for command in runner.argv if command[:3] == ["setup", "endpoint", "probe-role"]]

    @staticmethod
    def role_flag(runner: ProbeRunner) -> list[str]:
        return [command[command.index("--developer-role") + 1] for command in runner.argv if command[:3] == ["setup", "endpoint", "add"] and "--plan" in command]

    def test_a_yes_is_said_and_recorded(self) -> None:
        _code, text, runner = self.run_step("yes")
        self.assertIn("Done: The model server 'local-1' is declared", text)
        self.assertEqual(1, len(self.probes(runner)))
        self.assertIn(se.ROLE_ACCEPTED_LINE, text)
        self.assertEqual(["yes"], self.role_flag(runner))

    def test_a_no_is_said_and_recorded(self) -> None:
        _code, text, runner = self.run_step("no")
        self.assertIn("Done: The model server 'local-1' is declared", text)
        self.assertIn(se.ROLE_REFUSED_LINE, text)
        self.assertEqual(["no"], self.role_flag(runner))

    def test_the_answers_file_key_wins_and_no_test_runs(self) -> None:
        _code, text, runner = self.run_step("yes", developer_role="no")
        self.assertIn("Done: The model server 'local-1' is declared", text)
        self.assertEqual([], self.probes(runner))
        self.assertEqual(["no"], self.role_flag(runner))
        self.assertNotIn(se.ROLE_ACCEPTED_LINE, text)

    def test_when_the_test_cannot_decide_it_says_so_and_the_answers_file_must_give_the_key(self) -> None:
        code, text, runner = self.run_step("unknown")
        self.assertNotEqual(0, code, text)
        self.assertIn(se.ROLE_UNSURE_LINE, text)
        self.assertEqual([], [command for command in runner.argv if command[:3] == ["setup", "endpoint", "add"]], "nothing is added on a guess")


if __name__ == "__main__":
    unittest.main()
