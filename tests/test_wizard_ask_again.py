"""A wrong typed word at a fixed-choice prompt is asked again at a terminal, with the allowed choices in one short line.

From an answers file the same wrong word still refuses (asking again would wait for nobody).  Also pinned here: the wording of the model server hints,
the configuration folder question, and that the agent tool explainer is said once however often its check runs.
"""
from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_install import Replies

# The steps' own helpers, bound once so the private-name lint count grows by these lines only.
trust_flags = steps_module._trust_flags  # noqa: SLF001
assistant_kind = steps_module._assistant_kind  # noqa: SLF001
_server_limits = steps_module._server_limits  # noqa: SLF001


def server_limits(context: sw.StepContext) -> list[str]:
    """The limits step with no model server to test: the runner here finds no command, so the developer role test cannot decide and the person is asked."""
    return _server_limits(context, "http://127.0.0.1:8000/v1")


DEFAULT_LIMITS = ["--max-risk", "LOW", "--slots", "1", "--tier", "basic"]      # what the three newer questions give when Enter accepts each default
repository_visibility = steps_module._repository_visibility  # noqa: SLF001
create_folder = steps_module._create_folder  # noqa: SLF001
agent_program_step = steps_module._agent_program_step  # noqa: SLF001
SERVER_HINT = steps_module._SERVER_HINT  # noqa: SLF001
CONTEXT_PROMPT = steps_module._CONTEXT_PROMPT  # noqa: SLF001
OUTPUT_PROMPT = steps_module._OUTPUT_PROMPT  # noqa: SLF001
server_target = steps_module._server_target  # noqa: SLF001
configure_inputs = steps_module._configure_inputs  # noqa: SLF001
BACK_HINT = "(type back to start this step again)"

STEP = sw.Step(name="probe", title="probe", phase="x", check=lambda _c: sw.FactResult(True, ""), act=lambda _c: None)
FINGERPRINT = "ab" * 32


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.out = io.StringIO()

    def terminal(self, *replies: str, path: str = "") -> tuple[sw.StepContext, Replies]:
        replies_in = Replies(*replies)
        session = sw.Session(steps=(STEP,), look=sw.Look(styled=False), out=self.out, err=io.StringIO(), state_root=self.root,
                             runner=sw.CommandRunner({"PATH": path, "HOME": str(self.root)}), answers=None, interactive=True, read_line=replies_in)
        return sw.StepContext(session, STEP), replies_in

    def from_file(self, **inputs: str) -> sw.StepContext:
        session = sw.Session(steps=(STEP,), look=sw.Look(styled=False), out=self.out, err=io.StringIO(), state_root=self.root, runner=sw.CommandRunner({"PATH": ""}),
                             answers=sw.Answers(confirmations={}, inputs={"probe": inputs}), interactive=False)
        return sw.StepContext(session, STEP)


class AskAgain(Base):
    def test_a_wrong_trust_word_is_asked_again(self) -> None:
        context, replies = self.terminal("bogus", "fingerprint", FINGERPRINT)
        self.assertEqual(["--fingerprint", FINGERPRINT], trust_flags(context))
        self.assertEqual(3, len(replies.prompts))
        self.assertIn("Please type 1, 2, 3, 4, fingerprint, pem, ca-pem or discover.", self.out.getvalue())

    def test_a_wrong_trust_word_in_an_answers_file_still_refuses(self) -> None:
        with self.assertRaises(sw.WizardError) as caught:
            trust_flags(self.from_file(tls_trust="bogus"))
        self.assertIn("is not one of the ways to trust the server", str(caught.exception))

    def test_a_wrong_agent_kind_is_asked_again(self) -> None:
        kinds = steps_module.assistant_kinds()
        context, replies = self.terminal("99", "1")
        self.assertEqual(kinds[0], assistant_kind(context))
        self.assertEqual(2, len(replies.prompts))
        self.assertIn(f"Please type a number from 1 to {len(kinds)}.", self.out.getvalue())

    def test_a_wrong_agent_kind_in_an_answers_file_still_refuses(self) -> None:
        with self.assertRaises(sw.WizardError) as caught:
            assistant_kind(self.from_file(agent_kind="99"))
        self.assertIn("is not one of the agent programs", str(caught.exception))

    def test_a_wrong_developer_role_is_asked_again(self) -> None:
        context, replies = self.terminal("65536", "8192", "maybe", "no", "", "", "")
        self.assertEqual(["--context-capacity", "65536", "--max-output-tokens", "8192", "--developer-role", "no", *DEFAULT_LIMITS], server_limits(context))
        self.assertEqual(7, len(replies.prompts))
        self.assertIn("Please type yes or no.", self.out.getvalue())

    def test_a_wrong_max_risk_slots_or_tier_is_asked_again(self) -> None:
        context, replies = self.terminal("65536", "8192", "no", "extreme", "high", "0", "2", "huge", "Advanced")
        self.assertEqual(["--context-capacity", "65536", "--max-output-tokens", "8192", "--developer-role", "no", "--max-risk", "HIGH", "--slots", "2", "--tier", "advanced"],
                         server_limits(context))
        self.assertEqual(9, len(replies.prompts))
        text = self.out.getvalue()
        for line in ("Please type LOW, MEDIUM, HIGH or CRITICAL.", "Please type a whole number from 1 up.", "Please type basic, standard or advanced."):
            self.assertIn(line, text)
        self.assertIn("advanced: bounded repair and complex implementation", text)
        self.assertIn("qualification does not test it", text)

    def test_a_wrong_max_risk_slots_or_tier_in_an_answers_file_still_refuses(self) -> None:
        base = {"context_capacity": "65536", "output_limit": "8192", "developer_role": "no"}
        for extra, words in (({"max_risk": "extreme"}, "is not a risk level"), ({"slots": "0"}, "as the slots"), ({"capability_tier": "huge"}, "is not a capability tier")):
            with self.assertRaises(sw.WizardError) as caught:
                server_limits(self.from_file(**base, **extra))
            self.assertIn(words, str(caught.exception))
            self.assertIn("Nothing was changed", str(caught.exception))

    def test_a_wrong_developer_role_in_an_answers_file_still_refuses(self) -> None:
        with self.assertRaises(sw.WizardError) as caught:
            server_limits(self.from_file(context_capacity="65536", output_limit="8192", developer_role="maybe"))
        self.assertIn("Answer yes or no", str(caught.exception))

    def test_a_wrong_visibility_is_asked_again(self) -> None:
        context, replies = self.terminal("secret", "private")
        self.assertEqual("private", repository_visibility(context))
        self.assertEqual(2, len(replies.prompts))
        self.assertIn("Please type public, private or internal.", self.out.getvalue())

    def test_a_wrong_visibility_in_an_answers_file_still_refuses(self) -> None:
        with self.assertRaises(sw.WizardError) as caught:
            repository_visibility(self.from_file(repository_visibility="secret"))
        self.assertIn("The visibility must be public, private or internal", str(caught.exception))


class AskAgainChecked(Base):
    NUMBER_LINE = "Please type a whole number of tokens, for example 65536."
    ADDRESS_LINE = "Please type the address like http://192.168.1.20:8000/v1 or 192.168.1.20:8000."
    PATH_LINE = "Please type the full path, starting with /."

    def test_a_bad_context_window_is_asked_again(self) -> None:
        context, replies = self.terminal("lots", "65536", "8192", "no", "", "", "")
        self.assertEqual(["--context-capacity", "65536", "--max-output-tokens", "8192", "--developer-role", "no", *DEFAULT_LIMITS], server_limits(context))
        self.assertEqual(7, len(replies.prompts))
        self.assertEqual(1, self.out.getvalue().count(self.NUMBER_LINE))

    def test_a_bad_output_limit_is_asked_again(self) -> None:
        context, replies = self.terminal("65536", "0", "8192", "no", "", "", "")
        server_limits(context)
        self.assertEqual(7, len(replies.prompts))
        self.assertIn(self.NUMBER_LINE, self.out.getvalue())

    def test_a_bad_number_in_an_answers_file_still_refuses(self) -> None:
        with self.assertRaises(sw.WizardError) as caught:
            server_limits(self.from_file(context_capacity="lots", output_limit="8192", developer_role="no"))
        self.assertIn("must be a whole number of tokens", str(caught.exception))
        self.assertNotIn(self.NUMBER_LINE, self.out.getvalue())

    def test_a_bad_server_address_is_asked_again(self) -> None:
        context, replies = self.terminal("ftp://nowhere", "http://127.0.0.1:8000/v1")
        scheme, literal, _url = server_target(context, None)
        self.assertEqual(("http", "127.0.0.1"), (scheme, literal))
        self.assertEqual(2, len(replies.prompts))
        self.assertIn(self.ADDRESS_LINE, self.out.getvalue())

    def test_a_bad_server_address_in_an_answers_file_still_refuses(self) -> None:
        with self.assertRaises(sw.WizardError) as caught:
            server_target(self.from_file(server="ftp://nowhere"), None)
        self.assertIn("is not a web address", str(caught.exception))

    def test_the_back_hint_is_said_once_with_the_server_hint(self) -> None:
        context, _replies = self.terminal("ftp://nowhere", "http://127.0.0.1:8000/v1")
        server_target(context, None)
        self.assertEqual(1, self.out.getvalue().count(BACK_HINT))

    def test_a_relative_agent_program_is_asked_again(self) -> None:
        program = self.root / "agent-tool"
        program.write_text("#!/bin/sh\n", encoding="utf-8")
        program.chmod(0o755)
        context, replies = self.terminal("agent-tool", str(program))
        with self.assertRaises(sw.WizardError) as caught:       # the scratch session has no git on its PATH, which is asked for after the path
            configure_inputs(context)
        self.assertIn("Git was not found", str(caught.exception))
        self.assertEqual(2, len(replies.prompts))
        self.assertIn(self.PATH_LINE, self.out.getvalue())
        self.assertEqual(1, self.out.getvalue().count(BACK_HINT))

    def test_a_bad_agent_program_in_an_answers_file_still_refuses(self) -> None:
        with self.assertRaises(sw.WizardError) as caught:
            configure_inputs(self.from_file(**{steps_module._PROGRAM_KEY: "agent-tool"}))  # noqa: SLF001
        self.assertIn("must be a full path starting with /", str(caught.exception))
        self.assertNotIn(self.PATH_LINE, self.out.getvalue())


class AgentProgramAskAgain(Base):
    FULL_PATH_LINE = "Please type the full path, starting with /."
    NOT_RUNNABLE = "is not a program that can be run."
    NO_FILE = "There is no file at"

    def setUp(self) -> None:
        super().setUp()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.program = self.bin / "agent-tool"
        self.program.write_text("#!/bin/sh\n", encoding="utf-8")
        self.program.chmod(0o755)
        self.flat = self.bin / "plain-file"
        self.flat.write_text("data\n", encoding="utf-8")
        self.flat.chmod(0o644)

    def patch_check(self) -> None:
        patched = mock.patch.object(steps_module, "_read_check", return_value=sw.FactResult(True, "found"))
        patched.start()
        self.addCleanup(patched.stop)
        return patched

    def test_a_bad_path_is_asked_again_once_then_accepted(self) -> None:
        context, replies = self.terminal("/nonexistent-folder/tool", str(self.program))
        self.patch_check()
        self.assertTrue(agent_program_step().check(context).done)
        self.assertEqual(2, len(replies.prompts))
        self.assertEqual(1, self.out.getvalue().count(self.NO_FILE))
        self.assertEqual(str(self.program), context.offered("agent_program"))

    def test_a_bare_name_that_is_not_on_the_path_is_asked_again(self) -> None:
        context, replies = self.terminal("no-such-tool", "agent-tool", path=str(self.bin))
        self.patch_check()
        self.assertTrue(agent_program_step().check(context).done)
        self.assertEqual(2, len(replies.prompts))
        self.assertIn("'no-such-tool' was not found on your PATH.", self.out.getvalue())
        self.assertEqual(1, self.out.getvalue().count(self.FULL_PATH_LINE))
        self.assertEqual("agent-tool", context.offered("agent_program"))

    def test_a_name_on_the_path_is_taken_without_asking_again(self) -> None:
        context, replies = self.terminal("agent-tool", path=str(self.bin))
        self.patch_check()
        self.assertTrue(agent_program_step().check(context).done)
        self.assertEqual(1, len(replies.prompts))
        self.assertNotIn("was not found on your PATH", self.out.getvalue())

    def test_a_bad_answer_in_an_answers_file_goes_on_to_the_check_unchanged(self) -> None:
        for given in ("/nonexistent-folder/tool", "no-such-tool"):
            with self.subTest(given=given):
                patched = mock.patch.object(steps_module, "_read_check", return_value=sw.FactResult(False, "The agent program was not found or cannot be run"))
                with patched as read_check:
                    fact = agent_program_step().check(self.from_file(agent_program=given))
                self.assertFalse(fact.done)
                self.assertEqual(given, read_check.call_args.args[2])
        self.assertNotIn(self.FULL_PATH_LINE, self.out.getvalue())
        self.assertNotIn(self.NO_FILE, self.out.getvalue())

    def test_an_answer_not_starting_with_a_slash_gets_only_the_full_path_line(self) -> None:
        context, _replies = self.terminal("tools/agent-tool", str(self.program))
        self.patch_check()
        agent_program_step().check(context)
        shown = self.out.getvalue()
        self.assertIn(self.FULL_PATH_LINE, shown)
        self.assertNotIn(self.NOT_RUNNABLE, shown)
        self.assertNotIn(self.NO_FILE, shown)

    def test_a_missing_file_says_it_does_not_exist_and_not_to_start_with_a_slash(self) -> None:
        context, _replies = self.terminal("/nonexistent-folder/tool", str(self.program))
        self.patch_check()
        agent_program_step().check(context)
        shown = self.out.getvalue()
        self.assertIn("There is no file at '/nonexistent-folder/tool'.", shown)
        self.assertNotIn(self.FULL_PATH_LINE, shown)

    def test_a_file_that_cannot_be_run_says_so(self) -> None:
        context, _replies = self.terminal(str(self.flat), str(self.program))
        self.patch_check()
        agent_program_step().check(context)
        shown = self.out.getvalue()
        self.assertIn(f"{str(self.flat)!r} {self.NOT_RUNNABLE}", shown)
        self.assertNotIn(self.FULL_PATH_LINE, shown)
        self.assertNotIn(self.NO_FILE, shown)

    def test_a_long_path_is_shortened_in_the_line(self) -> None:
        long_path = "/nonexistent-folder/" + "a" * 200
        context, _replies = self.terminal(long_path, str(self.program))
        self.patch_check()
        agent_program_step().check(context)
        self.assertNotIn("a" * 100, self.out.getvalue())

    def test_the_configure_step_uses_the_same_wording(self) -> None:
        context, replies = self.terminal("tools/agent-tool", "/nonexistent-folder/tool", str(self.flat), str(self.program))
        with self.assertRaises(sw.WizardError):       # the scratch session has no git on its PATH, which is asked for after the path
            configure_inputs(context)
        shown = self.out.getvalue()
        self.assertEqual(4, len(replies.prompts))
        self.assertEqual(1, shown.count(self.FULL_PATH_LINE))
        self.assertIn("There is no file at '/nonexistent-folder/tool'.", shown)
        self.assertIn(f"{str(self.flat)!r} {self.NOT_RUNNABLE}", shown)


class Wording(Base):
    PLACE = "your model server's settings or its /v1/models answer"

    def test_the_server_hint_and_the_prompts_say_where_to_look(self) -> None:
        self.assertIn(self.PLACE, SERVER_HINT)
        for prompt in (CONTEXT_PROMPT, OUTPUT_PROMPT):
            self.assertIn(self.PLACE, prompt)
            self.assertNotIn("model list page", prompt)
        self.assertIn("context size", SERVER_HINT)
        self.assertIn("token", SERVER_HINT)

    def test_the_configuration_folder_question_says_what_the_folder_is(self) -> None:
        folder = self.root / "tool-settings"
        context, replies = self.terminal("no")
        with self.assertRaises(sw.WizardError) as caught:
            create_folder(context, folder)
        asked = replies.prompts[0]
        self.assertIn("Create it now", asked)
        self.assertIn("where your agent tool keeps its settings and saved sign-in", asked)
        self.assertIn("run it once so it makes its own", asked)
        self.assertIn("let this step create it", asked)
        self.assertIn("Run the agent tool once so it makes its own", str(caught.exception))

    def test_the_agent_tool_explainer_is_said_once_however_often_the_check_runs(self) -> None:
        step = agent_program_step()
        context = self.from_file(agent_program="/nonexistent/tool")
        for _ in range(3):
            step.check(context)
        self.assertEqual(1, self.out.getvalue().count("An agent command-line tool is a program you run"))


if __name__ == "__main__":
    unittest.main()
