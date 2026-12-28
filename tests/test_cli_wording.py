"""DOC-13 items 2 to 4: the intent line, the result heading, the log note and the refusal code say only what a person needs."""
from __future__ import annotations

import argparse
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import attention, cli, render
from forgecommand.errors import ConductorError


class _Service:
    specs: dict[str, object] = {}

    def new_envelope(self, intent_type: str, target: str, params: dict, **_: object) -> dict:  # noqa: ARG002 - a test double for the intent seam
        return {"type": intent_type, "target": target}

    def submit(self, principal: object, envelope: dict) -> dict:  # noqa: ARG002 - a test double for the intent seam
        return {"intent_id": "i-7", "outcome": "SUCCEEDED", "result": {}}


class IntentLineTests(unittest.TestCase):
    def _stderr(self, *, quiet: bool, json_output: bool) -> str:
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as scratch, mock.patch("forgecommand.intents.local_principal", return_value=object()), \
                mock.patch.object(cli._OUTPUT, "json", json_output), contextlib.redirect_stderr(errors):
            cli._submit_local(_Service(), Path(scratch), "repository.pause", "repo-one", {}, quiet=quiet)
        return errors.getvalue()

    def test_a_success_prints_the_intent_line_only_with_json(self) -> None:
        self.assertNotIn("intent i-7", self._stderr(quiet=False, json_output=False))
        self.assertNotIn("intent i-7", self._stderr(quiet=True, json_output=False))
        self.assertIn("intent i-7 succeeded", self._stderr(quiet=False, json_output=True))


class ResultHeadingTests(unittest.TestCase):
    def test_a_one_line_result_has_no_heading(self) -> None:
        text = render.render(("zz", "one"), {"widget_count": 3})
        self.assertNotIn("Result of", text)
        self.assertIn("3", text)

    def test_a_longer_result_keeps_the_heading(self) -> None:
        text = render.render(("zz", "many"), {"widget_count": 3, "gadget_count": 4})
        self.assertIn("Result of `forgecommand zz many`:", text)


class LogNoteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        (self.root / ".runtime").mkdir()

    def _log(self, status: int, *, shortened: bool) -> str:
        cli._OUTPUT.reset(json_mode=False, command=("status",))
        cli._OUTPUT.records.append({"result": {"a": 1}})
        cli._OUTPUT.shortened = shortened
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli._log_invocation(argparse.Namespace(root=str(self.root)), status)
        return out.getvalue()

    def test_a_clean_success_says_nothing_about_the_log(self) -> None:
        self.assertNotIn("Full result logged", self._log(0, shortened=False))

    def test_a_failure_names_the_log_relative_to_the_root(self) -> None:
        text = self._log(1, shortened=False)
        self.assertIn("(Full result logged to .runtime/logs/cli/cli-", text)
        self.assertNotIn(str(self.root), text)

    def test_shortened_output_names_the_log(self) -> None:
        self.assertIn("(Full result logged to .runtime/logs/cli/", self._log(0, shortened=True))

    def test_emit_marks_a_shortened_result(self) -> None:
        cli._OUTPUT.reset(json_mode=False, command=("zz", "list"))
        with contextlib.redirect_stdout(io.StringIO()):
            cli.emit({"items": [{"name": f"n{n}"} for n in range(80)]})
        self.assertTrue(cli._OUTPUT.shortened)
        cli._OUTPUT.reset(json_mode=False, command=("zz", "one"))
        with contextlib.redirect_stdout(io.StringIO()):
            cli.emit({"widget_count": 3})
        self.assertFalse(cli._OUTPUT.shortened)


class RefusalWordingTests(unittest.TestCase):
    def test_the_neutral_code_is_not_printed(self) -> None:
        self.assertEqual("Refused: nothing happened", render.render_error("REFUSED", "nothing happened"))
        self.assertEqual("REFUSED", cli._error_code(ConductorError("x")))

    def test_other_codes_stay(self) -> None:
        self.assertEqual("Refused: nothing happened (SOME_CODE)", render.render_error("SOME_CODE", "nothing happened"))

    def test_an_unknown_task_names_the_next_command(self) -> None:
        message = 'There is no task T-999. "forgecommand task list" lists the tasks.'
        fake = mock.Mock()
        fake.db.query.return_value = []
        for call in (attention.cancel_facts, attention._task_facts):
            with self.assertRaises(ConductorError) as caught:
                call(fake, "T-999")
            self.assertEqual(message, str(caught.exception))


class DoctorLineWordingTests(unittest.TestCase):
    def _text(self, checks: list[dict]) -> str:
        return render.render(("doctor",), {"status": "BLOCKED", "checks": checks})

    def test_the_summary_leads_and_the_id_comes_last(self) -> None:
        text = self._text([{"check_id": "runtime.omp", "status": "HEALTHY", "reason": "available", "remediation": None}])
        self.assertIn("- Agent tool program: available [runtime.omp]", text)
        self.assertNotIn("healthy - ", text)

    def test_a_problem_names_its_state_and_the_todo_uses_the_title(self) -> None:
        text = self._text([{"check_id": "runtime.omp", "status": "BLOCKED", "reason": "missing", "remediation": "Install it."}])
        self.assertIn("- Agent tool program: missing (blocked) [runtime.omp]", text)
        self.assertIn("1. Agent tool program: Install it.", text)

    def test_a_reason_that_repeats_the_title_is_dropped(self) -> None:
        text = self._text([{"check_id": "runtime.omp", "status": "HEALTHY", "reason": "the agent tool's program is available", "remediation": None}])
        self.assertIn("- Agent tool program: available [runtime.omp]", text)
        text = self._text([{"check_id": "runtime.omp", "status": "BLOCKED", "reason": "the agent tool's program is unavailable", "remediation": "Install it."}])
        self.assertIn("- Agent tool program: unavailable (blocked) [runtime.omp]", text)

    def test_no_repository_is_a_to_do_not_healthy(self) -> None:
        text = self._text([{"check_id": "repositories.none", "status": "HEALTHY", "reason": "No repository is registered yet.", "remediation": None}])
        self.assertIn("nothing to check yet", text)
        self.assertNotIn("healthy", text.split("\n", 1)[1])

    def test_the_scope_check_healthy_text(self) -> None:
        import inspect
        from forgecommand import doctor
        self.assertIn("Every unfinished task can still reach its files.", inspect.getsource(doctor))
        self.assertNotIn("lost reach under path-segment matching", inspect.getsource(doctor))


class JobsShowWordingTests(unittest.TestCase):
    def test_an_empty_list_has_no_nested_parentheses(self) -> None:
        from forgecommand import connections
        for job in connections.LIST_END:
            words = connections.list_words([], job)
            self.assertTrue(words.startswith("nobody assigned. "), words)
            self.assertNotIn("(", words)
        self.assertEqual("nobody assigned. A person plans the request until a planner is connected.", connections.list_words([], "planner"))

    def test_the_summary_line_has_no_double_parentheses(self) -> None:
        from forgecommand import connections
        self.assertNotIn("((", connections.words_jobs({}))


class AccountsEmptyWordingTests(unittest.TestCase):
    def test_no_accounts_sentence(self) -> None:
        lines, _ = render._account_list({"accounts": []})
        self.assertEqual("There are no accounts yet, so every signed-in device sees and can change every request.", lines[0])


if __name__ == "__main__":
    unittest.main()
