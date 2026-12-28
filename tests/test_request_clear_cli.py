"""D-032: ``forgecommand requests clear | clear-finished | restore`` on the command line.

The commands send the same human-only intents the dashboard does, as the operator's own local identity, bound to the state just read.
They run against a throwaway controller root and the throwaway request world the dashboard tests use.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import unittest
from unittest.mock import patch

from forgecommand.cli import build_parser, main
from forgecommand.intents import IntentService
from tests import fast_fixtures
from tests.test_request_flow import RequestWorld, sorted_as
from tests.intent_world import REPOSITORY


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ParserTests(unittest.TestCase):
    def test_the_requests_group_has_clear_clear_finished_and_restore(self) -> None:
        parser = build_parser()
        clear = parser.parse_args(["requests", "clear", "rq-0123456789abcdef"])
        self.assertEqual(("requests", "clear", "rq-0123456789abcdef"), (clear.command, clear.requests_command, clear.request_id))
        self.assertEqual("clear-finished", parser.parse_args(["requests", "clear-finished"]).requests_command)
        restore = parser.parse_args(["requests", "restore", "rq-0123456789abcdef"])
        self.assertEqual(("restore", "rq-0123456789abcdef"), (restore.requests_command, restore.request_id))
        for words in (["requests"], ["requests", "clear"], ["requests", "restore"], ["requests", "clear-finished", "rq-0123456789abcdef"]):
            with self.subTest(words), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(words)

    def test_the_group_and_each_command_are_described_in_help(self) -> None:
        text = io.StringIO()
        with contextlib.redirect_stdout(text), self.assertRaises(SystemExit):
            build_parser().parse_args(["--help"])
        self.assertIn("requests", text.getvalue())
        sub = io.StringIO()
        with contextlib.redirect_stdout(sub), self.assertRaises(SystemExit):
            build_parser().parse_args(["requests", "--help"])
        self.assertIn("Nothing is ever deleted", " ".join(sub.getvalue().split()))
        for word in ("clear", "clear-finished", "restore"):
            self.assertIn(word, sub.getvalue())


class CommandTests(RequestWorld):
    def run_cli(self, *words: str, output: str = "plain") -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": output}), \
                patch("forgecommand.controller.Controller.from_root", return_value=self.controller), \
                patch("forgecommand.cli._controller_intents", return_value=(self.service, self.state_dir)), \
                patch.object(IntentService, "_configured_transport", return_value="acp"), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = main(["--root", str(self.root), *words])
        return status, out.getvalue(), err.getvalue()

    def flow_view(self, request_id: str) -> dict:
        return self.service.requests.get(request_id)

    def test_clear_then_restore_one_request(self) -> None:
        request_id = self.ask()["request_id"]
        status, out, _err = self.run_cli("requests", "clear", request_id)
        self.assertEqual(0, status, out)
        self.assertIn("Cleared.", out)
        self.assertIn("nothing was deleted", out)
        self.assertIn(f"forgecommand requests restore {request_id}", out)  # the next step is spelled out
        self.assertTrue(self.flow_view(request_id)["cleared"])
        [cleared] = self.db.query("SELECT actor,details_json FROM audit_events WHERE event_type='REQUEST_CLEARED'")
        self.assertTrue(cleared["actor"].startswith("local:uid:"))
        self.assertEqual("phone", json.loads(cleared["details_json"])["original_asker"])
        status, out, _err = self.run_cli("requests", "restore", request_id)
        self.assertEqual(0, status, out)
        self.assertIn("Restored.", out)
        self.assertFalse(self.flow_view(request_id)["cleared"])

    def test_clear_finished_clears_only_finished_requests_and_json_is_available(self) -> None:
        answered = self.ask()["request_id"]
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        running = self.ask("Tidy the docs")["request_id"]
        status, out, _err = self.run_cli("--json", "requests", "clear-finished", output="json")
        self.assertEqual(0, status, out)
        body = json.loads(out)
        self.assertEqual({"count": 1, "cleared": [answered]}, {key: body["result"][key] if "result" in body else body[key] for key in ("count", "cleared")})
        self.assertTrue(self.flow_view(answered)["cleared"])
        self.assertFalse(self.flow_view(running)["cleared"])
        status, out, _err = self.run_cli("requests", "clear-finished")
        self.assertEqual(0, status, out)
        self.assertIn("no finished requests", out)

    def test_clearing_a_request_in_progress_is_refused_in_plain_words_and_changes_nothing(self) -> None:
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        running = self.ask("Tidy the docs")["request_id"]
        status, out, err = self.run_cli("requests", "clear", running)
        self.assertNotEqual(0, status)
        self.assertIn("Cancel it first", out + err)
        self.assertFalse(self.flow_view(running)["cleared"])


if __name__ == "__main__":
    unittest.main()
