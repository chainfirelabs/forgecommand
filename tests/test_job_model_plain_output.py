"""F-080: the plain-English output of ``jobs show``, ``models list`` and ``models test``.

The renderers are checked with neutral fixtures (a local model, an agent command-line tool).  One test runs the command exactly as the launcher does
(``python -m forgecommand.cli``) because a helper module that imported a second copy of the CLI printed the generic "Result of `forgecommand result`" field dump,
ignored ``--json`` and left no result in the log.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from forgecommand import operator_commands as oc
from forgecommand.render import render
from tests import fast_fixtures
from tests.test_models_jobs_cli import ModelsJobsWorld
from tests.zone_pin import pin_zone

SOURCE = str(Path(__file__).resolve().parents[1] / "src")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def entry(position: int, connection_id: str, label: str, kind: str, state: str, words: str, usable: bool, *, in_use: bool = False, expires_at: str | None = None) -> dict:
    return {"position": position, "connection_id": connection_id, "label": label, "kind": kind, "cloud": kind != "local-model", "state": state, "words": words,
            "usable": usable, "expires_at": expires_at, "days_left": None, "expiring": False, "in_use": in_use}


def job(name: str, title: str, does: str, entries: list[dict], list_words: str, *, waiting: bool = False) -> dict:
    chosen = next((item["position"] for item in entries if item["in_use"]), None)
    return {"job": name, "title": title, "does": does, "assigned": bool(entries), "entries": entries, "in_use": chosen, "usable": chosen is not None,
            "work_waiting": waiting, "list_words": list_words}


CONNECTIONS = [{"id": "local-a", "kind": "local-model", "label": "A local model", "endpoint_id": "endpoint-a"},
               {"id": "cli-b", "kind": "codex-cli", "label": "Tool B", "model": "example-model", "effort": "high", "executable": "/opt/example/bin/tool-b"}]


def overview(cloud_state: str = "on") -> dict:
    planner = job("planner", "Planner", "plan requests",
                  [entry(0, "cli-b", "Tool B", "codex-cli", "QUALIFIED", "qualified for the planner job until 2026-11-01", True, in_use=True, expires_at="2026-11-01T00:00:00+00:00"),
                   entry(1, "local-a", "A local model", "local-model", "NOT_QUALIFIED", "it has no valid qualification for the 'planner' role", False)],
                  "Tool B (cli-b) → A local model (local-a), then a person (the request is not planned until a planner is connected)")
    reviewer = job("reviewer", "Reviewer", "review changed work",
                   [entry(0, "cli-b", "Tool B", "codex-cli", "NOT_QUALIFIED", "it has not been qualified for the reviewer job", False)],
                   "Tool B (cli-b), then a person (the work goes to human review)", waiting=True)
    answerer = job("answerer", "Answerer", "answer questions and sort requests", [], "nobody assigned (the person (asked to choose question or work))")
    return {"version": 8, "readable": True, "cloud_state": cloud_state, "connections": CONNECTIONS, "jobs": [planner, reviewer, answerer]}


class JobsShowTests(unittest.TestCase):
    def test_each_job_is_a_few_lines_with_its_list_and_what_is_in_use(self) -> None:
        pin_zone(self)
        text = render(("jobs", "show"), overview())
        self.assertNotIn("Result of", text)
        self.assertNotIn("(+", text)
        self.assertIn("Planner - plan requests", text)
        self.assertIn("List: Tool B (cli-b) → A local model (local-a), then a person", text)
        self.assertIn("Now: usable. Tool B (cli-b) is in use, qualification ends 2026-10-31 8:00 PM EDT.", text)
        self.assertIn("Answerer - answer questions and sort requests", text)
        self.assertIn("nobody assigned", text)

    def test_the_first_line_says_what_happens_when_a_list_has_nothing_usable(self) -> None:
        self.assertEqual("Cloud connections are on. Each job tries its list in order. If nothing on the list can be used, Planner, Reviewer and Answerer turn to a person. "
                         "Approval advice is different: no advice is shown, and the person deciding on the work does so without it.", render(("jobs", "show"), overview()).splitlines()[0])

    def test_the_assign_help_says_the_same(self) -> None:
        done = subprocess.run([sys.executable, "-m", "forgecommand.cli", "jobs", "--help"], capture_output=True, text=True, env={**os.environ, "PYTHONPATH": SOURCE, "COLUMNS": "400"}, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertIn("(at most 5). If none can be used, Planner, Reviewer and Answerer turn to a person and Approval advice shows no advice.", " ".join(done.stdout.split()))

    def test_an_entry_that_cannot_be_used_is_flagged_with_its_reason_and_the_next_command(self) -> None:
        text = render(("jobs", "show"), overview())
        self.assertIn("Cannot be used: A local model (local-a), entry 2: it has no valid qualification for the 'planner' role.", text)
        self.assertIn("forgecommand qualification requalify-fleet", text)
        self.assertIn("Reviewer: Tool B (cli-b) cannot be used. Qualify it for this job: forgecommand jobs qualify cli-b reviewer", text)
        self.assertIn("Now: nothing in this list can be used, so the end of the list applies. Work is waiting for it.", text)
        self.assertIn("Reviewer has work waiting and nothing that can do it.", text)
        self.assertEqual([], oc.placeholder_tokens(text))

    def test_the_next_step_follows_why_the_entry_is_skipped(self) -> None:
        for state, words, expected in (("CLOUD_OFF", "cloud connections are off, so cloud routes are not used", "forgecommand settings set cloud.connections on"),
                                       ("CLOUD_OFF", "the air-gapped lock is on, so cloud routes are not used", "forgecommand settings set cloud.air_gapped_lock false"),
                                       ("STALE_IDENTITY", "its model changed since it was qualified", "forgecommand jobs qualify cli-b reviewer"),
                                       ("IDENTITY_UNREADABLE", "its identity could not be read", "forgecommand models test cli-b")):
            with self.subTest(state=state, words=words):
                data = {"version": 1, "cloud_state": "off", "connections": CONNECTIONS,
                        "jobs": [job("reviewer", "Reviewer", "review changed work", [entry(0, "cli-b", "Tool B", "codex-cli", state, words, False)], "Tool B (cli-b), then a person")]}
                text = render(("jobs", "show"), data)
                self.assertIn(expected, text)
                self.assertTrue(text.index("What to do next:") < text.index(expected, text.index("What to do next:")))

    def test_a_removed_connection_still_in_a_list_is_flagged(self) -> None:
        data = {"version": 1, "cloud_state": "on", "connections": CONNECTIONS,
                "jobs": [job("planner", "Planner", "plan requests", [entry(0, "gone", "gone", "unknown", "NOT_QUALIFIED", "it is not a model connection any more", False)], "gone, then a person")]}
        text = render(("jobs", "show"), data)
        self.assertIn("Take it out of the list: forgecommand jobs assign planner", text)

    def test_nothing_needs_doing_when_every_entry_can_be_used(self) -> None:
        good = job("planner", "Planner", "plan requests", [entry(0, "local-a", "A local model", "local-model", "QUALIFIED", "qualified", True, in_use=True)], "A local model (local-a), then a person")
        text = render(("jobs", "show"), {"version": 2, "cloud_state": "off", "connections": CONNECTIONS, "jobs": [good]})
        self.assertNotIn("What to do next", text)
        self.assertIn("Cloud connections are off", text)
        self.assertNotIn("Result of", text)

    def test_with_no_connection_it_says_so_and_how_to_start(self) -> None:
        text = render(("jobs", "show"), {"version": 0, "cloud_state": "off", "connections": [], "jobs": [job("planner", "Planner", "plan requests", [], "nobody assigned (a person)")]})
        self.assertIn("No model connections exist yet", text)
        self.assertIn("What to do next:", text)
        self.assertIn("forgecommand models list", text)

    def test_no_program_path_is_printed(self) -> None:
        self.assertNotIn("/opt/example", render(("jobs", "show"), overview()))


class ModelsPlainTests(unittest.TestCase):
    LISTING = {"version": 8, "readable": True, "problem": None, "cloud_state": "on", "kinds": ["local-model", "codex-cli"], "connections": [
        {"id": "local-a", "kind": "local-model", "label": "A local model", "endpoint_id": "endpoint-a", "program": None, "used_by": ["Planner"],
         "description": "A local model (local-a): a local model, Fleet endpoint endpoint-a", "cloud_route": False},
        {"id": "cli-b", "kind": "codex-cli", "label": "Tool B", "model": "example-model", "effort": "high", "program": "set at the workstation: /opt/example/bin/tool-b", "used_by": [],
         "description": "Tool B (cli-b): an agent command-line tool (codex-cli), model example-model, effort high, program /opt/example/bin/tool-b; a cloud route", "cloud_route": True}]}

    def test_list_describes_each_connection_in_words_without_the_program_path(self) -> None:
        text = render(("models", "list"), self.LISTING)
        self.assertNotIn("Result of", text)
        self.assertIn("2 model connections (settings version 8):", text)
        self.assertIn("A local model (local-a): a local model, Fleet endpoint endpoint-a; used by: Planner", text)
        self.assertIn("Tool B (cli-b): an agent command-line tool (codex-cli), model example-model, effort high; a cloud route; program set at the workstation; used by: no job yet", text)
        self.assertNotIn("/opt/example", text)
        self.assertIn("forgecommand jobs qualify cli-b reviewer", text)
        self.assertEqual([], oc.placeholder_tokens(text))

    def test_list_needs_no_action_when_every_connection_is_used(self) -> None:
        data = {**self.LISTING, "connections": [{**self.LISTING["connections"][1], "used_by": ["Reviewer"]}]}
        text = render(("models", "list"), data)
        self.assertNotIn("What to do next", text)

    def test_test_of_a_usable_connection_needs_no_action(self) -> None:
        text = render(("models", "test"), {"id": "cli-b", "ok": True, "asked_a_model": False, "version": "1.2", "description": "Tool B (cli-b): an agent command-line tool",
                                             "words": "The program was found and reports version 1.2. No model was asked and no account was used."})
        self.assertIn("Test of the model connection cli-b: found and identified.", text)
        self.assertNotIn("What to do next", text)

    def test_test_of_a_local_model_that_is_missing_points_to_the_endpoint(self) -> None:
        text = render(("models", "test"), {"id": "local-a", "ok": False, "asked_a_model": False, "description": "A local model (local-a): a local model, Fleet endpoint endpoint-a",
                                             "words": "The model endpoint 'endpoint-a' is not in this controller's configuration."})
        self.assertIn("not usable.", text)
        self.assertIn("forgecommand fleet status", text)
        self.assertIn("forgecommand models edit local-a --endpoint", text)
        self.assertIn("forgecommand models test local-a", text)

    def test_test_of_a_missing_program_points_to_the_program_setting(self) -> None:
        text = render(("models", "test"), {"id": "cli-b", "ok": False, "asked_a_model": False, "description": "Tool B (cli-b): an agent command-line tool (codex-cli)",
                                             "words": "The program could not be found."})
        self.assertIn("forgecommand models edit cli-b --executable", text)


class CommandTitleTests(ModelsJobsWorld):
    """The commands run through the real entry points: the title and the output belong to the real command."""

    def test_the_plain_output_of_the_three_commands_names_no_generic_result(self) -> None:
        self.assertEqual(0, self.add_tool()[0])
        for argv, expected in ((("jobs", "show"), "Planner - plan requests"), (("models", "list"), "1 model connection"), (("models", "test", "tool-one"), "Test of the model connection tool-one")):
            with self.subTest(argv=argv):
                code, out, err = self.cli(*argv, json_output=False)
                self.assertEqual(0, code, out + err)
                self.assertIn(expected, out)
                self.assertNotIn("Result of", out)
                self.assertNotIn(self.tool_path, out)

    def test_json_output_is_unchanged_json(self) -> None:
        self.assertEqual(0, self.add_tool()[0])
        code, out, _ = self.cli("jobs", "show")
        self.assertEqual(0, code)
        self.assertEqual({"connections", "cloud_state", "jobs", "readable", "version"}, set(json.loads(out)))
        code, out, _ = self.cli("models", "list")
        self.assertIn(self.tool_path, json.loads(out)["connections"][0]["program"])   # the path stays in the JSON log

    def test_run_as_the_launcher_runs_it_the_output_is_plain_and_json_is_json(self) -> None:
        """``python -m forgecommand.cli`` makes the CLI module ``__main__``; the helper modules must print through that same module."""
        environment = {key: value for key, value in os.environ.items() if key != "FORGECOMMAND_OUTPUT"}
        environment["PYTHONPATH"] = SOURCE
        base = [sys.executable, "-B", "-m", "forgecommand.cli", "--root", str(self.root)]
        plain = subprocess.run([*base, "jobs", "show"], capture_output=True, text=True, env=environment, timeout=120)
        self.assertEqual(0, plain.returncode, plain.stdout + plain.stderr)
        self.assertNotIn("Result of", plain.stdout)
        self.assertIn("Planner - plan requests", plain.stdout)
        as_json = subprocess.run([*base, "--json", "models", "list"], capture_output=True, text=True, env=environment, timeout=120)
        self.assertEqual(0, as_json.returncode, as_json.stdout + as_json.stderr)
        self.assertIn("connections", json.loads(as_json.stdout))
        listing = subprocess.run([*base, "models", "list"], capture_output=True, text=True, env=environment, timeout=120)
        self.assertIn("No model connections exist yet", listing.stdout)
        self.assertNotIn("Result of", listing.stdout)


if __name__ == "__main__":
    unittest.main()
