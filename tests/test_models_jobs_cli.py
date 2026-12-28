"""Stage 17b.1 (D-027, D-028, D-038): ``forgecommand models ...`` and ``forgecommand jobs ...`` at the workstation command line.

Each change is shown and asked y/N (``--yes`` in a script); the output is plain English; a fresh install has no connections and no list entries; an unqualified or unknown entry
is refused with the command that fixes it; the settings commands refuse the two new keys and point to the dedicated commands.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from forgecommand import jobs_cli, operator_commands as oc
from forgecommand.job_qualification import CaseResult
from forgecommand.settings_store import JOBS_ASSIGNMENTS, MODELS_CONNECTIONS
from tests import fast_fixtures, job_world
from tests.test_settings_cli import SettingsCliWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ModelsJobsWorld(SettingsCliWorld):
    def setUp(self) -> None:
        super().setUp()
        fast_fixtures.real_job_status(self)
        self.tool_path = job_world.fake_tool(self.temp.name)

    def routes(self):
        return job_world.tool_routes(self.controller, self.tool_path)

    def cli(self, *args, **kwargs):
        """Every command reads the tool's version from a fake runner: the program is never started."""
        with patch.object(jobs_cli, "_routes", lambda settings, database: self.routes()):
            return super().cli(*args, **kwargs)

    def add_tool(self, connection_id: str = "tool-one", *extra: str):
        return self.cli("models", "add", connection_id, "--kind", "codex-cli", "--model", "example-model", "--effort", "high", "--executable", self.tool_path, "--yes", *extra)

    def qualify_tool(self, connection_id: str = "tool-one", job: str = "reviewer") -> None:
        passed = [CaseResult("synthetic", True, None)]
        with patch.object(jobs_cli.jq, "run_job_cases", lambda *a, **k: passed), \
                patch("forgecommand.job_routes.JobRoutes._adapter", lambda self, *a, **k: (object(), "example-model", {})):
            self.turn_cloud_on()
            code, out, err = self.cli("jobs", "qualify", connection_id, job, "--yes")
        self.assertEqual(0, code, out + err)

    def turn_cloud_on(self) -> None:
        code, out, err = self.cli("settings", "set", "cloud.connections", "on", "--yes")
        self.assertIn(code, (0, 1), out + err)


class ModelsTests(ModelsJobsWorld):
    def test_a_fresh_install_has_no_connections_and_says_how_to_add_one(self) -> None:
        code, out, err = self.cli("models", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("No model connections exist yet", out)
        self.assertIn("forgecommand models add", out)
        self.assertEqual([], oc.placeholder_tokens(out))
        self.assertNotIn('"connections"', out)

    def test_add_shows_the_change_asks_and_records_a_settings_version(self) -> None:
        code, out, err = self.cli("models", "add", "tool-one", "--kind", "codex-cli", "--model", "example-model", "--executable", self.tool_path, answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual("CHANGED", json.loads(out)["status"])
        self.assertEqual(["Make this change? [y/N]"], self.asked)
        stored = self.store().current().connections
        self.assertEqual(["tool-one"], [item["id"] for item in stored])
        self.assertEqual(self.tool_path, stored[0]["executable"])

    def test_declining_or_having_no_terminal_changes_nothing(self) -> None:
        code, out, _err = self.cli("models", "add", "tool-one", "--kind", "codex-cli", "--model", "example-model")
        self.assertEqual(1, code)
        self.assertEqual([], self.store().current().connections)
        code, out, _err = self.cli("models", "add", "tool-one", "--kind", "codex-cli", "--model", "example-model", answers=["n"], terminal=True)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual([], self.store().current().connections)

    def test_the_plain_listing_names_the_connection_and_what_to_do_next(self) -> None:
        self.assertEqual(0, self.add_tool()[0])
        code, out, err = self.cli("models", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("tool-one", out)
        self.assertIn("no job yet", out)
        self.assertIn("forgecommand jobs qualify tool-one reviewer", out)
        self.assertEqual([], oc.placeholder_tokens(out))

    def test_a_duplicate_a_bad_kind_and_an_unknown_id_are_refused_in_plain_words(self) -> None:
        self.assertEqual(0, self.add_tool()[0])
        code, out, _ = self.add_tool()
        self.assertEqual(1, code)
        self.assertIn("MODEL_EXISTS", out)
        code, out, _ = self.cli("models", "change", "nobody", "--model", "other", "--yes")
        self.assertIn("MODEL_UNKNOWN", out)
        code, out, _ = self.cli("models", "add", "bad id!", "--kind", "codex-cli", "--model", "x", "--yes")
        self.assertEqual(1, code)
        self.assertEqual(["tool-one"], [item["id"] for item in self.store().current().connections])

    def test_a_connection_a_job_uses_cannot_be_removed(self) -> None:
        self.assertEqual(0, self.add_tool()[0])
        self.qualify_tool()
        code, out, err = self.cli("jobs", "assign", "reviewer", "tool-one", "--yes")
        self.assertEqual(0, code, out + err)
        code, out, _ = self.cli("models", "remove", "tool-one", "--yes")
        self.assertEqual(1, code)
        self.assertIn("reviewer", out)
        self.assertEqual(["tool-one"], [item["id"] for item in self.store().current().connections])
        self.assertEqual(0, self.cli("jobs", "assign", "reviewer", "--clear", "--yes")[0])
        self.assertEqual(0, self.cli("models", "remove", "tool-one", "--yes")[0])
        self.assertEqual([], self.store().current().connections)

    def test_a_kind_that_cannot_be_isolated_can_be_added_but_never_qualified_and_the_words_say_why(self) -> None:
        """F-074 S5."""
        code, out, err = self.cli("models", "add", "tool-g", "--kind", "gemini-cli", "--model", "example-model", "--executable", self.tool_path, "--yes")
        self.assertEqual(0, code, out + err)
        self.assertIn("cannot make it a read-only model call", " ".join(json.loads(out)["notes"]))      # the change carries the warning
        code, out, _ = self.cli("models", "test", "tool-g")
        self.assertEqual(False, json.loads(out)["ok"])
        self.turn_cloud_on()
        called = []
        with patch.object(jobs_cli.jq, "run_job_cases", lambda *a, **k: called.append(1)):
            code, out, _ = self.cli("jobs", "qualify", "tool-g", "reviewer", "--yes")
        self.assertEqual(1, code)
        self.assertIn("JOB_KIND_NOT_SUPPORTED", out)
        self.assertEqual([], called)
        code, out, _ = self.cli("jobs", "assign", "reviewer", "tool-g", "--yes")
        self.assertEqual(1, code)
        self.assertIn("read-only model call", out)

    def test_a_model_name_that_looks_like_an_option_is_refused(self) -> None:
        """F-073 B2."""
        for name in ("--dangerously-bypass-approvals-and-sandbox", "-y"):   # (given as --model=NAME so that the parser hands the value over)
            code, out, _ = self.cli("models", "add", "tool-x", "--kind", "codex-cli", f"--model={name}", "--yes")
            self.assertEqual(1, code, name)
            self.assertIn("MODEL_REFUSED", out)
        self.assertEqual([], self.store().current().connections)

    def test_models_test_finds_the_program_and_asks_no_model(self) -> None:
        self.assertEqual(0, self.add_tool()[0])
        code, out, err = self.cli("models", "test", "tool-one")
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual((True, False), (result["ok"], result["asked_a_model"]))

    def test_changing_the_model_of_a_connection_makes_it_stale_for_its_jobs(self) -> None:
        self.assertEqual(0, self.add_tool()[0])
        self.qualify_tool()
        self.assertEqual(0, self.cli("jobs", "assign", "reviewer", "tool-one", "--yes")[0])
        code, out, err = self.cli("models", "change", "tool-one", "--model", "other-model", "--yes")
        self.assertEqual(0, code, out + err)
        code, out, err = self.cli("jobs", "show", "reviewer")
        entry = json.loads(out)["jobs"][0]["entries"][0]
        self.assertFalse(entry["usable"])
        self.assertIn(entry["state"], {"STALE_IDENTITY", "NOT_QUALIFIED"})


class SettingsRefuseTheNewKeysTests(ModelsJobsWorld):
    def test_settings_set_refuses_connections_and_job_lists_and_names_the_commands(self) -> None:
        for key, command in ((MODELS_CONNECTIONS, "forgecommand models"), (JOBS_ASSIGNMENTS, "forgecommand jobs assign")):
            code, out, _ = self.cli("settings", "set", key, "[]")
            self.assertEqual(1, code)
            self.assertIn(command, out)

    def test_settings_import_cannot_smuggle_in_a_connection_or_a_program_path(self) -> None:
        document = json.loads(self.cli("settings", "export")[1])
        document["settings"][MODELS_CONNECTIONS] = [{"id": "x", "kind": "codex-cli", "label": "x", "model": "m", "executable": self.tool_path}]
        path = self.root / "import.json"
        path.write_text(json.dumps(document))
        code, out, _ = self.cli("settings", "import", str(path), "--yes")
        self.assertEqual(1, code)
        self.assertIn("forgecommand models", out)
        self.assertEqual([], self.store().current().connections)


class JobsTests(ModelsJobsWorld):
    def test_show_on_a_fresh_install_lists_every_job_as_unassigned(self) -> None:
        code, out, err = self.cli("jobs", "show", json_output=False)
        self.assertEqual(0, code, out + err)
        for title in ("Planner", "Reviewer", "Approval advice", "Answerer"):
            self.assertIn(title, out)
        self.assertIn("nobody assigned", out)

    def test_an_unqualified_entry_is_refused_with_the_command_that_qualifies_it(self) -> None:
        self.assertEqual(0, self.add_tool()[0])
        code, out, _ = self.cli("jobs", "assign", "reviewer", "tool-one", "--yes")
        self.assertEqual(1, code)
        self.assertIn("JOB_NOT_QUALIFIED", out)
        self.assertIn("forgecommand jobs qualify tool-one reviewer", out)
        self.assertEqual({}, self.store().current().assignments)

    def test_an_unknown_connection_and_an_unknown_job_are_refused(self) -> None:
        self.assertIn("JOB_UNKNOWN_CONNECTION", self.cli("jobs", "assign", "reviewer", "ghost", "--yes")[1])
        self.assertIn("JOB_UNKNOWN", self.cli("jobs", "assign", "gardener", "ghost", "--yes")[1])

    def test_qualify_is_refused_while_cloud_is_off_and_asks_nothing_of_the_tool(self) -> None:
        self.assertEqual(0, self.add_tool()[0])
        called = []
        with patch.object(jobs_cli.jq, "run_job_cases", lambda *a, **k: called.append(1)):
            code, out, _ = self.cli("jobs", "qualify", "tool-one", "reviewer", "--yes")
        self.assertEqual(1, code)
        self.assertIn("JOB_CLOUD_OFF", out)
        self.assertEqual([], called)

    def test_qualify_a_local_model_points_to_the_fleet(self) -> None:
        self.cli("models", "add", "local-one", "--kind", "local-model", "--endpoint", "local-large", "--yes")
        code, out, _ = self.cli("jobs", "qualify", "local-one", "reviewer", "--yes")
        self.assertEqual(1, code)
        self.assertIn("JOB_FLEET_QUALIFIES", out)

    def test_a_qualified_tool_can_be_assigned_and_the_list_is_recorded(self) -> None:
        self.assertEqual(0, self.add_tool()[0])
        self.qualify_tool()
        code, out, err = self.cli("jobs", "assign", "reviewer", "tool-one", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual({"reviewer": ["tool-one"]}, self.store().current().assignments)

    def test_more_than_five_entries_are_refused(self) -> None:
        for index in range(6):
            self.add_tool(f"tool-{index}")
        names = ",".join(f"tool-{index}" for index in range(6))
        code, out, _ = self.cli("jobs", "assign", "reviewer", names, "--yes")
        self.assertEqual(1, code)
        self.assertEqual({}, self.store().current().assignments)


if __name__ == "__main__":
    unittest.main()
