"""Stage 17a.3 (D-027, D-028): the workstation commands for the stored settings and for repository cloud access.

Each change shows before → after and asks y/N (``--yes`` for scripts); the output is plain English with runnable examples that use real values, and the JSON
is the log.  Export and import round-trip, and an import based on an outdated version is refused.
"""
from __future__ import annotations

import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli
from forgecommand import operator_commands as oc
from forgecommand.cloud_access import ASSESSMENT_KEEPS_GOING
from forgecommand.config import Settings
from forgecommand.settings_store import CONNECTIONS, DEFAULTS, LOCK, MCP_CONNECTIONS, SKILLS_REGISTRY, SettingsStore
from forgecommand.skill_store import SkillStore
from tests import fast_fixtures
from tests.intent_world import IntentWorld, REPOSITORY

SECOND = "acme/second"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SettingsCliWorld(IntentWorld):
    EXTRA_REPOSITORIES = (SECOND,)
    CLOUD_ALLOWED = False

    def cli(self, *args: str, answers: list[str] | None = None, terminal: bool = False, json_output: bool = True) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        asked: list[str] = []

        def ask(question: str) -> str:
            asked.append(question)
            return (answers or [""]).pop(0)
        prefix = ["--root", str(self.root), *(["--json"] if json_output else [])]
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json" if json_output else "plain"}), patch("forgecommand.qualification_run._default_ask", ask), \
                patch("forgecommand.qualification_run.interactive_terminal", lambda: terminal), redirect_stdout(out), redirect_stderr(err):
            code = cli.main([*prefix, *args])
        self.asked = asked
        return code, out.getvalue(), err.getvalue()

    def store(self) -> SettingsStore:
        return SettingsStore(self.db)


class SettingsCommandTests(SettingsCliWorld):
    def test_show_on_a_fresh_install_says_cloud_is_off_and_names_the_next_step_with_real_values(self) -> None:
        code, out, err = self.cli("settings", "show", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Settings version 0: the built-in defaults. Nothing has been changed yet.", out)
        self.assertIn("Cloud connections are off.", out)
        self.assertIn(f"- {REPOSITORY}: local only", out)
        self.assertIn(f"- {SECOND}: local only", out)
        self.assertIn("forgecommand settings set cloud.connections on", out)
        for line in out.splitlines():
            if "forgecommand settings set" in line:
                self.assertEqual([], oc.placeholder_tokens(line.split(": ", 1)[1]), line)
        self.assertNotIn('"settings"', out)                                     # plain English; the JSON is only logged

    def test_set_shows_before_and_after_asks_and_records_a_version(self) -> None:
        code, out, err = self.cli("settings", "set", "cloud.connections", "on", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("CHANGED", 1, 0), (result["status"], result["version"], result["was_version"]))
        self.assertIn("Cloud connections (agent command-line tools and hosted APIs): off → on", err)
        self.assertIn("Repositories stay local-only until each one is granted cloud access", err)
        self.assertEqual(["Make this change? [y/N]"], self.asked)
        record = self.store().current()
        self.assertEqual(("on", "changed at the workstation command line"), (record.values[CONNECTIONS], record.reason))
        self.assertRegex(record.changed_by, r"^local:uid:\d+$")                  # the workstation's operating-system identity

    def test_the_plain_output_reads_as_sentences_and_offers_the_next_step(self) -> None:
        code, out, err = self.cli("settings", "set", "cloud.connections", "on", "--yes", "--reason", "the window turns it on", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("The settings are now version 1 (they were version 0).", out)
        self.assertIn("Cloud connections are on, but no repository has been granted cloud access yet", out)
        self.assertIn("What to do next", out)
        self.assertIn("forgecommand repo cloud grant", out)
        todo = [line.split(": ", 1)[1] for line in out.splitlines() if "forgecommand repo cloud grant" in line]
        self.assertEqual([], oc.placeholder_tokens(todo[0]), todo)                               # a real repository id, not a placeholder
        self.assertNotIn('"version"', out)

    def test_without_a_terminal_and_without_yes_or_after_answering_no_nothing_changes(self) -> None:
        code, out, _err = self.cli("settings", "set", "cloud.connections", "on")
        self.assertEqual(1, code)
        self.assertIn("ACCOUNT_NEEDS_TERMINAL", out)
        self.assertIn("Nothing was changed", out)
        code, out, _err = self.cli("settings", "set", "cloud.connections", "on", answers=[""], terminal=True)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual(0, self.store().current().version)

    def test_invalid_keys_and_values_are_refused_in_plain_words(self) -> None:
        for args, words in ((("cloud.nope", "on"), "is not a setting this controller has"), (("cloud.connections", "maybe"), "either on or off"), (("cloud.air_gapped_lock", "perhaps"), "either true or false")):
            with self.subTest(args):
                code, out, _err = self.cli("settings", "set", *args, "--yes")
                self.assertEqual(1, code)
                self.assertIn(words, out)
        self.assertEqual(0, self.store().current().version)

    def test_the_lock_forces_cloud_off_and_only_the_workstation_removes_it(self) -> None:
        self.assertEqual(0, self.cli("settings", "set", "cloud.connections", "on", "--yes")[0])
        code, out, err = self.cli("settings", "set", "cloud.air_gapped_lock", "true", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual({**DEFAULTS, CONNECTIONS: "off", LOCK: True}, json.loads(out)["settings"])
        code, out, _err = self.cli("settings", "set", "cloud.connections", "on", "--yes")
        self.assertEqual(1, code)
        self.assertIn("air-gapped lock is on", out)
        code, out, err = self.cli("settings", "set", "cloud.air_gapped_lock", "false", "--yes")      # this is the workstation command line: it may
        self.assertEqual(0, code, out + err)
        self.assertEqual(("off", False), (self.store().current().state, self.store().current().locked))

    def test_the_silent_machine_setting_can_be_set_and_refuses_other_words(self) -> None:
        code, out, err = self.cli("settings", "set", "remote.silent_machine", "offer", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual("offer", self.store().current().values["remote.silent_machine"])
        code, out, _err = self.cli("settings", "set", "remote.silent_machine", "maybe", "--yes")
        self.assertEqual(1, code)
        self.assertIn("either retry or offer", out)
        self.assertEqual(1, self.store().current().version)

    def test_setting_the_value_it_already_has_changes_nothing(self) -> None:
        code, out, _err = self.cli("settings", "set", "cloud.connections", "off", "--yes")
        self.assertEqual((0, "UNCHANGED"), (code, json.loads(out)["status"]))
        self.assertEqual(0, self.store().current().version)

    def test_history_lists_each_version_with_what_it_changed(self) -> None:
        self.cli("settings", "set", "cloud.connections", "on", "--yes", "--reason", "first")
        self.cli("settings", "set", "cloud.connections", "off", "--yes", "--reason", "second")
        code, out, _err = self.cli("settings", "history", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("Version 2", out)
        self.assertIn("cloud.connections: on → off", out)
        self.assertIn("Reason: first", out)
        code, out, _err = self.cli("settings", "history")
        self.assertEqual([2, 1], [item["version"] for item in json.loads(out)["versions"]])

    def test_export_writes_a_file_without_a_secret_and_import_round_trips(self) -> None:
        self.cli("settings", "set", "cloud.connections", "on", "--yes")
        target = Path(self.temp.name) / "settings.json"
        code, out, err = self.cli("settings", "export", str(target))
        self.assertEqual(0, code, out + err)
        document = json.loads(target.read_text())
        self.assertEqual((1, {**DEFAULTS, CONNECTIONS: "on", LOCK: False}), (document["version"], document["settings"]))
        self.assertEqual(0o600, target.stat().st_mode & 0o777)
        code, out, _err = self.cli("settings", "export", str(target))                   # an existing file is never overwritten
        self.assertEqual(1, code)
        self.assertIn("already exists", out)
        document["settings"][CONNECTIONS] = "off"
        target.write_text(json.dumps(document))
        code, out, err = self.cli("settings", "import", str(target), answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertIn("differs from the current settings (version 1)", err)
        self.assertIn("on → off", err)
        self.assertEqual(("CHANGED", 2), (json.loads(out)["status"], json.loads(out)["version"]))
        self.assertEqual("off", self.store().current().state)
        self.assertEqual("imported from settings.json", self.store().current().reason)

    def test_export_to_the_screen_is_plain_json_even_in_plain_mode(self) -> None:
        code, out, _err = self.cli("settings", "export", json_output=False)
        self.assertEqual(0, code)
        self.assertEqual({"kind": "forgecommand-settings", "version": 0}, {key: json.loads(out)[key] for key in ("kind", "version")})

    def test_an_import_based_on_an_outdated_version_or_a_bad_file_is_refused_and_a_declined_one_changes_nothing(self) -> None:
        target = Path(self.temp.name) / "settings.json"
        self.cli("settings", "export", str(target))
        self.cli("settings", "set", "cloud.connections", "on", "--yes")                 # the settings moved after the export
        code, out, _err = self.cli("settings", "import", str(target), "--yes")
        self.assertEqual(1, code)
        self.assertIn("based on settings version 0, but the controller is at version 1", out)
        self.assertIn("These settings changed since you looked; review them again.", out)
        for text, words in (("not json", "not valid JSON"), ('{"kind": "x"}', "not a ForgeCommand settings export")):
            target.write_text(text)
            code, out, _err = self.cli("settings", "import", str(target), "--yes")
            self.assertEqual(1, code)
            self.assertIn(words, out)
        code, out, _err = self.cli("settings", "import", str(Path(self.temp.name) / "missing.json"), "--yes")
        self.assertEqual(1, code)
        self.assertIn("could not be read", out)
        self.cli("settings", "export", str(Path(self.temp.name) / "now.json"))
        document = json.loads((Path(self.temp.name) / "now.json").read_text())
        document["settings"][CONNECTIONS] = "off"
        (Path(self.temp.name) / "now.json").write_text(json.dumps(document))
        code, out, _err = self.cli("settings", "import", str(Path(self.temp.name) / "now.json"), answers=[""], terminal=True)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual("on", self.store().current().values[CONNECTIONS])


class SkillRegistryCommandTests(SettingsCliWorld):
    OWNER = "ac-0123456789abcdef"

    def skill(self, digest: str) -> dict:
        return {"id": "notes-helper", "name": "Notes helper", "version": "1.0", "digest": digest, "format": "instruction-package", "adapter_kinds": [], "declared_tools": [],
                "declared_executables": [], "owner": self.OWNER, "scope": "deployment", "provenance": {"kind": "imported-file", "ref": "notes-helper.md"}, "status": "registered"}

    def connection(self) -> dict:
        return {"id": "web-server", "name": "Web server", "owner": self.OWNER, "scope": "deployment", "kind": "external-http", "command": None, "url": "https://tools.example.test/mcp",
                "auth_key": None, "declared_tools": [], "health": None, "status": "registered"}

    def test_an_import_adding_a_skill_and_a_connection_round_trips_through_the_real_command(self) -> None:
        digest = SkillStore(Settings.from_root(self.root).runtime_dir).add_package({"SKILL.md": "# Notes helper\n\nWrite notes as a short list.\n"})
        source = Path(self.temp.name) / "source.json"
        self.assertEqual(0, self.cli("settings", "export", str(source))[0])
        document = json.loads(source.read_text())
        document["settings"][SKILLS_REGISTRY] = [self.skill(digest)]
        document["settings"][MCP_CONNECTIONS] = [self.connection()]
        source.write_text(json.dumps(document))
        code, out, err = self.cli("settings", "import", str(source), "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual(("CHANGED", 1), (json.loads(out)["status"], json.loads(out)["version"]))
        target = Path(self.temp.name) / "after.json"
        code, out, err = self.cli("settings", "export", str(target))
        self.assertEqual(0, code, out + err)
        exported = json.loads(target.read_text())["settings"]
        self.assertEqual(([self.skill(digest)], [self.connection()]), (exported[SKILLS_REGISTRY], exported[MCP_CONNECTIONS]))
        self.assertEqual(document["settings"], exported)
        self.assertEqual(1, len(self.db.query("SELECT * FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED'")))

    def test_an_import_naming_a_package_that_is_not_in_the_skill_store_is_refused_and_stores_nothing(self) -> None:
        source = Path(self.temp.name) / "source.json"
        self.cli("settings", "export", str(source))
        document = json.loads(source.read_text())
        document["settings"][SKILLS_REGISTRY] = [self.skill("f" * 64)]
        source.write_text(json.dumps(document))
        code, out, _err = self.cli("settings", "import", str(source), "--yes")
        self.assertEqual(1, code)
        self.assertIn("names a package (ffffffffffff) that is not in the skill store", out)
        self.assertIn("Add the package to the skill store first", out)
        self.assertEqual((0, []), (self.store().current().version, self.store().current().skills))


class RepositoryCloudCommandTests(SettingsCliWorld):
    def test_list_shows_every_repository_as_local_only_at_first(self) -> None:
        code, out, err = self.cli("repo", "cloud", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Cloud connections are off.", out)
        self.assertIn(f"- {REPOSITORY}: local only", out)

    def test_grant_one_and_several_shows_the_change_asks_and_is_audited(self) -> None:
        code, out, err = self.cli("repo", "cloud", "grant", REPOSITORY, answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual([REPOSITORY], json.loads(out)["changed"])
        self.assertIn(f"{REPOSITORY}: local only → may use cloud connections", err)
        self.assertIn("kept but has no effect yet: cloud connections are off", err)
        self.assertEqual(["Grant cloud access for 1 repository? [y/N]"], self.asked)
        code, out, err = self.cli("repo", "cloud", "grant", REPOSITORY, SECOND, "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual(([SECOND], [REPOSITORY]), (json.loads(out)["changed"], json.loads(out)["unchanged"]))
        self.assertEqual({REPOSITORY, SECOND}, self.service.admin.cloud.granted_ids())
        self.assertRegex(self.audit("CLOUD_ACCESS_GRANTED")[0]["actor"], r"^local:uid:\d+$")

    def test_revoke_and_unknown_and_declined_and_unchanged(self) -> None:
        self.cli("repo", "cloud", "grant", REPOSITORY, SECOND, "--yes")
        code, out, err = self.cli("repo", "cloud", "revoke", SECOND, "--yes")
        self.assertEqual((0, [SECOND]), (code, json.loads(out)["changed"]))
        self.cli("repo", "cloud", "grant", SECOND, "--yes")
        code, out, err = self.cli("repo", "cloud", "revoke", SECOND, "--yes", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn(ASSESSMENT_KEEPS_GOING, out)
        self.assertEqual({REPOSITORY}, self.service.admin.cloud.granted_ids())
        code, out, _err = self.cli("repo", "cloud", "revoke", SECOND, "--yes")
        self.assertEqual((0, "UNCHANGED"), (code, json.loads(out)["status"]))
        code, out, _err = self.cli("repo", "cloud", "grant", "nope/missing", "--yes")
        self.assertEqual(1, code)
        self.assertIn("not registered, so nothing was changed", out)
        self.assertIn(REPOSITORY, out)                                                  # the registered ones are named
        code, out, _err = self.cli("repo", "cloud", "revoke", REPOSITORY, answers=[""], terminal=True)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual({REPOSITORY}, self.service.admin.cloud.granted_ids())

    def test_a_grant_never_turns_cloud_on_and_the_plain_output_says_so_with_runnable_commands(self) -> None:
        code, out, err = self.cli("repo", "cloud", "grant", REPOSITORY, "--yes", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn(f"Granted cloud access: {REPOSITORY}.", out)
        self.assertIn("Cloud connections are off", out)
        self.assertIn("forgecommand settings set cloud.connections on", out)
        self.assertIn(f"forgecommand repo cloud revoke {REPOSITORY}", out)
        self.assertEqual("off", self.store().current().state)
        self.cli("settings", "set", "cloud.connections", "on", "--yes")
        code, out, _err = self.cli("repo", "cloud", "list", json_output=False)
        self.assertIn("Cloud connections are on. 1 repository may use them", out)
        self.assertIn(f"- {REPOSITORY}: granted cloud access", out)

    def test_the_commands_are_documented_in_their_help(self) -> None:
        parser = cli.build_parser()
        for words in (["settings", "show"], ["settings", "history"], ["settings", "set", "cloud.connections", "on"], ["settings", "export"], ["settings", "export", "f.json"],
                      ["settings", "import", "f.json"], ["repo", "cloud", "list"], ["repo", "cloud", "grant", "a", "b"], ["repo", "cloud", "revoke", "a"]):
            with self.subTest(words):
                parser.parse_args(words)


if __name__ == "__main__":
    unittest.main()
