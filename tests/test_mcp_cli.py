"""FC-20.2 (D-050, D-051, ECO-D-006): ``forgecommand mcp ...`` at the workstation command line.

A tool-server connection is a record: an address (``external-http``) or a program the controller would start (``managed-stdio``), and at most the *name* of a stored key.  Every change is one
intent; the same confirmation rules as ``skill`` apply (terminal y/N, ``--plan``, ``--confirm DIGEST``, refusal without either).  The registry's own validators refuse a secret anywhere,
and what they say never repeats the value.  Nothing here starts a program, contacts an address or reads a key.

FC-20.5b adds two commands: ``mcp probe`` (the controller asks an address-reached connection which tools it lists and keeps a health record) and ``mcp accept-tools`` (declare what the latest
successful probe found).  ``McpProbeTests`` runs them against a local stand-in tool server (127.0.0.1 only): the plan contacts nothing, the health is shown in plain English and as JSON, a started
server is "not checked", a cloud address is refused before anything is sent, and the key's value is nowhere.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from contextlib import closing

from forgecommand.key_store import KeyStore
from forgecommand.settings_store import MCP_CONNECTIONS
from tests import fast_fixtures
from tests.fake_mcp_server import FakeMcpServer, tool
from tests.keys_world import SEEDED
from tests.intent_world import REPOSITORY
from tests.test_skill_cli import SkillWorld, TOKEN

URL = "https://tools.example.test/mcp"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class McpWorld(SkillWorld):
    def add_key(self, name: str, purpose: str = "api") -> None:
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) "
                               "VALUES(?,'encrypted','{}','[\"tools.example.test\"]','e1','t','admin','t','admin',?)", (name, purpose))
            connection.commit()

    def add_http(self, entry_id: str = "tools-one", *extra: str) -> dict:
        return self.apply("mcp", "add", "--id", entry_id, "--name", "Tools one", "--kind", "external-http", "--url", URL, *extra)

    def add_stdio(self, entry_id: str = "local-tools", *argv: str) -> dict:
        return self.apply("mcp", "add", "--id", entry_id, "--name", "Local tools", "--kind", "managed-stdio", "--", *(argv or ("server-program", "--stdio")))

    def connections(self) -> list[dict]:
        return self.record().mcp_connections


class McpReadingTests(McpWorld):
    def test_a_fresh_install_has_no_connections_and_says_how_to_add_one(self) -> None:
        code, out, err = self.cli("mcp", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("No tool-server connections are registered yet", out)
        self.assertIn("forgecommand mcp add", out)
        self.assertIn("What to do next:", out)

    def test_list_and_inspect_show_the_record_and_say_nothing_is_started_or_contacted(self) -> None:
        self.add_http()
        self.add_stdio()
        listed = json.loads(self.cli("mcp", "list")[1])["connections"]
        self.assertEqual(["local-tools", "tools-one"], [item["id"] for item in listed])
        plain = self.cli("mcp", "inspect", "tools-one", json_output=False)[1]
        self.assertIn(f"Address (recorded; this listing does not contact it): {URL}", plain)
        self.assertIn("Health: not checked", plain)
        self.assertIn("grants no permission", plain)
        plain = self.cli("mcp", "inspect", "local-tools", json_output=False)[1]
        self.assertIn("Program and arguments (run by the tool gateway only when the connection is assigned and its tools are accepted; this listing does not start it): server-program --stdio", plain)
        self.assertIn("started by the controller", plain)
        self.assertIn("What to do next:", plain)

    def test_the_documented_program_line_runs_through_the_real_command_in_plan_mode_and_changes_nothing(self) -> None:
        import shlex
        from tests.test_cli_surface import documented_commands
        lines = [command for path, _number, command in documented_commands() if path == "guides/skills.md" and " --kind managed-stdio " in command and " -- " in command]
        self.assertTrue(lines, "the guide shows the program command")
        for line in lines:
            with self.subTest(line=line):
                words = shlex.split(line)[1:]
                self.assertIn("--plan", words[:words.index("--")])             # (the guide only ever shows it as a plan)
                code, out, err = self.cli(*words, json_output=False)
                self.assertEqual(4, code, out + err)
                self.assertEqual(([], 0), (self.intents(), self.version()))

    def test_a_plan_exits_4_like_every_other_plan_and_changes_nothing(self) -> None:
        code, out, err = self.cli("mcp", "add", "--id", "local-tools", "--name", "Local tools", "--kind", "managed-stdio", "--plan", "--", "server-program", "--stdio", json_output=False)
        self.assertEqual(4, code, out + err)            # (cli.EXIT_CONFIRMATION_REQUIRED: a plan was shown and nothing was changed)
        self.assertEqual(([], 0), (self.intents(), self.version()))

    def test_an_unknown_id_is_refused(self) -> None:
        code, out, _err = self.cli("mcp", "inspect", "nope", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("There is no tool-server connection called 'nope'", out)
        self.assertIn("forgecommand mcp list", out)

    def test_reading_writes_nothing(self) -> None:
        self.add_http()
        before = (self.version(), len(self.intents()))
        for args in (("mcp", "list"), ("mcp", "inspect", "tools-one")):
            self.assertEqual(0, self.cli(*args)[0])
        self.assertEqual(before, (self.version(), len(self.intents())))


class McpAddTests(McpWorld):
    def test_an_address_connection_round_trips_through_the_intent_and_export(self) -> None:
        self.add_key("tools-key")
        result = self.add_http("tools-one", "--key", "tools-key")
        self.assertEqual(("CHANGED", "add", "tools-one"), (result["status"], result["action"], result["id"]))
        (entry,) = self.connections()
        self.assertEqual(("external-http", URL, None, "tools-key", "registered", "deployment", [], None),
                         (entry["kind"], entry["url"], entry["command"], entry["auth_key"], entry["status"], entry["scope"], entry["declared_tools"], entry["health"]))
        self.assertRegex(entry["owner"], r"^local:uid:\d+$")
        self.assertEqual([entry], json.loads(self.cli("settings", "export")[1])["settings"][MCP_CONNECTIONS])

    def test_a_program_connection_takes_its_argument_list_after_the_double_dash(self) -> None:
        self.add_stdio("local-tools", "server-program", "--stdio", "--mode", "read-only")
        (entry,) = self.connections()
        self.assertEqual((["server-program", "--stdio", "--mode", "read-only"], None, "managed-stdio"), (entry["command"], entry["url"], entry["kind"]))

    def test_every_word_after_the_double_dash_belongs_to_the_program(self) -> None:
        self.add_stdio("local-tools", "server-program", "--json", "--plan", "--confirm", "--root")
        self.assertEqual(["server-program", "--json", "--plan", "--confirm", "--root"], self.connections()[0]["command"])

    def test_the_double_dash_is_split_only_for_mcp_add_and_edit(self) -> None:
        from forgecommand.skill_cli import split_program
        self.assertEqual((["mcp", "add", "--id", "x"], ["prog", "--plan"]), split_program(["mcp", "add", "--id", "x", "--", "prog", "--plan"]))
        self.assertEqual((["--root", "mcp", "mcp", "edit", "x", "--plan"], ["prog"]), split_program(["--root", "mcp", "mcp", "edit", "x", "--plan", "--", "prog"]))
        for tokens in (["skill", "add", "--", "x"], ["mcp", "list", "--", "x"], ["repo", "--", "mcp", "add"], ["mcp", "--", "add"]):
            self.assertEqual((tokens, None), split_program(tokens))
        self.assertEqual((["x"], None), split_program(["x"]))

    def test_the_plan_shows_the_address_or_program_and_the_key_name_only(self) -> None:
        self.add_key("tools-key")
        code, out, err = self.cli("mcp", "add", "--id", "tools-one", "--name", "Tools one", "--kind", "external-http", "--url", URL, "--key", "tools-key", "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertIn(f"Address (recorded; this change does not contact it): {URL}", out)
        self.assertIn("Key: tools-key (named only; its value is never read here)", out)
        self.assertIn("A registered tool-server connection is only a record", out)
        self.assertIn("What to do next:", out)

    def test_adding_the_same_id_again_is_refused(self) -> None:
        self.add_http()
        code, out, _err = self.cli("mcp", "add", "--id", "tools-one", "--name", "Again", "--kind", "external-http", "--url", URL, "--plan")
        self.assertEqual(1, code)
        self.assertIn("There is already a tool-server connection called 'tools-one'", out)

    def test_the_wrong_fields_for_the_kind_are_refused_in_words(self) -> None:
        for args, words in ((("--kind", "external-http", "--", "server-program"), "reached at an address"),
                            (("--kind", "managed-stdio", "--url", URL), "started by the controller"),
                            (("--kind", "external-http"), "needs a `url`"),
                            (("--kind", "managed-stdio"), "must be a list of arguments")):
            with self.subTest(args=args):
                code, out, _err = self.cli(*self.before_program(("mcp", "add", "--id", "tools-one", "--name", "Tools one", *args), "--plan"))
                self.assertEqual(1, code, out)
                self.assertIn(words, out)
                self.assertEqual(([], 0), (self.intents(), self.version()))


class McpRefusalTests(McpWorld):
    """Each refusal comes from the registry's own validators, in plain words that never repeat the value; nothing is sent or changed."""

    def assert_refused(self, args: tuple[str, ...], words: str, secret: str | None = None) -> None:
        for flag in (["--plan"], []):
            with self.subTest(args=args[:6], flag=flag):
                code, out, err = self.cli(*self.before_program(("mcp", "add", "--id", "tools-one", "--name", "Tools one", *args), *flag), answers=["y"], terminal=True, json_output=False)
                self.assertEqual(1, code, out + err)
                self.assertRegex(out, words)
                if secret:
                    self.assertNotIn(secret, out + err)
                    self.assertNotIn(secret, json.dumps([dict(row) for row in self.db.query("SELECT * FROM audit_events")], default=str))
                self.assertEqual(([], 0), (self.intents(), self.version()))

    def test_an_address_with_a_user_name_and_password_is_refused(self) -> None:
        self.assert_refused(("--kind", "external-http", "--url", "https://alex:hunter2pass@tools.example.test/mcp"), "looks like it holds a secret|user name or password", "hunter2pass")
        self.assert_refused(("--kind", "external-http", "--url", "https://alex@tools.example.test/mcp"), "carries a user name or password")

    def test_an_address_with_a_credential_in_its_query_is_refused(self) -> None:
        self.assert_refused(("--kind", "external-http", "--url", f"{URL}?token=abcdef123456"), "looks like it holds a secret|credential in its query", "abcdef123456")
        self.assert_refused(("--kind", "external-http", "--url", f"{URL}?code=ab12"), "credential in its query", "ab12")

    def test_a_secret_shaped_address_is_refused_without_repeating_it(self) -> None:
        self.assert_refused(("--kind", "external-http", "--url", f"{URL}/{TOKEN}"), "looks like it holds a secret", TOKEN)

    def test_an_address_that_is_not_http_is_refused(self) -> None:
        self.assert_refused(("--kind", "external-http", "--url", "ftp://tools.example.test/mcp"), "not an address the controller can record")

    def test_a_program_with_a_credential_in_its_arguments_is_refused(self) -> None:
        self.assert_refused(("--kind", "managed-stdio", "--", "server-program", "--password=hunter2pass"), "takes a credential", "hunter2pass")
        self.assert_refused(("--kind", "managed-stdio", "--", "server-program", "--token", "hunter2pass"), "takes a credential", "hunter2pass")
        self.assert_refused(("--kind", "managed-stdio", "--", "server-program", f"--flag={TOKEN}"), "looks like it holds a secret", TOKEN)

    def test_a_key_that_does_not_exist_is_refused_naming_the_command_that_adds_it(self) -> None:
        self.assert_refused(("--kind", "external-http", "--url", URL, "--key", "missing-key"), "names the stored key `missing-key`, which does not exist")

    def test_an_ssh_key_is_refused(self) -> None:
        self.add_key("machine-key", "ssh")
        self.assert_refused(("--kind", "external-http", "--url", URL, "--key", "machine-key"), "is an SSH key")

    def test_a_secret_pasted_as_the_key_name_is_refused_without_repeating_it(self) -> None:
        self.assert_refused(("--kind", "external-http", "--url", URL, "--key", TOKEN), "looks like it holds a secret", TOKEN)

    def test_a_project_scope_for_an_unregistered_repository_is_refused(self) -> None:
        self.assert_refused(("--kind", "external-http", "--url", URL, "--scope", "project:acme/unknown"), "'acme/unknown' is not registered")

    def test_a_project_scope_for_a_registered_repository_is_accepted(self) -> None:
        self.add_http("tools-one", "--scope", f"project:{REPOSITORY}")
        self.assertEqual(f"project:{REPOSITORY}", self.connections()[0]["scope"])


class McpChangeTests(McpWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add_key("tools-key")
        self.add_key("other-key")
        self.add_http("tools-one", "--key", "tools-key")

    def test_edit_changes_only_what_is_named(self) -> None:
        before = self.connections()[0]
        self.apply("mcp", "edit", "tools-one", "--name", "Renamed", "--url", "https://tools.example.test/v2", "--key", "other-key")
        after = self.connections()[0]
        self.assertEqual(("Renamed", "https://tools.example.test/v2", "other-key"), (after["name"], after["url"], after["auth_key"]))
        self.assertEqual((before["owner"], before["kind"], before["scope"], before["status"]), (after["owner"], after["kind"], after["scope"], after["status"]))
        self.apply("mcp", "edit", "tools-one", "--key", "none")
        self.assertIsNone(self.connections()[0]["auth_key"])

    def test_edit_can_replace_a_program(self) -> None:
        self.add_stdio()
        self.apply("mcp", "edit", "local-tools", "--", "other-program", "--quiet")
        entry = [item for item in self.connections() if item["id"] == "local-tools"][0]
        self.assertEqual(["other-program", "--quiet"], entry["command"])

    def test_edit_with_nothing_named_is_refused(self) -> None:
        code, out, _err = self.cli("mcp", "edit", "tools-one", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("Name something to change", out)

    def test_edit_cannot_make_an_address_connection_into_a_program(self) -> None:
        code, out, _err = self.cli("mcp", "edit", "tools-one", "--plan", "--", "server-program", json_output=False)   # (--plan before the double dash)
        self.assertEqual(1, code)
        self.assertIn("reached at an address", out)

    def test_edit_to_a_missing_or_ssh_key_is_refused(self) -> None:
        self.add_key("machine-key", "ssh")
        before = self.connections()
        for key, words in (("nothing-here", "does not exist"), ("machine-key", "is an SSH key")):
            with self.subTest(key=key):
                code, out, _err = self.cli("mcp", "edit", "tools-one", "--key", key, "--plan", json_output=False)
                self.assertEqual(1, code)
                self.assertIn(words, out)
                self.assertEqual(before, self.connections())

    def test_edit_to_an_address_with_credentials_is_refused_and_not_repeated(self) -> None:
        code, out, err = self.cli("mcp", "edit", "tools-one", "--url", "https://alex:hunter2pass@tools.example.test/mcp", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertNotIn("hunter2pass", out + err)

    def test_enable_disable_remove(self) -> None:
        self.assertEqual("enabled", (self.apply("mcp", "enable", "tools-one"), self.connections()[0]["status"])[1])
        self.assertEqual("disabled", (self.apply("mcp", "disable", "tools-one"), self.connections()[0]["status"])[1])
        before = len(self.intents())
        self.cli("mcp", "disable", "tools-one", "--plan")
        self.assertEqual(before, len(self.intents()))
        self.apply("mcp", "remove", "tools-one")
        self.assertEqual([], self.connections())

    def test_a_status_other_than_enabled_or_disabled_cannot_be_sent(self) -> None:
        from forgecommand.intents import IntentInvalid, local_principal
        for status in ("validated", "registered"):
            with self.subTest(status=status), self.assertRaisesRegex(IntentInvalid, "set only by enabling or disabling"):
                self.service.preview(local_principal(self.state_dir), "mcp.change", "tools-one", {"based_on": self.version(), "status": status})

    def test_the_kind_cannot_be_changed(self) -> None:
        from forgecommand.intents import IntentInvalid, local_principal
        with self.assertRaisesRegex(IntentInvalid, "unsupported field"):
            self.service.preview(local_principal(self.state_dir), "mcp.change", "tools-one", {"based_on": self.version(), "kind": "managed-stdio"})

    def test_unknown_ids_are_refused_for_every_command(self) -> None:
        for args in (("edit", "nope", "--name", "x"), ("enable", "nope"), ("disable", "nope"), ("remove", "nope")):
            with self.subTest(args=args):
                before = (self.version(), len(self.intents()))
                code, out, _err = self.cli("mcp", *args, "--plan", json_output=False)
                self.assertEqual(1, code, out)
                self.assertIn("There is no tool-server connection called 'nope'", out)
                self.assertEqual(before, (self.version(), len(self.intents())))


class McpConfirmationTests(McpWorld):
    def commands(self) -> tuple[tuple[str, ...], ...]:
        return (("mcp", "add", "--id", "tools-one", "--name", "Tools one", "--kind", "external-http", "--url", URL), ("mcp", "edit", "tools-one", "--name", "New name"), ("mcp", "enable", "tools-one"),
                ("mcp", "disable", "tools-one"), ("mcp", "remove", "tools-one"))

    def test_without_a_terminal_and_without_a_digest_every_changing_command_is_refused_and_nothing_changes(self) -> None:
        self.add_http()
        before = (self.version(), len(self.intents()), self.connections())
        for args in self.commands():
            with self.subTest(command=args[:2]):
                code, out, err = self.cli(*args)
                self.assertEqual(1, code, out + err)
                error = json.loads(out)["error"]
                self.assertEqual("MCP_NEEDS_TERMINAL", error["code"])
                self.assertIn("Nothing was changed", error["message"])
                self.assertEqual(before, (self.version(), len(self.intents()), self.connections()))

    def test_at_a_terminal_it_asks_and_declining_changes_nothing(self) -> None:
        code, out, _err = self.cli(*self.commands()[0], answers=["n"], terminal=True)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual(([], 0), (self.intents(), self.version()))
        code, out, err = self.cli(*self.commands()[0], answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(["Make this change? [y/N]"], self.asked)
        self.assertEqual(1, len(self.intents()))

    def test_plan_changes_nothing_and_a_stale_digest_is_refused(self) -> None:
        digest = self.plan(*self.commands()[0])
        self.assertEqual(([], 0), (self.intents(), self.version()))
        self.add_http("other-one")                                    # the registry moves between the plan and the apply
        before = (self.version(), len(self.intents()))
        code, out, _err = self.cli(*self.commands()[0], "--confirm", digest, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("not what that plan described", out)
        self.assertIn("What to do next:", out)
        self.assertEqual(before, (self.version(), len(self.intents())))

    def test_a_digest_binds_the_exact_command(self) -> None:
        digest = self.plan("mcp", "add", "--id", "tools-one", "--name", "Tools one", "--kind", "external-http", "--url", URL)
        other = ("mcp", "add", "--id", "tools-one", "--name", "Tools one", "--kind", "external-http", "--url", "https://tools.example.test/other")
        code, out, _err = self.cli(*other, "--confirm", digest)
        self.assertEqual(("MCP_PLAN_STALE", 0), (json.loads(out)["error"]["code"], self.version()))

    def test_each_changing_command_is_exactly_one_intent_with_its_audit_rows(self) -> None:
        sequence = (("mcp.add", self.commands()[0]), ("mcp.change", self.commands()[1]), ("mcp.change", self.commands()[2]), ("mcp.change", self.commands()[3]),
                    ("mcp.remove", self.commands()[4]))
        for intent_type, args in sequence:
            with self.subTest(command=args[:2]):
                before = len(self.intents())
                self.apply(*args)
                rows = self.intents()
                self.assertEqual(before + 1, len(rows))
                self.assertEqual((intent_type, "tools-one", "SUCCEEDED"), (rows[-1]["intent_type"], rows[-1]["target"], rows[-1]["outcome"]))
                events = {event["event_type"] for event in self.db.query("SELECT event_type FROM audit_events WHERE intent_id=?", (rows[-1]["intent_id"],))}
                self.assertLessEqual({"INTENT_ACCEPTED", "INTENT_COMPLETED", "CLOUD_SETTINGS_CHANGED"}, events)

    def test_the_audit_trail_keeps_ids_kinds_and_key_names_never_an_address_or_program(self) -> None:
        self.add_key("tools-key")
        self.add_http("tools-one", "--key", "tools-key")
        self.add_stdio("local-tools", "server-program", "--stdio")
        trail = json.dumps([dict(row) for row in self.db.query("SELECT * FROM audit_events")], default=str)
        self.assertNotIn("tools.example.test", trail)
        self.assertNotIn("server-program", trail)
        self.assertIn("tools-key", trail)


class McpProbeTests(McpWorld):
    def serve(self, **kwargs) -> FakeMcpServer:
        server = FakeMcpServer(**kwargs)
        self.addCleanup(server.stop)
        return server

    def add_local(self, server: FakeMcpServer, entry_id: str = "tools-one", *extra: str, host: str = "127.0.0.1") -> dict:
        return self.apply("mcp", "add", "--id", entry_id, "--name", "Tools one", "--kind", "external-http", "--url", server.url(host=host), *extra)

    def probe(self, entry_id: str = "tools-one") -> tuple[int, dict]:
        digest = self.plan("mcp", "probe", entry_id)
        code, out, err = self.cli("mcp", "probe", entry_id, "--confirm", digest)
        self.assertIn(code, (0, 1), out + err)
        return code, json.loads(out)

    def entry(self, entry_id: str = "tools-one") -> dict:
        return next(item for item in self.connections() if item["id"] == entry_id)

    def test_the_plan_contacts_nothing_and_says_what_the_controller_would_do(self) -> None:
        server = self.serve()
        self.add_local(server)
        code, out, err = self.cli("mcp", "probe", "tools-one", "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertIn("Plan: Check the tool-server connection tools-one", out)
        self.assertIn("never calls a tool", out)
        self.assertIn("cloud target", out)
        self.assertIn("No key is sent.", out)
        self.assertIn("Plan digest:", out)
        self.assertEqual(([], 1), (server.requests, self.version()))
        self.assertEqual([], self.db.query("SELECT * FROM mcp_probe_results"))

    def test_without_a_terminal_and_without_a_digest_a_probe_is_refused_and_nothing_is_sent(self) -> None:
        server = self.serve()
        self.add_local(server)
        code, out, _err = self.cli("mcp", "probe", "tools-one", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("needs one, or a plan digest", out)
        self.assertEqual([], server.requests)

    def test_a_probe_with_the_plans_digest_keeps_the_health_and_changes_no_setting(self) -> None:
        server = self.serve()
        self.add_local(server)
        before = (self.version(), json.dumps(self.connections()))
        code, result = self.probe()
        self.assertEqual(0, code)
        self.assertEqual(("PROBED", "probe", "tools-one"), (result["status"], result["action"], result["id"]))
        self.assertEqual((True, "ok", 3, True), (result["probe"]["ok"], result["probe"]["outcome"], result["probe"]["tool_count"], result["probe"]["local"]))
        self.assertEqual(["read_file", "search-text", "write.file"], result["probe"]["tools"])
        self.assertEqual("ok", result["health"]["state"])
        self.assertEqual(["initialize", "notifications/initialized", "tools/list"], server.methods())
        self.assertEqual(before, (self.version(), json.dumps(self.connections())))
        rows = self.db.query("SELECT connection_id,outcome,tool_count,probed_by FROM mcp_probe_results")
        self.assertEqual(1, len(rows))
        self.assertEqual(("tools-one", "ok", 3), tuple(rows[0])[:3])
        self.assertRegex(rows[0]["probed_by"], r"^local:uid:\d+$")

    def test_a_digest_of_another_command_does_not_confirm_a_probe(self) -> None:
        server = self.serve()
        self.add_local(server)
        self.add_local(server, "tools-two")
        digest = self.plan("mcp", "probe", "tools-one")
        code, out, _err = self.cli("mcp", "probe", "tools-two", "--confirm", digest)
        self.assertEqual(1, code)
        self.assertIn("MCP_PLAN_STALE", out)
        self.assertEqual([], server.requests)

    def test_inspect_and_list_show_the_health_in_plain_english_and_json(self) -> None:
        server = self.serve()
        self.add_local(server)
        plain = self.cli("mcp", "inspect", "tools-one", json_output=False)[1]
        self.assertIn("Health: not checked yet", plain)
        self.assertIn("forgecommand mcp probe tools-one --plan", plain)
        self.assertEqual("not_checked", json.loads(self.cli("mcp", "inspect", "tools-one")[1])["health"]["state"])
        self.probe()
        self.assertEqual(3, len(server.requests))
        plain = self.cli("mcp", "inspect", "tools-one", json_output=False)[1]
        self.assertIn("Health: reachable: it lists 3 tools; none are declared yet (checked ", plain)
        self.assertIn("Tools it lists (3): read_file, search-text, write.file", plain)
        self.assertIn("Earlier checks:", plain)
        self.assertIn("forgecommand mcp accept-tools tools-one --plan", plain)
        self.assertIn("looking at it contacts nothing", plain)
        shown = json.loads(self.cli("mcp", "inspect", "tools-one")[1])["health"]
        self.assertEqual(("ok", 3, ["read_file", "search-text", "write.file"], 1), (shown["state"], shown["tool_count"], shown["tools"], len(shown["history"])))
        listed = self.cli("mcp", "list", json_output=False)[1]
        self.assertIn("Health: reachable: it lists 3 tools; none are declared yet", listed)
        self.assertEqual("ok", json.loads(self.cli("mcp", "list")[1])["health"]["tools-one"]["state"])
        self.assertNotIn("tools", json.loads(self.cli("mcp", "list")[1])["health"]["tools-one"])       # (a list carries the summary, not the names)
        self.assertEqual(3, len(server.requests))                                                       # (reading contacted nothing)

    def test_a_started_server_is_not_checked_yet_and_its_plan_says_it_starts_a_program_in_a_sandbox(self) -> None:
        self.add_stdio()
        plain = self.cli("mcp", "inspect", "local-tools", json_output=False)[1]
        self.assertIn("Health: not checked yet", plain)
        self.assertIn("forgecommand mcp probe local-tools --plan", plain)
        self.assertIn("Health: not checked yet", self.cli("mcp", "list", json_output=False)[1])
        shown = json.loads(self.cli("mcp", "inspect", "local-tools")[1])["health"]
        self.assertEqual(("not_checked", "not checked yet"), (shown["state"], shown["words"]))
        before = (self.version(), len(self.intents()))
        code, out, _err = self.cli("mcp", "probe", "local-tools", "--plan", json_output=False)
        self.assertEqual(4, code, out)
        self.assertIn("Start the program server-program (with 1 argument)", out)
        self.assertIn("no network", out)
        self.assertNotIn("Not checked", out)
        self.assertEqual(before[0], self.version())
        self.assertEqual([], self.db.query("SELECT * FROM mcp_probe_results"))

    def test_a_connection_that_does_not_answer_like_a_tool_server_exits_with_one_and_says_why(self) -> None:
        server = self.serve(fault="html")
        self.add_local(server)
        digest = self.plan("mcp", "probe", "tools-one")
        code, out, _err = self.cli("mcp", "probe", "tools-one", "--confirm", digest, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("not a tool server: the address answered, but not the way a tool server does", out)
        self.assertIn("Health: not a tool server", out)
        self.assertNotIn("Welcome to a web page", out)
        self.assertEqual("failed", json.loads(self.cli("mcp", "inspect", "tools-one")[1])["health"]["state"])

    def test_an_unreachable_server_has_its_words_and_the_next_command(self) -> None:
        server = self.serve()
        self.add_local(server)
        server.stop()
        digest = self.plan("mcp", "probe", "tools-one")
        code, out, _err = self.cli("mcp", "probe", "tools-one", "--confirm", digest, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("could not reach: the address did not answer", out)
        self.assertIn("forgecommand mcp probe tools-one --plan", out)

    def test_a_cloud_address_is_refused_by_the_cloud_policy_with_nothing_sent(self) -> None:
        server = self.serve()
        self.apply("mcp", "add", "--id", "cloud-tools", "--name", "Cloud tools", "--kind", "external-http", "--url", f"http://203.0.113.9:{server.port}/mcp")     # (a public address)
        code, result = self.probe("cloud-tools")
        self.assertEqual(1, code)
        self.assertEqual(("cloud_refused", False), (result["probe"]["outcome"], result["probe"]["local"]))
        self.assertIn("refused by the cloud policy", result["probe"]["words"])
        self.assertIn("cloud not used: cloud connections are off", result["probe"]["words"])
        self.assertIn("Nothing was sent", result["probe"]["words"])
        self.assertEqual([], server.requests)
        plain = self.cli("mcp", "inspect", "cloud-tools", json_output=False)[1]
        self.assertIn("Health: refused by the cloud policy", plain)
        self.assertIn("forgecommand repo cloud list", plain)

    def test_accept_tools_declares_the_latest_probe_and_a_change_in_the_server_is_reported_until_accepted_again(self) -> None:
        server = self.serve()
        self.add_local(server)
        self.probe()
        code, out, err = self.cli("mcp", "accept-tools", "tools-one", "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertIn("Declared tools (3; names only, they grant nothing): read_file, search-text, write.file", out)
        self.assertIn("grants nothing", out)
        self.assertEqual([], self.entry()["declared_tools"])                                                     # (a plan changes nothing)
        done = self.apply("mcp", "accept-tools", "tools-one")
        self.assertEqual("CHANGED", done["status"])
        self.assertEqual(["read_file", "search-text", "write.file"], self.entry()["declared_tools"])
        self.assertEqual("reachable: it lists 3 tools, as declared", json.loads(self.cli("mcp", "inspect", "tools-one")[1])["health"]["words"])
        server.tools = [tool("read_file"), tool("search-text"), tool("brand_new")]
        self.probe()
        shown = json.loads(self.cli("mcp", "inspect", "tools-one")[1])["health"]
        self.assertEqual(("changed", True), (shown["state"], shown["changed_since_declared"]))
        plain = self.cli("mcp", "inspect", "tools-one", json_output=False)[1]
        self.assertIn("Health: tool list changed since it was declared", plain)
        self.assertIn("forgecommand mcp accept-tools tools-one --plan", plain)
        self.assertIn("tool list changed since it was declared", self.cli("mcp", "list", json_output=False)[1])
        self.apply("mcp", "accept-tools", "tools-one")                                                            # (accepting clears it, through the intent with its confirmation)
        self.assertEqual(["brand_new", "read_file", "search-text"], self.entry()["declared_tools"])
        shown = json.loads(self.cli("mcp", "inspect", "tools-one")[1])["health"]
        self.assertEqual(("ok", False), (shown["state"], shown["changed_since_declared"]))
        self.assertEqual(0, self.cli("mcp", "accept-tools", "tools-one", "--plan")[0])                          # (nothing left to accept: said, not an error)
        self.assertEqual("UNCHANGED", json.loads(self.cli("mcp", "accept-tools", "tools-one", "--plan")[1])["status"])
        accepted = [row for row in self.audit("INTENT_COMPLETED") if json.loads(row["details_json"])["intent_type"] == "mcp.change"]
        self.assertGreaterEqual(len(accepted), 2)                                                                  # (each acceptance went through the intent pipeline)

    def test_accept_tools_is_an_intent_with_a_confirmation_and_never_without_one(self) -> None:
        server = self.serve()
        self.add_local(server)
        self.probe()
        code, out, _err = self.cli("mcp", "accept-tools", "tools-one", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("needs one, or a plan digest", out)
        self.assertEqual([], self.entry()["declared_tools"])
        digest = self.plan("mcp", "accept-tools", "tools-one")
        server.tools = [tool("only_one")]
        self.probe()                                                                                              # (a newer probe makes the plan stale)
        code, out, _err = self.cli("mcp", "accept-tools", "tools-one", "--confirm", digest, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("MCP_PLAN_STALE", out)
        self.assertEqual([], self.entry()["declared_tools"])

    def test_accept_tools_before_any_successful_probe_is_refused_with_the_command_to_run(self) -> None:
        server = self.serve(fault="html")
        self.add_local(server)
        for _ in range(2):
            code, out, _err = self.cli("mcp", "accept-tools", "tools-one", "--plan", json_output=False)
            self.assertEqual(1, code)
            self.assertIn("No successful check of the address of 'tools-one' is kept", out)
            self.assertIn("forgecommand mcp probe tools-one --plan", out)
            self.probe()                                                                                           # (a failed probe is not a probe to accept from)

    def test_accept_tools_refuses_a_list_with_names_that_were_not_kept(self) -> None:
        server = self.serve(tools=[tool("good_one"), tool("has space")])
        self.add_local(server)
        self.probe()
        code, out, _err = self.cli("mcp", "accept-tools", "tools-one", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("would declare an incomplete list", out)

    def test_changing_the_address_drops_the_declared_tools_and_a_probe_of_the_old_address_is_not_accepted_for_the_new_one(self) -> None:
        server, other = self.serve(), self.serve(tools=[tool("elsewhere")])
        self.add_local(server)
        self.probe()
        self.apply("mcp", "accept-tools", "tools-one")
        self.assertEqual(3, len(self.entry()["declared_tools"]))
        self.apply("mcp", "edit", "tools-one", "--url", other.url())
        self.assertEqual([], self.entry()["declared_tools"])
        code, out, _err = self.cli("mcp", "accept-tools", "tools-one", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("No successful check of the address", out)
        self.assertIn("the last check was of an earlier address", self.cli("mcp", "inspect", "tools-one", json_output=False)[1])
        self.probe()
        self.apply("mcp", "accept-tools", "tools-one")
        self.assertEqual(["elsewhere"], self.entry()["declared_tools"])

    def test_declared_tools_cannot_be_sent_directly_only_accepted_from_a_probe(self) -> None:
        from forgecommand.intents import IntentInvalid, local_principal
        self.add_local(self.serve())
        with self.assertRaisesRegex(IntentInvalid, "unsupported field"):
            self.service.preview(local_principal(self.state_dir), "mcp.change", "tools-one", {"based_on": self.version(), "declared_tools": ["anything"]})
        with self.assertRaisesRegex(IntentInvalid, "takes no other value"):
            self.service.preview(local_principal(self.state_dir), "mcp.change", "tools-one", {"based_on": self.version(), "accept_tools": True, "name": "x"})
        with self.assertRaisesRegex(IntentInvalid, "takes no other value"):
            self.service.preview(local_principal(self.state_dir), "mcp.change", "tools-one", {"based_on": self.version(), "accept_tools": "yes"})
        with self.assertRaisesRegex(IntentInvalid, "unsupported field"):
            self.service.preview(local_principal(self.state_dir), "mcp.probe", "tools-one", {"based_on": self.version(), "url": "http://127.0.0.1:9/"})

    def test_a_keyed_connection_sends_its_key_and_the_value_is_nowhere_in_any_output_or_record(self) -> None:
        KeyStore(self.db, state_dir=self.state_dir).add("local-key", source="encrypted", hosts=["localhost"], value=SEEDED, actor="admin", entered_via="command-line", presence="workstation")
        server = self.serve(token=SEEDED)
        self.add_local(server, "tools-one", "--key", "local-key", host="localhost")
        digest = self.plan("mcp", "probe", "tools-one")
        outputs = []
        code, out, err = self.cli("mcp", "probe", "tools-one", "--confirm", digest)
        outputs += [out, err]
        self.assertEqual(0, code, out + err)
        self.assertEqual([f"Bearer {SEEDED}"] * 3, server.headers_seen("authorization"))
        for command in (("mcp", "inspect", "tools-one"), ("mcp", "list"), ("settings", "export"), ("mcp", "probe", "tools-one", "--plan")):
            for json_output in (True, False):
                _code, out, err = self.cli(*command, json_output=json_output)
                outputs += [out, err]
        tables = ("audit_events", "controller_intents", "mcp_probe_results", "controller_settings_versions", "api_keys", "api_key_versions")
        outputs += [json.dumps([dict(row) for row in self.db.query(f"SELECT * FROM {table}")], default=str) for table in tables if table != "api_key_versions"]
        for text in outputs:
            self.assertNotIn(SEEDED, text)

    def test_a_key_bound_to_another_host_is_refused_before_it_is_read_and_nothing_is_sent(self) -> None:
        KeyStore(self.db, state_dir=self.state_dir).add("local-key", source="encrypted", hosts=["tools.example.test"], value=SEEDED, actor="admin", entered_via="command-line", presence="workstation")
        server = self.serve(token=SEEDED)
        self.add_local(server, "tools-one", "--key", "local-key", host="localhost")
        code, result = self.probe()
        self.assertEqual(1, code)
        self.assertEqual("key_unusable", result["probe"]["outcome"])
        self.assertIn("forgecommand secrets show local-key", result["probe"]["words"])
        self.assertEqual([], server.requests)
        self.assertNotIn(SEEDED, json.dumps(result))


class McpInspectProgramWholeTests(unittest.TestCase):
    def test_the_program_and_its_arguments_are_printed_whole(self) -> None:
        from forgecommand import render
        command = ["/opt/example/bin/server-program", *[f"--option-{n}=value-{n}" for n in range(40)]]
        self.assertGreater(len(" ".join(command)), 450)
        item = {"id": "local-tools", "name": "Local tools", "owner": "admin", "transport": "managed-stdio", "command": command}
        text = render.render(("mcp", "inspect"), {"connection": item, "health": None})
        self.assertIn(" ".join(command), text)


if __name__ == "__main__":
    unittest.main()
