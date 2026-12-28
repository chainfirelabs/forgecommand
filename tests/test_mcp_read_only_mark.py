"""FC-20.4b1 (contract FC-20.4b, rule 1): an administrator marks which accepted tools of a connection only read.

A mark is a statement the controller cannot check.  It is stored as ``read_only_tools`` on the connection entry, a sorted subset of ``declared_tools``, and the key is left out of the
stored entry while there are no marks, so no existing settings document or digest moves.  Only an administrator (or the workstation) may set it, at every scope.  Nothing calls a tool yet.
"""
from __future__ import annotations

import hashlib
import json
import unittest

from forgecommand import capability_views
from forgecommand.settings_store import MCP_CONNECTIONS, SettingsInvalid, SettingsStore
from forgecommand.skill_store import SkillEntryInvalid, canonical_connection
from tests import fast_fixtures
from tests.fake_mcp_server import FakeMcpServer, tool
from tests.composed_pages import source_text
from tests.test_mcp_cli import McpWorld
from tests.test_registry_operator_rights import OperatorWorld

OWNER = "local:uid:1000"
LEGACY = {"id": "tools-one", "name": "Tools one", "owner": OWNER, "scope": "deployment", "kind": "external-http", "command": None, "url": "https://tools.example.test/mcp",
          "auth_key": None, "declared_tools": ["read_file", "write.file"], "health": None, "status": "registered"}
# The digest of this entry as an earlier build stored it (sorted keys, compact JSON): written out, so a change to the stored form fails here.
LEGACY_DIGEST = "4978a1254da7d5996c01f82d04bd032ebb5bb2530d43967ebf52db389625cea1"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def digest_of(entry: dict) -> str:
    return hashlib.sha256(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


class StoredFormTests(unittest.TestCase):
    def test_an_entry_stored_by_an_earlier_build_is_unchanged_and_has_no_mark_key(self) -> None:
        canonical = canonical_connection(dict(LEGACY))
        self.assertEqual(LEGACY, canonical)
        self.assertNotIn("read_only_tools", canonical)
        self.assertEqual(LEGACY_DIGEST, digest_of(canonical))

    def test_an_empty_list_leaves_the_key_out(self) -> None:
        for given in ([], ()):
            with self.subTest(given=given):
                self.assertNotIn("read_only_tools", canonical_connection({**LEGACY, "read_only_tools": given}))

    def test_marks_are_sorted_each_once_and_kept(self) -> None:
        entry = canonical_connection({**LEGACY, "read_only_tools": ["write.file", "read_file"]})
        self.assertEqual(["read_file", "write.file"], entry["read_only_tools"])
        with self.assertRaises(SkillEntryInvalid) as raised:
            canonical_connection({**LEGACY, "read_only_tools": ["read_file", "read_file"]})
        self.assertIn("names the same item twice", str(raised.exception))

    def test_a_tool_that_is_not_accepted_cannot_be_marked(self) -> None:
        for marks in (["delete_all"], ["read_file", "delete_all"]):
            with self.subTest(marks=marks):
                with self.assertRaises(SkillEntryInvalid) as raised:
                    canonical_connection({**LEGACY, "read_only_tools": marks})
                self.assertIn("`delete_all`", str(raised.exception))
                self.assertIn("not among the accepted tools", str(raised.exception))
                self.assertTrue(str(raised.exception).endswith("Nothing was changed."))

    def test_a_connection_with_no_accepted_tools_cannot_be_marked(self) -> None:
        with self.assertRaises(SkillEntryInvalid):
            canonical_connection({**LEGACY, "declared_tools": [], "read_only_tools": ["read_file"]})

    def test_a_bad_name_or_a_non_list_is_refused(self) -> None:
        for marks in ("read_file", [3], ["bad name"], [""], None):
            with self.subTest(marks=marks):
                with self.assertRaises(SkillEntryInvalid):
                    canonical_connection({**LEGACY, "read_only_tools": marks})


class SettingsPathTests(McpWorld):
    """The settings store applies the rule for every writer, an import and a direct change included."""

    def stored(self, **extra: object) -> list[dict]:
        return [{**LEGACY, "owner": self.owner, **extra}]

    @property
    def owner(self) -> str:
        return "local:uid:1000"

    def test_an_existing_document_and_its_digest_do_not_move(self) -> None:
        store = SettingsStore(self.db)
        store.change({MCP_CONNECTIONS: self.stored()}, based_on=store.current().version, actor="test", reason="fixture", may_remove_lock=True)
        before = SettingsStore(self.db).current()
        self.assertNotIn("read_only_tools", before.mcp_connections[0])
        plan = store.plan({MCP_CONNECTIONS: self.stored(read_only_tools=[])})
        self.assertFalse(plan.changed)                                    # (an empty list is the same document)
        done = store.change({MCP_CONNECTIONS: self.stored(read_only_tools=[])}, based_on=before.version, actor="test", reason="same", may_remove_lock=True)
        after = SettingsStore(self.db).current()
        self.assertTrue(done["unchanged"])
        self.assertEqual((before.version, before.digest), (after.version, after.digest))

    def test_a_change_with_a_mark_that_is_not_accepted_is_refused_on_every_path(self) -> None:
        store = SettingsStore(self.db)
        store.change({MCP_CONNECTIONS: self.stored()}, based_on=store.current().version, actor="test", reason="fixture", may_remove_lock=True)
        version = store.current().version
        bad = self.stored(read_only_tools=["delete_all"])
        with self.assertRaises(SettingsInvalid):
            store.plan({MCP_CONNECTIONS: bad})
        with self.assertRaises(SettingsInvalid):
            store.change({MCP_CONNECTIONS: bad}, based_on=version, actor="test", reason="forged", may_remove_lock=True)
        document = store.export()
        document["settings"] = {**document["settings"], MCP_CONNECTIONS: bad}
        with self.assertRaises(SettingsInvalid):
            store.import_plan(document)
        with self.assertRaises(SettingsInvalid):
            store.import_document(document, actor="test", reason="forged")
        self.assertEqual(version, SettingsStore(self.db).current().version)
        self.assertNotIn("read_only_tools", SettingsStore(self.db).current().mcp_connections[0])

    def test_a_valid_mark_is_kept_through_an_import_and_the_command_line_set_refuses_the_key(self) -> None:
        store = SettingsStore(self.db)
        store.change({MCP_CONNECTIONS: self.stored()}, based_on=store.current().version, actor="test", reason="fixture", may_remove_lock=True)
        document = store.export()
        document["settings"] = {**document["settings"], MCP_CONNECTIONS: self.stored(read_only_tools=["write.file", "read_file"])}
        store.import_document(document, actor="test", reason="import")
        self.assertEqual(["read_file", "write.file"], SettingsStore(self.db).current().mcp_connections[0]["read_only_tools"])
        code, out, _err = self.cli("settings", "set", MCP_CONNECTIONS, "[]", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("has its own command", out)


class MarkRightsWorld(OperatorWorld):
    def setUp(self) -> None:
        super().setUp()
        record = self.settings.current()
        entries = [{**entry, "declared_tools": ["read_file", "write.file"]} if entry["id"] in {"dep-tools", "proj-tools"} else entry for entry in record.mcp_connections]
        self.settings.change({MCP_CONNECTIONS: entries}, based_on=record.version, actor="test", reason="accepted tools", may_remove_lock=False)

    def marks(self, target: str, tools: list[str]) -> tuple[str, str, dict]:
        return "mcp.change", target, {"based_on": self.version(), "read_only_tools": tools}

    def entry(self, target: str) -> dict:
        return next(item for item in SettingsStore(self.db).current().mcp_connections if item["id"] == target)


class WhoMayMarkTests(MarkRightsWorld):
    def test_only_an_administrator_and_the_workstation_may_mark_at_every_scope(self) -> None:
        self.operator_level("approve")
        self.assertEqual(200, self.start_session()[0])
        who = {
            "an administrator with a session": ("alex-phone", True),
            "the workstation": (self.workstation, True),
            "the control socket": (self.socket, True),
            "an operator with full rights on the project": ("team-phone", False),
            "the emergency administrator": (self.emergency, False),
            "an automation token": (self.robot, False),
            "a device that belongs to no account": ("stray-phone", False),
        }
        for target in ("dep-tools", "proj-tools"):
            for tools in (["read_file"], []):
                for label, (principal, allowed) in who.items():
                    with self.subTest(target=target, marks=tools, who=label):
                        message = self.refusal(principal, *self.marks(target, tools))
                        self.assertEqual(allowed, message is None, message)

    def test_a_project_editor_may_change_a_project_connection_but_not_mark_its_tools(self) -> None:
        self.operator_level("edit")
        self.assertIsNone(self.refusal("team-phone", "mcp.change", "proj-tools", {"based_on": self.version(), "name": "Renamed"}))
        message = self.refusal("team-phone", *self.marks("proj-tools", ["read_file"]))
        self.assertIsNotNone(message)
        self.assertIn("only an administrator can do it", message)

    def test_the_refusal_says_who_may_and_nothing_is_written(self) -> None:
        self.operator_level("approve")
        before = (self.version(), len(self.intent_rows()))
        self.assertIn("only an administrator can do it", self.refusal("team-phone", *self.marks("dep-tools", ["read_file"])))
        for principal in (self.emergency, self.robot):
            self.assertIsNotNone(self.refusal(principal, *self.marks("dep-tools", ["read_file"])))
        status, shown = self.preview("team-phone", *self.marks("dep-tools", ["read_file"]))
        self.assertEqual(403, status, shown)
        self.assertEqual(before, (self.version(), len(self.intent_rows())))
        self.assertNotIn("read_only_tools", self.entry("dep-tools"))

    def test_an_administrator_marks_and_clears_through_the_intent_and_it_is_audited(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        done = self.must("alex-phone", "mcp.change", "dep-tools", {"based_on": self.version(), "read_only_tools": ["write.file", "read_file"]})
        self.assertEqual("dep-tools", done["result"]["id"])
        self.assertEqual(["read_file", "write.file"], self.entry("dep-tools")["read_only_tools"])
        self.assertEqual(["read_file", "write.file"], self.entry("dep-tools")["declared_tools"])          # (marking never changes what was accepted)
        self.must("alex-phone", "mcp.change", "dep-tools", {"based_on": self.version(), "read_only_tools": ["read_file"]})
        self.assertEqual(["read_file"], self.entry("dep-tools")["read_only_tools"])                      # (the list replaces the marks)
        self.must("alex-phone", "mcp.change", "dep-tools", {"based_on": self.version(), "read_only_tools": []})
        self.assertNotIn("read_only_tools", self.entry("dep-tools"))
        rows = [json.loads(row["details_json"]) for row in self.audit("CLOUD_SETTINGS_CHANGED")]
        self.assertGreaterEqual(len(rows), 3)

    def test_a_tool_that_is_not_accepted_and_a_connection_without_tools_are_refused_in_words(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        before = self.version()
        status, shown = self.preview("alex-phone", *self.marks("dep-tools", ["delete_all"]))
        self.assertEqual(400, status, shown)
        self.assertIn("not among the accepted tools", json.dumps(shown))
        status, shown = self.preview("alex-phone", *self.marks("proj-keyed", ["read_file"]))
        self.assertEqual(400, status, shown)
        self.assertIn("has no accepted tools", json.dumps(shown))
        self.assertEqual(before, self.version())

    def test_read_only_tools_with_another_value_is_refused(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        for extra in ({"name": "Renamed"}, {"status": "enabled"}, {"accept_tools": True}, {"url": "https://tools.example.test/other"}):
            with self.subTest(extra=extra):
                status, shown = self.preview("alex-phone", "mcp.change", "dep-tools", {"based_on": self.version(), "read_only_tools": ["read_file"], **extra})
                self.assertEqual(400, status, shown)
                self.assertIn("takes no other value", json.dumps(shown))
        status, shown = self.preview("alex-phone", "mcp.change", "dep-tools", {"based_on": self.version(), "read_only_tools": "read_file"})
        self.assertEqual(400, status, shown)
        status, shown = self.preview("alex-phone", "mcp.add", "new-tools", {"based_on": self.version(), "name": "New", "kind": "external-http", "url": "https://tools.example.test/mcp",
                                                                              "read_only_tools": ["read_file"]})
        self.assertEqual(400, status, shown)

    def test_the_admin_overview_shows_the_accepted_names_and_the_marks_and_nothing_else_of_them(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        self.must("alex-phone", "mcp.change", "dep-tools", {"based_on": self.version(), "read_only_tools": ["write.file"]})
        status, body = self.overview("alex-phone")
        self.assertEqual(200, status, body)
        rows = {row["id"]: row for row in body["capabilities"]["connections"]}
        self.assertEqual((["read_file", "write.file"], ["write.file"]), (rows["dep-tools"]["declared_tools"], rows["dep-tools"]["read_only_tools"]))
        self.assertEqual(([], []), (rows["proj-keyed"]["declared_tools"], rows["proj-keyed"]["read_only_tools"]))
        self.assertEqual(2, rows["dep-tools"]["declared_count"])

    def test_the_plan_names_the_title_and_the_warning(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        status, shown = self.preview("alex-phone", *self.marks("dep-tools", ["read_file"]))
        self.assertEqual(200, status, shown)
        plan = shown["preview"]
        self.assertEqual("Mark the read-only tools of the connection dep-tools", plan["title"])
        warnings = " ".join(plan["warnings"])
        self.assertIn("administrator's statement that these tools only read", warnings)
        self.assertIn("cannot check it", warnings)
        self.assertIn("can call these tools through the controller's gateway", warnings)


class MarkingWorld(McpWorld):
    """The command line against a stand-in tool server on 127.0.0.1."""

    def serve(self, **kwargs) -> FakeMcpServer:
        server = FakeMcpServer(**kwargs)
        self.addCleanup(server.stop)
        return server

    def add_local(self, server: FakeMcpServer, entry_id: str = "tools-one") -> dict:
        return self.apply("mcp", "add", "--id", entry_id, "--name", "Tools one", "--kind", "external-http", "--url", server.url())

    def probe(self, entry_id: str = "tools-one") -> None:
        digest = self.plan("mcp", "probe", entry_id)
        code, out, err = self.cli("mcp", "probe", entry_id, "--confirm", digest)
        self.assertEqual(0, code, out + err)

    def entry(self, entry_id: str = "tools-one") -> dict:
        return next(item for item in self.connections() if item["id"] == entry_id)

    def accepted(self, server: FakeMcpServer) -> None:
        self.add_local(server)
        self.probe()
        self.apply("mcp", "accept-tools", "tools-one")


class MarkCommandTests(MarkingWorld):
    def test_accepting_tools_marks_none_and_leaves_the_key_out(self) -> None:
        self.accepted(self.serve())
        self.assertEqual(["read_file", "search-text", "write.file"], self.entry()["declared_tools"])
        self.assertNotIn("read_only_tools", self.entry())

    def test_the_tool_form_marks_exactly_the_named_tools_and_the_none_form_clears_them(self) -> None:
        self.accepted(self.serve())
        done = self.apply("mcp", "mark-read-only", "tools-one", "--tool", "search-text", "--tool", "read_file")
        self.assertEqual("CHANGED", done["status"])
        self.assertEqual(["read_file", "search-text"], self.entry()["read_only_tools"])
        self.apply("mcp", "mark-read-only", "tools-one", "--tool", "write.file")
        self.assertEqual(["write.file"], self.entry()["read_only_tools"])
        self.apply("mcp", "mark-read-only", "tools-one", "--none")
        self.assertNotIn("read_only_tools", self.entry())
        self.assertEqual("UNCHANGED", json.loads(self.cli("mcp", "mark-read-only", "tools-one", "--none", "--plan")[1])["status"])

    def test_the_plan_is_in_words_and_changes_nothing(self) -> None:
        self.accepted(self.serve())
        before = self.version()
        code, out, err = self.cli("mcp", "mark-read-only", "tools-one", "--tool", "read_file", "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertIn("Plan: Mark the read-only tools of the connection tools-one", out)
        self.assertIn("administrator's statement that these tools only read", out)
        self.assertIn("cannot check it", out)
        self.assertIn("can call these tools through the controller's gateway", out)
        self.assertEqual(before, self.version())
        self.assertNotIn("read_only_tools", self.entry())

    def test_neither_form_and_both_forms_are_refused_in_words(self) -> None:
        self.accepted(self.serve())
        before = self.version()
        for args in ((), ("--tool", "read_file", "--none")):
            with self.subTest(args=args):
                code, out, _err = self.cli("mcp", "mark-read-only", "tools-one", *args, "--plan", json_output=False)
                self.assertEqual(1, code)
                self.assertIn("either --tool NAME", out)
                self.assertIn("not both and not neither", out)
                self.assertIn("Nothing was changed.", out)
        self.assertEqual(before, self.version())

    def test_a_tool_that_is_not_accepted_is_refused_with_its_sentence(self) -> None:
        self.accepted(self.serve())
        code, out, _err = self.cli("mcp", "mark-read-only", "tools-one", "--tool", "delete_all", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("`delete_all`", out)
        self.assertIn("not among the accepted tools", out)
        self.assertNotIn("read_only_tools", self.entry())

    def test_a_connection_without_accepted_tools_is_refused_with_its_sentence(self) -> None:
        self.add_http()
        code, out, _err = self.cli("mcp", "mark-read-only", "tools-one", "--tool", "read_file", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("has no accepted tools", out)

    def test_inspect_shows_the_marks_and_the_next_step(self) -> None:
        self.accepted(self.serve())
        plain = self.cli("mcp", "inspect", "tools-one", json_output=False)[1]
        self.assertIn("forgecommand mcp mark-read-only tools-one --plan, with --tool and the tool's name once for each accepted tool that only reads", plain)
        self.apply("mcp", "mark-read-only", "tools-one", "--tool", "read_file")
        plain = self.cli("mcp", "inspect", "tools-one", json_output=False)[1]
        self.assertIn("Marked read-only by an administrator (1;", plain)
        self.assertIn("read_file", plain)
        self.assertNotIn("forgecommand mcp mark-read-only tools-one --plan", plain)


class NarrowingTests(MarkingWorld):
    def test_re_accepting_keeps_the_intersection_adds_none_and_warns_by_name(self) -> None:
        server = self.serve()
        self.accepted(server)
        self.apply("mcp", "mark-read-only", "tools-one", "--tool", "read_file", "--tool", "search-text")
        server.tools = [tool("read_file"), tool("brand_new"), tool("write.file")]
        self.probe()
        code, out, err = self.cli("mcp", "accept-tools", "tools-one", "--plan")
        self.assertEqual(4, code, out + err)
        plan = json.loads(out)
        self.assertIn("The read-only mark of `search-text` is dropped", " ".join(plan["notes"]))
        self.assertNotIn("`read_file`", " ".join(plan["notes"]))
        self.apply("mcp", "accept-tools", "tools-one")
        self.assertEqual(["brand_new", "read_file", "write.file"], self.entry()["declared_tools"])
        self.assertEqual(["read_file"], self.entry()["read_only_tools"])             # (a new tool is never marked, a tool no longer listed loses its mark)

    def test_re_accepting_the_same_list_keeps_every_mark_and_says_nothing_dropped(self) -> None:
        server = self.serve()
        self.accepted(server)
        self.apply("mcp", "mark-read-only", "tools-one", "--tool", "read_file")
        server.tools = [tool("read_file"), tool("search-text"), tool("write.file"), tool("extra")]
        self.probe()
        plan = json.loads(self.cli("mcp", "accept-tools", "tools-one", "--plan")[1])
        self.assertNotIn("is dropped", " ".join(plan["notes"]))
        self.apply("mcp", "accept-tools", "tools-one")
        self.assertEqual(["read_file"], self.entry()["read_only_tools"])

    def test_a_changed_address_clears_the_declared_tools_and_the_marks(self) -> None:
        server = self.serve()
        self.accepted(server)
        self.apply("mcp", "mark-read-only", "tools-one", "--tool", "read_file")
        self.apply("mcp", "edit", "tools-one", "--url", server.url(path="/other"))
        self.assertEqual([], self.entry()["declared_tools"])
        self.assertNotIn("read_only_tools", self.entry())

    def test_an_edit_that_keeps_the_address_keeps_the_marks(self) -> None:
        server = self.serve()
        self.accepted(server)
        self.apply("mcp", "mark-read-only", "tools-one", "--tool", "read_file")
        self.apply("mcp", "edit", "tools-one", "--name", "Renamed")
        self.apply("mcp", "disable", "tools-one")
        self.assertEqual(["read_file"], self.entry()["read_only_tools"])


class CountsOnTheCardTests(unittest.TestCase):
    """The connection view lists at most twenty names, so the counts it gives must come from the whole list, not from the names shown."""

    def connection(self, declared: list[str], marks: list[str] | None = None) -> dict:
        entry = {**LEGACY, "declared_tools": declared}
        if marks is not None:
            entry["read_only_tools"] = marks
        return entry

    def test_more_than_twenty_tools_gives_the_true_counts_and_the_listed_names_are_capped(self) -> None:
        names = [f"tool-{number:02d}" for number in range(25)]
        row = capability_views.connection_row(None, self.connection(names, names), [])
        self.assertEqual(25, row["declared_count"])
        self.assertEqual(25, row["marked_count"])
        self.assertEqual(20, len(row["declared_tools"]))
        self.assertEqual(20, len(row["read_only_tools"]))

    def test_a_connection_with_no_marks_has_a_marked_count_of_zero(self) -> None:
        row = capability_views.connection_row(None, self.connection(["read_file", "write.file"]), [])
        self.assertEqual(2, row["declared_count"])
        self.assertEqual(0, row["marked_count"])
        self.assertEqual([], row["read_only_tools"])


class CardTemplateTests(unittest.TestCase):
    def test_the_skills_page_reads_the_true_counts_from_the_view(self) -> None:
        source = source_text("templates/skills.js")
        self.assertIn("connection.marked_count", source)
        self.assertIn("connection.declared_count", source)

    def test_the_admin_card_says_which_counts_and_marks_it_shows(self) -> None:
        source = source_text("templates/admin.js")
        self.assertIn("connection.marked_count", source)
        accepted_line = next(line for line in source.splitlines() if "accepted.forEach" in line)
        self.assertIn("whole?", accepted_line)
        self.assertNotIn("mcp mark-read-only", source)                    # PX-8a2: the sheet works for any accepted count; see test_mark_read_only_sheet


if __name__ == "__main__":
    unittest.main()
