"""FC-20.4b4d: the operator path for a started (``managed-stdio``) tool connection: check it in its sandbox, then accept the tools it lists.

Real sandbox and a one-file fake tool program (skipped, in words, where no sandbox can start).  Together with ``test_registry_rights`` (the same world) these show: the preview says a program is
started in a sandbox; the probe is kept under the digest of the command; the health reads by that digest; accepting the tools is bound to the latest probe of the current command (a newer probe or
a changed command makes a plan stale); a changed command clears the accepted tools and the read-only marks; a connection that names a key is refused in words and nothing is started.
"""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
import uuid
from pathlib import Path

from forgecommand import mcp_probe
from forgecommand.settings_store import MCP_CONNECTIONS, SettingsStore
from forgecommand.skill_loading import target_digest
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_acp_supervisor_process import SANDBOX_PROBLEM
from tests.test_registry_rights import OWNER, RightsWorld
from tests.test_tool_program import FAKE_PROGRAM, processes_with, wait_until


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


@unittest.skipIf(SANDBOX_PROBLEM is not None, f"the real-sandbox check needs a working sandbox: {SANDBOX_PROBLEM}")
class StartedConnectionOperatorPathTests(RightsWorld):
    def setUp(self) -> None:
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="fc-regstdio-", dir="/tmp")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.marker = "marker-" + uuid.uuid4().hex
        self.program = self.root / "tool-program"
        self.program.write_text(FAKE_PROGRAM)
        self.program.chmod(0o755)
        self.operator_level("edit")
        self.command = [str(self.program), self.marker]
        self.add_started("started-tools", self.command)

    def add_started(self, entry_id: str, command: list[str], **over) -> None:
        entry = {"owner": OWNER, "id": entry_id, "name": "Started", "scope": f"project:{REPOSITORY}", "kind": "managed-stdio", "command": command, "url": None, "auth_key": None,
                 "declared_tools": [], "health": None, "status": "registered", **over}
        self.settings.change({MCP_CONNECTIONS: [*SettingsStore(self.db).current().mcp_connections, entry]}, based_on=self.version(), actor="test", reason="fixture", may_remove_lock=False)

    def entry(self, entry_id: str = "started-tools") -> dict:
        return next(item for item in SettingsStore(self.db).current().mcp_connections if item["id"] == entry_id)

    def mark_echo(self) -> None:
        """(Marking a tool read-only is an administrator's statement, made elsewhere; here it is only the fixture a changed command must clear.)"""
        self.settings.change({MCP_CONNECTIONS: [{**item, "read_only_tools": ["echo"]} if item["id"] == "started-tools" else item for item in SettingsStore(self.db).current().mcp_connections]},
                             based_on=self.version(), actor="test", reason="fixture", may_remove_lock=False)

    def rows(self) -> list:
        return self.db.query("SELECT connection_id,url_digest,outcome,tool_count,probed_by FROM mcp_probe_results ORDER BY sequence_id")

    def test_the_preview_says_a_program_is_started_in_a_sandbox_and_starts_nothing(self) -> None:
        status, shown = self.preview("team-phone", "mcp.probe", "started-tools", {"based_on": self.version()})
        self.assertEqual(200, status, shown)
        self.assertIsNone(shown["preview"]["blocked"])
        words = " ".join(shown["preview"]["changes"])
        self.assertIn("Start the program " + str(self.program), words)
        self.assertIn("(with 1 argument)", words)
        self.assertIn("no network", words)
        self.assertIn("No key is sent", words)
        self.assertNotIn("address", words)
        self.assertEqual([], list(self.rows()))
        self.assertEqual([], processes_with(self.marker))

    def test_a_probe_starts_the_program_keeps_a_row_under_the_command_digest_and_leaves_no_process(self) -> None:
        before = (self.version(), json.dumps(SettingsStore(self.db).current().mcp_connections))
        done = self.must("team-phone", "mcp.probe", "started-tools", {"based_on": self.version()})
        result = done["result"]
        self.assertEqual(("probe", "started-tools", "ok", 13), (result["action"], result["id"], result["probe"]["outcome"], result["probe"]["tool_count"]))
        self.assertIn("echo", result["probe"]["tools"])
        self.assertIn("The program ran in a sandbox with no network and was stopped again.", result["lines"])
        self.assertEqual("ok", result["health"]["state"])
        self.assertNotIn("not checked", json.dumps(result).lower().replace("not checked yet", ""))
        rows = [tuple(row) for row in self.rows()]
        self.assertEqual([("started-tools", target_digest(self.entry()), "ok", 13, "team-phone")], rows)
        self.assertEqual(before, (self.version(), json.dumps(SettingsStore(self.db).current().mcp_connections)))
        self.assertTrue(wait_until(lambda: not processes_with(self.marker)), processes_with(self.marker))

    def test_the_health_reads_by_the_command_digest_and_a_changed_command_is_not_checked_yet(self) -> None:
        self.must("team-phone", "mcp.probe", "started-tools", {"based_on": self.version()})
        results = mcp_probe.ProbeResults(self.db)
        self.assertEqual("ok", mcp_probe.health_view(self.entry(), results)["state"])
        moved = {**self.entry(), "command": [str(self.program), "other-argument"]}
        view = mcp_probe.health_view(moved, results)
        self.assertEqual(("not_checked", "not checked with this command yet: the last check was of an earlier command"), (view["state"], view["words"]))

    def test_accepting_the_tools_works_and_is_bound_to_the_latest_probe_of_the_current_command(self) -> None:
        status, shown = self.preview("team-phone", "mcp.change", "started-tools", {"based_on": self.version(), "accept_tools": True})
        self.assertNotEqual(200, status, shown)
        self.assertIn("No successful check of the command of 'started-tools' is kept", json.dumps(shown))
        self.must("team-phone", "mcp.probe", "started-tools", {"based_on": self.version()})
        status, shown = self.preview("team-phone", "mcp.change", "started-tools", {"based_on": self.version(), "accept_tools": True})
        self.assertEqual(200, status, shown)
        self.assertIn("Declared tools (13; names only, they grant nothing)", " ".join(shown["preview"]["changes"]))
        self.must("team-phone", "mcp.probe", "started-tools", {"based_on": self.version()})          # (a newer probe: the plan above described the older one)
        envelope = self.service.new_envelope("mcp.change", "started-tools", {"based_on": self.version(), "accept_tools": True}, precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people["team-phone"])
        self.assertNotEqual(200, status, body)
        self.assertEqual([], self.entry()["declared_tools"])
        done = self.must("team-phone", "mcp.change", "started-tools", {"based_on": self.version(), "accept_tools": True})
        self.assertEqual(13, len(done["result"]["entry"]["declared_tools"]) if "declared_tools_count" not in done["result"]["entry"] else done["result"]["entry"]["declared_tools_count"])
        self.assertIn("echo", self.entry()["declared_tools"])
        self.assertEqual("ok", mcp_probe.health_view(self.entry(), mcp_probe.ProbeResults(self.db))["state"])

    def test_a_plan_to_accept_goes_stale_when_the_command_changes_and_a_changed_command_clears_the_accepted_tools(self) -> None:
        self.must("team-phone", "mcp.probe", "started-tools", {"based_on": self.version()})
        status, shown = self.preview("team-phone", "mcp.change", "started-tools", {"based_on": self.version(), "accept_tools": True})
        self.assertEqual(200, status, shown)
        self.must("team-phone", "mcp.change", "started-tools", {"based_on": self.version(), "accept_tools": True})
        self.mark_echo()
        self.assertEqual(["echo"], self.entry()["read_only_tools"])
        # a second plan, made against the current command, then the command changes underneath it
        status, shown = self.preview("team-phone", "mcp.change", "started-tools", {"based_on": self.version(), "accept_tools": True})
        self.assertEqual(200, status, shown)
        self.settings.change({MCP_CONNECTIONS: [{**item, "command": [*self.command, "extra"]} if item["id"] == "started-tools" else item for item in SettingsStore(self.db).current().mcp_connections]},
                             based_on=self.version(), actor="test", reason="fixture", may_remove_lock=False)
        envelope = self.service.new_envelope("mcp.change", "started-tools", {"based_on": self.version(), "accept_tools": True}, precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people["team-phone"])
        self.assertNotEqual(200, status, body)
        status, shown = self.preview("team-phone", "mcp.change", "started-tools", {"based_on": self.version(), "accept_tools": True})
        self.assertNotEqual(200, status, shown)               # (the new command has no successful check)
        self.assertIn("No successful check of the command", json.dumps(shown))

    def test_the_plan_facts_hold_the_latest_probe_of_the_current_command(self) -> None:
        intents = self.service.registry_intents
        accept = {"based_on": self.version(), "accept_tools": True}
        self.assertIsNone(intents.facts("mcp.change", "started-tools", accept)["probe"])
        self.must("team-phone", "mcp.probe", "started-tools", {"based_on": self.version()})
        first = intents.facts("mcp.change", "started-tools", accept)["probe"]
        self.must("team-phone", "mcp.probe", "started-tools", {"based_on": self.version()})
        self.assertNotEqual(first["sequence_id"], intents.facts("mcp.change", "started-tools", accept)["probe"]["sequence_id"])          # (a newer probe moves the facts)
        self.settings.change({MCP_CONNECTIONS: [{**item, "command": [*self.command, "extra"]} if item["id"] == "started-tools" else item for item in SettingsStore(self.db).current().mcp_connections]},
                             based_on=self.version(), actor="test", reason="fixture", may_remove_lock=False)
        self.assertIsNone(intents.facts("mcp.change", "started-tools", {**accept, "based_on": self.version()})["probe"])          # (a changed command has no probe yet)

    def test_a_changed_command_clears_the_accepted_tools_and_the_marks_but_the_same_command_keeps_them(self) -> None:
        """(The page cannot set a program; the workstation command line does, through the same ``_changed_entry``.)"""
        self.must("team-phone", "mcp.probe", "started-tools", {"based_on": self.version()})
        self.must("team-phone", "mcp.change", "started-tools", {"based_on": self.version(), "accept_tools": True})
        self.mark_echo()
        intents = self.service.registry_intents
        same = intents._changed_entry("mcp", self.entry(), {"command": list(self.command), "name": "Renamed"})
        self.assertEqual((True, ["echo"]), ("echo" in same["declared_tools"], same["read_only_tools"]))
        moved = intents._changed_entry("mcp", self.entry(), {"command": [*self.command, "again"]})
        self.assertEqual(([], []), (moved["declared_tools"], moved.get("read_only_tools", [])))
        self.assertEqual(target_digest(moved) != target_digest(self.entry()), True)

    def test_a_started_connection_that_names_a_key_is_refused_in_words_and_nothing_is_started(self) -> None:
        self.add_started("keyed-started", self.command, auth_key="tools-key")
        status, shown = self.preview("team-phone", "mcp.probe", "keyed-started", {"based_on": self.version()})
        self.assertEqual(200, status, shown)
        self.assertIn("keys for started tool programs are not delivered yet", shown["preview"]["blocked"])
        status, body = self.change("team-phone", "mcp.probe", "keyed-started", {"based_on": self.version()})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertIn("keys for started tool programs are not delivered yet", json.dumps(body))
        self.assertEqual([], list(self.rows()))
        self.assertEqual([], processes_with(self.marker))

    def test_a_program_that_cannot_start_is_a_recorded_outcome_in_plain_words(self) -> None:
        self.add_started("bad-program", ["relative-program"])
        done = self.must("team-phone", "mcp.probe", "bad-program", {"based_on": self.version()})
        self.assertEqual(("unreachable", False), (done["result"]["probe"]["outcome"], done["result"]["probe"]["ok"]))
        self.assertIn("Nothing was started", done["result"]["probe"]["words"])


if __name__ == "__main__":
    unittest.main()
