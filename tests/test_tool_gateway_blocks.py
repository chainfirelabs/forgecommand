"""FC-20.4b3d1 (contract rule 11): a connection with callable tools loads only into the isolated-network sandbox on this machine under the sandboxed ACP adapter; anywhere else the step stops as
BLOCKED "assigned capability unavailable: <id>" before anything is claimed or created.  A connection with no callable tools never blocks and keeps its packet byte for byte."""
from __future__ import annotations

import json
import unittest
from dataclasses import replace

from forgecommand import skill_loading, stopped_work
from forgecommand.errors import ConductorError
from forgecommand.settings_store import MCP_CONNECTIONS
from forgecommand.skill_loading import LOADED, LOADED_ALL_NOTE, LOADED_NOTE, NOT_LOADED, TOOLS_NOTE, CapabilityUnavailable
from tests import fast_fixtures
from tests import test_skill_loading
from tests.test_skill_loading import OWNER, LoadingWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class BlockWorld(LoadingWorld):
    def add(self, tool_id: str, *, marked: tuple = ("echo",)) -> None:
        entry = {"id": tool_id, "name": "Tools", "owner": OWNER, "scope": "deployment", "kind": "external-http", "command": None, "url": "https://tools.example.test/mcp", "auth_key": None,
                 "declared_tools": ["echo", "write"], "read_only_tools": list(marked), "health": None, "status": "enabled"}
        self.change({MCP_CONNECTIONS: [*self.settings_store.current().mcp_connections, entry]})
        self.assign(f"mcp:{tool_id}", "deployment")

    def use(self, **settings: str) -> None:
        self.controller.settings = replace(self.controller.settings, **settings)

    def assert_blocked_and_nothing_made(self, task_id: str, needle: str, connection: str = "tools-one") -> None:
        with self.assertRaises(CapabilityUnavailable) as caught:
            self.controller.dispatch_task(task_id)
        self.assertTrue(str(caught.exception).startswith(f"assigned capability unavailable: {connection}."), str(caught.exception))
        self.assertIn(needle, str(caught.exception))
        self.assertEqual("BLOCKED", self.state_of(task_id))
        self.assertEqual([], self.started)
        for table in ("leases", "worktrees", "workers", "capacity_claims"):
            try:
                self.assertEqual(0, self.controller.db.query(f"SELECT COUNT(*) FROM {table}")[0][0], table)
            except Exception as exc:  # noqa: BLE001 - a table this build does not have has nothing to count
                if "no such table" not in str(exc):
                    raise
        self.assertFalse(self.controller.settings.worktrees_dir.exists() and list(self.controller.settings.worktrees_dir.rglob("attempt-*")))
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM attempts WHERE status IN ('CREATED','DISPATCHING','LEASED','RUNNING')")[0][0])
        event = self.controller.db.query("SELECT * FROM audit_events WHERE task_id=? AND event_type='CAPABILITY_UNAVAILABLE'", (task_id,))[0]
        self.assertEqual({"type": "connection", "id": connection, "digest": None}, json.loads(event["details_json"])["capability"])
        self.assertEqual("runtime", json.loads(event["details_json"])["kind"])


class DispatchBlocks(BlockWorld):
    def test_the_pane_transport_blocks_a_callable_connection(self) -> None:          # kills: dropping the transport check
        self.add("tools-one")
        _plan, task_id = self.plan()
        self.assert_blocked_and_nothing_made(task_id, "pane-based runtime")

    def test_host_networking_blocks_a_callable_connection_in_words_not_as_a_policy_error(self) -> None:          # kills: dropping the network check
        self.add("tools-one")
        self.use(omp_execution_transport="acp", omp_execution_network="host")
        _plan, task_id = self.plan()
        self.assert_blocked_and_nothing_made(task_id, "host's network")

    def test_a_step_on_another_machine_blocks_a_callable_connection(self) -> None:          # kills: dropping the remote check
        self.add("tools-one")
        _plan, task_id = self.plan()
        sent = test_skill_loading.UnavailableTests.remote_world(self, named="Machine Two")
        with self.assertRaises(CapabilityUnavailable) as caught:
            self.controller.dispatch_task(task_id)
        words = ("The step would run on Machine Two, and the tool connection Tools is reached only from this machine, so the step was not started without it. "
                 "Run the step on this machine, or remove the connection from the step.")
        self.assertEqual(f"assigned capability unavailable: tools-one. {words}", str(caught.exception))
        self.assertEqual({}, sent)
        self.assertEqual("BLOCKED", self.state_of(task_id))
        with self.controller.db.transaction(immediate=False) as connection:
            summary = stopped_work.describe(connection, task_id)
        self.assertEqual(stopped_work.CAPABILITY_UNAVAILABLE, summary["cause"])
        self.assertEqual(f"The step was not started. {words}", summary["what"])
        self.assertIn("remove the tool connection from the step", " ".join(summary["help"]))
        self.assertNotIn("skill unassign", " ".join(summary["help"]))

    def test_a_connection_with_no_callable_tool_never_blocks_and_the_step_runs(self) -> None:          # kills: blocking on any connection instead of callable ones
        self.add("tools-one", marked=())
        receipt = self.controller.dispatch_task(self._task())
        self.assertEqual(["started"], self.started)
        connection = self.packet_of(receipt["attempt_id"])["capabilities"]["connections"][0]
        self.assertEqual((False, NOT_LOADED), (connection["loaded"], connection["status"]))

    def _task(self) -> str:
        return self.plan()[1]

    def test_the_sandboxed_isolated_local_case_is_not_refused_by_this_rule(self) -> None:          # kills: refusing every callable connection
        self.add("tools-one")
        self.use(omp_execution_transport="acp", omp_execution_network="isolated")
        task_id = self.plan()[1]
        try:
            self.controller.dispatch_task(task_id)
        except CapabilityUnavailable as unavailable:
            self.fail(f"refused by rule 11: {unavailable}")
        except ConductorError:
            pass          # (this world has no agent program to start; only the rule 11 refusal is in question)


class FreezeFlip(BlockWorld):
    def block(self, *ids: str) -> dict:
        return self.packet_of(self.controller.create_attempt(self.plan()[1])["attempt_id"])["capabilities"]

    def test_a_callable_connection_is_frozen_as_loaded_and_the_note_says_so(self) -> None:          # kills: leaving loaded False / the old note
        self.add("tools-one")
        block = self.block()
        (item,) = block["connections"]
        self.assertEqual((True, LOADED), (item["loaded"], item["status"]))
        self.assertEqual(LOADED_ALL_NOTE, block["connections_note"])
        self.assertNotIn("not loaded", block["connections_note"])

    def test_a_mix_marks_only_the_callable_one_and_the_note_names_both(self) -> None:          # kills: marking every connection loaded
        self.add("tools-one")
        self.add("tools-two", marked=())
        block = self.block()
        self.assertEqual([("tools-one", True, LOADED), ("tools-two", False, NOT_LOADED)], [(i["id"], i["loaded"], i["status"]) for i in block["connections"]])
        self.assertEqual(LOADED_NOTE, block["connections_note"])

    def test_a_packet_with_no_callable_tool_is_byte_identical_to_what_it_was(self) -> None:          # kills: any change to the no-callable entry or note
        self.add("tools-one", marked=())
        block = self.block()
        expected = {"id": "tools-one", "name": "Tools", "reason": "allowed for the whole deployment", "loaded": False, "status": NOT_LOADED}
        self.assertEqual(json.dumps([expected], sort_keys=True), json.dumps(block["connections"], sort_keys=True))
        self.assertEqual(TOOLS_NOTE, block["connections_note"])
        self.assertNotIn("unsupported until", TOOLS_NOTE + NOT_LOADED)          # (FC-20.4b5a: the words changed by design; a packet with no connection at all is still unchanged)
        self.assertEqual({"version", "context", "skills", "connections", "connections_note"}, set(block))


class HelperTests(unittest.TestCase):
    def test_only_an_entry_with_tools_refuses_and_the_words_say_what_why_and_what_to_do(self) -> None:
        skill_loading.refuse_unloadable_tools({"connections": [{"id": "a", "loaded": False}]}, "on another machine")
        skill_loading.refuse_unloadable_tools(None, "on another machine")
        with self.assertRaises(CapabilityUnavailable) as caught:
            skill_loading.refuse_unloadable_tools({"connections": [{"id": "a"}, {"id": "b", "tools": ["x"]}]}, "on another machine")
        text = str(caught.exception)
        self.assertTrue(text.startswith("assigned capability unavailable: b."))
        self.assertIn("would run on another machine", text)
        self.assertIn("Run the step on this machine", text)
        with self.assertRaises(CapabilityUnavailable) as named:
            skill_loading.refuse_unloadable_tools({"connections": [{"id": "b", "name": "Search", "tools": ["x"]}]}, "on another machine", "Machine Two")
        self.assertIn("would run on Machine Two, and the tool connection Search is reached only from this machine", str(named.exception))
        self.assertIn("remove the connection from the step", str(named.exception))


if __name__ == "__main__":
    unittest.main()
