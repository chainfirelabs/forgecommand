"""Stage 17b.1 (D-027, D-028, D-038): the model connections and job lists in the controller's stored settings.

Empty by default; every value validated into one canonical form; a job list may name only connections that exist, at most five, each once; a connection a list uses cannot be removed;
the effort must be one the tool's own kind offers; the program path is an absolute path; and a settings document stored before these keys existed still reads.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import connections as C
from forgecommand.database import Database
from forgecommand.settings_store import (
    CONNECTIONS, DEFAULTS, JOBS_ASSIGNMENTS, LOCK, MODELS_CONNECTIONS, NEW_PROJECTS_DEFAULT, SIGN_IN_OIDC, SettingsInvalid, SettingsStore, digest_of_values, parse_value,
)
from tests import fast_fixtures

LOCAL = {"id": "local-a", "kind": "local-model", "label": "Local A", "endpoint_id": "endpoint-a"}
TOOL = {"id": "tool-a", "kind": "claude-code-cli", "label": "Tool A", "model": "example-model", "effort": "high"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StoreCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        self.db = Database(self.path)
        self.db.migrate()
        self.store = SettingsStore(self.db)

    def change(self, **updates) -> dict:
        return self.store.change(updates, based_on=self.store.current().version, actor="test", reason="test", may_remove_lock=True)


class DefaultsTests(StoreCase):
    def test_a_fresh_install_has_no_connection_and_no_job_entry(self) -> None:
        record = self.store.current()
        self.assertEqual((0, [], {}), (record.version, record.connections, record.assignments))
        self.assertEqual([], DEFAULTS[MODELS_CONNECTIONS])
        self.assertEqual({}, DEFAULTS[JOBS_ASSIGNMENTS])
        self.assertTrue(record.readable)

    def test_the_defaults_are_never_shared(self) -> None:
        first = self.store.current().values
        first[MODELS_CONNECTIONS].append("changed")
        self.assertEqual([], self.store.current().values[MODELS_CONNECTIONS])
        self.assertEqual([], DEFAULTS[MODELS_CONNECTIONS])

    def test_every_job_list_is_empty_and_ends_with_a_person_in_words(self) -> None:
        for job in C.JOBS:
            self.assertEqual([], C.entries_of(self.store.current().assignments, job))
            self.assertIn("then", C.LIST_END[job])
        self.assertIn("nobody assigned", C.words_jobs({}))


class ConnectionValidationTests(unittest.TestCase):
    def test_a_connection_is_stored_in_one_canonical_form(self) -> None:
        self.assertEqual({"id": "tool-a", "kind": "claude-code-cli", "label": "Tool A", "model": "example-model", "effort": "high"}, C.canonical_connection({**TOOL, "label": " Tool A "}))
        self.assertEqual({"id": "tool-b", "kind": "claude-code-cli", "label": "tool-b", "model": "m"}, C.canonical_connection({"id": "tool-b", "kind": "claude-code-cli", "model": "m"}))
        self.assertEqual({"id": "local-a", "kind": "local-model", "label": "Local A", "endpoint_id": "endpoint-a"}, C.canonical_connection(LOCAL))

    def test_what_a_kind_does_not_use_is_refused(self) -> None:
        for bad in ({**LOCAL, "model": "x"}, {**LOCAL, "effort": "high"}, {**LOCAL, "executable": "/opt/tool"}, {**TOOL, "endpoint_id": "e"}, {"id": "t", "kind": "claude-code-cli"}):
            with self.subTest(bad=bad), self.assertRaises(C.ConnectionInvalid):
                C.canonical_connection(bad)

    def test_ids_models_labels_kinds_and_efforts_are_checked(self) -> None:
        bad_values = [{**TOOL, "id": "Tool A"}, {**TOOL, "id": ""}, {**TOOL, "id": "x" * 41}, {**TOOL, "model": "has space"}, {**TOOL, "model": "x" * 101}, {**TOOL, "label": "<script>"},
                      {**TOOL, "kind": "unknown-kind"}, {**TOOL, "effort": "extreme"}, {**TOOL, "extra": 1}]
        for bad in bad_values:
            with self.subTest(bad=bad), self.assertRaises(C.ConnectionInvalid):
                C.canonical_connection(bad)

    def test_the_effort_must_be_one_the_kinds_own_list_offers(self) -> None:
        self.assertEqual("max", C.canonical_connection({**TOOL, "effort": "max"})["effort"])
        with self.assertRaisesRegex(C.ConnectionInvalid, "Its levels are"):
            C.canonical_connection({**TOOL, "effort": "minimal"})
        gemini = {"id": "g", "kind": "gemini-cli", "model": "m"}
        self.assertNotIn("effort", C.canonical_connection(gemini))
        with self.assertRaisesRegex(C.ConnectionInvalid, "no effort setting"):
            C.canonical_connection({**gemini, "effort": "high"})

    def test_a_program_path_must_be_absolute_and_plain(self) -> None:
        self.assertEqual("/opt/tools/example", C.canonical_connection({**TOOL, "executable": "/opt/tools//example"})["executable"])
        for bad in ("tool", "./tool", "/opt/../bin/tool", "/", "/opt/tool\x00", ""):
            if bad == "":
                continue
            with self.subTest(bad=bad), self.assertRaises(C.ConnectionInvalid):
                C.canonical_connection({**TOOL, "executable": bad})

    def test_the_list_is_sorted_unique_and_bounded(self) -> None:
        self.assertEqual(["local-a", "tool-a"], [item["id"] for item in C.canonical_connections([TOOL, LOCAL])])
        with self.assertRaisesRegex(C.ConnectionInvalid, "used twice"):
            C.canonical_connections([LOCAL, LOCAL])
        with self.assertRaisesRegex(C.ConnectionInvalid, f"At most {C.MAX_CONNECTIONS}"):
            C.canonical_connections([{**LOCAL, "id": f"local-{index}"} for index in range(C.MAX_CONNECTIONS + 1)])

    def test_a_job_list_is_at_most_five_distinct_connection_ids_of_known_jobs(self) -> None:
        self.assertEqual({"planner": ["a", "b"], "answerer": ["c"]}, C.canonical_assignments({"answerer": ["c"], "planner": ["a", "b"], "reviewer": []}))
        for bad in ({"sorter": ["a"]}, {"planner": "a"}, {"planner": ["a", "a"]}, {"planner": ["a", "b", "c", "d", "e", "f"]}, {"planner": ["A"]}, ["planner"]):
            with self.subTest(bad=bad), self.assertRaises(C.ConnectionInvalid):
                C.canonical_assignments(bad)

    def test_which_connections_reach_the_cloud(self) -> None:
        self.assertFalse(C.is_cloud(LOCAL))
        self.assertTrue(C.is_cloud(TOOL))
        self.assertTrue(C.is_cloud({"kind": "something-new"}))      # unknown counts as cloud, the stricter reading
        for kind in C.kinds():
            self.assertIn(kind, C.kinds_words())


class StoredSettingsTests(StoreCase):
    def test_connections_and_lists_are_versioned_audited_and_summarised_without_a_program_path(self) -> None:
        done = self.change(**{MODELS_CONNECTIONS: [LOCAL, {**TOOL, "executable": "/opt/tools/example"}], JOBS_ASSIGNMENTS: {"planner": ["tool-a", "local-a"]}})
        self.assertEqual(1, done["version"])
        record = self.store.current()
        self.assertEqual(["local-a", "tool-a"], [item["id"] for item in record.connections])
        self.assertEqual({"planner": ["tool-a", "local-a"]}, record.assignments)
        audit = self.db.query("SELECT details_json FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED'")[0]["details_json"]
        self.assertNotIn("/opt/tools", audit)
        self.assertIn("tool-a", audit)
        history = self.store.history()[0]["changes"]
        self.assertTrue(any(line.startswith(MODELS_CONNECTIONS) for line in history))

    def test_a_list_may_name_only_connections_that_exist(self) -> None:
        with self.assertRaisesRegex(Exception, "not a model connection"):
            self.change(**{JOBS_ASSIGNMENTS: {"planner": ["nobody"]}})
        self.change(**{MODELS_CONNECTIONS: [LOCAL]})
        with self.assertRaisesRegex(Exception, "not a model connection"):
            self.change(**{JOBS_ASSIGNMENTS: {"planner": ["local-a", "nobody"]}})

    def test_a_connection_a_list_uses_cannot_be_removed_and_the_refusal_names_the_jobs(self) -> None:
        self.change(**{MODELS_CONNECTIONS: [LOCAL, TOOL], JOBS_ASSIGNMENTS: {"planner": ["tool-a"], "reviewer": ["tool-a", "local-a"]}})
        plan = self.store.plan({MODELS_CONNECTIONS: [LOCAL]})
        self.assertIsNotNone(plan.blocked)
        self.assertIn("planner and reviewer lists", plan.blocked)
        self.assertIn("forgecommand jobs assign planner", plan.blocked)
        with self.assertRaises(Exception):
            self.change(**{MODELS_CONNECTIONS: [LOCAL]})
        self.assertEqual(1, self.store.current().version)        # nothing was changed
        self.change(**{JOBS_ASSIGNMENTS: {"reviewer": ["local-a"]}})
        self.assertIsNone(self.store.plan({MODELS_CONNECTIONS: [LOCAL]}).blocked)

    def test_the_plan_says_what_changes_and_that_a_tool_is_a_cloud_route(self) -> None:
        plan = self.store.plan({MODELS_CONNECTIONS: [TOOL]})
        self.assertTrue(any("Add the connection" in line and "cloud route" in line for line in plan.lines))
        self.assertTrue(any("cloud route" in note and "turn cloud connections on" in note for note in plan.notes))
        self.assertTrue(any("does nothing until a job list names it" in note for note in plan.notes))

    def test_a_change_must_be_based_on_the_version_that_was_looked_at(self) -> None:
        self.change(**{MODELS_CONNECTIONS: [LOCAL]})
        with self.assertRaisesRegex(Exception, "changed since you looked"):
            self.store.change({MODELS_CONNECTIONS: [LOCAL, TOOL]}, based_on=0, actor="test", reason="stale", may_remove_lock=True)

    def test_the_settings_command_does_not_take_these_values_as_text(self) -> None:
        for key in (MODELS_CONNECTIONS, JOBS_ASSIGNMENTS):
            with self.assertRaises(SettingsInvalid):
                parse_value(key, "local-a")
        self.assertEqual([], parse_value(MODELS_CONNECTIONS, []))
        self.assertEqual({}, parse_value(JOBS_ASSIGNMENTS, None))

    def test_an_unreadable_record_uses_no_model_at_all(self) -> None:
        self.change(**{MODELS_CONNECTIONS: [LOCAL, TOOL], JOBS_ASSIGNMENTS: {"planner": ["local-a"]}})
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("DROP TRIGGER controller_settings_versions_immutable_update")
            connection.execute("UPDATE controller_settings_versions SET document_digest=? WHERE version=1", ("0" * 64,))
            connection.commit()
        record = SettingsStore(Database(self.path)).current()
        self.assertFalse(record.readable)
        self.assertEqual(([], {}), (record.connections, record.assignments))

    def test_a_document_stored_by_the_last_release_still_reads_and_keeps_its_digest(self) -> None:
        """Schema 51 documents held four keys (before connections and lists); the keys they lack take their defaults, and the digest covers only what was stored."""
        old = {CONNECTIONS: "on", LOCK: False, NEW_PROJECTS_DEFAULT: "cloud", SIGN_IN_OIDC: None}
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(1,?,?,0,'2026-10-01T00:00:00+00:00','a','old')",
                               (json.dumps(old, sort_keys=True, separators=(",", ":")), digest_of_values(old)))
            connection.commit()
        record = SettingsStore(Database(self.path)).current()
        self.assertTrue(record.readable, record.problem)
        self.assertEqual(([], {}, "on"), (record.connections, record.assignments, record.values[CONNECTIONS]))
        self.assertEqual(digest_of_values(old), record.digest)
        self.store.change({MODELS_CONNECTIONS: [LOCAL]}, based_on=1, actor="test", reason="next", may_remove_lock=True)
        self.assertEqual([LOCAL["id"]], [item["id"] for item in self.store.current().connections])

    def test_export_carries_the_values_and_the_document_can_be_larger_than_the_old_limit(self) -> None:
        many = [{"id": f"tool-{index:02d}", "kind": "claude-code-cli", "label": "L" * 50, "model": "m" * 90, "effort": "high", "executable": "/opt/" + "d" * 200} for index in range(14)]
        self.change(**{MODELS_CONNECTIONS: many})
        self.assertGreater(len(self.db.query("SELECT document_json FROM controller_settings_versions")[0]["document_json"]), 4096)
        self.assertEqual(14, len(self.store.export()["settings"][MODELS_CONNECTIONS]))


if __name__ == "__main__":
    unittest.main()
