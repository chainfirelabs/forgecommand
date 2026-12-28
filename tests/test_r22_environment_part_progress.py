"""A part that is being worked on, or whose run has ended, is not shown as one that waits to start.

The ledger keeps such a part QUEUED until a start pass records a result.  The Environments detail read says beside that state where the part's task and run stand.
"""
from __future__ import annotations

import json
import unittest
import unittest.mock

from forgecommand import environment_app
from tests.environment_advance_fixture import EnvironmentAdvanceFixture


class PartProgressTests(EnvironmentAdvanceFixture):
    def _note(self, execution_id: str) -> dict:
        notes = environment_app.waiting_notes(self.controller, execution_id)
        self.assertEqual(1, len(notes), notes)
        return next(iter(notes.values()))

    def _set(self, statement: str, *values: str) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute(statement, values)

    def _ledger_state(self, execution_id: str) -> str:
        return self.controller.contract_ledger.environment_execution_status(execution_id)["nodes"][0]["state"]

    def test_a_part_that_has_not_started_carries_no_progress(self) -> None:
        note = self._note(self._queued_execution())
        self.assertNotIn("progress", note)
        self.assertTrue(note["waiting"])

    def test_a_part_a_worker_has_is_running_and_is_not_said_to_wait_or_be_ready(self) -> None:
        execution_id, _packet, _result_path = self._bound_result_attempt()
        note = self._note(execution_id)
        self.assertEqual("RUNNING", note.get("progress"), note)
        self.assertNotIn("waiting", note)
        self.assertEqual("QUEUED", self._ledger_state(execution_id), "the ledger's own state is not changed")
        self._set("INSERT OR REPLACE INTO controller_metadata(key,value,updated_at) VALUES('paused','true','2026-01-01T00:00:00+00:00')")
        self.assertEqual("RUNNING", self._note(execution_id).get("progress"), "a pause stops new starts, not a run that is under way")

    def test_a_result_no_start_pass_has_read_is_neither_running_nor_waiting_to_start(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt()
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="NO_CHANGE", base_sha=base)))
        written = self._note(execution_id)
        self.assertEqual("RUN_ENDED", written.get("progress"), written)
        self.controller.ingest_result(result_path)
        self.assertEqual("RESULT_PENDING", self.controller.db.query("SELECT state FROM tasks")[0]["state"])
        ingested = self._note(execution_id)
        self.assertEqual("RUN_ENDED", ingested.get("progress"), ingested)
        self.assertNotIn("waiting", ingested)
        self.assertIn("Start ready parts", ingested["why"])
        self.assertEqual("QUEUED", self._ledger_state(execution_id))
        self._set("INSERT OR REPLACE INTO controller_metadata(key,value,updated_at) VALUES('paused','true','2026-01-01T00:00:00+00:00')")
        self.assertNotIn("Start ready parts", self._note(execution_id)["why"], "a start request is refused while paused")
        self.assertNotIn(str(result_path.parent), json.dumps(ingested))

    def test_a_run_that_is_gone_or_a_task_that_stopped_is_not_called_running(self) -> None:
        execution_id, _packet, _result_path = self._bound_result_attempt()
        self._set("UPDATE runtime_runs SET state='PREPARED'")
        self.assertEqual("NOT_FINISHED", self._note(execution_id).get("progress"), "a run nobody has seen start")
        self._set("UPDATE runtime_runs SET state='LOST'")
        self.assertEqual("RUN_ENDED", self._note(execution_id).get("progress"))
        self._set("UPDATE tasks SET state='STALLED'")
        self.assertEqual("NOT_FINISHED", self._note(execution_id).get("progress"))
        self._set("UPDATE tasks SET state='QUEUED'")
        self.assertNotIn("progress", self._note(execution_id), "a task that is queued again waits to start, whatever its earlier attempt did")

    def test_a_part_with_no_result_path_does_not_look_for_a_file_called_none(self) -> None:
        class FakeDb:
            def query(self, _statement: str, _values: tuple) -> list[dict]:
                return [{"node_id": "part-a", "state": "RUNNING", "result_path": None, "run_state": "RUNNING"}]

        class FakeController:
            db = FakeDb()

        looked_for: list[str] = []
        real_exists = environment_app.Path.exists

        def watching(path: object) -> bool:
            looked_for.append(str(path))
            return real_exists(path)  # type: ignore[arg-type]

        with unittest.mock.patch.object(environment_app.Path, "exists", watching):
            found = environment_app.part_progress(FakeController(), "execution-0123456789abcdef")
        self.assertEqual({"part-a": "RUNNING"}, found)
        self.assertNotIn("None", looked_for, "a part with no result path has no result file to look for")


if __name__ == "__main__":
    unittest.main()
