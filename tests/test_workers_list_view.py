"""FUN-07: ``workers list`` shows the workers running now (``--all`` adds finished ones), the task each serves and when its lease ends,
the slot figure `status` prints, and a footer that never says nothing needs attention while something does."""
from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import unittest
from unittest.mock import patch

from forgecommand import cli
from forgecommand.cli import main
from tests import fast_fixtures
from tests.intent_world import IntentWorld

LIVE_STARTED = "2026-10-27T10:00:00+00:00"
LIVE_ENDS = "2026-10-27T11:00:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class WorkersListWorld(IntentWorld):
    def sql(self, statement: str, *args: object) -> None:
        raw = sqlite3.connect(self.controller.settings.database)
        try:
            raw.execute("PRAGMA foreign_keys=OFF")
            raw.execute(statement, args)
            raw.commit()
        finally:
            raw.close()

    def worker(self, worker_id: str, state: str, created: str, task: str | None = None, *, older_task: str | None = None) -> None:
        self.sql("INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,created_at) VALUES(?,'omp-acp','m','{}',?,?)", worker_id, state, created)
        for number, (leased_task, started, expires) in enumerate(((older_task, "2026-10-26T10:00:00+00:00", "2026-10-26T11:00:00+00:00"), (task, LIVE_STARTED, LIVE_ENDS))):
            if leased_task:
                self.sql("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state) VALUES(?,?,?,?,?,?,?,?,'ACTIVE')",
                         f"lease-{worker_id}-{number}", worker_id, leased_task, f"att-{worker_id}-{number}", f"wt-{worker_id}-{number}", started, expires, started)

    def call(self, *argv: str, plain: bool = True) -> tuple[int, str]:
        out = io.StringIO()
        environment = {"FORGECOMMAND_OUTPUT": "plain"} if plain else {"FORGECOMMAND_OUTPUT": "json"}
        with patch.dict(os.environ, environment), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            status = main(["--root", str(self.root), *argv])
        return status, out.getvalue()

    def seed(self) -> None:
        self.worker("w-new", "RUNNING", "2026-10-27T09:00:00+00:00", "T-LIVE", older_task="T-OLD")
        self.worker("w-mid", "IDLE", "2026-10-26T09:00:00+00:00", None)
        self.worker("w-gone", "RETIRED", "2026-10-25T09:00:00+00:00", "T-DONE")


class WorkersListTests(WorkersListWorld):
    def test_the_default_lists_only_workers_running_now(self) -> None:
        self.seed()
        status, text = self.call("workers", "list")
        self.assertEqual(0, status)
        self.assertIn("w-new", text)
        self.assertNotIn("w-mid", text)
        self.assertNotIn("w-gone", text)

    def test_all_adds_history_newest_first(self) -> None:
        self.seed()
        status, text = self.call("workers", "list", "--all")
        self.assertEqual(0, status)
        self.assertTrue(text.index("w-new") < text.index("w-mid") < text.index("w-gone"), text)
        status, out = self.call("workers", "list", "--all", plain=False)
        self.assertEqual(["w-new", "w-mid", "w-gone"], [row["worker_id"] for row in json.loads(out)])

    def test_the_json_stays_a_list_with_the_old_keys_and_three_new_ones(self) -> None:
        self.seed()
        status, out = self.call("workers", "list", plain=False)
        rows = json.loads(out)
        self.assertIsInstance(rows, list)
        self.assertEqual(["w-new"], [row["worker_id"] for row in rows])
        self.assertTrue({"worker_id", "runtime_kind", "state", "last_seen", "created_at", "task_id", "lease_expires", "lease_state"} <= set(rows[0]))

    def test_the_task_and_lease_come_from_the_latest_lease(self) -> None:
        self.seed()
        status, out = self.call("workers", "list", plain=False)
        row = json.loads(out)[0]
        self.assertEqual(("T-LIVE", LIVE_ENDS, "ACTIVE"), (row["task_id"], row["lease_expires"], row["lease_state"]))
        status, text = self.call("workers", "list")
        self.assertIn("serving task T-LIVE", text)
        self.assertIn("lease ends", text)
        self.assertNotIn("T-OLD", text)

    def test_the_slots_line_equals_the_status_figure(self) -> None:
        self.seed()
        status, out = self.call("status", plain=False)
        figures = json.loads(out)
        status, text = self.call("workers", "list")
        self.assertIn(f"Slots in use: {figures['active_worker_count']} of {figures['configured_worker_limit']}", text.splitlines()[0])
        self.assertEqual(1, figures["active_worker_count"])

    def test_no_live_worker_says_so_and_points_at_all(self) -> None:
        self.worker("w-gone", "RETIRED", "2026-10-25T09:00:00+00:00", "T-DONE")
        status, text = self.call("workers", "list")
        self.assertIn("No worker is running now", text)
        self.assertIn("workers list --all", text)
        self.assertNotIn("w-gone", text)

    def test_the_footer_never_says_nothing_needs_attention_while_the_count_is_above_zero(self) -> None:
        self.seed()
        with patch("forgecommand.attention.count_items", return_value=3):
            status, text = self.call("workers", "list")
        self.assertNotIn("Nothing needs your attention.", text)
        self.assertIn("3 items need your attention", text)
        with patch("forgecommand.attention.count_items", return_value=0):
            status, text = self.call("workers", "list")
        self.assertIn("Nothing needs your attention.", text)

    def test_help_shows_all(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.build_parser().parse_args(["workers", "list", "--help"])
        self.assertIn("--all", out.getvalue())


if __name__ == "__main__":
    unittest.main()
