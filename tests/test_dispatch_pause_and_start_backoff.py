"""Scheduling fixes from the 1.0.0 review.

* A paused project's READY steps are not chosen: they do not start and do not take a worker slot from another project's step in the same pass
  (``dispatch_ready`` and ``dispatch_plan_ready``); a direct start is refused as a backstop, and the status says the project is paused.
* A step whose start fails before any worker exists is not tried again every tick: it waits longer after each failure, and after
  ``DISPATCH_START_FAILURE_LIMIT`` failed starts in a row it stops (BLOCKED) and waits for a person, with the cause in plain words.  An unchanged
  reason is recorded once.
* A deferred retry decision whose task has left the retriable states is settled once, and is not read again on every tick.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from forgecommand import dispatch as dispatch_module
from forgecommand import queue_reason, stopped_work, timeline
from forgecommand.errors import ConductorError
from tests.test_dispatch_head_of_line import REPO_X, REPO_Y, HeadOfLineWorld, setUpModule  # noqa: F401 - (setUpModule: scratch databases)


class PausedProjectDoesNotStartOrHoldSlots(HeadOfLineWorld):
    def setUp(self) -> None:
        super().setUp()
        self.paused_plan = self.plan(REPO_X, ("docs",), objective="paused project")
        self.other_plan = self.plan(REPO_Y, ("code",), objective="other project")
        self.paused, self.other = self.task_of(self.paused_plan, "docs"), self.task_of(self.other_plan, "code")
        self.controller.refresh_ready()
        self.assertEqual({"READY"}, {self.state(self.paused), self.state(self.other)})
        with self.controller.db.transaction() as connection:      # the paused project's step is the older one, so it would be chosen first
            connection.execute("UPDATE tasks SET created_at='2026-01-01T00:00:00+00:00' WHERE task_id=?", (self.paused,))
        self.controller.pause_repository(REPO_X, True, actor="example-operator")

    def test_dispatch_ready_skips_the_paused_project_and_starts_the_other(self) -> None:
        self.tick(self.controller.dispatch_ready)          # worker_limit=1
        self.assertNotIn(self.paused, self.selections)
        self.assertEqual([self.other], self.started)
        self.assertEqual("READY", self.state(self.paused))
        self.assertEqual([], self.rows(self.paused, "DISPATCH_DEFERRED"))

    def test_dispatch_plan_ready_skips_the_paused_project(self) -> None:
        self.tick(lambda: self.controller.dispatch_plan_ready(self.paused_plan["plan_id"]))
        self.assertEqual([], self.selections)

    def test_a_direct_start_is_refused_while_the_project_is_paused(self) -> None:
        with patch.object(self.controller, "pane_runtime_healthy", return_value=True):
            with self.assertRaisesRegex(ConductorError, "project is paused"):
                self.controller.dispatch_task(self.paused)
        self.assertEqual("READY", self.state(self.paused))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM attempts WHERE task_id=?", (self.paused,)))

    def test_resuming_lets_it_start(self) -> None:
        self.controller.pause_repository(REPO_X, False, actor="example-operator")
        self.tick(self.controller.dispatch_ready)
        self.assertEqual([self.paused], self.started)

    def test_the_status_of_a_ready_step_says_the_project_is_paused(self) -> None:
        with self.controller.db.transaction(immediate=False) as connection:
            reason = queue_reason.for_task(connection, self.paused, settings=None)
        self.assertEqual("REPOSITORY_PAUSED", reason["code"])
        self.assertIn("This project is paused", reason["words"])


class StartFailureBeforeAWorkerBacksOffAndStops(HeadOfLineWorld):
    def setUp(self) -> None:
        super().setUp()
        self.summary = self.plan(REPO_X, ("code",), objective="cannot make a working copy")
        self.task = self.task_of(self.summary, "code")
        self.controller.refresh_ready()
        self.calls = 0
        self.now = 1000.0

        def refuse(*_: object, **__: object) -> None:
            self.calls += 1
            raise ConductorError("git could not create the working copy: disk is read-only")
        self.controller.git.create_worktree = refuse

    def real_tick(self) -> list[dict]:
        with patch.object(self.controller, "pane_runtime_healthy", return_value=True), \
                patch.object(self.controller, "_refresh_dispatch_configuration", return_value=True), \
                patch.object(dispatch_module, "_clock", lambda: self.now, create=True):
            return self.controller.dispatch_ready()

    def test_it_backs_off_then_stops_for_a_person_with_one_row_per_reason(self) -> None:
        limit = getattr(dispatch_module, "DISPATCH_START_FAILURE_LIMIT", 3)
        self.real_tick()
        self.assertEqual(1, self.calls)
        self.assertEqual("READY", self.state(self.task))
        for _ in range(5):                                  # every tick of the wait: nothing is tried again
            self.now += 1.0
            self.real_tick()
        self.assertEqual(1, self.calls, "a step whose start failed before any worker existed was tried again on the very next ticks")
        for expected in range(2, limit + 1):
            self.now += 3600.0                              # the wait has passed
            self.real_tick()
            self.assertEqual(expected, self.calls)
        self.assertEqual("BLOCKED", self.state(self.task))
        for _ in range(3):
            self.now += 3600.0
            self.real_tick()
        self.assertEqual(limit, self.calls)                 # stopped: nothing starts it again by itself
        self.assertEqual(1, len(self.rows(self.task, "DISPATCH_DEFERRED")), "an unchanged reason is recorded once")
        stopped = self.rows(self.task, "DISPATCH_START_STOPPED")
        self.assertEqual(1, len(stopped))
        self.assertIn("disk is read-only", json.loads(stopped[0]["details_json"])["cause"])
        self.assertEqual("failure", timeline.kind_of("DISPATCH_START_STOPPED"))   # a registered event, read as a failure (not the "routine" fallback)
        with self.controller.db.transaction(immediate=False) as connection:
            summary = stopped_work.describe(connection, self.task)
        self.assertEqual(stopped_work.TEMPORARY, summary["cause"])
        self.assertIn("could not be started", summary["what"])
        self.assertNotIn("configuration file", " ".join(summary["help"]))

    def test_a_successful_start_clears_the_count(self) -> None:
        self.real_tick()
        self.assertEqual(1, self.calls)
        with patch.object(self.controller, "_dispatch_task", return_value={"started": True}):
            self.controller.dispatch_task(self.task)        # a start that succeeds clears the count (dispatch.py dispatch_task)
        self.real_tick()
        self.assertEqual(2, self.calls)                     # no wait once the count was cleared


class StaleDeferredRetryIsSettledOnce(HeadOfLineWorld):
    def test_a_pending_decision_of_a_canceled_task_is_settled_once(self) -> None:
        summary = self.plan(REPO_X, ("code",), objective="canceled while waiting")
        task = self.task_of(summary, "code")
        self.controller.refresh_ready()
        packet = self.controller.create_attempt(task)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='CANCELED' WHERE task_id=?", (task,))
            connection.execute(
                """INSERT INTO retry_decisions (decision_id,schema_version,task_id,attempt_id,failure_class,action,reason,policy_version,retry_count,
                   deferred_until,approval_required,status,created_at) VALUES('retry-stale','1.0',?,?,'TIMEOUT','DEFER','deferred','1',0,
                   '2026-01-01T00:01:00+00:00',0,'PENDING','2026-01-01T00:00:00+00:00')""", (task, packet["attempt_id"]))
        self.assertEqual([], self.controller.apply_due_retries(now="2999-01-01T00:00:00+00:00"))
        status = self.controller.db.query("SELECT status FROM retry_decisions WHERE decision_id='retry-stale'")[0]["status"]
        self.assertEqual("SUPERSEDED", status, "a deferred retry of a task that left the retriable states stayed PENDING")
        opened = []
        real = self.controller.db.transaction
        def counting(*args: object, **kwargs: object):
            opened.append(1)
            return real(*args, **kwargs)
        with patch.object(self.controller.db, "transaction", counting):
            self.controller.apply_due_retries(now="2999-01-01T00:00:01+00:00")
        self.assertEqual([], opened, "the settled decision was read again on the next tick")


if __name__ == "__main__":
    unittest.main()
