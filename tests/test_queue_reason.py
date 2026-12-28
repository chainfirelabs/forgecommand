"""F-072: a precise reason for every queued task, and proof of life for a running one.

The reasons are derived from the controller's own records (the persistent switches, the dependency table, the scheduler's active work, the
persisted capability readiness, leases and heartbeats) by one shared function, which the request card, ``task show`` and Status all use.
"""
from __future__ import annotations

import copy
import os
import sqlite3
import time
import unittest
from datetime import UTC, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

from forgecommand import operator_state as ops
from forgecommand import queue_reason as qr
from forgecommand import render
from forgecommand.database import read_only_connection
from forgecommand.request_flow import RequestFlow
from forgecommand.trace import trace_task
from tests import fast_fixtures
from tests.intent_world import REPOSITORY, IntentWorld

NOW = datetime(2026, 10, 12, 14, 30, tzinfo=UTC)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()
    zone = mock.patch.dict(os.environ, {"TZ": "UTC"})      # row 79: the words print the system's zone, so the test fixes it
    zone.start()
    time.tzset()
    unittest.addModuleCleanup(time.tzset)
    unittest.addModuleCleanup(zone.stop)      # (cleanups run last first: the old zone is back before tzset)


class QueueWorld(IntentWorld):
    """T1..T4 are QUEUED tasks of one repository; the configured worker limit is 2."""

    def raw(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA foreign_keys=OFF")
        return connection

    def reason(self, task_id: str = "T1", *, state: str | None = None, limit: int | None = 2) -> dict:
        settings = SimpleNamespace(worker_limit=limit) if limit is not None else None
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            return qr.for_task(connection, task_id, state=state, settings=settings, now=NOW)

    def set_state(self, task_id: str, state: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, task_id))

    def depend(self, task_id: str, on: str, accepted_sha: str | None = None) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO dependencies(task_id,depends_on_task_id,accepted_sha) VALUES(?,?,?)", (task_id, on, accepted_sha))

    def switch(self, key: str, on: bool, when: datetime | None = None) -> None:
        stamp = (when or NOW - timedelta(minutes=12)).isoformat(timespec="seconds")
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
                               (key, "true" if on else "false", stamp))


class ReasonPriorityTests(QueueWorld):
    def test_every_reason_in_priority_order(self) -> None:
        self.depend("T1", "T2")
        self.set_state("T2", "RUNNING")
        for key in ("emergency_stop", "paused", "workers_drain"):
            self.switch(key, True)
        first = self.reason()
        self.assertEqual(("EMERGENCY_STOP", True), (first["code"], first["forever"]))
        self.assertIn("emergency stop is on since 2026-10-12 2:18 PM UTC (12 min ago)", first["words"])
        self.assertEqual("controller.clear_emergency_stop", first["action"]["intent"])
        self.switch("emergency_stop", False)
        second = self.reason()
        self.assertEqual(("NEW_WORK_PAUSED", False), (second["code"], second["forever"]))
        self.assertIn("New work is paused since 2026-10-12 2:18 PM UTC (12 min ago)", second["words"])
        self.assertIn("starts by itself when new work is resumed", second["words"])
        self.assertEqual(("controller.resume", "Resume dispatch", "forgecommand resume"), tuple(second["action"][key] for key in ("intent", "label", "command")))
        self.assertIn("It also waits for: task T2 (running)", second["words"])   # the dependency is still named, after the switch
        self.switch("paused", False)
        third = self.reason()
        self.assertEqual("WORKERS_DRAINING", third["code"])
        self.assertIn("finish what they are doing and take no new work", third["words"])
        self.assertEqual("controller.undrain", third["action"]["intent"])
        self.switch("workers_drain", False)
        fourth = self.reason()
        self.assertEqual("WAITING_FOR_DEPENDENCIES", fourth["code"])
        self.assertEqual("Waits for: task T2 (running). It starts by itself once they are accepted.", fourth["words"])
        self.assertEqual([("T2", "task T2", "RUNNING")], [(item["task_id"], item["title"], item["state"]) for item in fourth["blockers"]])

    def test_dependencies_are_named_by_title_and_state_and_never_invented(self) -> None:
        none = self.reason("T1")
        self.assertEqual("NEXT_SCHEDULING_PASS", none["code"])
        self.assertNotIn("Waits for", none["words"])
        self.assertEqual([], none["blockers"])
        self.depend("T3", "T1")
        self.depend("T3", "T2")
        self.depend("T3", "T4", accepted_sha="a" * 40)   # accepted and recorded: no longer a blocker
        self.set_state("T4", "ACCEPTED")
        self.set_state("T2", "HUMAN_APPROVAL_REQUIRED")
        named = self.reason("T3")
        self.assertEqual("Waits for: task T1 (waiting to start), task T2 (waiting for your review). It starts after you approve that step and it has been accepted.", named["words"])
        self.assertFalse(named["forever"])

    def test_a_dependency_that_ended_badly_says_waiting_will_not_help(self) -> None:
        self.depend("T1", "T2")
        self.set_state("T2", "FAILED")
        gone = self.reason("T1")
        self.assertTrue(gone["forever"])
        self.assertIn("will not start by waiting", gone["words"])

    def test_a_paused_repository_is_named(self) -> None:
        self.controller.pause_repository(REPOSITORY, True, actor="example-operator")
        self.assertEqual("REPOSITORY_PAUSED", self.reason()["code"])
        self.set_state("T1", "READY")                     # (a READY step of a paused project is not chosen either, and says so)
        self.assertEqual("REPOSITORY_PAUSED", self.reason()["code"])

    def test_all_worker_slots_busy_with_counts_and_no_model_name(self) -> None:
        self.set_state("T3", "RUNNING")
        self.set_state("T4", "LEASED")
        busy = self.reason("T1")
        self.assertEqual("WAITING_FOR_WORKER_SLOT", busy["code"])
        self.assertEqual("All 2 worker slots are busy (2 running). This task starts by itself as soon as a slot is free.", busy["words"])
        self.assertEqual((2, 2), (busy["slots_in_use"], busy["slots_total"]))
        self.assertEqual("The one worker slot is busy (2 running). This task starts by itself as soon as a slot is free.", self.reason("T1", limit=1)["words"])
        self.assertEqual("NEXT_SCHEDULING_PASS", self.reason("T1", limit=None)["code"])   # without the configured limit nothing is guessed
        self.assertEqual("NEXT_SCHEDULING_PASS", self.reason("T1", limit=5)["code"])

    def test_waiting_for_the_model_server_only_for_a_ready_task(self) -> None:
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,context_capacity,"
                "tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,observed_at,stale_after,evidence_json) "
                "VALUES('cap-1','1','adapter','a local model','[]','UNAVAILABLE',0,1,1000,'[]','[]','LOW',0,1,?,?,'{}')",
                ((NOW - timedelta(hours=1)).isoformat(), (NOW + timedelta(hours=1)).isoformat()))
        self.assertEqual("NEXT_SCHEDULING_PASS", self.reason("T1")["code"])   # becoming READY does not need a model server
        self.set_state("T1", "READY")
        ready = self.reason("T1")
        self.assertEqual("WAITING_FOR_MODEL_SERVER", ready["code"])
        self.assertIn("Waiting for the model server", ready["words"])
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET availability='AVAILABLE',dispatchable=1")
        self.assertEqual("NEXT_SCHEDULING_PASS", self.reason("T1")["code"])

    def test_next_scheduling_pass_is_the_plain_fallback(self) -> None:
        self.assertEqual("Starts on the controller's next scheduling pass.", self.reason("T1")["words"])
        self.set_state("T1", "RUNNING")
        self.assertIsNone(self.reason("T1"))   # a running task has no queue reason

    def test_a_ready_task_the_controller_refuses_keeps_its_recorded_reason(self) -> None:
        self.set_state("T1", "READY")
        self.controller._record_dispatch_refusal("T1", "DISPATCH_DEFERRED", "x", {"code": "dispatch_refused", "reason": "no eligible capability: model_role_mismatch"})
        refused = self.reason("T1")
        self.assertEqual(("NO_WORKER_FOR_ROLE", True), (refused["code"], refused["forever"]))
        self.assertIn("model_role_mismatch", refused["evidence"])


class SentenceTimeTests(QueueWorld):
    """FC-31.6g3 (D-129): ``sentence_time`` is the additive read field next to a sentence that holds a UTC time; the words themselves do not change."""

    def test_each_switch_gives_the_time_text_inside_its_words_and_the_instant(self) -> None:
        for key, code in (("emergency_stop", "EMERGENCY_STOP"), ("paused", "NEW_WORK_PAUSED"), ("workers_drain", "WORKERS_DRAINING")):
            self.switch(key, True)
            reason = self.reason()
            self.assertEqual(code, reason["code"])
            self.assertEqual({"at": "2026-10-12T14:18:00+00:00", "text": "2026-10-12 2:18 PM UTC"}, reason["sentence_time"], code)
            self.assertIn(f"since {reason['sentence_time']['text']} (12 min ago)", reason["words"], code)
            self.assertEqual(1, reason["words"].count(reason["sentence_time"]["text"]), code)
            self.switch(key, False)

    def test_the_text_is_what_the_words_print_for_a_zone_that_is_not_utc(self) -> None:
        self.switch("paused", True, datetime(2026, 10, 12, 23, 59, tzinfo=timezone(timedelta(hours=9))))
        reason = self.reason()
        self.assertEqual({"at": "2026-10-12T14:59:00+00:00", "text": "2026-10-12 2:59 PM UTC"}, reason["sentence_time"])
        self.assertIn("paused since 2026-10-12 2:59 PM UTC (", reason["words"])

    def test_no_since_gives_no_field_and_no_since_words(self) -> None:
        self.switch("paused", True)
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            facts = qr.context(connection, SimpleNamespace(worker_limit=2), NOW)
            facts["switches"]["paused"]["since"] = None
            reason = qr.queued_reason(connection, "T1", state="QUEUED", ctx=facts, now=NOW)
        self.assertEqual("NEW_WORK_PAUSED", reason["code"])
        self.assertNotIn("sentence_time", reason)
        self.assertTrue(reason["words"].startswith("New work is paused, so nothing new starts."), reason["words"])

    def test_the_reasons_without_a_since_have_no_field(self) -> None:
        self.depend("T1", "T2")
        self.set_state("T2", "RUNNING")
        self.assertNotIn("sentence_time", self.reason("T1"))
        self.assertNotIn("sentence_time", self.reason("T4"))

    def test_a_reader_with_a_hidden_step_keeps_the_field(self) -> None:
        self.depend("T1", "T2")
        self.set_state("T2", "RUNNING")
        self.switch("paused", True)
        reason = self.reason("T1")
        shown = qr.for_reader(reason, lambda task_id: False)
        self.assertIsNot(reason, shown)
        self.assertTrue(shown["words"].endswith(qr.HIDDEN_ALSO_WORDS))
        self.assertEqual(reason["sentence_time"], shown["sentence_time"])
        self.assertIn(shown["sentence_time"]["text"], shown["words"])

    def test_task_show_text_does_not_change_with_the_field(self) -> None:
        self.switch("paused", True, datetime.now(UTC) - timedelta(seconds=210))
        shown = {**self.controller.task_detail("T1"), "task_id": "T1"}
        self.assertIn("sentence_time", shown["queued_reason"])
        bare = {**shown, "queued_reason": {key: value for key, value in shown["queued_reason"].items() if key != "sentence_time"}}
        lines, todo = render._task_show(shown)
        self.assertEqual(render._task_show(bare), (lines, todo))
        self.assertIn(f"What this means: {shown['queued_reason']['words']}", lines)
        self.assertNotIn("sentence_time", "\n".join(lines))


class SharedWordsTests(QueueWorld):
    """Status, ``task show`` and the trace use the very same words as the request card."""

    def test_status_task_show_and_trace_say_the_same_thing(self) -> None:
        self.switch("paused", True, datetime.now(UTC) - timedelta(seconds=210))   # mid-minute, so the "N min ago" cannot change between the reads
        self.depend("T2", "T1")
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            facts = ops.facts_from_connection(connection, settings=SimpleNamespace(worker_limit=2, root=None))
            status_items = {item["subject"]: item for item in ops.classify(facts)}
            card = qr.queued_reason(connection, "T2", state="QUEUED", settings=SimpleNamespace(worker_limit=2))
            trace = trace_task(connection, "T2", settings=SimpleNamespace(worker_limit=2))
        self.assertEqual(card["words"], status_items["task:T2"]["reason"])
        self.assertTrue(status_items["task:T2"]["reason"].startswith("New work is paused since"))
        self.assertEqual("forgecommand resume", status_items["task:T2"]["next_action"])
        self.assertEqual(ops.WAITING, status_items["task:T2"]["state"])
        self.assertTrue(status_items["task:T2"]["auto_recoverable"])
        self.assertEqual(card["words"], trace["operator_state"]["reason"])
        shown = self.controller.task_detail("T2")
        self.assertEqual(card["words"], shown["queued_reason"]["words"])
        lines, todo = render._task_show({**shown, "task_id": "T2"})
        self.assertIn(f"What this means: {card['words']}", lines)
        self.assertTrue(any("Resume dispatch when you are ready: forgecommand resume" in line for line in todo or []))

    def test_without_facts_the_generic_line_no_longer_claims_dependencies(self) -> None:
        generic = ops.classify_task("T1", "QUEUED")
        self.assertNotIn("dependenc", generic["reason"])
        self.assertIn("forgecommand task show", generic["reason"])


class ForReaderTests(QueueWorld):
    """FC-31.6c1 (D-119): the reason as a reader who may not read some step it names sees it (a pure function over the reason and a `task_ok`)."""

    def waits(self, *, switch: str | None = None) -> dict:
        self.depend("T1", "T2")
        self.depend("T1", "T3")
        self.set_state("T2", "RUNNING")
        self.set_state("T3", "FAILED")
        if switch:
            self.switch(switch, True)
        return self.reason("T1")

    def test_a_reader_of_every_step_gets_the_same_object(self) -> None:
        reason = self.waits()
        self.assertIs(reason, qr.for_reader(reason, lambda task_id: True))
        plain = self.reason("T4")
        self.assertIs(plain, qr.for_reader(plain, lambda task_id: False))      # (nothing is waited for: nothing to hide)

    def test_the_dependency_reason_loses_every_name_and_what_the_state_of_a_step_would_say(self) -> None:
        reason = self.waits()
        before = copy.deepcopy(reason)
        self.assertTrue(reason["forever"])      # (a step failed)
        shown = qr.for_reader(reason, lambda task_id: task_id == "T2")      # (T3 is hidden: nothing is listed beside it either)
        self.assertEqual(("WAITING_FOR_DEPENDENCIES", qr.HIDDEN_STEP_WORDS, False, [], None), (shown["code"], shown["words"], shown["forever"], shown["blockers"], shown["action"]))
        self.assertEqual("Waits for a step in work you cannot read.", shown["words"])
        self.assertEqual(before, reason)      # (the input is not changed)

    def test_another_reason_keeps_its_own_words_code_forever_and_action_and_changes_only_the_part_about_steps(self) -> None:
        reason = self.waits(switch="paused")
        self.assertEqual("NEW_WORK_PAUSED", reason["code"])
        shown = qr.for_reader(reason, lambda task_id: task_id != "T3")
        head = reason["words"].split(" It also waits for:")[0]
        self.assertEqual(head + " It also waits for a step in work you cannot read.", shown["words"])
        self.assertEqual((reason["code"], reason["forever"], reason["action"], []), (shown["code"], shown["forever"], shown["action"], shown["blockers"]))
        self.assertNotIn("task T2", shown["words"])

    def test_a_reason_that_never_ends_in_the_part_about_steps_keeps_its_words_but_not_its_blockers(self) -> None:
        reason = {"code": "REPOSITORY_PAUSED", "forever": False, "words": "This project is paused, so its tasks do not start.", "action": None,
                  "blockers": [{"task_id": "T2", "title": "task T2", "state": "RUNNING", "state_words": "running"}]}
        shown = qr.for_reader(reason, lambda task_id: False)
        self.assertEqual(reason["words"], shown["words"])
        self.assertEqual([], shown["blockers"])

    def test_the_part_about_steps_is_built_by_the_one_helper_the_reason_itself_uses(self) -> None:
        reason = self.waits(switch="paused")
        self.assertTrue(reason["words"].endswith(qr._also(reason["blockers"])))
        self.assertTrue(qr.for_reader(reason, lambda task_id: False)["words"].endswith(qr.HIDDEN_ALSO_WORDS))
        self.assertEqual("", qr._also([]))


class LivenessTests(QueueWorld):
    def run_task(self, task_id: str, *, started_ago: int, heartbeat_ago: int | None, state: str = "RUNNING", attempt: int = 1) -> None:
        raw = self.raw()
        started = (NOW - timedelta(seconds=started_ago)).isoformat(timespec="seconds")
        beat = started if heartbeat_ago is None else (NOW - timedelta(seconds=heartbeat_ago)).isoformat(timespec="seconds")
        raw.execute(
            "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (f"att-{task_id}", task_id, attempt, f"disp-{task_id}", "a" * 40, "/nonexistent", "{}", "t", "t", "t", "LEASED", started))
        raw.execute("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state) VALUES(?,?,?,?,?,?,?,?,?)",
                    (f"lease-{task_id}", "w1", task_id, f"att-{task_id}", f"wt-{task_id}", started, started, beat, "ACTIVE"))
        raw.commit()
        self.set_state(task_id, state)

    def live(self, task_id: str = "T1", state: str = "RUNNING") -> dict | None:
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            return qr.liveness(connection, task_id, state=state, role="implementation", attempt=1, attempts_allowed=3, now=NOW)

    def test_activity_recorded_shows_role_attempt_start_and_last_activity(self) -> None:
        self.run_task("T1", started_ago=7 * 60, heartbeat_ago=20)
        live = self.live()
        self.assertEqual("Attempt 1 of 3, implementation role. Started 7 min ago. The worker last checked in under a minute ago (this worker does not report the agent's progress).", live["words"])
        self.assertEqual((True, False, 20, 420), (live["activity_recorded"], live["stale"], live["last_activity_seconds"], live["started_seconds"]))
        self.assertIsNone(live["advice"])

    def test_no_activity_recorded_is_never_invented(self) -> None:
        self.run_task("T1", started_ago=4 * 60, heartbeat_ago=None)
        live = self.live()
        self.assertEqual("Attempt 1 of 3, implementation role. Started 4 min ago.", live["words"])
        self.assertEqual((False, None, None), (live["activity_recorded"], live["last_activity_at"], live["last_activity_seconds"]))
        self.assertFalse(live["stale"])

    def test_silence_past_the_threshold_says_it_may_be_stuck_and_points_to_the_actions(self) -> None:
        self.run_task("T1", started_ago=40 * 60, heartbeat_ago=15 * 60)
        live = self.live()
        self.assertTrue(live["stale"])
        self.assertIn("No activity for 15 min, so it may be stuck", live["advice"])
        self.assertIn("Add direction", live["advice"])
        self.assertIn("Cancel the task", live["advice"])
        self.assertEqual(["request.direction", "task.cancel"], live["actions"])
        self.assertEqual(600, qr.ACTIVITY_STALE_SECONDS)

    def test_a_task_that_never_showed_activity_is_stuck_after_the_threshold_from_its_start(self) -> None:
        self.run_task("T1", started_ago=12 * 60, heartbeat_ago=None)
        live = self.live()
        self.assertTrue(live["stale"])
        self.assertIn("No activity for 12 min, so it may be stuck", live["advice"])
        self.assertFalse(live["activity_recorded"])

    def agent_progress(self, task_id: str, progress_ago: int | None) -> None:
        """The local agent runtime's row: its progress mark moves each time the agent reports work (``session/update``)."""
        raw = self.raw()
        attempt = raw.execute("SELECT started_at FROM attempts WHERE attempt_id=?", (f"att-{task_id}",)).fetchone()[0]
        mark = attempt if progress_ago is None else (NOW - timedelta(seconds=progress_ago)).isoformat(timespec="seconds")
        raw.execute("INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,last_heartbeat) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (f"run-{task_id}", task_id, f"att-{task_id}", f"disp-{task_id}", "omp-acp", 1, "c" * 64, "RUNNING", "d" * 64, attempt, mark))
        raw.commit()

    def test_agent_progress_is_the_activity_and_a_fresh_worker_check_in_does_not_hide_a_silent_agent(self) -> None:
        """F-072 recheck: the worker process answering its check-in is not agent activity; a silent agent is reported as possibly stuck."""
        self.run_task("T1", started_ago=30 * 60, heartbeat_ago=5)
        self.agent_progress("T1", progress_ago=14 * 60)
        live = self.live()
        self.assertEqual(("agent", True, 14 * 60), (live["activity_source"], live["stale"], live["last_activity_seconds"]))
        self.assertIn("The agent last reported progress 14 min ago.", live["words"])
        self.assertIn("No progress from the agent for 14 min, so it may be stuck", live["advice"])

    def test_recent_agent_progress_is_shown_and_not_stuck(self) -> None:
        self.run_task("T1", started_ago=30 * 60, heartbeat_ago=5)
        self.agent_progress("T1", progress_ago=40)
        live = self.live()
        self.assertEqual(("agent", False), (live["activity_source"], live["stale"]))
        self.assertIn("The agent last reported progress under a minute ago.", live["words"])

    def test_an_agent_that_has_not_reported_yet_says_so(self) -> None:
        self.run_task("T1", started_ago=3 * 60, heartbeat_ago=5)
        self.agent_progress("T1", progress_ago=None)
        live = self.live()
        self.assertEqual(("agent", False, False), (live["activity_source"], live["activity_recorded"], live["stale"]))
        self.assertIn("The agent has not reported progress yet.", live["words"])

    def test_only_a_task_a_worker_is_executing_has_liveness(self) -> None:
        self.assertIsNone(self.live("T1", state="QUEUED"))
        self.assertIsNone(self.live("T1", state="VERIFYING_CODE"))

    def test_the_status_capacity_row_carries_the_last_activity(self) -> None:
        # the Work page table reads the same lease record (checked in test_status_pages under node); here the pieces it relies on
        self.run_task("T1", started_ago=30 * 60, heartbeat_ago=2 * 60)
        row = self.db.query("SELECT last_heartbeat,lease_started FROM leases WHERE task_id='T1'")[0]
        self.assertGreater(row["last_heartbeat"], row["lease_started"])


class HeadlineTests(unittest.TestCase):
    """The request headline comes from task records only, and the stored request state is unchanged."""

    @staticmethod
    def task(step: int, count: int, state: str, title: str = "A step", waiting: dict | None = None, **extra) -> dict:
        return {"step": step, "step_count": count, "state": state, "title": title, "approved": False, "waiting": waiting, "running": state in {"LEASED", "RUNNING"}, **extra}

    def head(self, state: str, tasks: list[dict]) -> dict:
        return RequestFlow._headline(state, tasks)

    def test_one_step_running(self) -> None:
        tasks = [self.task(1, 3, "RUNNING", "Create the memory reporter"), self.task(2, 3, "QUEUED"), self.task(3, 3, "QUEUED")]
        head = self.head("WORKING", tasks)
        self.assertEqual("Working on step 1 of 3: Create the memory reporter", head["label"])
        self.assertEqual("0 of 3 steps done", head["steps_done"])

    def test_several_steps_running_and_the_steps_done_line_counts_done_steps(self) -> None:
        tasks = [self.task(1, 3, "ACCEPTED"), self.task(2, 3, "RUNNING"), self.task(3, 3, "LEASED")]
        head = self.head("WORKING", tasks)
        self.assertEqual("Working: 2 steps running", head["label"])
        self.assertEqual("1 of 3 steps done", head["steps_done"])
        self.assertEqual("0 of 1 step done", self.head("WORKING", [self.task(1, 1, "QUEUED")])["steps_done"])

    def test_nothing_running_says_why_in_words(self) -> None:
        cases = {
            "EMERGENCY_STOP": "Waiting to start: the emergency stop is on", "NEW_WORK_PAUSED": "Waiting to start: new work is paused",
            "WORKERS_DRAINING": "Waiting to start: workers are draining", "WAITING_FOR_WORKER_SLOT": "Waiting for a free worker",
            "WAITING_FOR_MODEL_SERVER": "Waiting for the model server",
            "NEXT_SCHEDULING_PASS": "Starting: the next step begins on the controller's next pass",
        }
        for code, label in cases.items():
            with self.subTest(code):
                waiting = {"code": code, "forever": code == "EMERGENCY_STOP", "words": f"words for {code}"}
                head = self.head("WORKING", [self.task(1, 2, "QUEUED", waiting=waiting), self.task(2, 2, "QUEUED", waiting={"code": "WAITING_FOR_DEPENDENCIES", "forever": False, "words": "deps"})])
                self.assertEqual(label, head["label"])
                self.assertEqual(f"words for {code}", head["detail"])

    def test_a_step_that_cannot_continue_needs_attention_and_planning_stays_planning(self) -> None:
        stopped = self.task(1, 1, "STALLED", stopped={"cause": "x"})
        self.assertEqual("Needs attention: a step cannot continue", self.head("WORKING", [stopped])["label"])
        self.assertIsNone(self.head("PLANNING", [])["label"])
        self.assertIsNone(self.head("READY_FOR_REVIEW", [self.task(1, 1, "HUMAN_APPROVAL_REQUIRED")])["label"])

    def test_checking_names_the_step(self) -> None:
        self.assertEqual("Checking step 2 of 2: Test it", self.head("CHECKING", [self.task(1, 2, "ACCEPTED"), self.task(2, 2, "VERIFYING_CODE", "Test it")])["label"])
        self.assertEqual("Checking: 2 steps are being checked", self.head("CHECKING", [self.task(1, 2, "VERIFYING_CODE"), self.task(2, 2, "VERIFYING_DOCS")])["label"])

    def test_running_while_new_work_is_paused_still_explains_the_pause(self) -> None:
        paused = {"code": "NEW_WORK_PAUSED", "forever": False, "words": "New work is paused."}
        head = self.head("WORKING", [self.task(1, 2, "RUNNING"), self.task(2, 2, "QUEUED", waiting=paused)])
        self.assertEqual(("Working on step 1 of 2: A step", "New work is paused."), (head["label"], head["detail"]))


if __name__ == "__main__":
    unittest.main()
