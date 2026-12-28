"""ECO-D-224: the sentences of the attention list name a step by its title, commands and machine fields keep the task id, and a reader who may not read a step never sees its name."""
from __future__ import annotations

import json
import sqlite3
import unittest
from unittest.mock import patch

from forgecommand import attention, task_names
from forgecommand.errors import ConductorError
from tests import fast_fixtures
from tests.account_world import LevelWorld, SECOND
from tests.test_attention import AttentionWorld, Script

NAME = "Add the greeting"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _write(world, sql: str, params: tuple = ()) -> None:
    """A fixture row the controller would have written (foreign keys off, as the other attention fixtures do)."""
    raw = sqlite3.connect(world.controller.settings.database)
    try:
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute(sql, params)
        raw.commit()
    finally:
        raw.close()


def _name(world, task_id: str, name: str) -> None:
    _write(world, "UPDATE tasks SET display_name=? WHERE task_id=?", (name, task_id))


def _lease(world, task_id: str) -> None:
    _write(world, "INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state) VALUES(?,?,?,?,?,?,?,?,?)",
           (f"lease-{task_id}", "worker", task_id, f"lattempt-{task_id}", f"lwt-{task_id}", "2026-10-07T00:00:00+00:00", "2030-01-01T00:00:00+00:00", "2026-10-07T00:00:00+00:00", "ACTIVE"))


def _block_configuration(world) -> None:
    _write(world, "INSERT INTO controller_metadata(key,value,updated_at) VALUES('dispatch_configuration_reload_blocked','true','2026-10-07T00:00:00+00:00')")


class StepWordsTests(unittest.TestCase):
    def test_a_named_step_reads_as_step_and_its_name_and_an_unnamed_one_keeps_the_id(self) -> None:
        self.assertEqual('step "Add the greeting"', task_names.in_sentence("T1", NAME))
        self.assertEqual('Step "Add the greeting"', task_names.in_sentence("T1", NAME, start=True))
        self.assertEqual("task T1", task_names.in_sentence("T1", None))
        self.assertEqual("Task T1", task_names.in_sentence("T1", "", start=True))

    def test_the_shown_name_is_the_stored_name_else_the_objectives_first_line_and_is_treated_like_objective_text(self) -> None:
        self.assertEqual(NAME, task_names.shown(NAME, "something else"))
        self.assertEqual("First line", task_names.shown(None, "First line\nsecond line"))
        secret = "Use token=abcdefghijklmnopqrstuvwxyz012345 here"
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz012345", task_names.shown(secret, ""))
        self.assertIn("<U+202E>", task_names.shown("a‮b", ""))
        self.assertLess(len(task_names.shown("x" * 5000, "")), task_names.MAX_SHOWN + 20)      # (a cut name says it was cut)


class StepSentenceTests(AttentionWorld):
    def item(self, kind: str, **kwargs):
        return next(item for item in self.items(**kwargs) if item.kind == kind)

    def collected(self, kind: str, **kwargs):
        with self.db.transaction() as connection:
            return next(item for item in attention.collect(connection, self.controller.settings, operator_items=[], **kwargs) if item.kind == kind)

    def test_the_approval_item_names_the_step_and_keeps_the_id_in_commands_and_machine_fields(self) -> None:
        self.ready_for_review("T1")
        _name(self, "T1", NAME)
        item = self.item(attention.APPROVAL)
        self.assertEqual('Step "Add the greeting" is waiting for your decision: approve or reject the change', item.title)
        self.assertEqual(NAME, dict(item.facts)["Task"])
        self.assertEqual(("T1", "T1"), (item.subject, item.to_object()["task_id"]))
        cancel = item.choice("c")
        self.assertEqual('Cancel step "Add the greeting"? Its worktree and results are kept. [y/N]', cancel.confirm)
        self.assertEqual("T1", cancel.target)
        self.assertTrue(cancel.command.startswith("forgecommand task cancel T1 "), cancel.command)
        self.assertEqual("forgecommand task approve T1", item.command)
        with self.db.transaction() as connection:
            counted = attention.collect(connection, self.controller.settings, detail=False)
        self.assertEqual(['Step "Add the greeting" is waiting for your decision'], [i.title for i in counted if i.kind == attention.APPROVAL])

    def test_a_stopped_step_and_a_failed_runtime_are_named(self) -> None:
        self.ready_for_review("T2", state="STALLED")
        _name(self, "T2", NAME)
        stopped = self.item(attention.REWORK_DECISION)
        self.assertEqual('Step "Add the greeting" stopped and needs a decision', stopped.title)
        self.assertEqual((NAME, "T2"), (dict(stopped.facts)["Task"], stopped.to_object()["task_id"]))
        self.assertEqual('Cancel step "Add the greeting"? Its worktree and results are kept. [y/N]', stopped.choice("c").confirm)
        runner = self.add_failed_runtime(0, "T2")
        failed = self.item(attention.FAILED_RUNTIME)
        self.assertEqual('A worker runtime for step "Add the greeting" failed and has not been acknowledged', failed.title)
        self.assertEqual((NAME, runner, "T2"), (dict(failed.facts)["Task"], failed.subject, failed.to_object()["task_id"]))

    def test_a_task_with_no_row_keeps_todays_words(self) -> None:
        self.add_failed_runtime(0, "T-GONE")
        failed = self.item(attention.FAILED_RUNTIME)
        self.assertEqual("A worker runtime for task T-GONE failed and has not been acknowledged", failed.title)
        self.assertEqual("T-GONE", dict(failed.facts)["Task"])
        with self.assertRaisesRegex(ConductorError, "task 'T-GONE' is not known to this controller"):
            with self.db.transaction() as connection:
                attention.approval_summary(connection, self.controller.settings, "T-GONE")
        with self.assertRaisesRegex(ConductorError, "There is no task T-GONE"):
            attention.cancel_facts(self.controller, "T-GONE")

    def test_a_step_held_by_an_assessment_or_waiting_to_be_finalized_is_named(self) -> None:
        self.ready_for_review("T1", state="READY_FOR_INTEGRATION")
        _name(self, "T1", NAME)
        _write(self, "INSERT INTO task_assessment_steps(task_id,plan_id,position,connection_id,profile,target_id) VALUES('T1','plan',0,'scanner','quick','repository')")
        from forgecommand import assessment_runs

        class Gate:
            enabled = True
        with patch.object(assessment_runs, "gate_on", return_value=Gate()), patch.object(assessment_runs, "task_steps", return_value=[{"state": "error", "position": 0, "connection": "scanner",
                          "profile": "quick", "target": "repository", "outcome": "x"}]), patch.object(assessment_runs, "steps_of", return_value=[1]), patch.object(assessment_runs, "_words_of", return_value="no result"):
            held = self.collected(attention.ASSESSMENT)
        self.assertEqual('Step "Add the greeting" is waiting for a security assessment that ended without a result', held.title)
        self.assertEqual((NAME, "T1"), (dict(held.facts)["Task"], held.to_object()["task_id"]))
        self.assertTrue(held.command.startswith("forgecommand assessments retry T1 "), held.command)
        from forgecommand.results import ResultsMixin
        self.ready_for_review("T3", state="RESULT_PENDING")
        _name(self, "T3", NAME + " (2)")
        _write(self, "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                     "VALUES('a3','T3',(SELECT current_attempt FROM tasks WHERE task_id='T3'),'d3',?,'/nonexistent','{}','t','t','t','COMPLETED')", ("a" * 40,))
        with patch.object(ResultsMixin, "_awaits_controller_candidate_finalization", staticmethod(lambda row: True)):
            waiting = self.collected(attention.FINALIZE_RESULT)
        self.assertEqual('Step "Add the greeting (2)" finished its work and is waiting for you to finalize the result', waiting.title)
        self.assertEqual((NAME + " (2)", "T3"), (dict(waiting.facts)["Task"], waiting.to_object()["task_id"]))
        self.assertEqual("forgecommand task finalize-candidate T3", waiting.command)

    def test_a_generic_item_about_a_step_is_named_and_one_about_an_unknown_task_is_not(self) -> None:
        self.ready_for_review("T1", state="FAILED")
        _name(self, "T1", NAME)
        injected = [{"subject": f"task:{task}", "state": "FAILED", "reason": "The work failed a controller check.", "next_action": f"forgecommand task show {task}", "evidence_ref": task} for task in ("T1", "T9")]
        with self.db.transaction() as connection:
            found = {i.subject: i for i in attention.collect(connection, self.controller.settings, operator_items=injected)}
        self.assertRegex(found["T1"].title, r'^Step "Add the greeting" ')
        self.assertNotIn("T1", found["T1"].title)
        self.assertEqual((NAME, "T1"), (dict(found["T1"].facts)["Task"], found["T1"].to_object()["task_id"]))
        self.assertEqual("forgecommand task show T1", found["T1"].command)
        self.assertEqual("Task T9 needs attention", found["T9"].title)
        self.assertNotIn("task_id", found["T9"].to_object())

    def test_a_set_of_work_names_its_steps_in_the_evidence(self) -> None:
        from forgecommand import change_sets, operator_state
        self.ready_for_review("T1")
        view = {"state": change_sets.READY, "group_id": "g", "state_words": "waiting", "set_digest": "d", "round": 1, "waiting": ["T1"],
                "steps": [{"task_id": "T1", "repository_id": "acme/one", "title": NAME, "state": "HUMAN_APPROVAL_REQUIRED"}]}
        with patch.object(operator_state, "_set_of", return_value="set-1"), patch.object(change_sets, "derive", return_value=view), patch.object(change_sets, "words_for", return_value="words"):
            item = self.collected(attention.CHANGE_SET)
        self.assertEqual(("acme/one", 'Step "Add the greeting"'), item.evidence[1])

    def test_the_blocked_configuration_item_names_the_running_steps_and_keeps_the_commands(self) -> None:
        self.ready_for_review("T1", state="RUNNING")
        _name(self, "T1", NAME)
        _lease(self, "T1")
        _block_configuration(self)
        named = self.collected(attention.CONFIGURATION_BLOCKED)
        hidden = self.collected(attention.CONFIGURATION_BLOCKED, may_name=lambda task_id: False)
        self.assertEqual('Step "Add the greeting": forgecommand task cancel T1', dict(named.facts)["Running steps"])
        self.assertEqual('Cancel step "Add the greeting"? Its worktree and results are kept. [y/N]', named.choices[0].confirm)
        self.assertEqual("One running step in work you cannot read", dict(hidden.facts)["Running steps"])
        self.assertEqual((), hidden.choices)      # (ECO-D-315 G1: no cancel for a step the reader may not read, so its id is never shown)
        self.assertNotIn(NAME, json.dumps(hidden.to_object()))
        self.assertNotIn("task_id", named.to_object())
        self.assertEqual(["T1"], named.to_object()["tasks"])
        self.assertNotIn("tasks", hidden.to_object())

    def test_a_restricted_reader_never_sees_the_id_of_a_task_it_may_not_read_in_any_item_or_word(self) -> None:
        """ECO-D-315 G1: the blocked-configuration notice, a health line and a request line that name a task; the object, the list words and the walk words."""
        from forgecommand import render
        self.ready_for_review("T1", state="RUNNING")
        _name(self, "T1", NAME)
        _lease(self, "T1")
        _block_configuration(self)
        health = {"subject": "health:maintenance", "state": "NEEDS_OPERATOR_ACTION", "reason": "One step keeps failing for T1.", "next_action": "forgecommand doctor",
                  "auto_recoverable": False, "evidence_ref": "maintenance", "reads_task": "T1", "reason_unnamed": "One step keeps failing for one task."}
        request = {"subject": "intent:i-1", "state": "NEEDS_OPERATOR_ACTION", "reason": "The task.retry request for T1 was interrupted.", "next_action": "forgecommand status",
                   "auto_recoverable": False, "evidence_ref": "i-1", "reads_task": "T1", "reason_unnamed": "The task.retry request for a task was interrupted."}

        def collected(may_name):
            with self.db.transaction() as connection:
                return attention.collect(connection, self.controller.settings, operator_items=[dict(health), dict(request)], may_name=may_name)

        def words(items) -> str:
            listed = attention.listing(items)
            lines = [line for item in listed["items"] for line in render.attention_item_lines(item)]
            script = Script(*["s"] * 10)
            attention.walk(lambda: items, self.controller, self.decider, script.seams())
            return "\n".join([json.dumps(listed), *lines, script.text])

        restricted = words(collected(lambda task_id: False))
        self.assertNotRegex(restricted, r"\bT1\b")
        self.assertIn("One step keeps failing for one task.", restricted)
        self.assertIn("The task.retry request for a task was interrupted.", restricted)
        everything = collected(None)
        self.assertRegex(words(everything), r"\bT1\b")
        configuration = next(item for item in everything if item.kind == attention.CONFIGURATION_BLOCKED)
        self.assertEqual(["T1"], configuration.to_object()["tasks"])
        self.assertIn("One step keeps failing for T1.", [dict(item.facts).get("What") for item in everything])

    def test_a_reader_of_one_running_step_but_not_the_other_sees_only_the_one_it_may_read(self) -> None:
        self.ready_for_review("T1", "T2", state="RUNNING")
        _name(self, "T1", NAME)
        _lease(self, "T1")
        _lease(self, "T2")
        _block_configuration(self)
        item = self.collected(attention.CONFIGURATION_BLOCKED, may_name=lambda task_id: task_id == "T1")
        self.assertEqual('Step "Add the greeting": forgecommand task cancel T1; and one other running step in work you cannot read', dict(item.facts)["Running steps"])
        self.assertNotRegex(json.dumps(item.to_object()), r"\bT2\b")

    def test_the_guided_commands_name_the_step(self) -> None:
        self.ready_for_review("T1", state="STALLED")
        _name(self, "T1", NAME)
        self.ready_for_review("T4", state="FAILED")      # (no stopped-work item for a retry here, so the guided command shows the task's own facts)
        _name(self, "T4", NAME + " (3)")
        script = Script("n")
        attention.guided_task_decision(self.controller, "retry", "T4", self.decider(), script.seams())
        self.assertEqual('Step "Add the greeting (3)": failed', script.said[0])
        self.assertEqual('Step "Add the greeting" is stalled.', attention.cancel_facts(self.controller, "T1")[0][0])
        script = Script("n")
        attention.guided_cancel(self.controller, "T1", self.decider(), script.seams())
        self.assertEqual(['Cancel step "Add the greeting"? [y/N]'], script.asked)
        self.add_failed_runtime(0, "T1")
        script = Script("n")
        attention.guided_acknowledge(self.controller, None, self.decider(), script.seams())
        self.assertIn('- runner-000 (step "Add the greeting", failed ', script.text)

    def test_a_step_that_keeps_changing_and_a_walk_that_decided_it_are_named(self) -> None:
        self.ready_for_review("T1")
        _name(self, "T1", NAME)

        def moved(*_args, **_kwargs):
            from forgecommand.intents import IntentPreconditionFailed
            raise IntentPreconditionFailed("changed")
        decider = attention.Decider(self.service, moved)
        script = Script(*["y", "\n"] * (attention.MAX_STALE_REPRESENTATIONS + 1))
        with self.assertRaises(ConductorError) as refused:
            attention.guided_task_decision(self.controller, "approve", "T1", decider, script.seams())
        self.assertEqual('Step "Add the greeting" keeps changing while it is shown, so nothing was decided. Run the command again in a moment.', str(refused.exception))
        script = Script("r", "Do it another way", "q")
        self.walk(script)
        self.assertIn('Done: reject with direction - step "Add the greeting".', script.said)


class StepNameVisibilityTests(LevelWorld):
    """D-033: Alice owns the project, Dana is an operator with no access to it, Bob owns another project."""

    TITLE = "Zebra migration of the billing tables"

    def setUp(self) -> None:
        super().setUp()
        _name(self, self.tasks[0], self.TITLE)

    def attention_of(self, device: str) -> dict:
        status, body = self.read(device, "/api/v1/attention")
        self.assertEqual(200, status, body)
        return body

    def of_kind(self, device: str, kind: str) -> list[dict]:
        return [item for item in self.attention_of(device)["items"] if item["kind"] == kind]

    def test_a_named_item_reaches_a_reader_of_the_step_and_nobody_else(self) -> None:
        self.set_state(self.tasks[0], "HUMAN_APPROVAL_REQUIRED")
        _write(self, "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                     "VALUES('vf',?,50,'vfd',?,'/nonexistent','{}','t','t','t','FAILED')", (self.tasks[0], "a" * 40))
        _write(self, "INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,completed_at) "
                     "VALUES('runner-v',?,'vf','vfd','omp-acp',1,?,'FAILED',?,'2026-01-01T00:00:00+00:00','2026-01-01T00:00:01+00:00')", (self.tasks[0], "c" * 64, "d" * 64))
        for kind in (attention.APPROVAL, attention.FAILED_RUNTIME):      # (the failed runtime is placed by its task, not by the words of its Task fact)
            with self.subTest(kind):
                self.assertIn(self.TITLE, self.of_kind("alice-phone", kind)[0]["title"])
        self.assertNotIn(self.TITLE, json.dumps(self.attention_of("dana-phone")))
        self.assertNotIn(self.TITLE, json.dumps(self.attention_of("bob-phone")))

    def test_a_name_that_spells_another_task_id_does_not_move_the_item_to_that_tasks_readers(self) -> None:
        bobs = self.ask("bob-phone", "Bob keeps this one private", SECOND)
        self.clock.advance(seconds=5)
        theirs = self.confirm("bob-phone", bobs)[0]
        _name(self, self.tasks[0], theirs)
        self.set_state(self.tasks[0], "HUMAN_APPROVAL_REQUIRED")
        _write(self, "INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,completed_at) "
                     "VALUES('runner-s',?,'sa','sd','omp-acp',1,?,'FAILED',?,'2026-01-01T00:00:00+00:00','2026-01-01T00:00:01+00:00')", (self.tasks[0], "c" * 64, "e" * 64))
        self.assertNotIn("runner-s", json.dumps(self.attention_of("bob-phone")))
        self.assertIn("runner-s", json.dumps(self.attention_of("alice-phone")))

    def test_the_item_every_reader_sees_names_a_running_step_only_to_its_readers(self) -> None:
        task = self.tasks[0]
        self.set_state(task, "RUNNING")
        _lease(self, task)
        _block_configuration(self)
        for device, reads in (("alice-phone", True), ("root-phone", True), ("dana-phone", False), ("bob-phone", False)):
            with self.subTest(device):
                item = next(i for i in self.of_kind(device, attention.CONFIGURATION_BLOCKED) if i["subject"] == "dispatch_configuration")
                facts = {fact["label"]: fact["value"] for fact in item["facts"]}
                self.assertEqual(f'Step "{self.TITLE}": forgecommand task cancel {task}' if reads else "One running step in work you cannot read", facts["Running steps"])
                self.assertEqual(reads, self.TITLE in json.dumps(item))
                self.assertEqual(reads, task in json.dumps(item))      # (ECO-D-315 G1: nor its id, in any field of the API answer)
                self.assertEqual(device == "root-phone", "tasks" in item)      # (the link field goes to a reader of everything only)


if __name__ == "__main__":
    unittest.main()
