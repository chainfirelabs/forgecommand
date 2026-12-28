"""Usable task ids in refusals (ECO-D-232): a refusal that shows a task id keeps its words, type and stored record; an administrator also gets the id and what to do, and the command line names ``task show``."""
# ruff: noqa: SLF001 - several refusals can only be reached by driving the controller's private steps
from __future__ import annotations

import dataclasses
import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import assessment_runs, cli, dependency_state, service, task_detail, task_holds, task_refusals
from forgecommand.database import utc_now
from forgecommand.errors import ConductorError
from forgecommand.intents import IntentPreconditionFailed
from tests import fast_fixtures
from tests.account_world import LevelWorld
from tests.test_task_holds import HoldWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SHA = "1" * 40


class RefusalWorld(HoldWorld):
    """T1..T4 queued; helpers that put a task where a refusal needs it, and one check of everything a marked refusal gives."""

    def put(self, task_id: str, state: str, **columns: object) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, task_id))
            for name, value in columns.items():
                connection.execute(f"UPDATE tasks SET {name}=? WHERE task_id=?", (value, task_id))

    def insert_attempt(self, task_id: str, status: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                               "VALUES(?,?,1,?,?,'/srv/example/result.json','{}','1','1','1',?)", (f"attempt-{task_id}", task_id, f"dispatch-{task_id}", SHA, status))

    def refusal(self, call) -> ConductorError:
        with self.assertRaises(ConductorError) as caught:
            call()
        return caught.exception

    def check(self, refused: ConductorError, kind: str, task_id: str, message: str | None = None, *, error: type = ConductorError) -> None:
        """The words and type are today's; an administrator gets the id and the line, anyone else nothing; the command line adds one line after the same error."""
        if message is not None:
            self.assertEqual(message, str(refused))
        self.assertIs(error, type(refused))
        self.assertEqual((kind, task_id), task_refusals.mark_of(refused))
        expected = {"task_id": task_id, "what_to_do": task_refusals.LINES[kind]}
        self.assertEqual(expected, service._task_refusal_field(self.service, self.local, refused))
        self.assertIsNone(service._task_refusal_field(self.service, self.person, refused))
        self.assertIsNone(service._task_refusal_field(self.service, self.robot, refused))
        self.assertEqual(f"Show this task in full: forgecommand task show {task_id} --json\n", self.printed(refused)[1])
        self.assertEqual(self.printed(ConductorError(str(refused)))[0], self.printed(refused)[0].replace(f" ({cli._error_code(refused)})", ""))

    def printed(self, refused: ConductorError) -> tuple[str, str]:
        cli._OUTPUT.reset(json_mode=False, command=("task",))
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            cli._emit_error(cli._error_code(refused), refused)
        return out.getvalue(), err.getvalue()


class TargetRefusals(RefusalWorld):
    def sent(self, digest: str):
        return self.refusal(lambda: self.service.submit(self.person, self.envelope("task.cancel", "T1", {"reason": "stop"}, precondition_digest=digest)))

    def refused_reasons(self) -> list[str]:
        return [row["reason"] for row in self.db.query("SELECT reason FROM audit_events WHERE event_type='INTENT_REFUSED' ORDER BY audit_id")]

    def test_a_changed_target_names_the_task_and_the_stored_reason_is_unchanged(self) -> None:
        current = self.service.precondition_digest("task.cancel", "T1", {"reason": "stop"})
        refused = self.sent("0" * 64)
        words = f"T1 changed since this request was prepared, so nothing was done. Look at its current state, then send the request again with precondition_digest {current} if it is still what you want."
        self.check(refused, "state_changed", "T1", words, error=IntentPreconditionFailed)
        self.assertEqual([words], self.refused_reasons())

    def test_an_unreadable_target_names_the_task_and_the_stored_reason_is_unchanged(self) -> None:
        digest = self.service.precondition_digest("task.cancel", "T1", {"reason": "stop"})
        with patch("forgecommand.task_holds.hold_of", side_effect=ConductorError("the records are busy")):
            refused = self.sent(digest)
        words = "The current state of T1 could not be read (the records are busy), so the precondition cannot be checked and nothing was done."
        self.check(refused, "state_unreadable", "T1", words, error=IntentPreconditionFailed)
        self.assertEqual([words], self.refused_reasons())

    def test_a_target_that_is_not_a_task_is_not_marked(self) -> None:
        refused = self.refusal(lambda: self.service.submit(self.person, self.envelope("task.cancel", "NOPE", {"reason": "stop"}, precondition_digest="0" * 64)))
        self.assertIsNone(task_refusals.mark_of(refused))
        refused = self.refusal(lambda: self.service.submit(self.local, self.envelope("controller.resume", "controller", {}, precondition_digest="0" * 64)))
        self.assertIsNone(task_refusals.mark_of(refused))


class HoldAndLifecycleRefusals(RefusalWorld):
    def test_holding_an_ended_task(self) -> None:
        self.put("T1", "CANCELED")
        refused = self.refusal(lambda: self.controller_hold("T1"))
        self.check(refused, "hold_ended", "T1", "Task T1 has already ended (canceled), so there is nothing to hold.")

    def controller_hold(self, task_id: str) -> None:
        from forgecommand import task_holds
        task_holds.hold(self.controller, task_id, actor="someone")

    def test_a_failed_request_answers_as_before_and_stores_nothing_new(self) -> None:
        self.put("T1", "CANCELED")
        outcome = self.service.submit(self.person, self.envelope("task.hold", "T1", {}))
        words = "Task T1 has already ended (canceled), so there is nothing to hold."
        self.assertEqual(("FAILED", {"type": "ConductorError", "message": words}), (outcome["outcome"], outcome["error"]))
        self.assertNotIn("task_refusal", json.dumps(outcome))
        self.assertEqual(("hold_ended", "T1"), task_refusals.mark_of(outcome))
        stored = self.db.query("SELECT result_json FROM controller_intents WHERE intent_id=?", (outcome["intent_id"],))[0]["result_json"]
        self.assertEqual({"error": {"type": "ConductorError", "message": words}}, json.loads(stored))

    def test_interrupting_a_task_that_is_not_running(self) -> None:
        refused = self.refusal(lambda: self.controller.interrupt_task("T1"))
        self.check(refused, "interrupt_not_running", "T1", "task T1 is not being worked on right now (QUEUED), so there is no running step to interrupt")

    def test_interrupting_a_task_with_no_attempts_left(self) -> None:
        self.put("T1", "RUNNING", current_attempt=3, attempt_limit=3)
        refused = self.refusal(lambda: self.controller.interrupt_task("T1"))
        self.check(refused, "interrupt_no_attempts", "T1", "task T1 has used all of its attempts, so a new attempt could not be started after interrupting it")

    def test_interrupting_a_task_with_no_worker(self) -> None:
        self.put("T1", "RUNNING")
        refused = self.refusal(lambda: self.controller.interrupt_task("T1"))
        self.check(refused, "interrupt_no_worker", "T1", "task T1 is not running under a worker of this controller, so it cannot be interrupted and run again; cancel it instead if you want it stopped")

    def test_deciding_one_step_of_a_set(self) -> None:
        with patch("forgecommand.dependency_state.set_member", return_value={"group_id": "example-group", "set_id": "set-1"}):
            refused = self.refusal(lambda: self.controller.review_task("T1", "approve", "ok"))
        self.check(refused, "set_member", "T1", "Task T1 is one step of a set of work across the repository group example-group, and the whole set is approved or rejected together so that changes that "
                   "only work together never land apart. Look at the set with: forgecommand changeset show set-1 (then changeset approve or changeset reject).")

    def test_a_decision_the_state_does_not_allow(self) -> None:
        refused = self.refusal(lambda: self.controller.review_task("T1", "approve", "ok"))
        self.check(refused, "decision_unavailable", "T1", "approve is not available while task T1 is QUEUED; it applies only to HUMAN_APPROVAL_REQUIRED, PUBLICATION_REVIEW_REQUIRED. "
                   "Wait for the task to reach one of those states or cancel it.")

    def test_a_state_that_moves_before_the_decision_is_applied(self) -> None:
        self.put("T1", "STALLED")

        def move(connection, task_id):
            connection.execute("UPDATE tasks SET state='QUEUED' WHERE task_id=?", (task_id,))

        with patch("forgecommand.stopped_work.retry_refusal", side_effect=move):
            refused = self.refusal(lambda: self.controller.review_task("T1", "retry", "again"))
        self.check(refused, "state_moved", "T1", "task T1 changed state before retry could be applied; review it again")

    def test_an_approval_that_finds_the_state_moved(self) -> None:
        def approve() -> None:
            with self.db.transaction() as connection:
                self.controller._apply_approval(connection, "T1", actor="someone", reason="ok")

        self.check(self.refusal(approve), "state_moved", "T1", "task T1 changed state before approve could be applied; review it again")

    def test_an_approval_held_back_by_an_earlier_step_names_that_step(self) -> None:
        self.put("T1", "HUMAN_APPROVAL_REQUIRED")
        self.controller.settings = dataclasses.replace(self.controller.settings, rollout_mode="ASSISTED")
        repository = self.controller.registry.get(self.db.query("SELECT repository_id FROM tasks WHERE task_id='T1'")[0]["repository_id"])

        def approve() -> None:
            with self.db.transaction() as connection:
                self.controller._apply_approval(connection, "T1", actor="someone", reason="ok")

        with patch.object(self.controller, "_approval_merge_refusal", side_effect=lambda connection, task_id: self.controller._unmerged_base_refusal(connection, task_id, repository)), \
                patch("forgecommand.dependency_state.built_on", return_value=[{"task_id": "T2", "commit": None}, {"task_id": "T3", "commit": None}]):
            refused = self.refusal(approve)
        self.check(refused, "earlier_unmerged", "T2", "approval refused: this step was built on the change of T2, T3, which the main branch does not hold yet, so approving it would merge that work too. "
                   "Approve and merge the earlier step first, or reject this step so it is done again on the main branch.")


class DispatchRefusals(RefusalWorld):
    def setUp(self) -> None:
        super().setUp()
        for name, value in (("pane_runtime_healthy", True), ("_refuse_missing_pane_launch_files", None)):      # (a pane runtime that answers; nothing is started in these tests)
            patcher = patch.object(self.controller, name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_starting_a_task_that_is_not_ready(self) -> None:
        self.check(self.refusal(lambda: self.controller.dispatch_task("T1")), "not_ready", "T1", "task T1 is not READY")

    def test_a_prepared_attempt_that_no_longer_fits(self) -> None:
        self.put("T1", "READY")
        with patch("forgecommand.controller.endpoint_healthy", side_effect=lambda *a, **k: self.insert_attempt("T1", "CREATED") or True), \
                patch.object(self.controller, "_dependency_problem", return_value="a step moved"):
            refused = self.refusal(lambda: self.controller.dispatch_task("T1"))
        self.check(refused, "prepared_stale", "T1", "task T1 cannot start from the attempt prepared earlier: the steps it depends on changed since. Try again.")

    def test_a_start_already_in_progress(self) -> None:
        self.put("T1", "READY")
        self.insert_attempt("T1", "DISPATCHING")
        self.check(self.refusal(lambda: self.controller.dispatch_task("T1")), "dispatch_in_progress", "T1", "dispatch of task T1 is already in progress; nothing was started by this request")

    def test_an_attempt_another_start_has_claimed(self) -> None:
        packet = {"task_id": "T1", "attempt_id": "attempt-T1", "attempt_number": 1}
        with patch.object(self.controller, "create_attempt", return_value=packet), patch.object(self.controller, "_regate_created_attempt"), \
                patch.object(self.controller, "_claim_attempt_for_dispatch", return_value=False):
            self.put("T1", "READY")
            self.insert_attempt("T1", "CREATED")
            refused = self.refusal(lambda: self.controller.dispatch_task("T1"))
        self.check(refused, "dispatch_in_progress", "T1")
        self.assertIn("is claimed by another dispatcher", str(refused))

    def test_a_dependency_that_stopped_holding(self) -> None:
        with patch.object(self.controller, "_dependencies_hold", return_value="a step it depends on changed"):
            refused = self.refusal(lambda: self.controller._refuse_stale_attempt("T1", {}))
        self.check(refused, "dependency_changed", "T1", "task T1 was not started: a step it depends on changed. It waits again until the steps it depends on are accepted or approved; nothing was run.")

    def base(self, items: list, *, ancestor: bool = False) -> ConductorError:
        repository = self.controller.registry.get(self.db.query("SELECT repository_id FROM tasks WHERE task_id='T1'")[0]["repository_id"])

        def start() -> None:
            with self.db.transaction() as connection:
                self.controller._dispatch_base(connection, "T1", repository, SHA)

        with patch("forgecommand.dependency_state.resolve", return_value=items), patch.object(self.controller, "_dependency_entries", return_value=[]), \
                patch.object(self.controller, "_bound_line_base", return_value=(None, [])), patch.object(self.controller.git, "is_ancestor", return_value=ancestor):
            return self.refusal(start)

    def test_dependencies_missing_from_the_base_name_the_first_one(self) -> None:
        unmet = [SimpleNamespace(task_id=name, met=False) for name in ("T3", "T2")]
        self.check(self.base(unmet), "dependency_not_in_base", "T2", "accepted dependency commits are not contained in the dispatch base: T2, T3")
        accepted = [SimpleNamespace(task_id="T4", met=True, kind=dependency_state.ACCEPTED, commit=SHA)]
        self.check(self.base(accepted), "dependency_not_in_base", "T4", "accepted dependency commits are not contained in the dispatch base: T4")

    def test_a_change_that_does_not_descend_from_its_base(self) -> None:
        approved = [SimpleNamespace(task_id="T2", met=True, kind="approved", commit=SHA)]
        self.check(self.base(approved), "dependency_not_descendant", "T2", "the change of step T2 does not descend from the commit it was built on, so a step cannot be built on it")

    def reclaim(self, rows: list, **removal: object) -> ConductorError:
        repository = self.controller.registry.get(self.db.query("SELECT repository_id FROM tasks WHERE task_id='T1'")[0]["repository_id"])
        with patch.object(self.controller.db, "query", side_effect=rows), patch.object(self.controller.git, "remove_untouched_worktree", **removal):
            try:
                self.controller._reclaim_unowned_worktree("T1", repository, "/srv/example/work/T1", "work/T1", {"attempt_id": "attempt-T1", "base_sha": SHA})
            except ConductorError as exc:
                return exc
        self.fail("nothing was refused")

    def test_a_working_copy_that_belongs_to_another_record(self) -> None:
        refused = self.reclaim([[], [(1,)]])
        self.check(refused, "worktree_record", "T1", "task T1 cannot start: the working copy /srv/example/work/T1 or the branch work/T1 already belongs to another record. Nothing was changed. "
                   "Check `forgecommand task show` and ask for help before starting this step again.")

    def test_an_assessment_step_the_task_does_not_have(self) -> None:
        refused = self.refusal(lambda: assessment_runs._step_context(self.controller, None, "T1", 0))
        self.check(refused, "no_assessment_step", "T1", "The task T1 has no assessment step 1. See its steps with: forgecommand assessments runs --task T1. Nothing was changed.",
                   error=assessment_runs.AssessmentRefused)

    def test_a_leftover_working_copy(self) -> None:
        refused = self.reclaim([[], []], side_effect=ConductorError("it has changes"))
        self.check(refused, "worktree_leftover", "T1")
        self.assertTrue(str(refused).startswith("task T1 cannot start: a working copy or branch left by an earlier start is in the way and is not provably unused (it has changes). "), str(refused))


class CommandLine(RefusalWorld):
    def run_cli(self, *words: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--root", str(self.root), *words])
        return code, out.getvalue(), err.getvalue()

    def hint(self, task_id: str) -> str:
        return f"Show this task in full: forgecommand --root {self.root.resolve()} task show {task_id} --json"

    def test_a_refused_submitted_command_names_task_show(self) -> None:
        self.put("T1", "CANCELED")
        code, out, err = self.run_cli("task", "hold", "T1")
        self.assertEqual(1, code)
        self.assertIn("Task T1 has already ended (canceled), so there is nothing to hold.", out)
        self.assertNotIn("Show this task", out)
        self.assertEqual(self.hint("T1"), err.strip().splitlines()[-1])

    def test_json_output_stays_one_json_value(self) -> None:
        code, out, err = self.run_cli("--json", "task", "approve", "T1", "--reason", "ok")
        self.assertEqual(1, code)
        self.assertEqual({"code", "message"}, set(json.loads(out)["error"]))
        self.assertEqual(self.hint("T1"), err.strip().splitlines()[-1])

    def test_a_refused_start_names_task_show(self) -> None:
        with patch("forgecommand.controller.Controller.pane_runtime_healthy", return_value=True), patch("forgecommand.controller.Controller._refuse_missing_pane_launch_files"), \
                patch("forgecommand.controller.Controller.refresh_ready"):
            code, _out, err = self.run_cli("task", "dispatch", "T1")
        self.assertEqual(1, code)
        self.assertEqual(self.hint("T1"), err.strip().splitlines()[-1])

    def test_an_unmarked_refusal_adds_nothing(self) -> None:
        code, _out, err = self.run_cli("task", "hold", "NOPE")
        self.assertEqual(1, code)
        self.assertNotIn("Show this task", err)

    def test_task_show_keeps_its_fields_and_adds_the_detail(self) -> None:
        before = self.written()
        code, out, _err = self.run_cli("--json", "task", "show", "T1")
        self.assertEqual(0, code)
        shown = json.loads(out)
        self.assertEqual(set(self.controller.task_detail("T1")) | {"detail"}, set(shown))
        expected = task_detail.build(self.db, "T1", settings=self.controller.settings)
        self.assertEqual(set(expected), set(shown["detail"]))
        for key in ("task", "files", "problem", "write_scope", "repository"):
            self.assertEqual(json.loads(json.dumps(expected[key])), shown["detail"][key], key)
        self.assertEqual(before, self.written())

    def test_task_show_in_plain_words_prints_the_detail_and_names_no_principal(self) -> None:
        with self.db.transaction() as connection:
            task_holds.append(connection, "T1", task_holds.HOLD, task_holds.FINISH_STEP, "waiting for the new rates", "local:uid:1000", "intent-1", utc_now())
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}):
            code, out, _err = self.run_cli("task", "show", "T1")
        self.assertEqual(0, code)
        self.assertIn("Held by: a local account on this machine (user id ", out)
        self.assertIn("Next step: This task is held by a person, so no new step starts. Release the hold to continue.", out)
        self.assertIn("Files it may write: ", out)
        self.assertNotIn("local:uid", out)
        self.assertNotIn("local-uid", out)

    def test_plain_task_show_still_answers_when_the_detail_cannot_be_built(self) -> None:
        with patch("forgecommand.task_detail.build", side_effect=ConductorError("no")), patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}):
            code, out, _err = self.run_cli("task", "show", "T1")
        self.assertEqual(0, code)
        self.assertIn("Task T1:", out)
        self.assertNotIn("unavailable", out)

    def test_task_show_still_answers_when_the_detail_cannot_be_built(self) -> None:
        with patch("forgecommand.task_detail.build", side_effect=ConductorError("no")):
            code, out, _err = self.run_cli("--json", "task", "show", "T1")
        self.assertEqual(0, code)
        shown = json.loads(out)
        self.assertEqual(({"unavailable": True}, "T1"), (shown["detail"], shown["task_id"]))

    def written(self) -> tuple:
        return tuple(self.db.query(f"SELECT COUNT(*) FROM {table}")[0][0] for table in ("audit_events", "controller_intents", "attempts", "tasks"))


class OverTheApi(LevelWorld):
    """The signed-in listener: only an administrator's answer carries ``task_refusal``."""

    def setUp(self) -> None:
        super().setUp()
        self.task = self.tasks[0]

    def answers(self, intent: str, params: dict, digest: str | None = None) -> dict[str, tuple[int, dict]]:
        out = {}
        for device in ("alice-phone", "root-phone"):
            if digest is None:
                status, _headers, body = self.act(intent, self.task, params, self.people[device])
            else:
                envelope = self.service.new_envelope(intent, self.task, params, idempotency_key="ui-" + os.urandom(8).hex(), precondition_digest=digest)
                status, _headers, body = self.post(envelope, self.people[device])
            out[device] = (status, body)
        return out

    def test_a_stale_request(self) -> None:
        answers = self.answers("task.cancel", {"reason": "stop"}, digest="0" * 64)
        (status, plain), (admin_status, admin) = answers["alice-phone"], answers["root-phone"]
        self.assertEqual((412, 412), (status, admin_status), answers)
        self.assertEqual({"schema_version", "error", "message"}, set(plain))
        self.assertEqual({"task_id": self.task, "what_to_do": task_refusals.LINES["state_changed"]}, admin.pop("task_refusal"))
        self.assertEqual({"schema_version", "error", "message"}, set(admin))
        self.assertEqual(plain["error"], admin["error"])
        reasons = [row["reason"] for row in self.db.query("SELECT reason FROM audit_events WHERE event_type='INTENT_REFUSED' ORDER BY audit_id")]
        self.assertEqual(plain["message"], reasons[0])

    def test_a_failed_request(self) -> None:
        answers = self.answers("task.approve", {"reason": "ok"})
        (status, plain), (admin_status, admin) = answers["alice-phone"], answers["root-phone"]
        self.assertEqual((422, 422), (status, admin_status), answers)
        self.assertNotIn("task_refusal", json.dumps(plain))
        self.assertEqual({"task_id": self.task, "what_to_do": task_refusals.LINES["decision_unavailable"]}, admin.pop("task_refusal"))
        self.assertEqual(set(plain), set(admin))
        self.assertEqual(plain["error"], admin["error"])
        for row in self.db.query("SELECT result_json FROM controller_intents WHERE intent_type='task.approve'"):
            self.assertEqual({"error"}, set(json.loads(row["result_json"])))

    def test_a_step_no_model_can_take(self) -> None:
        self.controller._capabilities = lambda: []
        with self.assertRaises(ConductorError) as caught:
            self.controller._selected_capability_for_task(self.task)
        self.assertEqual(f"no eligible capability for planned task {self.task}: no registered capability", str(caught.exception))
        self.assertEqual(("no_capability", self.task), task_refusals.mark_of(caught.exception))
        root = self.principal("root-phone")
        self.assertEqual({"task_id": self.task, "what_to_do": task_refusals.LINES["no_capability"]}, service._task_refusal_field(self.service, root, caught.exception))
        self.assertIsNone(service._task_refusal_field(self.service, self.principal("alice-phone"), caught.exception))
