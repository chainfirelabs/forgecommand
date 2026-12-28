"""The administrator's ``detail`` in ``GET /api/v1/tasks/{id}``: who gets it, what it holds, that it redacts and bounds, that it writes nothing, and that the summary answers everyone as before."""
from __future__ import annotations

import json
import sqlite3
from unittest import mock

from forgecommand import task_detail, task_holds, visibility
from forgecommand.database import ReadOnlyDatabase, utc_now
from forgecommand.errors import ConductorError
from forgecommand.evidence import REDACTION_MARKER
from forgecommand.queries import QueryService
from tests import fast_fixtures
from tests import test_account_visibility as account_visibility
from tests.account_world import LevelWorld
from tests.intent_world import REPOSITORY
from tests.test_intent_transports import UnixConnection, call
from tests.test_loopback_admin_feeds import _Loopback


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


CHECKOUT = "/srv/example/checkout"
WORKING_COPY = "/srv/example/work/attempt-detail-1"
RESULT_FILE = "/srv/example/results/attempt-detail-1.json"
RUN_FOLDER = "/srv/example/run/runner-detail-1"
COMMAND_OUTPUT = "/srv/example/run/runner-detail-1/output-1.txt"
INTEGRATION_COPY = "/srv/example/integrate/job-detail-1"
PATHS = (CHECKOUT, WORKING_COPY, RESULT_FILE, RUN_FOLDER, COMMAND_OUTPUT, INTEGRATION_COPY)
TITLE = "Describe the example feature"
SHA = "1" * 40
SECRET = "ghp_" + "a1B2" * 9      # built at run time, so no scan reads a token in this file
SUMMARY_KEYS = {"data", "meta", "schema_version"}
UNKNOWN_WORDS = "The read-only dashboard request could not be completed."      # what this read has always said of a task it cannot find


class _Records:
    """Rows the controller would have written for a step that ran once and then stopped, with a person's hold on it."""

    def seed(self, task_id: str, *, extra: str = "") -> None:
        now = utc_now()
        with self.db.transaction() as connection:
            run = connection.execute
            run("UPDATE repositories SET local_checkout=? WHERE repository_id=?", (CHECKOUT + extra, REPOSITORY))
            run("UPDATE tasks SET state='STALLED',display_name=?,current_attempt=1,allowed_write_scope_json=? WHERE task_id=?",
                (TITLE + extra, json.dumps(["docs/**", "notes/" + (extra or "a") + "/**"]), task_id))
            run("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at,completed_at) "
                "VALUES('attempt-detail-1',?,1,'dispatch-detail-1',?,?,'{}','1','1','1','FAILED',?,?)", (task_id, SHA, RESULT_FILE + extra, now, now))
            run("INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,created_at,machine_id) VALUES('worker-detail-1','omp-acp','example-model','{}','FAILED',?,'local')", (now,))
            run("INSERT INTO worktrees(worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,worktree_path,worker_id,state,created_at) "
                "VALUES('tree-detail-1',?,?,'attempt-detail-1','work/detail-1',?,?,'worker-detail-1','PRESERVED',?)", (REPOSITORY, task_id, SHA, WORKING_COPY + extra, now))
            run("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state,machine_id) "
                "VALUES('lease-detail-1','worker-detail-1',?,'attempt-detail-1','tree-detail-1',?,?,?,'RELEASED','local')", (task_id, now, now, now))
            run("INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,control_socket_path,token_digest,started_at,completed_at,exit_code,evidence_json,machine_id) "
                "VALUES('runner-detail-1',?,'attempt-detail-1','dispatch-detail-1','omp-acp','1',?,'FAILED',?,?,?,?,1,?,'local')",
                (task_id, "2" * 64, RUN_FOLDER + extra + "/control.sock", "3" * 64, now, now, json.dumps({"reason": "the example program stopped " + extra})))
            run("INSERT INTO terminal_operations(terminal_operation_id,runner_id,attempt_id,dispatch_id,session_id,command_policy_version,arguments_digest,working_directory_digest,environment_names_json,operation_digest,decision,reason,state,started_at,output_artifact_path) "
                "VALUES('operation-detail-1','runner-detail-1','attempt-detail-1','dispatch-detail-1','session-1','1',?,?,'[]',?,'POLICY_VALIDATED','example','EXITED',?,?)",
                ("4" * 64, "5" * 64, "6" * 64, now, COMMAND_OUTPUT + extra))
            run("INSERT INTO integration_jobs(integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,status,created_at,branch_name,worktree_path) "
                "VALUES('job-detail-1',?,?,'attempt-detail-1',?,?,'FAILED',?,'integrate/detail-1',?)", (REPOSITORY, task_id, SHA, SHA, now, INTEGRATION_COPY + extra))
            run("INSERT INTO retry_decisions(decision_id,schema_version,task_id,attempt_id,failure_class,action,reason,policy_version,retry_count,approval_required,status,created_at) "
                "VALUES('retry-detail-1','1.0',?,'attempt-detail-1','TIMEOUT','STOP',?,'1',0,0,'FINAL',?)", (task_id, "the step took too long " + extra, now))
            self.db.audit(connection, actor="controller", event_type="DISPATCH_FAILED", reason="the worker could not start " + extra, controller_version="1", policy_version="1",
                          repository_id=REPOSITORY, task_id=task_id, attempt_id="attempt-detail-1")
            self.db.audit(connection, actor="someone", event_type="INTENT_REFUSED", reason="that action is not allowed now " + extra, controller_version="1", policy_version="1",
                          details={"intent_type": "task.retry", "target": task_id, "refusal": "conflict"})
            task_holds.append(connection, task_id, task_holds.HOLD, task_holds.FINISH_STEP, "waiting for a decision " + extra, "someone", "intent-1", now)
            plan = connection.execute("SELECT plan_id FROM plan_nodes WHERE task_id=?", (task_id,)).fetchone()[0]
            run("INSERT OR IGNORE INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES(?,?,?)", (plan, self.running["request_id"], now))
            filed = connection.execute("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (self.running["request_id"],)).fetchone()
            if filed is None:
                run("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,'Example project','someone','ACTIVE',?,?)", ("pj-" + "ab" * 8, now, now))
                run("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,'backfill')", (self.running["request_id"], "pj-" + "ab" * 8, now))
            self.project = connection.execute("SELECT p.work_project_id,p.name,p.state FROM work_projects p JOIN work_project_requests r ON r.work_project_id=p.work_project_id WHERE r.request_id=?",
                                              (self.running["request_id"],)).fetchone()

    def dump(self) -> list[str]:
        with self.db.transaction(immediate=False) as connection:
            return list(connection.iterdump())

    def summary(self, task_id: str) -> dict:
        """The summary as the query layer builds it for this read."""
        return QueryService(self.db.path).project("task", identifier=task_id)["data"]

    def assert_no_path(self, body: dict) -> None:
        self.assertNotIn("/srv/example", json.dumps(body))

    def assert_names_nothing(self, body: dict) -> None:
        text = json.dumps(body)
        for hidden in (*PATHS, "/srv/example", TITLE, REPOSITORY, "docs/**"):
            self.assertNotIn(hidden, text)


class DetailTests(_Records, LevelWorld):
    def setUp(self) -> None:
        super().setUp()
        self.task = self.tasks[0]
        self.seed(self.task)
        self.path = f"/api/v1/tasks/{self.task}"

    def answer(self, query: str = "") -> dict:
        status, body = self.read("root-phone", self.path + query)
        self.assertEqual(200, status, body)
        return body

    def detail(self) -> dict:
        return self.answer()["detail"]

    def test_an_administrator_gets_the_summary_and_the_detail(self) -> None:
        body = self.answer()
        self.assertEqual(SUMMARY_KEYS | {"detail"}, set(body))
        self.assertEqual(self.summary(self.task), body["data"])

    def test_the_detail_has_every_field(self) -> None:
        detail = self.detail()
        self.assertEqual({"schema_version", "task", "project", "repository", "request_id", "step", "attempt", "holds", "problem", "next", "write_scope", "files"}, set(detail))
        self.assertEqual("1.0", detail["schema_version"])
        task = detail["task"]
        self.assertEqual((self.task, TITLE, "STALLED", 1), (task["task_id"], task["title"], task["state"], task["attempts_used"]))
        self.assertEqual({"task_id", "title", "state", "risk", "created_at", "updated_at", "attempts_used", "attempts_allowed"}, set(task))
        self.assertEqual(dict(zip(("work_project_id", "name", "state"), self.project)), detail["project"])
        self.assertEqual({"repository_id": REPOSITORY, "paused": False}, detail["repository"])
        self.assertEqual(self.running["request_id"], detail["request_id"])
        self.assertEqual(("Update the docs", "change"), (detail["step"]["name"], detail["step"]["node_id"]))
        attempt = detail["attempt"]
        self.assertEqual(("attempt-detail-1", 1, "FAILED", SHA), (attempt["attempt_id"], attempt["number"], attempt["status"], attempt["base_sha"]))
        self.assertEqual(("RELEASED", "worker-detail-1", "FAILED", "local"), tuple(attempt["lease"][key] for key in ("state", "worker_id", "worker_state", "machine_id")))
        self.assertEqual(("runner-detail-1", "FAILED", 1, "the example program stopped"), tuple(attempt["run"][key] for key in ("runner_id", "state", "exit_code", "reason")))
        self.assertIsNone(attempt["machine_job"])
        holds = detail["holds"]
        self.assertEqual(("FINISH_STEP", "waiting for a decision"), (holds["task"]["mode"], holds["task"]["reason"]))
        self.assertIsNone(holds["work_project"])
        self.assertFalse(holds["repository_paused"])
        self.assertIsNone(holds["waiting"])      # (only a queued or ready task waits)

        problem = detail["problem"]
        self.assertTrue(problem["stopped"]["what"] and problem["stopped"]["why"] and problem["stopped"]["cause"])
        self.assertEqual(("TIMEOUT", "the step took too long"), (problem["retry_decision"]["failure_class"], problem["retry_decision"]["reason"]))
        self.assertEqual(("DISPATCH_FAILED", "the worker could not start"), (problem["event"]["event_type"], problem["event"]["reason"]))
        self.assertEqual(("task.retry", "refused", "that action is not allowed now"), tuple(problem["refused_action"][key] for key in ("intent_type", "outcome", "reason")))
        self.assertTrue(detail["next"]["help"])
        self.assertIsNone(detail["next"]["command"])
        self.assertEqual({"items": ["docs/**", "notes/a/**"], "truncated": False}, detail["write_scope"])
        found = {item["kind"]: item["path"] for item in detail["files"]["items"]}
        self.assertEqual({"repository_checkout": CHECKOUT, "working_copy": WORKING_COPY, "result_file": RESULT_FILE, "run_folder": RUN_FOLDER,
                          "run_log": RUN_FOLDER + "/supervisor.log", "command_output": COMMAND_OUTPUT, "integration_copy": INTEGRATION_COPY}, found)
        for item in detail["files"]["items"]:
            self.assertEqual({"kind", "label", "path", "attempt_number", "machine_id"}, set(item))
        self.assertFalse(detail["files"]["truncated"])

    def test_a_held_task_carries_the_controllers_sentence_for_its_kind_of_hold(self) -> None:
        self.assertEqual(task_holds.HELD_LONG_WORDS, self.detail()["holds"]["task"]["next_step"])      # a person's hold
        with self.db.transaction() as connection:
            task_holds.append(connection, self.task, task_holds.HOLD, task_holds.FINISH_STEP, "confirmed by a template", "controller", task_holds.TEMPLATE_HIGH_RISK_INTENT, utc_now())
        self.assertEqual(task_holds.TEMPLATE_HELD_LONG_WORDS, self.detail()["holds"]["task"]["next_step"])      # no person held it: an administrator releases the plan

    def test_the_read_keeps_its_options(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO integration_jobs(integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,status,created_at,branch_name,worktree_path) "
                               "VALUES('job-detail-2',?,?,'attempt-detail-1',?,?,'FAILED',?,'integrate/detail-2',?)", (REPOSITORY, self.task, "2" * 40, SHA, utc_now(), INTEGRATION_COPY + "-2"))
        first = self.answer("?limit=1")
        self.assertEqual((1, True, 1), (len(first["data"]["integration_jobs"]), first["data"]["integration_jobs_has_more"], first["data"]["integration_jobs_next_offset"]))
        second = self.answer("?limit=1&offset=1&after=0")
        self.assertEqual((1, False), (len(second["data"]["integration_jobs"]), second["data"]["integration_jobs_has_more"]))
        self.assertNotEqual(first["data"]["integration_jobs"], second["data"]["integration_jobs"])
        self.assertEqual(first["detail"], second["detail"])      # (the options page the summary only)
        status, body = self.read("root-phone", self.path + "?nothing=1")
        self.assertEqual(400, status, body)
        self.assertNotIn("detail", body)

    def test_a_queued_task_says_why_it_waits_and_names_the_recorded_command(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='QUEUED' WHERE task_id=?", (self.task,))
        detail = self.detail()
        self.assertEqual("HELD", detail["holds"]["waiting"]["code"])
        self.assertIn("held by a person", detail["holds"]["waiting"]["words"])
        self.assertEqual(f"forgecommand task show {self.task}", detail["next"]["command"])
        self.assertIsNone(detail["problem"]["stopped"])

    def test_a_paused_work_project_is_a_hold(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO work_project_holds(work_project_id,kind,reason,actor,intent_id,created_at) VALUES(?,'HOLD','paused for review','someone','intent-2',?)", (self.project[0], utc_now()))
        self.assertEqual((self.project[0], "paused for review"), tuple(self.detail()["holds"]["work_project"][key] for key in ("work_project_id", "reason")))

    def test_a_task_with_no_attempt_has_no_attempt(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET current_attempt=0 WHERE task_id=?", (self.task,))
        self.assertIsNone(self.detail()["attempt"])

    def test_the_builder_reads_a_read_only_database_and_answers_the_same(self) -> None:
        self.assertEqual(self.detail(), task_detail.build(ReadOnlyDatabase(self.db.path), self.task, settings=self.controller.settings))

    def test_the_machine_that_runs_the_controller_is_an_administrator(self) -> None:
        status, _headers, body = call(UnixConnection(self.control_socket()), "GET", self.path)
        self.assertEqual(200, status, body)
        expected = self.answer()
        self.assertEqual((expected["data"], expected["detail"]), (body["data"], body["detail"]))

    def test_a_detail_that_cannot_be_built_leaves_the_summary_and_names_nothing(self) -> None:
        words = "cannot read " + CHECKOUT
        for failure in (ConductorError(words), OSError(words), ValueError(words), sqlite3.OperationalError(words)):
            with self.subTest(failure=type(failure).__name__), mock.patch.object(task_detail, "build", side_effect=failure):
                body = self.answer()
                self.assertEqual({"unavailable": True}, body["detail"])
                self.assertEqual(self.summary(self.task), body["data"])
                self.assert_no_path(body)

    def _same_refusal(self, device: str) -> None:
        answers = [self.read(device, f"/api/v1/tasks/{task_id}") for task_id in (self.task, "nothing", "a%2Fb", "%20")]
        self.assertEqual((403, visibility.ADMIN_ONLY_WORDS), (answers[0][0], answers[0][1]["message"]), answers[0])
        for answer in answers[1:]:
            self.assertEqual(answers[0], answer, device)
        self.assertNotIn("detail", answers[0][1])
        self.assert_names_nothing(answers[0][1])

    def test_nobody_but_an_administrator_reads_it_and_existing_and_unknown_look_the_same(self) -> None:
        self._same_refusal("alice-phone")      # the person who asked, and the project's owner
        self._same_refusal("bob-phone")        # an operator with nothing on the project
        self._same_refusal("carol-phone")      # a device with no account
        for level in ("read", "edit", "review", "approve"):      # a viewer of the project, up to the most a grant gives
            self.grant("Dana", level)
            with self.subTest(level=level):
                self._same_refusal("dana-phone")
        status, _headers, body = self.get(self.path, self.robot_token)      # not a person
        self.assertEqual(403, status, body)
        self.assertEqual((status, body), (lambda answer: (answer[0], answer[2]))(self.get("/api/v1/tasks/nothing", self.robot_token)))
        self.assert_names_nothing(body)

    def test_a_disabled_account_is_refused_even_when_it_was_an_administrator(self) -> None:
        self.accounts.create("Eve", "admin", actor="test")      # (the last active administrator cannot be disabled)
        self.accounts.set_state("Root", "disabled", actor="test")
        known, unknown = self.read("root-phone", self.path), self.read("root-phone", "/api/v1/tasks/nothing")
        self.assertIn(known[0], (401, 403), known)
        self.assertEqual(known, unknown)
        self.assert_names_nothing(known[1])

    def test_without_a_token_nothing_is_said(self) -> None:
        status, _headers, body = self.get(self.path, "")
        self.assertIn(status, (401, 403), body)
        self.assertEqual((status, body), (lambda answer: (answer[0], answer[2]))(self.get("/api/v1/tasks/nothing", "")))
        self.assert_names_nothing(body)

    def test_a_listener_with_no_sign_in_gives_no_detail(self) -> None:
        for emergency in (False, True):
            listener = _Loopback()
            listener.start(self, emergency=emergency)
            with self.subTest(emergency=emergency):
                status, body = listener.get(self.path)
                self.assertEqual(403, status, body)
                self.assertEqual((status, body), listener.get("/api/v1/tasks/nothing"))
                self.assertNotIn("detail", body)
                self.assert_names_nothing(body)

    def test_an_unknown_task_keeps_its_answer(self) -> None:
        status, body = self.read("root-phone", "/api/v1/tasks/nothing")
        self.assertEqual((404, "not_found", UNKNOWN_WORDS), (status, body["error"], body["message"]))
        self.assertNotIn("detail", body)
        status, body = self.read("root-phone", "/api/v1/tasks/a%2Fb")
        self.assertEqual((400, "invalid_request"), (status, body["error"]), body)
        self.assertNotIn("detail", body)

    def test_secrets_are_redacted_everywhere(self) -> None:
        self._reseed(" token=" + SECRET)
        detail = self.detail()
        self.assertNotIn(SECRET, json.dumps(detail))
        for part in (detail["task"]["title"], detail["attempt"]["run"]["reason"], detail["holds"]["task"]["reason"], detail["problem"]["retry_decision"]["reason"],
                     detail["problem"]["event"]["reason"], detail["problem"]["refused_action"]["reason"], detail["write_scope"]["items"][1]):
            self.assertIn(REDACTION_MARKER, part)
        for item in detail["files"]["items"]:
            if item["kind"] != "run_log":
                self.assertIn(REDACTION_MARKER, item["path"], item)

    def test_hidden_characters_are_shown(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE worktrees SET worktree_path=? WHERE task_id=?", (WORKING_COPY + "‮\nx", self.task))
        path = next(item["path"] for item in self.detail()["files"]["items"] if item["kind"] == "working_copy")
        self.assertEqual(WORKING_COPY + "<U+202E><U+000A>x", path)

    def test_every_list_and_string_is_bounded(self) -> None:
        long = "w" * 20000
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET display_name=?,allowed_write_scope_json=? WHERE task_id=?", ("t" * 200, json.dumps([long] * 500), self.task))
            connection.execute("UPDATE repositories SET local_checkout=? WHERE repository_id=?", ("/" + long, REPOSITORY))
            connection.execute("UPDATE retry_decisions SET reason=? WHERE task_id=?", (long, self.task))
            for number in range(60):
                connection.execute("INSERT INTO terminal_operations(terminal_operation_id,runner_id,attempt_id,dispatch_id,session_id,command_policy_version,arguments_digest,working_directory_digest,environment_names_json,operation_digest,decision,reason,state,started_at,output_artifact_path) "
                                   "VALUES(?,'runner-detail-1','attempt-detail-1','dispatch-detail-1','session-1','1',?,?,'[]',?,'POLICY_VALIDATED','example','EXITED',?,?)",
                                   (f"operation-more-{number}", "4" * 64, "5" * 64, "6" * 64, utc_now(), f"{COMMAND_OUTPUT}.{number}"))
        detail = self.detail()
        self.assertEqual((task_detail.MAX_SCOPE, True), (len(detail["write_scope"]["items"]), detail["write_scope"]["truncated"]))
        self.assertLessEqual(len(detail["files"]["items"]), task_detail.MAX_FILES)
        self.assertTrue(detail["files"]["truncated"])

        def longest(value: object) -> int:
            if isinstance(value, dict):
                return max((longest(item) for item in value.values()), default=0)
            if isinstance(value, list):
                self.assertLessEqual(len(value), task_detail.MAX_SCOPE)
                return max((longest(item) for item in value), default=0)
            return len(value) if isinstance(value, str) else 0
        self.assertLessEqual(longest(detail), task_detail.MAX_PATH + len("[truncated]"))

    def test_reading_and_being_refused_write_nothing(self) -> None:
        self.detail()
        self.read("dana-phone", self.path)      # (a first request of a device may note that it was seen; what follows is compared)
        before = self.dump()
        self.detail()
        self.read("root-phone", "/api/v1/tasks/nothing")
        self.read("dana-phone", self.path)
        self.assertEqual(before, self.dump())

    def _reseed(self, extra: str) -> None:
        with self.db.transaction() as connection:
            run = connection.execute
            run("UPDATE repositories SET local_checkout=? WHERE repository_id=?", (CHECKOUT + extra, REPOSITORY))
            run("UPDATE tasks SET display_name=?,allowed_write_scope_json=? WHERE task_id=?", (TITLE + extra, json.dumps(["docs/**", "notes/" + extra]), self.task))
            run("UPDATE attempts SET result_path=? WHERE task_id=?", (RESULT_FILE + extra, self.task))
            run("UPDATE worktrees SET worktree_path=? WHERE task_id=?", (WORKING_COPY + extra, self.task))
            run("UPDATE runtime_runs SET control_socket_path=?,evidence_json=? WHERE task_id=?", (RUN_FOLDER + extra + "/control.sock", json.dumps({"reason": "stopped " + extra}), self.task))
            run("UPDATE terminal_operations SET output_artifact_path=?", (COMMAND_OUTPUT + extra,))
            run("UPDATE integration_jobs SET worktree_path=? WHERE task_id=?", (INTEGRATION_COPY + extra, self.task))
            run("UPDATE retry_decisions SET reason=? WHERE task_id=?", ("too long " + extra, self.task))
            self.db.audit(connection, actor="controller", event_type="DISPATCH_FAILED", reason="could not start " + extra, controller_version="1", policy_version="1",
                          repository_id=REPOSITORY, task_id=self.task)
            self.db.audit(connection, actor="someone", event_type="INTENT_REFUSED", reason="not allowed " + extra, controller_version="1", policy_version="1",
                          details={"intent_type": "task.retry", "target": self.task})
            connection.execute("INSERT INTO task_hold_events(task_id,kind,mode,reason,actor,intent_id,created_at) VALUES(?,'HOLD','FINISH_STEP',?,'someone','intent-3',?)",
                               (self.task, "waiting " + extra, utc_now()))      # (written past the hold's own redaction, so this read's is what is tested)


class BeforeAccountsTests(_Records, LevelWorld):
    set_up_accounts = account_visibility.BeforeAccountsTests.set_up_accounts      # no accounts at all

    def setUp(self) -> None:
        super().setUp()
        self.task = self.tasks[0]
        self.seed(self.task)
        self.path = f"/api/v1/tasks/{self.task}"

    def assert_summary_only(self, status: int, body: dict) -> None:
        self.assertEqual(200, status, body)
        self.assertEqual(SUMMARY_KEYS, set(body))
        self.assertEqual(self.summary(self.task), body["data"])
        self.assert_no_path(body)

    def test_before_the_first_account_a_signed_in_device_keeps_the_summary_and_gets_no_detail(self) -> None:
        self.assert_summary_only(*self.read("carol-phone", self.path))
        self.assert_summary_only(*self.read("carol-phone", self.path + "?limit=1&offset=0&after=0"))
        status, body = self.read("carol-phone", "/api/v1/tasks/nothing")
        self.assertEqual((404, UNKNOWN_WORDS), (status, body["message"]))

    def test_before_the_first_account_the_workstation_gets_the_detail(self) -> None:
        status, _headers, body = call(UnixConnection(self.control_socket()), "GET", self.path)
        self.assertEqual(200, status, body)
        self.assertEqual(self.task, body["detail"]["task"]["task_id"])

    def test_the_listener_with_no_sign_in_keeps_its_summary_and_gives_no_detail(self) -> None:
        for emergency in (False, True):
            listener = _Loopback()
            listener.start(self, emergency=emergency)
            with self.subTest(emergency=emergency):
                self.assert_summary_only(*listener.get(self.path))


if __name__ == "__main__":
    import unittest

    unittest.main()
