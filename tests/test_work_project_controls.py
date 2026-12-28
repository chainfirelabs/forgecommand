"""FC-31.2 (D-090), slice A: pause, resume, end and continue a work project, the reason on a cancel, who and why in the Status log, and the message link.

* **The ledger** (migration 073): ``work_project_holds`` is append-only and independent of ``task_hold_events``; a project is paused when its newest event is a HOLD.
* **Dispatch:** a paused project's tasks are chosen by no selection and started by no path, other projects' tasks and a person's task holds are unaffected, and its queued instructions do not start.
* **The four intents:** human only, role-gated (collaborator pauses and resumes; the owner ends and continues), exactly once, bound to a digest, with plain refusals.
* **End** cancels through ``cancel_task`` with one result for each item; **Continue** reopens.
* **``task.cancel``:** a person gives a reason, automation may not; the audit row has the real principal; the Status log tells who and why.
* **The ``around`` read and the message link.**
"""
from __future__ import annotations

import hashlib
from datetime import datetime
import http.client
import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand import project_holds, queue_reason, task_holds, timeline
from forgecommand.database import MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.intents import IntentInvalid, IntentReasonNeeded
from forgecommand.project_holds import ProjectPaused
from forgecommand.project_instructions import ProjectInstructions
from forgecommand.project_messages import MessageInvalid, MessageNotFound, ProjectMessages
from forgecommand.proxy_conformance import fake_proxy_capture
from forgecommand.task_holds import TaskHeld
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.schema_downgrade import SCHEMA74_TRIGGER_KEYS, SCHEMA75_CHANGED_KEYS, SCHEMA78_NEW_KEYS, drop_schema73_objects
from tests.test_dashboard_actions import ActionWorld
from tests.test_intent_transports import call
from tests.test_project_messages import StoreWorld
from tests.test_schema_upgrade_equivalence import _snapshot
from tests.test_task_holds import HoldWorld
from tests.test_work_project_migration import historical, project as insert_project, rows
from tests.test_work_projects import ProjectWorld
from tests.zone_pin import exact_words

NOW = "2026-10-27T00:00:00+00:00"
WP, OTHER = "pj-0123456789abcdef", "pj-fedcba9876543210"
SCRIPT73 = Path(database_module.__file__).parent / "migrations" / "073_work_project_holds.sql"
REQUIREMENT = json.dumps({"repository_id": REPOSITORY, "model_role": "implementation", "required_tools": [], "minimum_context": 1000, "risk_class": "LOW"})
INSERT_HOLD = "INSERT INTO work_project_holds(work_project_id,kind,reason,actor,intent_id,created_at) VALUES(?,?,?,?,?,?)"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ============================================================================================ migration 073
class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "controller.sqlite3"

    def connect(self) -> sqlite3.Connection:
        Database(self.path).migrate()
        connection = sqlite3.connect(self.path)
        connection.execute("PRAGMA foreign_keys=ON")
        self.addCleanup(connection.close)
        insert_project(connection, WP)
        return connection

    def test_the_step_is_pinned_atomic_and_verified(self) -> None:
        self.assertEqual(99,database_module.CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT73.read_bytes()).hexdigest(), MIGRATION_DIGESTS[73])
        self.assertTrue(MIGRATION_STEPS[73].atomic)
        self.assertEqual(("_verify_work_project_holds_shape",), MIGRATION_STEPS[73].verifiers)
        self.assertTrue(SCRIPT73.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 73;"))

    def test_a_fresh_install_has_the_ledger_at_version_73(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
        self.assertTrue({"work_project_holds", "work_project_holds_project_idx", "work_project_holds_no_update", "work_project_holds_no_delete"} <= names)

    def test_the_upgrade_from_72_keeps_every_row_adds_one_empty_table_and_writes_a_backup(self) -> None:
        historical(self.path, 72)
        with closing(sqlite3.connect(self.path)) as connection:
            insert_project(connection, WP)
            connection.commit()
        before = rows(self.path)
        self.assertNotIn("work_project_holds", before)
        Database(self.path).migrate()
        after = rows(self.path)
        self.assertEqual(before, {name: value for name, value in after.items() if name in before})
        self.assertEqual({"work_project_holds", "work_project_purges", "project_path_grants", "project_instruction_documents", "task_name_allocations", "folder_bindings", "folder_writes", "folder_write_events", "endpoint_holds", "endpoint_hold_events", "attempt_end_checks", "worker_job_end_identities", "machine_endpoint_baselines", "machine_endpoint_baseline_events", "machine_telemetry_grants", "machine_telemetry_challenges", "user_documents", "user_document_versions", "docs_sync_runs", "tool_gateway_calls", "project_adds", "project_add_plan_reads", "machine_project_bases", "worker_job_input_events", "machine_skills_flags", "machine_folders_flags"}, set(after) - set(before))      # (a file at 72 also gets the schema-74 ledger, which follows)
        self.assertEqual([], after["work_project_holds"])
        self.assertEqual([], after["work_project_purges"])
        self.assertEqual([], after["project_path_grants"])
        backup, = self.root.glob("controller.sqlite3.pre-v72-*.sqlite")
        self.assertEqual(before, rows(backup))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())

    def test_the_downgrade_helper_removes_exactly_the_new_objects_and_the_upgrade_restores_the_fresh_shape(self) -> None:
        Database(self.path).migrate()
        fresh = _snapshot(self.path)
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema73_objects(connection)
            connection.execute("PRAGMA user_version=72")
            connection.commit()
        gone = _snapshot(self.path)
        self.assertEqual({"work_project_holds", "work_project_purges", "project_path_grants", "project_instruction_documents", "task_name_allocations", "folder_bindings", "folder_writes", "folder_write_events", "endpoint_holds", "endpoint_hold_events", "attempt_end_checks", "worker_job_end_identities", "machine_endpoint_baselines", "machine_endpoint_baseline_events", "machine_telemetry_grants", "machine_telemetry_challenges", "user_documents", "user_document_versions", "docs_sync_runs", "tool_gateway_calls", "project_adds", "project_add_plan_reads", "machine_project_bases", "worker_job_input_events", "machine_skills_flags", "machine_folders_flags"}, {table for (kind, name), (table, _sql) in fresh.items() if (kind, name) not in gone and kind == "table"})
        self.assertEqual({key: value for key, value in fresh.items() if value[0] not in ("work_project_holds", "work_project_purges", "project_path_grants", "project_instruction_documents", "task_name_allocations", "folder_bindings", "folder_writes", "folder_write_events", "endpoint_holds", "endpoint_hold_events", "attempt_end_checks") and key not in SCHEMA74_TRIGGER_KEYS and key not in SCHEMA75_CHANGED_KEYS and key not in SCHEMA78_NEW_KEYS},
                         {key: value for key, value in gone.items() if key not in SCHEMA74_TRIGGER_KEYS and key not in SCHEMA75_CHANGED_KEYS})
        self.assertFalse([key for key in SCHEMA74_TRIGGER_KEYS if key in gone and "work_project_purges" in gone[key][1].lower()], "the downgraded file has the delete refusals as schema 73 had them")
        Database(self.path).migrate()
        self.assertEqual(fresh, _snapshot(self.path))

    def test_the_ledger_is_append_only_and_its_checks_hold(self) -> None:
        connection = self.connect()
        connection.execute(INSERT_HOLD, (WP, "HOLD", "Waiting for the review", "alice", "intent-1", NOW))
        connection.execute(INSERT_HOLD, (WP, "RELEASE", "", "alice", "intent-2", NOW))
        connection.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("UPDATE work_project_holds SET reason='changed'")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM work_project_holds")
        for values in ((WP, "PAUSE", "x", "a", "i", NOW), (WP, "HOLD", "x" * 501, "a", "i", NOW), (WP, "HOLD", "x", "", "i", NOW), (WP, "HOLD", "x", "a", "", NOW),
                       (WP, "HOLD", "x", "a", "i", "short"), (OTHER, "HOLD", "x", "a", "i", NOW)):      # (the last names a project that does not exist)
            with self.subTest(values=values), self.assertRaises(sqlite3.IntegrityError):
                connection.execute(INSERT_HOLD, values)

    def tampered(self, name: str, old: str, new: str) -> Path:
        path = self.root / (hashlib.sha256((name + old + new).encode()).hexdigest()[:12] + ".sqlite3")
        Database(path).migrate()
        with closing(sqlite3.connect(path)) as connection:
            self.assertIn(old, connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (name,)).fetchone()[0])
            connection.execute("PRAGMA writable_schema=ON")
            connection.execute("UPDATE sqlite_master SET sql=replace(sql,?,?) WHERE name=?", (old, new, name))
            connection.execute("PRAGMA writable_schema=OFF")
            connection.commit()
        return path

    def test_the_verifier_refuses_a_weakened_definition_a_missing_trigger_or_index(self) -> None:
        for name, old, new in (("work_project_holds", "kind IN ('HOLD','RELEASE')", "kind IN ('HOLD','RELEASE','X')"),
                               ("work_project_holds", "length(reason) <= 500", "length(reason) >= 0"),
                               ("work_project_holds", "length(actor) BETWEEN 1 AND 200", "length(actor) >= 0"),
                               ("work_project_holds", "REFERENCES work_projects(work_project_id)", ""),
                               ("work_project_holds_project_idx", "(work_project_id, event_id)", "(work_project_id)"),
                               ("work_project_holds_no_update", "BEFORE UPDATE", "AFTER UPDATE"),
                               ("work_project_holds_no_delete", "RAISE(ABORT,'immutable ledger row')", "RAISE(IGNORE)")):
            with self.subTest(name=name, old=old):
                with self.assertRaises(ConfigurationError):
                    Database(self.tampered(name, old, new)).connect()
        for statement in ("DROP TRIGGER work_project_holds_no_delete", "DROP INDEX work_project_holds_project_idx"):
            path = self.root / (hashlib.sha256(statement.encode()).hexdigest()[:12] + ".sqlite3")
            Database(path).migrate()
            with closing(sqlite3.connect(path)) as connection:
                connection.execute(statement)
                connection.commit()
            with self.subTest(statement=statement), self.assertRaises(ConfigurationError):
                Database(path).connect()

    def test_an_older_build_refuses_schema_73(self) -> None:
        import unittest.mock
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 72]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 72):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()


# ============================================================================================ a controller with tasks in work projects
class ControlWorld(HoldWorld):
    """T1 and T2 belong to the work project WP (through a plan and a request); T3 belongs to OTHER; T4 belongs to no work project."""

    def setUp(self) -> None:
        super().setUp()
        statements: list[tuple[str, tuple]] = []
        for project, plan, request, tasks in ((WP, "plan-wp", "rq-" + "1" * 16, ("T1", "T2")), (OTHER, "plan-other", "rq-" + "2" * 16, ("T3",))):
            statements += [
                ("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,'alice','ACTIVE',?,?)", (project, project, NOW, NOW)),
                ("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,'alice','owner','alice',?)", (project, NOW)),
                ("INSERT INTO objective_plans(plan_id,schema_version,brief_id,brief_digest,repository_id,context_id,context_digest,planner_identity,status,created_at) VALUES(?,'1.0','b','d',?,'c','d','conn-plan','ACTIVE',?)",
                 (plan, REPOSITORY, NOW)),
                *[("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,status) VALUES(?,?,?,?,'[]',?,'READY')", (plan, f"n-{task}", task, index, REQUIREMENT))
                  for index, task in enumerate(tasks)],
                ("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES(?,?,?)", (plan, request, NOW)),
                ("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,'submit')", (request, project, NOW)),
            ]
        with closing(sqlite3.connect(self.db.path)) as connection:      # (a plain connection: foreign keys are off, so a fixture need not build the whole chain of records)
            for sql, parameters in statements:
                connection.execute(sql, parameters)
            connection.commit()

    # ---- the four intents, as the page sends them
    def control(self, name: str, project: str = WP, params: dict | None = None, principal=None) -> dict:
        principal = principal or self.person
        digest = self.service.precondition_digest(name, project, params or {}, principal)
        return self.service.submit(principal, self.envelope(name, project, params or {}, precondition_digest=digest))

    def pause(self, reason: str | None = "Waiting for the review", project: str = WP) -> dict:
        outcome = self.control("work_project.pause", project, {"reason": reason} if reason else {})
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]

    def resume(self, project: str = WP) -> dict:
        outcome = self.control("work_project.resume", project, {})
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]

    def paused(self, project: str = WP) -> bool:
        with self.db.transaction(immediate=False) as connection:
            return project_holds.is_paused(connection, project)

    def messages(self, project: str = WP) -> list[dict]:
        return ProjectMessages(self.db).page(project, limit=200)["messages"]


class LedgerTests(ControlWorld):
    def test_pausing_and_resuming_append_to_the_ledger_and_say_so_in_the_thread_and_the_audit(self) -> None:
        self.assertFalse(self.paused())
        result = self.pause()
        self.assertEqual((True, "Waiting for the review"), (result["paused"], result["reason"]))
        self.assertTrue(self.paused())
        self.assertFalse(self.paused(OTHER))
        self.resume()
        self.assertFalse(self.paused())
        rows_ = self.db.query("SELECT kind,reason,actor FROM work_project_holds WHERE work_project_id=? ORDER BY event_id", (WP,))
        self.assertEqual([("HOLD", "Waiting for the review", "person"), ("RELEASE", "", "person")], [(row["kind"], row["reason"], row["actor"]) for row in rows_])
        bodies = [item["body"] for item in self.messages() if item["author"] == "controller"]
        self.assertEqual(2, len(bodies))
        self.assertIn("A person paused the work project.", bodies[0])
        self.assertIn("Reason: Waiting for the review", bodies[0])
        self.assertIn("A person resumed the work project.", bodies[1])
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='WORK_PROJECT_PAUSED'")))
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='WORK_PROJECT_RESUMED'")))

    def test_the_projector_writes_the_same_messages_from_the_ledger_and_adds_nothing_twice(self) -> None:
        self.pause()
        self.resume()
        before = [(item["author"], item["body"], item["message_id"]) for item in self.messages()]
        counts = self.service.project_projector.run_once()      # (the first pass reads the ledger from the start: the source events are already there, so nothing is added)
        self.assertEqual(before, [(item["author"], item["body"], item["message_id"]) for item in self.messages()], counts)
        self.assertEqual(before, [(item["author"], item["body"], item["message_id"]) for item in self.messages()])

    def test_refusals_are_plain_and_change_nothing(self) -> None:
        self.assertEqual("FAILED", self.control("work_project.resume", WP, {})["outcome"])
        self.assertIn("not paused", self.control("work_project.resume", WP, {})["error"]["message"])
        self.pause()
        again = self.control("work_project.pause", WP, {})
        self.assertEqual("FAILED", again["outcome"])
        self.assertRegex(again["error"]["message"], r"already paused.*Nothing was changed")
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM work_project_holds")[0][0])
        self.resume()
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state='ENDED' WHERE work_project_id=?", (WP,))
            connection.commit()
        ended = self.control("work_project.pause", WP, {})
        self.assertRegex(ended["error"]["message"], r"is ended, so it cannot be paused.*Continue it first")
        self.assertEqual(2, self.db.query("SELECT COUNT(*) FROM work_project_holds")[0][0])

    def test_a_reason_is_plain_text_up_to_500_characters_and_never_a_secret(self) -> None:
        for reason in ("x" * 501, "  ", "the password=hunter2hunter2 is used", "line\x01break"):
            with self.subTest(reason=reason[:20]), self.assertRaises(IntentInvalid):
                self.service.submit(self.person, self.envelope("work_project.pause", WP, {"reason": reason}))
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM work_project_holds")[0][0])
        self.pause("y" * 500)

    def test_the_project_pause_and_a_persons_task_hold_are_two_ledgers_that_never_lift_each_other(self) -> None:
        self.hold("T1")
        self.pause()
        self.assertTrue(self.held("T1") and self.paused())
        self.release("T1")
        self.assertTrue(self.paused(), "releasing the task never resumes the project")
        self.hold("T1")
        self.resume()
        self.assertTrue(self.held("T1"), "resuming the project never releases the person's hold")
        self.assertFalse(self.paused())
        # the plan-confirmation release lifts the task hold only
        self.pause()
        task_holds.release_for_plan(self.controller, "T1", plan_id="wp-0123456789abcdef", actor="person")
        self.assertFalse(self.held("T1"))
        self.assertTrue(self.paused(), "confirming a corrected plan never lifts a pause on the work project")
        self.assertEqual(["HOLD"], [row["kind"] for row in self.db.query("SELECT kind FROM work_project_holds ORDER BY event_id DESC LIMIT 1")])

    def test_the_task_hold_ledger_is_untouched_by_a_project_pause(self) -> None:
        self.pause()
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM task_hold_events")[0][0])
        self.hold("T1")
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM work_project_holds")[0][0])

    def test_the_task_to_project_path_and_the_helpers(self) -> None:
        self.pause()
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual(WP, project_holds.project_of_task(connection, "T1"))
            self.assertEqual(OTHER, project_holds.project_of_task(connection, "T3"))
            self.assertIsNone(project_holds.project_of_task(connection, "T4"))
            self.assertEqual({"T1", "T2"}, set(project_holds.paused_among(connection, ["T1", "T2", "T3", "T4"])))
            self.assertIsNone(project_holds.pause_of_task(connection, "T4"))
            self.assertEqual(WP, project_holds.pause_of_task(connection, "T2")["work_project_id"])
            with self.assertRaises(ProjectPaused):
                project_holds.refuse_if_paused(connection, "T1")
            project_holds.refuse_if_paused(connection, "T3")
            with self.assertRaises(TaskHeld):      # (a ProjectPaused is a TaskHeld: every place that waits quietly for a hold waits for a pause too)
                task_holds.refuse_if_held(connection, "T2")
        self.assertTrue(issubclass(ProjectPaused, TaskHeld))


class DispatchTests(ControlWorld):
    def test_refresh_ready_leaves_a_paused_projects_tasks_queued_and_the_others_move(self) -> None:
        self.pause()
        self.assertEqual(["T3", "T4"], sorted(self.controller.refresh_ready()))
        self.assertEqual(("QUEUED", "QUEUED"), (self.state("T1"), self.state("T2")))
        self.assertEqual([], self.deferrals("T1") + self.deferrals("T2"))
        self.resume()
        self.assertEqual(["T1", "T2"], sorted(self.controller.refresh_ready()))

    def test_dispatch_ready_and_the_plan_roots_choose_no_task_of_a_paused_project(self) -> None:
        self.controller.refresh_ready()
        self.pause()
        started: list[str] = []
        with patch.object(self.controller, "dispatch_task", side_effect=lambda task_id, **_: started.append(task_id) or {"task_id": task_id}), \
                patch.object(self.controller, "pane_runtime_healthy", return_value=True), patch.object(self.controller, "_refresh_dispatch_configuration", return_value=True):
            self.controller.dispatch_ready()
            self.assertTrue(started and set(started) <= {"T3", "T4"}, started)      # (the worker limit may choose fewer than both)
            self.assertFalse({"T1", "T2"} & set(started))
            started.clear()
            self.controller.dispatch_plan_ready("plan-wp")
            self.assertEqual([], started)
            self.assertEqual(("READY", "READY"), (self.state("T1"), self.state("T2")))      # (they wait where they are)
            self.assertEqual([], self.deferrals("T1") + self.deferrals("T2"))
            self.resume()
            self.controller.dispatch_plan_ready("plan-wp")
            self.assertTrue(started and set(started) <= {"T1", "T2"}, started)      # (the worker limit may choose only one)

    def test_a_direct_start_is_refused_in_plain_words_and_records_nothing(self) -> None:
        self.controller.refresh_ready()
        self.pause()
        with self.assertRaisesRegex(TaskHeld, "work project that a person paused, so no new step starts"):
            self.controller.dispatch_task("T1")
        with self.assertRaises(ProjectPaused):
            self.controller.create_attempt("T2")
        self.assertEqual((0, 0), (self.attempts("T1"), self.attempts("T2")))
        self.assertEqual([], self.deferrals("T1"))
        self.assertEqual([], self.db.query("SELECT * FROM workers"))
        self.assertEqual("READY", self.state("T1"))
        self.resume()
        with self.db.transaction(immediate=False) as connection:
            task_holds.refuse_if_held(connection, "T1")      # (nothing holds it any more)

    def test_another_projects_task_and_a_task_in_no_project_still_start(self) -> None:
        self.controller.refresh_ready()
        self.pause()
        with self.db.transaction(immediate=False) as connection:
            for task_id in ("T3", "T4"):
                task_holds.refuse_if_held(connection, task_id)      # (neither is held nor paused)
        for task_id in ("T3", "T4"):
            try:
                self.assertTrue(self.controller.create_attempt(task_id)["attempt_id"])
            except TaskHeld:
                self.fail(f"{task_id} was refused as held")
            except ConductorError:
                pass      # (the fixture has no model capability to give it; what matters is that no hold stopped it)

    def test_a_pause_that_lands_while_the_endpoint_is_probed_is_still_judged_inside_the_write_transaction(self) -> None:
        self.controller.refresh_ready()
        real = self.controller._planned_role
        fired: list[bool] = []

        def pause_in_the_gap(connection, task_id):
            if not fired and task_id == "T1":
                fired.append(True)
                self.pause()
            return real(connection, task_id)
        with patch.object(self.controller, "_planned_role", side_effect=pause_in_the_gap), patch.object(self.controller, "_selected_capability_for_task", return_value=None):
            with self.assertRaises(ProjectPaused):
                self.controller.create_attempt("T1")
        self.assertEqual(0, self.attempts("T1"))

    def test_a_task_that_is_both_held_and_paused_says_the_hold_and_needs_both_lifted(self) -> None:
        self.controller.refresh_ready()
        self.hold("T1")
        self.pause()
        with self.assertRaisesRegex(TaskHeld, "held by a person"):
            self.controller.dispatch_task("T1")
        self.release("T1")
        with self.assertRaises(ProjectPaused):
            self.controller.dispatch_task("T1")
        self.resume()
        with self.db.transaction(immediate=False) as connection:
            task_holds.refuse_if_held(connection, "T1")

    def test_the_read_models_say_paused_with_its_work_project_apart_from_a_hold(self) -> None:
        self.pause()
        with self.db.transaction(immediate=False) as connection:
            reason = queue_reason.queued_reason(connection, "T1", state="QUEUED", ctx=queue_reason.context(connection, self.controller.settings, None))
        self.assertEqual("WORK_PROJECT_PAUSED", reason["code"])
        self.assertTrue(reason["words"].startswith("Paused with its work project"))
        self.assertIn("A step that is already running finishes; nothing is canceled.", reason["words"])
        self.assertTrue(reason["forever"])
        field = reason["sentence_time"]      # FC-31.6g3 (D-129): the time text inside the words, for a page to show in the viewer's zone
        self.assertEqual(1, reason["words"].count(field["text"]))
        self.assertEqual(exact_words(field["at"]), field["text"])
        self.assertEqual(field["text"], queue_reason._clock(datetime.fromisoformat(field["at"])))
        self.hold("T1")
        with self.db.transaction(immediate=False) as connection:
            reason = queue_reason.queued_reason(connection, "T1", state="QUEUED", ctx=queue_reason.context(connection, self.controller.settings, None))
        self.assertEqual("HELD", reason["code"])
        detail = self.controller.task_detail("T2")
        self.assertEqual("WORK_PROJECT_PAUSED", detail["queued_reason"]["code"])
        self.assertNotIn("hold", detail)
        self.assertEqual("QUEUED", self.state("T2"))

    def test_operator_state_classifies_a_ready_task_of_a_paused_project_as_waiting_with_the_pause_words(self) -> None:
        from forgecommand import operator_state
        self.controller.refresh_ready()
        self.pause()
        with self.db.transaction(immediate=False) as connection:
            facts = operator_state.facts_from_connection(connection, settings=self.controller.settings)
        by_task = {item["task_id"]: item for item in facts["tasks"]}
        self.assertEqual("WORK_PROJECT_PAUSED", by_task["T1"]["queued_reason"]["code"])
        self.assertNotIn("queued_reason", by_task["T3"])
        classified = operator_state.classify(facts)
        words = [item.get("words") for item in classified["items"]] if isinstance(classified, dict) and "items" in classified else json.dumps(classified, default=str)
        self.assertIn("Paused with its work project", json.dumps(words, default=str))

    def test_the_agent_map_says_paused_with_its_work_project_apart_from_a_hold(self) -> None:
        from datetime import UTC, datetime
        from forgecommand import agent_map, visibility
        self.controller.refresh_ready()
        self.pause()
        self.hold("T2")
        now = datetime.now(UTC)
        found = agent_map.load(self.db, self.controller.settings, now=now)
        self.assertEqual({"T1", "T2"}, set(found["paused"]))
        nodes = {node["id"]: node for node in agent_map.build(found, visibility.FULL, now=now)["nodes"]}
        waiting = nodes["task:T1"]
        self.assertEqual((True, False, "Paused with its work project"), (waiting["paused_with_project"], waiting["held"], waiting["words"]))
        self.assertEqual("Paused with its work project", waiting["condition_words"])
        held = nodes["task:T2"]      # (a person's own hold wins and keeps its words)
        self.assertEqual((True, True, "Waiting: held by a person"), (held.get("paused_with_project", False) is False, held["held"], held["words"]))
        self.assertNotIn("paused_with_project", nodes["task:T4"])
        self.assertNotIn("paused_with_project", nodes["task:T3"])      # (another work project's task)
        self.resume()
        again = {node["id"]: node for node in agent_map.build(agent_map.load(self.db, self.controller.settings, now=now), visibility.FULL, now=now)["nodes"]}
        self.assertNotIn("paused_with_project", again["task:T1"])


class RequestCardTests(ControlWorld):
    def test_the_request_headline_tolerates_the_new_queue_reason(self) -> None:
        from forgecommand import request_flow
        tasks = [{"state": "QUEUED", "title": "Tidy the docs", "step": 1, "step_count": 1, "waiting": {"code": "WORK_PROJECT_PAUSED", "words": "Paused with its work project.", "forever": True}}]
        headline = request_flow.RequestFlow._headline(request_flow.WORKING, tasks)
        self.assertEqual(("Waiting to start: paused with its work project", "Paused with its work project."), (headline["label"], headline["detail"]))


class InstructionTests(ControlWorld):
    def queue(self, project: str = WP, text: str = "Then update the changelog.") -> str:
        instructions = ProjectInstructions(self.db)
        return instructions.queue(project, text, author_id="alice", principal_id="alice", is_local=False, actor="alice")["instruction_id"]

    def run_instructions(self, starts: list) -> dict:
        def start(row):
            starts.append(str(row["work_project_id"]))
            return ("started", "rq-" + "9" * 16)
        return ProjectInstructions(self.db).run(start, lambda ids: {}, None)

    def test_queued_instructions_of_a_paused_project_do_not_start_and_start_in_order_after_the_resume(self) -> None:
        first, second = self.queue(), self.queue(text="And the readme.")
        other = self.queue(OTHER, "Another project's instruction.")
        self.pause()
        starts: list = []
        counts = self.run_instructions(starts)
        self.assertEqual([OTHER], starts)      # exactly that work project is held back
        self.assertEqual(1, counts["instructions_started"])
        self.assertEqual("QUEUED", ProjectInstructions(self.db).get(first)["state"])
        self.run_instructions(starts)
        self.assertEqual([OTHER], starts, "and it stays held back while paused")
        self.resume()
        self.run_instructions(starts)
        self.assertEqual([OTHER, WP], starts)
        self.assertEqual(("STARTED", "QUEUED"), (ProjectInstructions(self.db).get(first)["state"], ProjectInstructions(self.db).get(second)["state"]))
        self.assertEqual("STARTED", ProjectInstructions(self.db).get(other)["state"])

    def test_a_pause_that_lands_between_the_selection_and_the_start_leaves_the_instruction_queued(self) -> None:
        instruction = self.queue()
        self.pause()
        counts = ProjectInstructions(self.db).run(lambda row: ("skipped",), lambda ids: {}, None)
        self.assertEqual(0, counts["instructions_started"] + counts["instructions_withdrawn"])
        self.assertEqual("QUEUED", ProjectInstructions(self.db).get(instruction)["state"])
        # the intent service's own starter answers "skipped" while paused, never "withdrawn"
        self.resume()
        self.pause()
        row = {"work_project_id": WP, "instruction_id": instruction, "principal_id": "alice", "is_local": 0, "text": "x"}
        self.assertEqual(("skipped",), self.service._start_instruction(row))


class EndTests(ControlWorld):
    def end(self, reason: str = "The scope changed", project: str = WP) -> dict:
        outcome = self.control("work_project.end", project, {"reason": reason})
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]

    def test_end_cancels_every_unfinished_task_with_one_result_each_and_records_the_reason(self) -> None:
        self.set_state("T2", "ACCEPTED")
        queued = self.queue_instruction("Then update the changelog.")
        result = self.end()
        self.assertEqual((True, True, 1, 0), (result["ended"], result["complete"], result["stopped"], result["could_not_stop"]))
        self.assertEqual([{"kind": "task", "id": "T1", "outcome": "STOPPED", "state": "CANCELED"}], result["outcomes"])
        self.assertEqual("CANCELED", self.state("T1"))
        self.assertEqual("ACCEPTED", self.state("T2"), "a finished step is left as it is")
        self.assertEqual("QUEUED", self.state("T3"), "another work project's task is untouched")
        row, = self.db.query("SELECT state,closed_at FROM work_projects WHERE work_project_id=?", (WP,))
        self.assertEqual("ENDED", row["state"])
        self.assertTrue(row["closed_at"])
        # the reason and the real principal are on the task's audit rows
        changed, = [r for r in self.db.query("SELECT actor,reason,details_json FROM audit_events WHERE task_id='T1' AND event_type='TASK_STATE_CHANGED'") if json.loads(r["details_json"])["to"] == "CANCEL_REQUESTED"]
        self.assertEqual(("person", "The work project was ended: The scope changed"), (changed["actor"], changed["reason"]))
        asked, = self.db.query("SELECT actor,reason FROM audit_events WHERE task_id='T1' AND event_type='TASK_CANCEL_REQUESTED'")
        self.assertEqual(("person", "The work project was ended: The scope changed"), (asked["actor"], asked["reason"]))
        # the state event, the thread message, the audit row and the withdrawn instruction
        self.assertEqual([("STATE", '{"from": "ACTIVE", "reason": "The scope changed", "to": "ENDED"}')],
                         [(r["kind"], r["detail_json"]) for r in self.db.query("SELECT kind,detail_json FROM work_project_events WHERE kind='STATE'")])
        ended, = [item for item in self.messages() if item["body"].startswith("A person ended the work project.")]
        self.assertIn("Reason: The scope changed", ended["body"])
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='WORK_PROJECT_ENDED'")))
        self.assertEqual((1, "project_inactive"), (result["queued_instructions_withdrawn"], self.db.query("SELECT reason_code FROM project_instruction_events WHERE instruction_id=? AND state='WITHDRAWN'", (queued,))[0][0]))
        self.assertIn("project_ended", self.db.query("SELECT details_json FROM audit_events WHERE event_type='PROJECT_INSTRUCTION_WITHDRAWN'")[-1]["details_json"])

    def queue_instruction(self, text: str) -> str:
        return ProjectInstructions(self.db).queue(WP, text, author_id="alice", principal_id="alice", is_local=False, actor="alice")["instruction_id"]

    def test_end_handles_a_leased_and_a_running_task_through_cancel_task_and_reports_each_item(self) -> None:
        """The stops of leased and running steps (leases, remote attempts, worker shutdown) belong to ``cancel_task``; End calls it once for each item, with the person and the reason."""
        self.set_state("T1", "LEASED")
        self.set_state("T2", "RUNNING")
        calls: list[tuple] = []

        def fake(task_id, **kwargs):
            calls.append((task_id, kwargs))
            if task_id == "T1":
                return {"task_id": task_id, "state": "CANCELED"}
            return {"task_id": task_id, "state": "CANCEL_REQUESTED"}      # (a remote machine confirms later)
        with patch.object(self.controller, "cancel_task", side_effect=fake):
            result = self.end("Stop everything")
        self.assertEqual(["T1", "T2"], [item[0] for item in calls])
        for _task, kwargs in calls:
            self.assertEqual({"actor": "person", "reason": "The work project was ended: Stop everything", "actor_kind": "person", "actor_name": None}, kwargs)
        self.assertEqual([("T1", "STOPPED", "CANCELED"), ("T2", "STOPPED", "CANCEL_REQUESTED")], [(item["id"], item["outcome"], item["state"]) for item in result["outcomes"]])
        self.assertTrue(result["ended"])

    def test_if_a_step_cannot_be_stopped_the_project_is_not_ended_and_ending_again_stops_the_rest(self) -> None:
        self.set_state("T2", "RUNNING")

        def refuse_t2(task_id, **kwargs):
            if task_id == "T2":
                raise ConductorError("cancellation requested but worker stop could not be confirmed: the runner did not answer")
            return self.real_cancel(task_id, **kwargs)
        self.real_cancel = self.controller.cancel_task
        with patch.object(self.controller, "cancel_task", side_effect=refuse_t2):
            result = self.end()
        self.assertEqual((False, False, 1, 1), (result["ended"], result["complete"], result["stopped"], result["could_not_stop"]))
        failed, = [item for item in result["outcomes"] if item["outcome"] == "NOT_STOPPED"]
        self.assertEqual(("T2", True), (failed["id"], "worker stop could not be confirmed" in failed["reason"]))
        self.assertIn("was not ended", result["message"])
        self.assertEqual("ACTIVE", self.db.query("SELECT state FROM work_projects WHERE work_project_id=?", (WP,))[0][0])
        self.assertEqual("CANCELED", self.state("T1"), "the stop that happened stays")
        self.assertEqual([], [item for item in self.messages() if "ended the work project" in item["body"]])
        again = self.end()      # (T2 can be stopped now)
        self.assertTrue(again["ended"])
        self.assertEqual("ENDED", self.db.query("SELECT state FROM work_projects WHERE work_project_id=?", (WP,))[0][0])

    def test_an_item_the_person_may_not_cancel_is_listed_and_the_project_stays_active(self) -> None:
        from forgecommand import request_authority
        with patch.object(request_authority.Viewer, "can", return_value=False):
            result = self.end()
        self.assertFalse(result["ended"])
        self.assertEqual({"NOT_STOPPED"}, {item["outcome"] for item in result["outcomes"]})
        self.assertEqual(("QUEUED", "QUEUED"), (self.state("T1"), self.state("T2")))

    def test_a_request_that_is_still_not_ended_after_its_tasks_stop_keeps_the_project_active(self) -> None:
        """A confirmed request whose tasks have all ended can still be unfinished (it waits for a person); End never sets ENDED over it."""
        request_id = "rq-" + "1" * 16
        calls = []

        def states(ids):
            calls.append(list(ids))
            return {item: ("CONFIRMED" if len(calls) == 1 else "WORKING") for item in ids if item == request_id}
        refusal = ConductorError("This request's plan was already confirmed and its work started, so it cannot be canceled as a whole. Cancel its tasks instead.")
        with patch.object(self.service, "_request_states", side_effect=states), patch.object(self.service._requests(), "cancel", side_effect=refusal):
            result = self.end()
        self.assertEqual((False, False), (result["ended"], result["complete"]))
        self.assertEqual("CANCELED", self.state("T1"), "its tasks were stopped")
        item, = [entry for entry in result["outcomes"] if entry["kind"] == "request"]
        self.assertEqual((request_id, "NOT_STOPPED"), (item["id"], item["outcome"]))
        self.assertIn("still working, so it has not ended", item["reason"])
        self.assertEqual("ACTIVE", self.db.query("SELECT state FROM work_projects WHERE work_project_id=?", (WP,))[0][0])
        self.assertEqual([], [m for m in self.messages() if "ended the work project" in m["body"]])
        self.assertEqual(2, len(calls), "the requests were read again after the tasks")

    def test_ending_an_ended_project_is_refused_plainly(self) -> None:
        self.end()
        again = self.control("work_project.end", WP, {"reason": "again"})
        self.assertEqual("FAILED", again["outcome"])
        self.assertRegex(again["error"]["message"], r"already ended on .*Continue it if you want to work in it again\. Nothing was changed")

    def test_a_reason_is_required_to_end(self) -> None:
        for params in ({}, {"reason": ""}, {"reason": "x" * 501}, {"reason": "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789"}):
            with self.subTest(params=params), self.assertRaises(IntentInvalid):
                self.service.submit(self.person, self.envelope("work_project.end", WP, params))
        self.assertEqual("ACTIVE", self.db.query("SELECT state FROM work_projects WHERE work_project_id=?", (WP,))[0][0])

    def test_continue_reopens_an_ended_or_completed_project_and_refuses_an_active_one(self) -> None:
        refused = self.control("work_project.continue", WP, {})
        self.assertRegex(refused["error"]["message"], r"already active.*Nothing was changed")
        self.end()
        done = self.control("work_project.continue", WP, {})
        self.assertEqual(("SUCCEEDED", "ACTIVE"), (done["outcome"], done["result"]["state"]))
        row, = self.db.query("SELECT state,closed_at FROM work_projects WHERE work_project_id=?", (WP,))
        self.assertEqual(("ACTIVE", None), (row["state"], row["closed_at"]))
        self.assertEqual(["ACTIVE"], [json.loads(r["detail_json"])["to"] for r in self.db.query("SELECT detail_json FROM work_project_events WHERE kind='STATE' ORDER BY event_id DESC LIMIT 1")])
        self.assertTrue([item for item in self.messages() if item["body"].startswith("A person continued the work project.")])
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state='COMPLETED' WHERE work_project_id=?", (WP,))
            connection.commit()
        self.assertEqual("SUCCEEDED", self.control("work_project.continue", WP, {})["outcome"])
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=?", (WP,))
            connection.commit()
        self.assertIn("archived", self.control("work_project.continue", WP, {})["error"]["message"])

    def test_a_pause_in_place_when_the_project_ended_is_still_in_place_after_continue(self) -> None:
        self.pause()
        self.end()
        self.control("work_project.continue", WP, {})
        self.assertTrue(self.paused())
        self.resume()
        self.assertFalse(self.paused())

    def test_a_stale_digest_is_refused_and_a_repeated_key_replays_the_first_result(self) -> None:
        from forgecommand.intents import IntentPreconditionFailed
        digest = self.service.precondition_digest("work_project.pause", WP, {}, self.person)
        self.assertEqual("SUCCEEDED", self.service.submit(self.person, self.envelope("work_project.pause", WP, {}, precondition_digest=digest, idempotency_key="pause-1"))["outcome"])
        replay = self.service.submit(self.person, self.envelope("work_project.pause", WP, {}, precondition_digest=digest, idempotency_key="pause-1"))
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM work_project_holds")[0][0])
        with self.assertRaises(IntentPreconditionFailed):      # (the newest pause event moved, so the digest read before it no longer matches)
            self.service.submit(self.person, self.envelope("work_project.resume", WP, {}, precondition_digest=digest, idempotency_key="resume-1"))
        self.assertTrue(self.paused())
        self.assertNotEqual(digest, self.service.precondition_digest("work_project.pause", WP, {}, self.person))


# ============================================================================================ who may do what
class RoleTests(ProjectWorld):
    """viewer < collaborator < owner.  Pause and resume need a collaborator; end and continue need the owner; automation is refused; a non-member is told the project is not known."""

    INTENTS = {
        "work_project.pause": ("collaborator", lambda w: {"reason": "Waiting"}),
        "work_project.resume": ("collaborator", lambda w: {}),
        "work_project.end": ("owner", lambda w: {"reason": "No longer needed"}),
        "work_project.continue": ("owner", lambda w: {}),
    }
    ORDER = ("viewer", "collaborator", "owner")

    def prepare(self, project: str, name: str) -> None:
        """Put the project where the intent can succeed: paused for a resume, ended for a continue, active and not paused otherwise."""
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state=?,closed_at=? WHERE work_project_id=?", ("ENDED" if name == "work_project.continue" else "ACTIVE", NOW if name == "work_project.continue" else None, project))
            newest = connection.execute("SELECT kind FROM work_project_holds WHERE work_project_id=? ORDER BY event_id DESC LIMIT 1", (project,)).fetchone()
            paused = newest is not None and newest[0] == "HOLD"
            if paused != (name == "work_project.resume"):
                connection.execute(INSERT_HOLD, (project, "HOLD" if name == "work_project.resume" else "RELEASE", "", "test", "intent-test", NOW))
            connection.commit()

    def test_each_intent_by_role(self) -> None:
        project = self.begin()["work_project_id"]
        self.share(project, "Bob", "viewer")
        for name, (needed, params) in self.INTENTS.items():
            for role in self.ORDER:
                with self.subTest(intent=name, role=role):
                    self.prepare(project, name)
                    if role == "owner":
                        status, body = self.try_intent("alice-phone", name, project, params(self))
                    else:
                        self.share(project, "Bob", role)
                        status, body = self.try_intent("bob-phone", name, project, params(self))
                    if self.ORDER.index(role) >= self.ORDER.index(needed):
                        self.assertEqual(200, status, (name, role, body))
                    else:
                        self.assertEqual(403, status, (name, role, body))
                        self.assertIn("does not allow that", json.dumps(body))
            with self.subTest(intent=name, role="administrator"):
                self.prepare(project, name)
                status, body = self.try_intent("root-phone", name, project, params(self))
                self.assertEqual(200, status, (name, body))
            with self.subTest(intent=name, role="non-member"):
                status, body = self.try_intent("dana-phone", name, project, params(self))
                missing_status, missing = self.try_intent("dana-phone", name, "pj-" + "f" * 16, params(self))
                self.assertEqual((404, 404), (status, missing_status), (name, body))
                self.assertEqual(body["error"], missing["error"])
            with self.subTest(intent=name, role="automation"):
                self.prepare(project, name)
                status, _h, reading = self.get(f"/api/v1/intents/precondition?type={name}&target={project}", self.people["alice-phone"])
                envelope = self.service.new_envelope(name, project, params(self), idempotency_key="svc-" + name, precondition_digest=reading["precondition_digest"])
                status, _h, body = self.post(envelope, self.robot_token)
                self.assertEqual(403, status, (name, body))

    def test_a_human_decision_needs_its_digest_and_the_project_state_moves_it(self) -> None:
        project = self.begin()["work_project_id"]
        envelope = self.service.new_envelope("work_project.pause", project, {}, idempotency_key="no-digest")
        status, _h, body = self.post(envelope, self.people["alice-phone"])
        self.assertEqual(400, status, body)
        self.assertIn("precondition_digest", json.dumps(body))
        _s, _h, reading = self.get(f"/api/v1/intents/precondition?type=work_project.pause&target={project}", self.people["alice-phone"])
        self.assertEqual(200, self.intent("alice-phone", "work_project.pause", project)[0])
        envelope = self.service.new_envelope("work_project.pause", project, {}, idempotency_key="stale-1", precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["alice-phone"])
        self.assertEqual(412, status, body)

    def test_the_project_read_shows_the_pause_and_the_end(self) -> None:
        project = self.begin()["work_project_id"]
        status, body = self.read("alice-phone", f"/api/v1/work-projects/{project}")
        self.assertEqual((False, None, None), (body["work_project"]["paused"], body["work_project"]["pause"], body["work_project"]["closed_at"]))
        self.assertEqual(200, self.intent("alice-phone", "work_project.pause", project, reason="Waiting for the review")[0])
        shown = self.read("alice-phone", f"/api/v1/work-projects/{project}")[1]["work_project"]
        self.assertEqual((True, "Waiting for the review"), (shown["paused"], shown["pause"]["reason"]))
        self.assertEqual(200, self.intent("alice-phone", "work_project.resume", project)[0])
        self.assertEqual(200, self.intent("alice-phone", "work_project.end", project, reason="Done with it")[0])
        shown = self.read("alice-phone", f"/api/v1/work-projects/{project}")[1]["work_project"]
        self.assertEqual(("ENDED", False), (shown["state"], shown["paused"]))
        self.assertTrue(shown["closed_at"])
        status, body = self.read("alice-phone", "/api/v1/work-projects")
        self.assertEqual(["ENDED"], [item["state"] for item in body["work_projects"]])
        # the queued instruction of an ended project is refused, and so is a request
        status, body = self.attempt("alice-phone", "work.submit", "work", {"request": "More", "work_project_id": project, "repository_id": REPOSITORY, "risk": "LOW"})
        self.assertEqual(422, status, body)


# ============================================================================================ canceling a step: the reason and the real actor
class CancelReasonTests(HoldWorld):
    def cancel(self, task_id: str, params: dict | None = None, principal=None, key: str | None = None) -> dict:
        principal = principal or self.person
        params = params or {}
        extra = {"idempotency_key": key} if key else {}
        return self.service.submit(principal, self.envelope("task.cancel", task_id, params, **extra))

    def test_a_person_must_give_a_reason_and_nothing_is_canceled_without_one(self) -> None:
        with self.assertRaises(IntentReasonNeeded) as raised:
            self.cancel("T1")
        self.assertEqual("reason_required", raised.exception.code)      # the API reads the code; the person reads plain words with no field names
        self.assertEqual("Say why you are canceling this step, in 1 to 500 characters of plain words. The reason is shown in the Status log and kept in the audit trail. Nothing was canceled.", str(raised.exception))
        self.assertNotIn("params", str(raised.exception))
        self.assertEqual("QUEUED", self.state("T1"))
        for bad in ("", "   ", "x" * 501, "the password=hunter2hunter2 is used", "tab\x01"):
            with self.subTest(reason=bad[:20]), self.assertRaises(IntentInvalid):
                self.cancel("T1", {"reason": bad})
        self.assertEqual("QUEUED", self.state("T1"))
        self.assertEqual("INVALID", "INVALID" if self.db.query("SELECT 1 FROM audit_events WHERE event_type='INTENT_REFUSED'") else "MISSING", "a refusal is audited like any other")

    def test_a_person_s_cancel_records_the_real_principal_the_reason_and_a_row_for_the_log(self) -> None:
        outcome = self.cancel("T1", {"reason": "We decided to drop this step"})
        self.assertEqual(("SUCCEEDED", "CANCELED"), (outcome["outcome"], outcome["result"]["state"]))
        state_row, = [r for r in self.db.query("SELECT actor,reason,details_json FROM audit_events WHERE task_id='T1' AND event_type='TASK_STATE_CHANGED'") if json.loads(r["details_json"])["to"] == "CANCEL_REQUESTED"]
        self.assertEqual(("person", "We decided to drop this step"), (state_row["actor"], state_row["reason"]))
        asked, = self.db.query("SELECT actor,reason,details_json FROM audit_events WHERE task_id='T1' AND event_type='TASK_CANCEL_REQUESTED'")
        self.assertEqual(("person", "We decided to drop this step"), (asked["actor"], asked["reason"]))
        self.assertEqual({"from": "QUEUED", "by": "person", "reason_given": True}, json.loads(asked["details_json"]))
        self.assertEqual(outcome["intent_id"], self.db.query("SELECT intent_id FROM audit_events WHERE task_id='T1' AND event_type='TASK_CANCEL_REQUESTED'")[0][0])

    def test_automation_may_leave_the_reason_out_and_keeps_its_fixed_reason_but_is_named(self) -> None:
        outcome = self.cancel("T2", principal=self.robot)
        self.assertEqual("SUCCEEDED", outcome["outcome"])
        asked, = self.db.query("SELECT actor,reason,details_json FROM audit_events WHERE task_id='T2' AND event_type='TASK_CANCEL_REQUESTED'")
        self.assertEqual(("robot", "operator requested cancellation"), (asked["actor"], asked["reason"]))
        self.assertEqual({"from": "QUEUED", "by": "automation", "reason_given": False}, json.loads(asked["details_json"]))
        given = self.cancel("T3", {"reason": "The job was withdrawn"}, principal=self.robot)
        self.assertEqual("SUCCEEDED", given["outcome"])
        self.assertEqual("The job was withdrawn", self.db.query("SELECT reason FROM audit_events WHERE task_id='T3' AND event_type='TASK_CANCEL_REQUESTED'")[0][0])

    def test_the_controllers_own_cancellations_are_as_they_were(self) -> None:
        self.controller.cancel_task("T4")
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE task_id='T4' AND event_type='TASK_CANCEL_REQUESTED'"))
        row, = [r for r in self.db.query("SELECT actor,reason,details_json FROM audit_events WHERE task_id='T4' AND event_type='TASK_STATE_CHANGED'") if json.loads(r["details_json"])["to"] == "CANCEL_REQUESTED"]
        self.assertEqual(("human", "operator requested cancellation"), (row["actor"], row["reason"]))

    def test_the_reason_is_judged_with_an_attempt_id_too(self) -> None:
        with self.assertRaises(IntentInvalid):
            self.cancel("T1", {"attempt_id": "attempt-00000000-0000-4000-8000-000000000000"})


class RejectionTests(ControlWorld):
    """Rejecting stays a direction (decision 5): the step goes back for rework with the person's words, the thread says so, and nothing is canceled."""

    def test_reject_sends_the_step_to_rework_writes_the_thread_message_and_cancels_nothing(self) -> None:
        self.ready_for_review("T1")
        outcome = self.send("task.reject", "T1", {"reason": "Use the existing helper instead of adding a new one"})
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual("QUEUED", self.state("T1"))  # (a reject with attempts left is queued again at once, HO-WEB-15)
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_CANCEL_REQUESTED'"))
        self.assertEqual([], [row for row in self.db.query("SELECT details_json FROM audit_events WHERE task_id='T1' AND event_type='TASK_STATE_CHANGED'") if json.loads(row["details_json"])["to"] in ("CANCEL_REQUESTED", "CANCELED")])
        self.service.project_projector.run_once()
        bodies = [item["body"] for item in self.messages() if item["body"].startswith("Sent back with direction:")]
        self.assertEqual(["Sent back with direction: Use the existing helper instead of adding a new one (step: task T1)"], bodies)
        self.assertEqual([], [item for item in self.messages() if "canceled" in item["body"].lower()])

    def test_an_automated_rework_without_a_person_keeps_its_old_sentence(self) -> None:
        self.ready_for_review("T2")
        self.controller.review_task("T2", "reject", "Automated review found a problem", actor="controller")
        self.service.project_projector.run_once()
        self.assertEqual(["A step needs another attempt: task T2."], [item["body"] for item in self.messages() if "another attempt" in item["body"]])
        self.assertEqual([], [item for item in self.messages() if item["body"].startswith("Sent back with direction:")])

    def test_the_reject_choice_says_it_sends_the_step_back_and_does_not_cancel(self) -> None:
        from forgecommand import attention
        approving, rejecting = attention._approving_words("SHADOW")
        self.assertIn("Rejecting sends the step back with your direction. It does not cancel anything.", rejecting)


class RequestCancelReasonTests(ProjectWorld):
    """request.cancel works like task.cancel (FC-31.2): a person gives a reason, automation may leave it out, and the audit row and the Status log tell who and why."""

    def test_a_person_must_say_why_and_nothing_is_canceled_without_it(self) -> None:
        asked = self.begin()
        for params in ({}, {"reason": ""}, {"reason": "   "}, {"reason": "x" * 501}, {"reason": "the password=hunter2hunter2 is used"}):
            with self.subTest(params=params):
                status, body = self.attempt("alice-phone", "request.cancel", asked["request_id"], params)
                self.assertEqual(400, status, body)
                self.assertNotEqual("SUCCEEDED", body.get("outcome"))
        status, body = self.attempt("alice-phone", "request.cancel", asked["request_id"], {})
        self.assertEqual("reason_required", body["error"])      # the API reads the code ...
        self.assertEqual("Say why you are canceling this request, in 1 to 500 characters of plain words. The reason is shown in the Status log and kept in the audit trail. Nothing was canceled.", body["message"])
        self.assertNotIn("params", body["message"])      # ... the person reads plain words
        self.assertNotEqual("CANCELLED", self.service._requests().get(asked["request_id"])["state"])
        self.assertEqual([], self.sql("SELECT 1 FROM audit_events WHERE event_type='REQUEST_CANCELLED'"))

    def test_the_reason_is_recorded_on_the_audit_row_and_told_in_the_status_log(self) -> None:
        from forgecommand.queries import QueryService
        asked = self.begin()
        status, body = self.attempt("alice-phone", "request.cancel", asked["request_id"], {"reason": "Asked in the wrong project"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        row, = self.sql("SELECT actor,reason,details_json FROM audit_events WHERE event_type='REQUEST_CANCELLED'")
        details = json.loads(row[2])
        self.assertEqual(("Asked in the wrong project", True, "person"), (row[1], details["reason_given"], details["by"]))
        self.assertEqual("Alice", details["name"])
        self.assertNotEqual("controller", row[0])
        sentences = [item["sentence"] for item in QueryService(self.db.path).project("timeline", limit=50, filters={"kind": "cancellation"})["data"]["events"]]
        self.assertIn("Alice (a person) canceled a request. Reason: Asked in the wrong project.", sentences)
        self.assertNotIn(row[0], " ".join(sentences))      # the principal's id stays in the audit row

    def test_automation_may_leave_the_reason_out_and_is_still_named(self) -> None:
        self.assertTrue(self.service.specs["request.cancel"].human_only)      # (the intent stays a person's)
        from forgecommand.intents import Principal
        robot = Principal("auto-runner", "automation", frozenset({"work:submit"}), "token")
        self.service._cancel_reason_needed(robot, {"intent_type": "request.cancel", "params": {}})      # (nothing is demanded of automation)

        # (request.cancel is a person's intent, so automation reaches the same cancel through job.cancel, which calls the request flow without a reason)
        asked = self.begin()
        flow = self.service._requests()
        record = flow._load(asked["request_id"])
        record["principal_id"] = "auto-runner"      # (a request the automation principal asked for itself: it acts only on work it asked for)
        flow._save(record)
        done = flow.cancel("auto-runner", False, asked["request_id"], None, human=False)
        self.assertEqual("CANCELLED", done["state"])
        row, = self.sql("SELECT actor,reason,details_json FROM audit_events WHERE event_type='REQUEST_CANCELLED'")
        self.assertEqual(("auto-runner", "the request was canceled before any work was started"), (row[0], row[1]))
        self.assertEqual(("automation", False), (json.loads(row[2])["by"], json.loads(row[2])["reason_given"]))
        from forgecommand import timeline
        entry = timeline.describe({"audit_id": 1, "occurred_at": NOW, "event_type": "REQUEST_CANCELLED", "reason": row[1], "details_json": row[2]})
        self.assertEqual("An automation principal canceled a request. No reason was given.", entry["sentence"])

    def test_a_reader_who_may_not_open_the_request_sees_no_who_or_why(self) -> None:
        from forgecommand import timeline, visibility
        details = json.dumps({"request_id": "rq-0123456789abcdef", "by": "person", "name": "Alice", "reason_given": True})
        row = {"audit_id": 5, "occurred_at": NOW, "event_type": "REQUEST_CANCELLED", "reason": "A secret project name", "details_json": details}
        hidden = visibility.Reading(sees_all=False, admin_view=False, request_ok=lambda request_id: False)
        shown, _more = timeline.collect([row], limit=10, kind=None, reading=hidden)
        self.assertEqual("Someone canceled a request.", shown[0]["sentence"])
        self.assertNotIn("secret", shown[0]["sentence"])
        allowed = visibility.Reading(sees_all=False, admin_view=False, request_ok=lambda request_id: True)
        self.assertIn("Reason: A secret project name.", timeline.collect([row], limit=10, kind=None, reading=allowed)[0][0]["sentence"])
        old = {**row, "details_json": json.dumps({"request_id": "rq-0123456789abcdef"})}      # (a row from before this release keeps its old sentence)
        self.assertEqual("A request was canceled.", timeline.collect([old], limit=10, kind=None, reading=allowed)[0][0]["sentence"])

    def test_the_end_of_a_work_project_records_its_reason_on_each_canceled_request(self) -> None:
        asked = self.begin()
        project = asked["work_project_id"]
        status, body = self.intent("alice-phone", "work_project.end", project, reason="Done with it")
        self.assertEqual(200, status, body)
        row, = self.sql("SELECT reason,details_json FROM audit_events WHERE event_type='REQUEST_CANCELLED'")
        self.assertEqual("The work project was ended: Done with it", row[0])
        self.assertTrue(json.loads(row[1])["reason_given"])


class DescribeTests(unittest.TestCase):
    ROW = {"audit_id": 7, "occurred_at": NOW, "event_type": "TASK_CANCEL_REQUESTED", "task_id": "T-1", "repository_id": "example/repository"}

    def row(self, *, by="person", name=None, reason="The scope changed", given=True) -> dict:
        details = {"from": "QUEUED", "by": by, **({"name": name} if name else {}), "reason_given": given}
        return {**self.ROW, "reason": reason, "details_json": json.dumps(details)}

    def test_who_and_why_are_told_in_plain_words(self) -> None:
        entry = timeline.describe(self.row(name="Alex"))
        self.assertEqual({"audit_id", "occurred_at", "kind", "kind_label", "sentence", "sentence_task"}, set(entry))
        self.assertEqual("T-1", entry["sentence_task"])      # (ECO-D-231: the sentence names the task, and the reader may see it)
        self.assertEqual(("cancellation", "Alex (a person) canceled a task (T-1). Reason: The scope changed."), (entry["kind"], entry["sentence"]))
        self.assertEqual("A person canceled a task (T-1). Reason: The scope changed.", timeline.describe(self.row())["sentence"])
        self.assertEqual("An automation principal canceled a task (T-1). No reason was given.", timeline.describe(self.row(by="automation", reason="operator requested cancellation", given=False))["sentence"])
        self.assertEqual("An automation principal canceled a task (T-1). Reason: The job was withdrawn.", timeline.describe(self.row(by="automation", reason="The job was withdrawn"))["sentence"])

    def test_ids_stay_out_and_the_reason_is_one_short_redacted_line(self) -> None:
        entry = timeline.describe({**self.row(name="a b/c<script>"), "actor": "local:uid:1000"})
        self.assertNotIn("local:uid", entry["sentence"])
        self.assertNotIn("script", entry["sentence"])
        long = timeline.describe(self.row(reason="line one\nline two " + "word " * 100))
        self.assertNotIn("\n", long["sentence"])
        self.assertLessEqual(len(long["sentence"]), 280)
        self.assertTrue(long["sentence"].endswith("…."))
        secret = timeline.describe(self.row(reason="the key is AKIAABCDEFGHIJKLMNOP"))
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", secret["sentence"])

    def test_a_reader_who_may_not_read_the_work_gets_neither_who_nor_why(self) -> None:
        entry = timeline.describe(self.row(name="Alex"), hide_work=True)
        self.assertEqual("Someone canceled a task (a task in a project not shared with you).", entry["sentence"])
        self.assertNotIn("scope", entry["sentence"])

    def test_other_events_are_told_as_before(self) -> None:
        self.assertEqual("A task was canceled (T-1).", timeline.describe({**self.ROW, "event_type": "CANCELED"})["sentence"])
        self.assertEqual("cancellation", timeline.kind_of("TASK_CANCEL_REQUESTED"))


class StatusLogTests(CancelReasonTests):
    def test_the_timeline_read_tells_who_and_why(self) -> None:
        from forgecommand.queries import QueryService
        self.cancel("T1", {"reason": "Not needed any more"})
        reading = QueryService(self.db.path).project("timeline", limit=50, filters={"kind": "cancellation"})
        sentences = [item["sentence"] for item in reading["data"]["events"]]
        self.assertIn('A person canceled a task (step "task T1"). Reason: Not needed any more.', sentences)      # (ECO-D-224: a caller without sign-in is not an administrator; this fixture's task is named by its objective, "task T1")
        self.assertNotIn("person", json.dumps([item for item in reading["data"]["events"] if "Reason" in item["sentence"]]).replace("A person canceled", ""))      # (no principal id anywhere)


# ============================================================================================ the around read
class AroundTests(StoreWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add(120)
        self.reader = ProjectMessages(self.db)
        self.ids = {item["seq"]: item["message_id"] for item in self.reader.page(self.wp, limit=200)["messages"]}

    def seqs(self, page: dict) -> list[int]:
        return [item["seq"] for item in page["messages"]]

    def test_the_page_holds_the_message_with_half_the_page_either_side(self) -> None:
        page = self.reader.page(self.wp, around=self.ids[60], limit=10)
        self.assertEqual(list(range(55, 65)), self.seqs(page))
        self.assertEqual((55, 64, 120, True, True, True, self.ids[60]), (page["first_seq"], page["last_seq"], page["latest_seq"], page["has_more"], page["has_more_before"], page["has_more_after"], page["around"]))
        self.assertEqual(self.ids[60], [item for item in page["messages"] if item["seq"] == 60][0]["message_id"])
        self.assertEqual({"message_id", "seq", "kind", "author", "model_text", "body", "refs", "created_at"}, set(page["messages"][0]))      # (the same row shape)

    def test_the_page_slides_near_either_end_and_is_never_larger_than_asked(self) -> None:
        near_start = self.reader.page(self.wp, around=self.ids[2], limit=10)
        self.assertEqual((list(range(1, 11)), False, True), (self.seqs(near_start), near_start["has_more_before"], near_start["has_more_after"]))
        near_end = self.reader.page(self.wp, around=self.ids[119], limit=10)
        self.assertEqual((list(range(111, 121)), True, False), (self.seqs(near_end), near_end["has_more_before"], near_end["has_more_after"]))
        everything = self.reader.page(self.wp, around=self.ids[60], limit=200)
        self.assertEqual((list(range(1, 121)), False), (self.seqs(everything), everything["has_more"]))
        self.assertEqual(1, len(self.reader.page(self.wp, around=self.ids[60], limit=1)["messages"]))
        self.assertEqual(50, len(self.reader.page(self.wp, around=self.ids[60])["messages"]))      # (the default)
        self.assertEqual(120, len(self.reader.page(self.wp, around=self.ids[60], limit=100000)["messages"]))      # (capped at 200, so 120 fit)

    def test_around_excludes_after_and_before_and_is_a_message_id_of_this_project(self) -> None:
        for kwargs in ({"after": 1}, {"before": 5}, {"after": 1, "before": 5}):
            with self.subTest(kwargs=kwargs), self.assertRaises(MessageInvalid):
                self.reader.page(self.wp, around=self.ids[60], **kwargs)
        for bad in ("m-short", "x", "M-0123456789ABCDEF", "m-0123456789abcdeg", 5, ""):
            with self.subTest(bad=bad), self.assertRaises(MessageInvalid):
                self.reader.page(self.wp, around=bad)
        for unknown in ("m-" + "0" * 16,):
            with self.assertRaises(MessageNotFound):
                self.reader.page(self.wp, around=unknown)
        other = "pj-" + "9" * 16
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,'ACTIVE',?,?)", (other, "Other", "bob", NOW, NOW))
        with self.assertRaises(MessageNotFound):      # (a message of another project reads as not found)
            self.reader.page(other, around=self.ids[60])

    def test_the_read_writes_nothing(self) -> None:
        before = rows(self.path)
        self.reader.page(self.wp, around=self.ids[60], limit=10)
        self.assertEqual(before, rows(self.path))


class AroundRouteTests(ProjectWorld):
    def test_members_only_the_option_checks_and_the_shape(self) -> None:
        project = self.begin()["work_project_id"]
        self.service.project_projector.run_once()
        message = self.read("alice-phone", f"/api/v1/work-projects/{project}/messages")[1]["messages"][0]["message_id"]
        status, body = self.read("alice-phone", f"/api/v1/work-projects/{project}/messages?around={message}&limit=5")
        self.assertEqual((200, message, False, False), (status, body["around"], body["has_more_before"], body["has_more_after"]))
        self.assertIn(message, [item["message_id"] for item in body["messages"]])
        self.share(project, "Bob", "viewer")
        self.assertEqual(200, self.read("bob-phone", f"/api/v1/work-projects/{project}/messages?around={message}")[0])
        for device in ("dana-phone", "carol-phone"):      # (not members: the same answer as a project that does not exist)
            status, body = self.read(device, f"/api/v1/work-projects/{project}/messages?around={message}")
            missing_status, missing = self.read(device, f"/api/v1/work-projects/pj-{'0' * 16}/messages?around={message}")
            self.assertEqual((404, 404), (status, missing_status), device)
            self.assertEqual(body["error"], missing["error"])
        other = self.begin(device="bob-phone", text="Bob's own project")["work_project_id"]
        self.service.project_projector.run_once()
        status, body = self.read("bob-phone", f"/api/v1/work-projects/{other}/messages?around={message}")
        self.assertEqual(404, status, "a message id of a project the reader is in, asked for through another project, is not found")
        self.assertIn("not in this project", json.dumps(body))
        for query in (f"around={message}&after=1", f"around={message}&before=1", "around=nope", f"around={message}&around={message}"):
            self.assertEqual(400, self.read("alice-phone", f"/api/v1/work-projects/{project}/messages?{query}")[0], query)
        self.assertEqual(400, self.read("alice-phone", f"/api/v1/work-projects/{project}/messages/search?q=a&around={message}")[0])


# ============================================================================================ the message link
class RouteTests(ActionWorld):
    PROJECT = "pj-0123456789abcdef"
    MESSAGE = "m-0123456789abcdef"

    def fetch(self, path: str, token: bool = False) -> tuple[int, dict, bytes]:
        headers = self.bearer(self.phone) if token else {}
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path, headers=headers)

    def test_a_message_path_serves_the_same_page_bytes_as_the_work_page(self) -> None:
        _status, _headers, work_body = self.fetch("/work")
        for token in (False, True):
            status, headers, body = self.fetch(f"/work/{self.PROJECT}/{self.MESSAGE}", token=token)
            self.assertEqual((200, work_body), (status, body))
            self.assertEqual("no-store", headers["cache-control"])
            self.assertEqual("DENY", headers["x-frame-options"])
            self.assertNotIn("set-cookie", headers)
        self.assertNotIn(self.MESSAGE.encode(), work_body)

    def test_every_other_deeper_path_is_a_json_404(self) -> None:
        for path in (f"/work/{self.PROJECT}/extra", f"/work/{self.PROJECT}/messages", f"/work/{self.PROJECT}/{self.MESSAGE}/more", f"/work/{self.PROJECT}/m-0123456789abcde",
                     f"/work/{self.PROJECT}/m-0123456789abcdef0", f"/work/{self.PROJECT}/m-0123456789ABCDEF", f"/work/{self.PROJECT}/M-0123456789abcdef", f"/work/{self.PROJECT}/rq-0123456789abcdef",
                     f"/work/x/{self.MESSAGE}", f"/work/pj-0123456789abcde/{self.MESSAGE}", f"/work/PJ-0123456789abcdef/{self.MESSAGE}", f"/work/{self.PROJECT}//{self.MESSAGE}",
                     f"/work/{self.PROJECT}/%6d-0123456789abcdef", f"/work/{self.PROJECT}/../{self.MESSAGE}", f"/work/{self.PROJECT}/{self.MESSAGE}.js"):
            with self.subTest(path):
                status, headers, _body = self.fetch(path, token=True)
                self.assertEqual(404, status)
                self.assertTrue(headers["content-type"].startswith("application/json"), headers["content-type"])
                self.assertEqual(401, self.fetch(path)[0])


class ProxyRuleTests(unittest.TestCase):
    def test_the_documented_proxy_allows_the_message_path_and_nothing_else_deeper(self) -> None:
        def status(path: str) -> int:
            return fake_proxy_capture(method="GET", path=path, headers={}, authenticated=True)["status"]
        project, message = "pj-0123456789abcdef", "m-0123456789abcdef"
        self.assertEqual(200, status(f"/work/{project}/{message}"))
        for path in (f"/work/{project}/extra", f"/work/{project}/{message}/more", f"/work/{project}/m-0123456789abcde", f"/work/x/{message}", f"/work/{project}/M-0123456789abcdef", f"/work/{project}/"):
            self.assertEqual(404, status(path), path)
        self.assertEqual(200, status(f"/work/{project}"))


if __name__ == "__main__":
    unittest.main()
