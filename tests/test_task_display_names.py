"""FC-33.2 (schema 78): a task's name is unique within its work project and is the name every surface shows.

* The rule (``task_names``): the plan step's title, else the objective's first line, cut and trimmed; "Title", "Title (2)", "Title (3)" in creation order.
* **Migration 078** (schema 77 to 78) adds ``tasks.display_name`` and two lookup indexes, and names every existing task per work project in creation order with the same rule a new task is named by.
* A task created through a confirmed plan is named at creation; the thread, the Agent Map, the plan view and the Status page all show that name, with the raw id kept as secondary text.
* The planner's example no longer shows one fixed step title.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import database as database_module
from forgecommand import task_names
from forgecommand.database import MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from forgecommand.structured_agents import PlannerRequest, planning_contract
from tests import fast_fixtures
from tests.schema_downgrade import SCHEMA78_NEW_KEYS, SCHEMA87_CHANGED_KEYS, drop_schema78_objects
from tests.test_plan_checks import PlanningWorld, RUNNABLE
from tests.test_request_flow import sorted_as
from tests.intent_world import REPOSITORY

SCRIPT = Path(database_module.__file__).parent / "migrations" / "078_task_display_names.sql"
NOW = "2026-10-29T10:00:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RuleTests(unittest.TestCase):
    def test_the_name_is_the_title_else_the_objectives_first_line_trimmed_and_cut(self) -> None:
        self.assertEqual("Update the docs", task_names.base_name("  Update the docs \t", "Tidy everything up"))
        self.assertEqual("Tidy everything up", task_names.base_name("", "Tidy everything up\nand then some more lines"))
        self.assertEqual("Tidy everything up", task_names.base_name(None, "\n".join(["Tidy everything up", "second line"])))
        self.assertEqual("x" * task_names.MAX_BASE, task_names.base_name("x" * 500, "ignored"))
        self.assertEqual(task_names.FALLBACK, task_names.base_name("  ", " \n "))
        self.assertEqual("second", task_names.base_name("\nsecond", "second"))     # a title whose first line is empty falls back to the objective's first line

    def test_a_taken_name_gets_the_next_free_number(self) -> None:
        self.assertEqual("Title", task_names.unique(set(), "Title"))
        self.assertEqual("Title (2)", task_names.unique({"Title"}, "Title"))
        self.assertEqual("Title (3)", task_names.unique({"Title", "Title (2)"}, "Title"))
        self.assertEqual("Title (2)", task_names.unique({"Title", "Title (3)"}, "Title"))      # the lowest free number, so a name never repeats
        self.assertEqual("Other", task_names.unique({"Title"}, "Other"))

    def test_a_task_that_was_never_named_shows_its_objectives_first_line(self) -> None:
        self.assertEqual("Named", task_names.fallback_name("Named", "objective"))
        self.assertEqual("objective line", task_names.fallback_name(None, "objective line\nmore"))
        self.assertEqual("objective line", task_names.fallback_name("  ", "objective line\nmore"))


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def old_database(self) -> None:
        """A database as schema 77 left it: the current schema with schema 78 taken off again."""
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema78_objects(connection)
            connection.execute("PRAGMA user_version=77")
            connection.commit()

    def names(self) -> dict[str, str]:
        with closing(sqlite3.connect(self.path)) as connection:
            return {row[0]: row[1] for row in connection.execute("SELECT task_id,display_name FROM tasks")}

    def test_the_script_the_pin_and_the_step_are_what_the_migration_is(self) -> None:
        self.assertEqual(99,database_module.CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[78])
        step = MIGRATION_STEPS[78]
        self.assertTrue(step.atomic)
        self.assertEqual(("_backfill_task_names_78", "_verify_task_names_shape"), step.verifiers)
        self.assertEqual(("_verify_task_names_shape",), step.open_verifiers)       # opening a database later only checks the shape; the backfill runs once
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 78;"))

    def test_an_upgrade_equals_a_fresh_install_and_the_helper_removes_exactly_the_new_objects(self) -> None:
        Database(self.path).migrate()
        fresh = _snapshot(self.path)
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema78_objects(connection)
            connection.execute("PRAGMA user_version=77")
            connection.commit()
        gone = _snapshot(self.path)
        self.assertEqual(SCHEMA78_NEW_KEYS, {key for key in fresh if key not in gone})
        self.assertEqual({key: value for key, value in fresh.items() if key not in SCHEMA78_NEW_KEYS and key != ("table", "tasks") and key not in SCHEMA87_CHANGED_KEYS},
                         {key: value for key, value in gone.items() if key != ("table", "tasks") and key not in SCHEMA87_CHANGED_KEYS})
        self.assertIn("display_name", fresh[("table", "tasks")])
        self.assertNotIn("display_name", gone[("table", "tasks")])      # (taking the column off leaves the table text it had before)
        Database(self.path).migrate()
        self.assertEqual(fresh, _snapshot(self.path))

    def test_the_lookup_of_the_newest_message_of_a_task_uses_the_index(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            plan = connection.execute("EXPLAIN QUERY PLAN SELECT work_project_id,message_id FROM project_messages WHERE json_extract(refs_json,'$.task') IN ('a','b')").fetchall()
        self.assertIn("project_messages_task_ref_idx", " ".join(str(row[3]) for row in plan))

    def test_the_shape_check_refuses_a_missing_or_weakened_claim_table_trigger_or_index(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            Database._verify_task_names_shape(connection)
            connection.execute("DROP TRIGGER task_name_allocations_no_update")
            with self.assertRaisesRegex(ConfigurationError, "immutable triggers are incomplete"):
                Database._verify_task_names_shape(connection)
            connection.execute("CREATE TRIGGER task_name_allocations_no_update BEFORE UPDATE ON task_name_allocations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
            connection.execute("DROP TRIGGER task_name_allocations_no_delete")
            connection.execute("CREATE TRIGGER task_name_allocations_no_delete BEFORE DELETE ON task_name_allocations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")      # (no purge exception)
            with self.assertRaisesRegex(ConfigurationError, "delete refusal"):
                Database._verify_task_names_shape(connection)
            connection.execute("DROP TRIGGER task_name_allocations_no_delete")
            connection.execute("CREATE TRIGGER task_name_allocations_no_delete BEFORE DELETE ON task_name_allocations WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
            Database._verify_task_names_shape(connection)
            connection.execute("DROP INDEX project_messages_task_ref_idx")
            connection.execute("CREATE INDEX project_messages_task_ref_idx ON project_messages(work_project_id, seq)")
            with self.assertRaisesRegex(ConfigurationError, "not exact"):
                Database._verify_task_names_shape(connection)

    def test_the_database_itself_refuses_a_second_claim_of_a_name_in_one_work_project_and_allows_it_in_another(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO task_name_allocations(work_project_id,display_name,task_id) VALUES('pj-a','Title','T1')")
            connection.execute("INSERT INTO task_name_allocations(work_project_id,display_name,task_id) VALUES('pj-b','Title','T2')")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO task_name_allocations(work_project_id,display_name,task_id) VALUES('pj-a','Title','T3')")
            with self.assertRaises(sqlite3.IntegrityError):      # a task claims one name
                connection.execute("INSERT INTO task_name_allocations(work_project_id,display_name,task_id) VALUES('pj-a','Other','T1')")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE task_name_allocations SET display_name='Changed' WHERE task_id='T1'")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM task_name_allocations WHERE task_id='T1'")

    def test_two_tasks_created_at_once_in_one_project_get_title_and_title_2(self) -> None:
        """Two threads, a barrier, one work project: each names its task inside its own write transaction, so the database serializes them and the second sees the first's claim."""
        import threading
        Database(self.path).migrate()
        database = Database(self.path)
        with database.transaction() as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES('pj-" + "a" * 16 + "','p','owner','ACTIVE',?,?)", (NOW, NOW))
            connection.execute("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES('rq-" + "a" * 16 + "','pj-" + "a" * 16 + "',?,'submit')", (NOW,))
            connection.commit()
        barrier, got, errors = threading.Barrier(2), [], []

        def create(task_id: str) -> None:
            try:
                barrier.wait(timeout=10)
                with database.transaction() as connection:
                    got.append(task_names.allocate(connection, task_id, "rq-" + "a" * 16, "Title", "objective"))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
        threads = [threading.Thread(target=create, args=(f"T-{number}",)) for number in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual([], errors)
        self.assertEqual(["Title", "Title (2)"], sorted(got))

    def test_a_claim_that_loses_the_race_is_retried_with_the_next_number_and_gives_up_after_a_few_tries(self) -> None:
        Database(self.path).migrate()
        database = Database(self.path)
        project, request = "pj-" + "a" * 16, "rq-" + "a" * 16
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,?,?,?)", (project, "p", "owner", "ACTIVE", NOW, NOW))
            connection.execute("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,?)", (request, project, NOW, "submit"))
            connection.commit()
        real = task_names.taken_in_project
        calls: list[int] = []

        def stale(connection: sqlite3.Connection, work_project_id: str, base: str) -> set[str]:
            calls.append(1)
            return set() if len(calls) == 1 else real(connection, work_project_id, base)      # the first look misses a claim another writer made in between
        with database.transaction() as connection:
            connection.execute("INSERT INTO task_name_allocations(work_project_id,display_name,task_id) VALUES(?,?,?)", (project, "Title", "T-other"))
            task_names.taken_in_project = stale                                  # type: ignore[assignment]
            try:
                self.assertEqual("Title (2)", task_names.allocate(connection, "T-new", request, "Title", "o"))
            finally:
                task_names.taken_in_project = real                                # type: ignore[assignment]
        self.assertEqual(2, len(calls))
        with database.transaction() as connection:
            task_names.taken_in_project = lambda *args: set()                    # type: ignore[assignment]
            try:
                from forgecommand.errors import ConductorError
                with self.assertRaisesRegex(ConductorError, "nothing was created"):
                    task_names.allocate(connection, "T-never", request, "Title", "o")
            finally:
                task_names.taken_in_project = real                                # type: ignore[assignment]

    def test_a_name_longer_than_the_column_allows_is_refused_by_the_database(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,created_at,updated_at,display_name) "
                                   "VALUES('T-long','r','QUEUED','o',100,'LOW','none','[]','[]',3,?,?,?)", (NOW, NOW, "x" * 201))


def _snapshot(path: Path) -> dict[tuple[str, str], str]:
    with closing(sqlite3.connect(path)) as connection:
        return {(row[0], row[1]): str(row[2]) for row in connection.execute("SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}


class NamingThroughPlansTests(PlanningWorld):
    """A task made by a confirmed plan is named when it is created, and every surface shows that name."""

    def confirmed_in(self, text: str, project: str | None = None) -> tuple[str, dict]:
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        extra = {"work_project_id": project} if project else {}
        request_id = self.ask(text, risk="LOW", **extra)["request_id"]
        view = self.view(request_id)
        self.assertEqual("PLAN_READY", view["state"], view)
        status, body = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        return request_id, self.view(request_id)

    def project_of(self, request_id: str) -> str:
        return str(self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,))[0][0])

    def stored_name(self, task_id: str) -> str:
        return str(self.db.query("SELECT display_name FROM tasks WHERE task_id=?", (task_id,))[0][0])

    def test_an_upgrade_names_every_task_per_work_project_in_creation_order(self) -> None:
        """Real tasks from real plans: the database is copied, taken back to schema 77 (no names), and migrated; the names are the ones the creation rule gave, in creation order."""
        import shutil
        from contextlib import closing
        from tests.schema_downgrade import drop_schema78_objects
        first_id, first = self.confirmed_in("Tidy the docs")
        project = self.project_of(first_id)
        second_id, second = self.confirmed_in("Tidy the docs again", project)
        third_id, third = self.confirmed_in("And again", project)
        other_id, other = self.confirmed_in("Another project")
        ids = [view["tasks"][0]["task_id"] for view in (first, second, third, other)]
        created = {task: self.db.query("SELECT created_at FROM tasks WHERE task_id=?", (task,))[0][0] for task in ids}
        with self.db.transaction() as connection:      # (the same creation time for three of them: the task id then decides, so the order is total)
            connection.execute("UPDATE tasks SET created_at='2026-10-29T09:00:00+00:00' WHERE task_id IN (?,?,?)", tuple(ids[:3]))
            connection.execute("UPDATE plan_nodes SET title='' WHERE task_id=?", (ids[3],))      # (a step with no title is named by its objective's first line)
        copy = Path(self.temp.name) / "copy.sqlite3"
        with closing(sqlite3.connect(self.db._logical_path)) as source, closing(sqlite3.connect(copy)) as target:
            source.backup(target)
        with closing(sqlite3.connect(copy)) as connection:
            drop_schema78_objects(connection)
            connection.execute("PRAGMA user_version=77")
            connection.commit()
        Database(copy).migrate()
        with closing(sqlite3.connect(copy)) as connection:
            names = {row[0]: row[1] for row in connection.execute("SELECT task_id,display_name FROM tasks WHERE task_id IN (?,?,?,?)", tuple(ids))}
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM tasks WHERE display_name IS NULL").fetchone()[0])
        tied = sorted(ids[:3])
        self.assertEqual({tied[0]: "Update the docs", tied[1]: "Update the docs (2)", tied[2]: "Update the docs (3)", ids[3]: "Another project"}, names)
        with closing(sqlite3.connect(copy)) as connection:      # every claim is recorded, and the same upgrade run again gives the same names
            self.assertEqual(4, connection.execute("SELECT COUNT(*) FROM task_name_allocations").fetchone()[0])
        again = Path(self.temp.name) / "again.sqlite3"
        with closing(sqlite3.connect(self.db._logical_path)) as source, closing(sqlite3.connect(again)) as target:
            source.backup(target)
        with closing(sqlite3.connect(again)) as connection:
            drop_schema78_objects(connection)
            connection.execute("PRAGMA user_version=77")
            connection.commit()
        Database(again).migrate()
        with closing(sqlite3.connect(again)) as connection:
            self.assertEqual(names, {row[0]: row[1] for row in connection.execute("SELECT task_id,display_name FROM tasks WHERE task_id IN (?,?,?,?)", tuple(ids))})
        del created

    def test_two_steps_with_one_title_in_one_project_are_told_apart_and_another_project_may_repeat_it(self) -> None:
        first_id, first = self.confirmed_in("Tidy the docs")
        project = self.project_of(first_id)
        second_id, second = self.confirmed_in("Tidy the docs again", project)
        self.assertEqual(project, self.project_of(second_id))
        other_id, other = self.confirmed_in("Tidy the docs in another project")
        self.assertNotEqual(project, self.project_of(other_id))
        self.assertEqual("Update the docs", self.stored_name(first["tasks"][0]["task_id"]))
        self.assertEqual("Update the docs (2)", self.stored_name(second["tasks"][0]["task_id"]))
        self.assertEqual("Update the docs", self.stored_name(other["tasks"][0]["task_id"]))
        # the request view (the card and the review page) shows the name; the raw id stays beside it
        self.assertEqual(["Update the docs"], [task["title"] for task in first["tasks"]])
        self.assertEqual(["Update the docs (2)"], [task["title"] for task in second["tasks"]])
        self.assertTrue(second["tasks"][0]["task_id"].startswith("T") or second["tasks"][0]["task_id"])

    def test_the_plan_a_person_reads_already_carries_the_name_the_task_will_get(self) -> None:
        first_id, _first = self.confirmed_in("Tidy the docs")
        project = self.project_of(first_id)
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        second_id = self.ask("Tidy the docs once more", risk="LOW", work_project_id=project)["request_id"]
        view = self.view(second_id)
        status, _h, plan = self.get(f"/api/v1/work-plans/{view['plan_id']}")
        self.assertEqual(200, status, plan)
        self.assertEqual(["Update the docs (2)"], [task["title"] for task in plan["plan"]["view"]["tasks"]])

    def test_the_thread_the_agent_map_and_the_status_page_show_the_same_name(self) -> None:
        first_id, first = self.confirmed_in("Tidy the docs")
        project = self.project_of(first_id)
        second_id, second = self.confirmed_in("Tidy the docs again", project)
        task = second["tasks"][0]["task_id"]
        self.set_state(task, "RUNNING")
        with self.db.transaction(immediate=False) as connection:      # the projector's own wording of "A step started: {name}."
            self.assertEqual("Update the docs (2)", self.service.project_projector._objective(connection, task))
            self.assertEqual("Update the docs", self.service.project_projector._objective(connection, first["tasks"][0]["task_id"]))
        status, _h, status_body = self.get("/api/v1/dashboard?limit=50")
        self.assertEqual(200, status)
        shown = {row["task_id"]: row for row in status_body["data"]["active_tasks"]}
        self.assertEqual("Update the docs (2)", shown[task]["display_name"])
        status, _h, mapped = self.get("/api/v1/agent-map")
        self.assertEqual(200, status, mapped)
        labels = {node["task_id"]: node["label"] for node in mapped["nodes"] if node.get("kind") == "task" and node.get("task_id")}
        self.assertEqual("Update the docs (2)", labels[task])


class PlannerExampleTests(unittest.TestCase):
    def request(self, prompt: str) -> PlannerRequest:
        return PlannerRequest(repository_id="example/repo", base_sha="a" * 40, prompt=prompt, context={"requested_write_scope": ["docs/**"], "requested_checks": []}, created_at="2026-10-29T10:00:00+00:00")

    def test_the_example_step_title_is_not_one_fixed_text_and_the_contract_asks_for_distinct_titles(self) -> None:
        titles = {planning_contract(self.request(f"request number {number}"))["example"]["plan_spec"]["nodes"][0]["title"] for number in range(60)}
        self.assertGreater(len(titles), 1)
        self.assertNotIn("Bounded requested change", titles)
        contract = planning_contract(self.request("one"))
        self.assertIn("different from every other step's title", contract["node"]["title_rule"])
        again = planning_contract(self.request("one"))
        self.assertEqual(json.dumps(contract, sort_keys=True), json.dumps(again, sort_keys=True))      # the same request always gets the same example


if __name__ == "__main__":
    unittest.main()
