"""FC-33.2: the Status page leads into the thread.

Server: each Status row (active work, local integration, publications), each Recent events line and each cancellation-log line carries ``thread_link`` = ``/work/<project>/<message>`` (the newest message whose
``refs.task`` is the task) only for a reader of that work project; a reader who may see the task but is not in the project gets none, a reader of nothing gets none, and the read-only loopback listener (which
serves no Work page) gets none.  A task is shown by its name with the raw id beside it.

Page (node, the same tiny fake DOM the other Status tests use): the name is a link to the thread, the review link stays as a second link, ``SAFE_LINK`` accepts exactly one more path and nothing else, the
"waiting for your decision" count leads to the newest pending decision's message and falls back to the Work page.
"""
from __future__ import annotations

import json
import re
import shutil
import sqlite3
import subprocess
import unittest
from contextlib import closing

from forgecommand import project_messages as pm
from forgecommand import task_names
from forgecommand.queries import QueryService
from tests import fast_fixtures
from tests.account_world import LevelWorld
from tests.test_request_pages import TEMPLATES


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ThreadLinkTests(LevelWorld):
    TEXT = "Work that has started"      # (the request the account fixture made: its text is already the first message of the project)

    def setUp(self) -> None:
        super().setUp()
        self.task = self.tasks[0]
        self.request_id = self.running["request_id"]
        self.project = str(self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (self.request_id,))[0][0])
        self.service.work_projects.set_member(self.project, "Alice", "collaborator", "test")      # (the project was made before the accounts: Alice joins it; Dana has repository access only)
        self.grant("Dana", "approve")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='RUNNING' WHERE task_id=?", (self.task,))
            for number in (1, 2):
                pm.append(connection, self.project, "event", "controller", f"A step started: message {number}", f"audit:test-{number}", refs={"request": self.request_id, "task": self.task})
        self.newest = str(self.db.query("SELECT message_id FROM project_messages WHERE work_project_id=? AND json_extract(refs_json,'$.task')=? ORDER BY seq DESC LIMIT 1", (self.project, self.task))[0][0])
        self.text_message = str(self.db.query("SELECT message_id FROM project_messages WHERE work_project_id=? AND source_event=?", (self.project, f"request:{self.request_id}:text"))[0][0])

    def row(self, device: str) -> dict:
        status, body = self.read(device, "/api/v1/dashboard?limit=50")
        self.assertEqual(200, status, body)
        return next(row for row in body["data"]["active_tasks"] if row["task_id"] == self.task)

    def test_a_reader_of_the_project_gets_the_link_to_the_newest_message_and_a_reader_of_the_task_only_does_not(self) -> None:
        self.assertEqual(f"/work/{self.project}/{self.newest}", self.row("alice-phone")["thread_link"])
        dana = self.row("dana-phone")
        self.assertNotIn("thread_link", dana)      # Dana may see the task (approve on its repository) but is not in the project
        self.assertEqual(self.task, dana["task_id"])
        self.assertEqual(self.row("alice-phone")["display_name"], self.row("dana-phone")["display_name"])
        self.assertTrue(self.row("alice-phone").get("link", "").startswith("/review/"), "the review link stays beside it")

    def test_an_administrator_and_a_viewer_who_may_read_the_project_get_it_too_and_a_deleted_project_gives_none(self) -> None:
        self.assertEqual(f"/work/{self.project}/{self.newest}", self.row("root-phone")["thread_link"])
        self.service.work_projects.set_member(self.project, "Dana", "viewer", "test")
        self.assertEqual(f"/work/{self.project}/{self.newest}", self.row("dana-phone")["thread_link"])
        with self.db.transaction() as connection:
            connection.execute("UPDATE work_projects SET state='DELETED' WHERE work_project_id=?", (self.project,))
        self.assertNotIn("thread_link", self.row("alice-phone"))      # a deleted project is read by no one
        self.assertNotIn("thread_link", self.row("root-phone"))

    def test_the_read_only_loopback_use_and_a_row_shown_only_as_a_shape_carry_no_link(self) -> None:
        data = QueryService(self.controller.db.path).project("dashboard", limit=50, reading=None)["data"]
        self.assertTrue(all("thread_link" not in row for row in data["active_tasks"]))
        self.assertTrue(all("thread_link" not in row for row in data["local_integration"] + data["publications"]))
        status, body = self.read("carol-phone", "/api/v1/dashboard?limit=50")      # a device that belongs to nobody sees work only as shapes
        self.assertEqual(200, status)
        shapes = [row for row in body["data"]["active_tasks"] if row.get("anonymous")]
        self.assertTrue(shapes and all("thread_link" not in row for row in shapes))

    def test_integration_and_publication_rows_and_the_event_lines_carry_it_for_a_reader_and_not_for_others(self) -> None:
        repository = str(self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (self.task,))[0][0])
        attempt = f"attempt-{self.task}"
        with closing(sqlite3.connect(self.db._logical_path)) as raw:      # (rows a worker's run would leave; written beside the controller with the foreign keys off, as the other Status tests do)
            raw.execute("PRAGMA foreign_keys=OFF")
            raw.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (attempt, self.task, 1, "d", "a" * 40, "/nowhere", "{}", "v", "p", "1", "VERIFIED"))
            raw.execute("INSERT INTO integration_jobs(integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,status,created_at) VALUES(?,?,?,?,?,?,?,?)",
                        ("ij-1", repository, self.task, attempt, "b" * 40, "a" * 40, "SIMULATED", "2026-10-29T10:00:00+00:00"))
            raw.commit()
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="test", event_type="CANCELED", reason="stopped", controller_version="v", policy_version="p", repository_id=repository, task_id=self.task, details={})
        for device, linked in (("alice-phone", True), ("dana-phone", False)):
            status, body = self.read(device, "/api/v1/dashboard?limit=50")
            self.assertEqual(200, status)
            shown = [row for row in body["data"]["local_integration"] if row.get("task_id") == self.task]
            self.assertTrue(shown, body["data"]["local_integration"])
            self.assertEqual(linked, all(row.get("thread_link") == f"/work/{self.project}/{self.newest}" for row in shown), device)
            self.assertEqual(self.row(device)["display_name"], shown[0]["task_name"])
            status, body = self.read(device, "/api/v1/timeline?limit=50&kind=cancellation")      # the cancellation log
            self.assertEqual(200, status, body)
            listed = body["data"]["events"]
            events = [event for event in listed if "cancel" in event["sentence"].lower() and "thread_link" in event]
            self.assertEqual(linked, bool(events), (device, listed))
            self.assertTrue(all("task_id" not in event for event in listed), "the task id is read once on the server and never sent on")
            if linked:
                self.assertEqual({f"/work/{self.project}/{self.newest}"}, {event["thread_link"] for event in events})

    def test_a_link_is_only_ever_a_project_and_a_message_id_the_controller_wrote(self) -> None:
        with self.db.transaction() as connection:      # a message ref that names a task but sits in a project with an odd id is not turned into a link
            pm.append(connection, self.project, "event", "controller", "newest", "audit:test-3", refs={"request": self.request_id, "task": self.task})
        link = self.row("alice-phone")["thread_link"]
        self.assertRegex(link, r"^/work/pj-[0-9a-f]{16}/m-[0-9a-f]{16}$")
        self.assertNotEqual(f"/work/{self.project}/{self.newest}", link, "the newest message wins")


    # The Active requests card names each task's request: its first line, linked to the request's own message in the thread.

    def test_a_reader_of_the_project_gets_the_title_and_the_link_to_the_request_message(self) -> None:
        row = self.row("alice-phone")
        self.assertEqual(self.TEXT, row["request_title"])
        self.assertEqual(f"/work/{self.project}/{self.text_message}", row["request_link"])

    def test_a_reader_outside_the_project_gets_neither(self) -> None:
        dana = self.row("dana-phone")
        self.assertNotIn("request_title", dana)
        self.assertNotIn("request_link", dana)

    def test_a_long_first_line_is_cut_and_an_empty_one_gives_no_title(self) -> None:
        from forgecommand import queries
        self.assertLessEqual(len(queries.request_title("x" * 200)), 80)
        self.assertEqual("", queries.request_title("\n\n  "))
        self.assertEqual("Second line wins", queries.request_title("\n  Second line wins  \nthird"))

    def test_a_reader_who_cannot_open_the_request_has_the_request_fields_stripped(self) -> None:
        from forgecommand import visibility
        rows = [{"task_id": "t", "request_id": self.request_id, "link": f"/review/{self.request_id}", "request_title": "A title", "request_link": "/work/pj-0123456789abcdef/m-0123456789abcdef"}]
        stripped = visibility.strip_request_links({"active_tasks": rows})["active_tasks"][0]
        self.assertNotIn("request_title", stripped)
        self.assertNotIn("request_link", stripped)

    def test_the_status_script_groups_tasks_under_the_request_with_no_request_column(self) -> None:
        script = (TEMPLATES / "status.js").read_text()
        self.assertIn("['Task','Repository','Controller state','Retry position']", script)
        self.assertIn("[[ANON,'Task'],['not shown','Repository']", script)
        self.assertIn("cell.colSpan=labels.length", script)
        self.assertNotIn("cell.colSpan=4", script)
        self.assertIn("request_title", script)
        self.assertIn("SAFE_LINK.test(row.request_link)", script)


PAGE_NODE = r"""
const fs=require('fs');
const SAFE_LINK=%s;
const good=['/review/rq-0123456789abcdef','/work#needs-heading','/work/pj-0123456789abcdef/m-0123456789abcdef'];
const bad=['/work/pj-0123456789abcdef/m-0123456789abcde','/work/pj-0123456789abcdef/m-0123456789abcdefg','/work/pj-0123456789abcdef','/work/pj-0123456789abcdef/m-0123456789abcdef/x',
  '//evil.example/work/pj-0123456789abcdef/m-0123456789abcdef','https://x.example/work/pj-0123456789abcdef/m-0123456789abcdef','/work/PJ-0123456789abcdef/m-0123456789abcdef',
  '/work/pj-0123456789abcdef/m-0123456789abcdef?x=1','/work/pj-0123456789abcdef/m-0123456789abcdef#x','/work/pj-0123456789abcdef/../m-0123456789abcdef','/review/rq-0123456789abcdef/x','javascript:alert(1)'];
console.log(JSON.stringify({good:good.map(v=>SAFE_LINK.test(v)),bad:bad.map(v=>SAFE_LINK.test(v))}));
"""


class SafeLinkTests(unittest.TestCase):
    def regex_of(self, name: str) -> str:
        return re.search(r"const SAFE_LINK=(/.*/);", (TEMPLATES / name).read_text()).group(1)

    def test_both_pages_accept_exactly_the_three_paths_and_the_two_copies_are_the_same(self) -> None:
        self.assertEqual(self.regex_of("status.js"), self.regex_of("agent-map.js"))
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        done = subprocess.run([node, "-e", PAGE_NODE % self.regex_of("status.js")], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr)
        seen = json.loads(done.stdout)
        self.assertEqual([True, True, True], seen["good"])
        self.assertEqual([False] * 12, seen["bad"])

    def test_the_status_script_shows_names_as_text_and_follows_only_safe_paths(self) -> None:
        script = (TEMPLATES / "status.js").read_text()
        self.assertIn("function workItemNode(row,id,name)", script)
        self.assertIn("SAFE_LINK.test(row.thread_link)", script)
        self.assertIn("SAFE_LINK.test(event.thread_link)", script)
        self.assertIn("SAFE_LINK.test(path)", script)      # the decision count's path is tested too
        self.assertNotIn("innerHTML", script)
        self.assertIn("pointAtNewestDecision", script)
        self.assertIn("/api/v1/decisions?state=PENDING", script)


if __name__ == "__main__":
    unittest.main()
