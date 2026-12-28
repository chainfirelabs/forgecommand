"""RC-WORK-WHERE item 1: a stopped or canceled step names the branch that holds its newest work.

The branch comes from the controller's own records (the newest attempt of the task with a result commit), never from Git.  A reader who may not see the project's folder gets the sentence
without the branch name.  Example names only.
"""
from __future__ import annotations

import json

from forgecommand import attention, work_where
from forgecommand.project_messages import ProjectMessages
from tests import fast_fixtures
from tests.test_project_messages import ProjectorWorld
from tests.test_stopped_work import StoppedWorld

NAMED = "The work so far is on the branch {branch} in the project folder."
PLAIN = "The work so far is kept on a branch in the project folder."


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class BranchWorld(ProjectorWorld):
    def attempt(self, number: int, commit: str | None) -> None:
        self.raw("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_commit_sha,controller_version,policy_version,"
                 "task_template_version,status) VALUES(?,?,?,?,?,?,?,?,'t','t','t','COMPLETED')",
                 f"at-{self.task}-{number}", self.task, number, f"dp-{self.task}-{number}", "0" * 40, "/example/result.json", "{}", commit)

    def stop(self, failure_class: str = "FAILED_DETERMINISTIC_CHECK") -> dict:
        self.raw("UPDATE tasks SET current_attempt=2, attempt_limit=3 WHERE task_id=?", self.task)
        audit_id = self.audit_row("RETRY_DECISION_RECORDED", task=self.task, action="FAIL", failure_class=failure_class)
        self.projector.run_once()
        return self.by_source(f"audit:{audit_id}")

    def cancel(self) -> dict:
        audit_id = self.audit_row("TASK_STATE_CHANGED", task=self.task, **{"from": "RUNNING", "to": "CANCELED"})
        self.projector.run_once()
        return self.by_source(f"audit:{audit_id}")

    def branch(self) -> str | None:
        with self.db.transaction(immediate=False) as connection:
            return work_where.newest_branch(connection, self.task)


class BranchTests(BranchWorld):
    def test_the_newest_attempt_with_a_commit_names_the_branch(self) -> None:
        self.attempt(1, "a" * 40)
        self.attempt(2, "b" * 40)
        self.attempt(3, None)
        self.attempt(4, "")
        self.assertEqual(f"agent/{self.task}/attempt-2", self.branch())

    def test_no_attempt_with_a_commit_names_nothing(self) -> None:
        self.attempt(1, None)
        self.assertIsNone(self.branch())

    def test_the_sentence_for_each_reader(self) -> None:
        self.assertEqual(NAMED.format(branch="agent/example/attempt-3"), work_where.sentence("agent/example/attempt-3", True))
        self.assertEqual(PLAIN, work_where.sentence("agent/example/attempt-3", False))
        self.assertEqual("", work_where.sentence(None, True))


class StoppedLineTests(BranchWorld):
    def test_a_stopped_step_says_where_the_work_is_without_the_name_in_the_stored_text(self) -> None:
        self.attempt(1, "a" * 40)
        message = self.stop()
        self.assertTrue(message["body"].endswith(" " + PLAIN))
        self.assertNotIn("agent/", message["body"])
        self.assertEqual(f"agent/{self.task}/attempt-1", json.loads(message["refs_json"])["work_branch"])

    def test_every_stopped_wording_gets_the_sentence(self) -> None:
        self.attempt(1, "a" * 40)
        for failure in ("MISSING_RESULT", "FAILED_DETERMINISTIC_CHECK"):
            with self.subTest(failure=failure):
                for limit in (3, 2):
                    self.raw("UPDATE tasks SET current_attempt=2, attempt_limit=? WHERE task_id=?", limit, self.task)
                    audit_id = self.audit_row("RETRY_DECISION_RECORDED", task=self.task, action="FAIL", failure_class=failure)
                    self.projector.run_once()
                    self.assertTrue(self.by_source(f"audit:{audit_id}")["body"].endswith(PLAIN))

    def test_no_attempt_with_a_commit_means_no_sentence(self) -> None:
        self.attempt(1, None)
        message = self.stop()
        self.assertNotIn("work so far", message["body"])
        self.assertNotIn("work_branch", json.loads(message["refs_json"]))


class CanceledLineTests(BranchWorld):
    def test_a_canceled_step_says_where_the_work_is(self) -> None:
        self.attempt(1, "a" * 40)
        message = self.cancel()
        self.assertTrue(message["body"].endswith(" " + PLAIN))
        self.assertEqual(f"agent/{self.task}/attempt-1", json.loads(message["refs_json"])["work_branch"])

    def test_a_canceled_step_with_no_commit_is_unchanged(self) -> None:
        message = self.cancel()
        self.assertNotIn("work so far", message["body"])


class ReaderTests(BranchWorld):
    def test_only_a_reader_who_may_see_the_folder_gets_the_name(self) -> None:
        self.attempt(1, "a" * 40)
        self.stop()
        page = ProjectMessages(self.db).page(self.project)["messages"]
        branch = f"agent/{self.task}/attempt-1"
        admin = work_where.for_reader(page, True)
        other = work_where.for_reader(page, False)
        stopped = [m for m in page if "work_branch" in m["refs"]][0]["message_id"]
        shown = {m["message_id"]: m for m in admin}[stopped]
        hidden = {m["message_id"]: m for m in other}[stopped]
        self.assertTrue(shown["body"].endswith(NAMED.format(branch=branch)))
        self.assertTrue(hidden["body"].endswith(PLAIN))
        self.assertNotIn(branch, json.dumps(hidden))
        self.assertNotIn("work_branch", hidden["refs"])


class CardTests(StoppedWorld):
    def commit(self, task_id: str, number: int, sha: str | None) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_commit_sha,controller_version,policy_version,"
                               "task_template_version,status) VALUES(?,?,?,?,?,?,?,?,'t','t','t','COMPLETED')",
                               (f"at-{task_id}-{number}", task_id, number, f"dp-{task_id}-{number}", "0" * 40, "/example/result.json", "{}", sha))

    def card(self, task_id: str, show_branch: bool) -> dict:
        items = [item for item in attention.list_items(self.controller, show_branch=show_branch) if item.subject == task_id]
        self.assertEqual(1, len(items))
        return dict(items[0].facts)

    def test_the_facts_for_each_reader(self) -> None:
        _request, task_id, _view = self.confirmed()
        self.commit(task_id, 1, "a" * 40)
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual([("Work so far", NAMED.format(branch=f"agent/{task_id}/attempt-1"))], work_where.card_facts(connection, task_id, True))
            self.assertEqual([("Work so far", PLAIN)], work_where.card_facts(connection, task_id, False))

    def test_the_attempt_limit_card_names_the_branch_for_a_reader_of_the_folder(self) -> None:
        _request, task_id, _view = self.confirmed()
        self.commit(task_id, 1, "a" * 40)
        self.stop(task_id, "worker", attempts=3)
        self.assertEqual(NAMED.format(branch=f"agent/{task_id}/attempt-1"), self.card(task_id, True)["Work so far"])
        self.assertEqual(PLAIN, self.card(task_id, False)["Work so far"])

    def test_the_card_has_no_line_without_a_commit(self) -> None:
        _request, task_id, _view = self.confirmed()
        self.commit(task_id, 1, None)
        self.stop(task_id, "worker", attempts=3)
        self.assertNotIn("Work so far", self.card(task_id, True))


if __name__ == "__main__":
    import unittest
    unittest.main()
