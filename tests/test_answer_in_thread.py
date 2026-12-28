"""RC-ANSWER-IN-THREAD (issue 178): the model's answer to a question becomes a message in the project thread.

* The thread holds the answer text once, after the fixed "The question was answered" line. The message is marked as model text and names the answering connection as its author. Its refs
  carry the connection, the served model and, if the model cut the answer short, ``truncated``.
* A second projector run adds nothing. An answer recorded before this change, when the answer source had no cursor yet, is written on the next pass.
* A member of the project gets the answer from the thread API. Anyone else gets the same 404 as for a missing project.
"""
from __future__ import annotations

import json
import unittest
import unittest.mock

from forgecommand.project_messages import WORDING
from tests import fast_fixtures
from tests.test_project_messages import ProjectorWorld

ANSWER = "Use a list:\n\n- one\n- two\n\n```\nprint('hello')\n```\n\n<script>alert(1)</script>"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AnswerInThreadTests(ProjectorWorld):
    def answered(self, **answer: object) -> tuple[str, str, int]:
        given = {"text": ANSWER, "answered_at": "2026-01-01T00:01:00+00:00", "endpoint_id": "local-1", "model": "example-model", "truncated": False, **answer}
        request_id = self.write_request(text="How do I list two things?", answer=given)
        self.projector.run_once()
        project = self.sql("SELECT work_project_id FROM work_project_requests WHERE request_id=?", request_id)[0][0]
        audit = self.audit_row("REQUEST_ANSWERED", request_id=request_id, endpoint_id="local-1")
        self.projector.run_once()
        return request_id, project, audit

    def test_the_answer_follows_the_fixed_line_once_as_model_text_from_the_answering_connection(self) -> None:
        request_id, project, audit = self.answered()
        rows = self.messages(project)
        sources = [row["source_event"] for row in rows]
        fixed, answer = sources.index(f"audit:{audit}"), sources.index(f"request:{request_id}:answer")
        self.assertEqual(fixed + 1, answer, sources)
        self.assertEqual(WORDING["answered"], rows[fixed]["body"])
        message = rows[answer]
        self.assertEqual(("event", "answer:local-1", 1, ANSWER), (message["kind"], message["author"], message["model_text"], message["body"]))
        self.assertEqual({"request": request_id, "endpoint": "local-1", "model": "example-model"}, json.loads(message["refs_json"]))
        self.assertEqual("2026-01-01T00:01:00+00:00", message["created_at"])
        again = self.projector.run_once()
        self.assertEqual(0, again["messages"])
        self.assertEqual(rows, self.messages(project))

    def test_a_truncated_answer_says_so_in_its_refs(self) -> None:
        request_id, project, _ = self.answered(truncated=True)
        self.assertEqual("yes", json.loads(self.by_source(f"request:{request_id}:answer", project)["refs_json"]).get("truncated"))

    def test_an_answer_recorded_before_the_change_is_written_on_the_next_pass(self) -> None:
        every = list(getattr(self.projector, "_sources"))
        older = [source for source in every if source[0] != "answer"]      # (a projector from before the change: the fixed line is written, the audit cursor passes the event)
        with unittest.mock.patch.object(self.projector, "_sources", older):
            request_id, project, audit = self.answered()
        self.by_source(f"audit:{audit}", project)
        self.assertEqual([], self.sql("SELECT 1 FROM project_projector_cursors WHERE source='answer'"))
        self.assertEqual([], [row for row in self.messages(project) if row["source_event"].endswith(":answer")])
        self.projector.run_once()
        self.by_source(f"request:{request_id}:answer", project)
        self.assertEqual(0, self.projector.run_once()["messages"])

    def test_a_record_without_answer_text_writes_no_answer_message(self) -> None:
        request_id = self.write_request(text="An old question")
        self.projector.run_once()
        project = self.sql("SELECT work_project_id FROM work_project_requests WHERE request_id=?", request_id)[0][0]
        self.audit_row("REQUEST_ANSWERED", request_id=request_id)
        self.projector.run_once()
        self.assertEqual([], [row for row in self.messages(project) if row["source_event"].endswith(":answer")])

    def test_the_thread_api_gives_the_answer_to_a_member_and_a_404_to_anyone_else(self) -> None:
        request_id, project, _ = self.answered()
        status, body = self.read("alice-phone", f"/api/v1/work-projects/{project}/messages?limit=50")
        self.assertEqual(200, status)
        shown = [item for item in body["messages"] if item["body"] == ANSWER]
        self.assertEqual(1, len(shown))
        self.assertEqual(("answer:local-1", True), (shown[0]["author"], shown[0]["model_text"]))
        hidden = self.read("dana-phone", f"/api/v1/work-projects/{project}/messages?limit=50")
        absent = self.read("dana-phone", "/api/v1/work-projects/pj-" + "0" * 16 + "/messages?limit=50")
        self.assertEqual((404, absent[1]), (hidden[0], hidden[1]))
        self.assertNotIn("example-model", json.dumps(hidden[1]))


if __name__ == "__main__":
    unittest.main()
