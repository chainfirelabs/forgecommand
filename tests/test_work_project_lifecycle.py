"""FC-32.1a (D-092), slice A: archive and unarchive, delete and recover a work project, who may, and what an archived project refuses.

* **Archive and delete** need a project with no live work (no request or step that has not ended, no queued or running instruction, no question waiting) and refuse in plain words otherwise; unarchive
  and recover put back the state the project had, exactly.
* **Delete** needs the project's current name typed; a wrong name changes nothing.  A deleted project is "not found" for everyone but its owner and an administrator, who list it with `?state=deleted`
  and its purge date; recover works until that date.
* **An archived project is read-only:** each write intent but unarchive, delete, rename and member changes is refused in the same words, and new work and queued instructions are refused.
* **Sharing:** only the owner changes members; an account is found by its exact name or id; nothing lists accounts; the members are named in the project read.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta

from forgecommand.intents import IntentInvalid
from forgecommand.project_instructions import ProjectInstructions
from forgecommand.project_messages import ProjectMessages
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_work_project_controls import NOW, OTHER, WP, ControlWorld
from tests.test_work_projects import ProjectWorld

ARCHIVED = "This project is archived. Unarchive it to continue."


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class LifecycleWorld(ControlWorld):
    """T1 and T2 belong to the work project WP (named `WP`, owned by `alice`); the person acting is a human in the interim no-account mode, who may do everything."""

    def setUp(self) -> None:
        super().setUp()
        self.set_state("T1", "ACCEPTED")
        self.set_state("T2", "FAILED")      # (no step of the project is unfinished; the tests that need one put it back)

    def life(self, name: str, params: dict | None = None, project: str = WP) -> dict:
        return self.control(name, project, params or {})

    def ok(self, name: str, params: dict | None = None, project: str = WP) -> dict:
        outcome = self.life(name, params, project)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]

    def refused(self, name: str, params: dict | None = None, project: str = WP) -> str:
        outcome = self.life(name, params, project)
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        return outcome["error"]["message"]

    def row(self, project: str = WP) -> sqlite3.Row:
        return self.db.query("SELECT * FROM work_projects WHERE work_project_id=?", (project,))[0]

    def pstate(self, project: str = WP) -> str:
        return str(self.row(project)["state"])

    def raw(self, statement: str, *args: object) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute(statement, args)
            connection.commit()

    def queue_instruction(self, text: str = "Then update the changelog.") -> str:
        return ProjectInstructions(self.db).queue(WP, text, author_id="alice", principal_id="alice", is_local=False, actor="alice")["instruction_id"]

    def pending_question(self) -> None:
        self.raw("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES('dc-0123456789abcdef',?,'clarification','rq-1111111111111111:q',?,?,1,?)",
                 WP, "[]", "Which branch?", NOW)
        self.raw("INSERT INTO decision_events(decision_id,state,actor,created_at) VALUES('dc-0123456789abcdef','PENDING','controller',?)", NOW)

    def settle_question(self) -> None:
        self.raw("INSERT INTO decision_events(decision_id,state,actor,created_at) VALUES('dc-0123456789abcdef','EXPIRED','controller',?)", NOW)

    def thread(self) -> list[str]:
        return [item["body"] for item in ProjectMessages(self.db).page(WP, limit=200)["messages"]]


class ArchiveTests(LifecycleWorld):
    def test_archive_writes_the_state_the_event_the_message_and_the_audit_row_and_unarchive_restores_it(self) -> None:
        result = self.ok("work_project.archive")
        self.assertEqual("ARCHIVED", result["state"])
        self.assertEqual("ARCHIVED", self.pstate())
        event, = self.db.query("SELECT detail_json FROM work_project_events WHERE kind='STATE'")
        self.assertEqual({"from": "ACTIVE", "to": "ARCHIVED", "action": "archive"}, json.loads(event["detail_json"]))
        self.assertIn("A person archived the project. It is read-only until it is unarchived.", self.thread())
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='WORK_PROJECT_ARCHIVED'")))
        back = self.ok("work_project.unarchive")
        self.assertEqual("ACTIVE", back["state"])
        self.assertEqual("ACTIVE", self.pstate())
        self.assertIn("A person unarchived the project. It is back in the state it had.", self.thread())
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='WORK_PROJECT_UNARCHIVED'")))

    def test_unarchive_restores_exactly_the_state_the_project_had(self) -> None:
        for before, closed in (("ENDED", NOW), ("COMPLETED", NOW), ("ACTIVE", None)):
            with self.subTest(before=before):
                self.raw("UPDATE work_projects SET state=?,closed_at=? WHERE work_project_id=?", before, closed, WP)
                self.ok("work_project.archive")
                self.assertEqual(closed, self.row()["closed_at"], "archiving does not touch the close time")
                self.assertEqual(before, self.ok("work_project.unarchive")["state"])
                self.assertEqual((before, closed), (self.pstate(), self.row()["closed_at"]))

    def test_archive_is_refused_while_there_is_live_work_and_changes_nothing(self) -> None:
        words = r"This project still has work in progress \((.*)\), so it cannot be archived\. End the project to stop them, then archive it\. Nothing was changed\."
        self.set_state("T2", "RUNNING")
        self.assertRegex(self.refused("work_project.archive"), words.replace("(.*)", "1 unfinished step"))
        self.set_state("T2", "FAILED")
        queued = self.queue_instruction()
        self.assertRegex(self.refused("work_project.archive"), words.replace("(.*)", "1 queued or running instruction"))
        self.raw("INSERT INTO project_instruction_events(instruction_id,state,reason_code,actor,created_at) VALUES(?,'WITHDRAWN','withdrawn','alice',?)", queued, NOW)
        self.pending_question()
        self.assertRegex(self.refused("work_project.archive"), words.replace("(.*)", "1 question waiting for an answer"))
        self.settle_question()
        self.service._request_states = lambda ids: {"rq-" + "1" * 16: "EXECUTING"}      # (a request that has not ended)
        self.assertRegex(self.refused("work_project.archive"), words.replace("(.*)", "1 unfinished request"))
        self.assertEqual(("ACTIVE", 0), (self.pstate(), len(self.db.query("SELECT 1 FROM work_project_events WHERE kind='STATE'"))))
        self.service._request_states = lambda ids: {"rq-" + "1" * 16: "PUBLISHED"}
        self.assertEqual("ARCHIVED", self.ok("work_project.archive")["state"], "everything ended: allowed")

    def test_a_second_archive_and_an_unarchive_of_an_active_project_are_refused_plainly(self) -> None:
        self.assertIn("not archived", self.refused("work_project.unarchive"))
        self.ok("work_project.archive")
        self.assertRegex(self.refused("work_project.archive"), r"already archived\. Nothing was changed")

    def test_the_other_project_is_untouched(self) -> None:
        self.ok("work_project.archive")
        self.assertEqual("ACTIVE", self.pstate(OTHER))


class ReadOnlyTests(LifecycleWorld):
    """Every write intent on an archived project but unarchive, delete, rename and the member changes is refused with the same words, and nothing is written."""

    def test_each_write_intent_is_refused_when_archived(self) -> None:
        self.ok("work_project.archive")

        def written() -> tuple:
            return tuple(len(self.db.query(f"SELECT 1 FROM {table}")) for table in ("work_project_events", "work_project_holds", "work_project_repositories", "project_instructions"))
        before = written()
        for name, params in (("work_project.repository_link", {"repository_id": REPOSITORY}), ("work_project.repository_unlink", {"repository_id": REPOSITORY}),
                             ("work_project.pause", {}), ("work_project.resume", {}), ("work_project.end", {"reason": "Because"}), ("work_project.continue", {}),
                             ("project.instruction.queue", {"text": "More work"})):
            with self.subTest(intent=name):
                self.assertIn(ARCHIVED, self.refused(name, params))
        self.assertEqual(before, written())
        self.assertEqual("ARCHIVED", self.pstate())

    def test_a_decision_answer_and_new_work_are_refused_when_archived(self) -> None:
        self.pending_question()
        self.settle_question()
        self.ok("work_project.archive")
        outcome = self.control("decision.answer", "dc-0123456789abcdef", {"choice": "other", "text": "main"})
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertIn(ARCHIVED, outcome["error"]["message"])
        params = {"request": "More", "work_project_id": WP, "repository_id": REPOSITORY, "risk": "LOW"}
        outcome = self.service.submit(self.person, self.envelope("work.submit", "work", params, precondition_digest=self.service.precondition_digest("work.submit", "work", params, self.person)))
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertIn(ARCHIVED + " Nothing was sent.", outcome["error"]["message"])

    def test_rename_unarchive_and_delete_still_work(self) -> None:
        self.ok("work_project.archive")
        self.assertEqual(True, self.ok("work_project.rename", {"name": "Kept for later"})["changed"])
        self.assertEqual("ARCHIVED", self.pstate())
        self.assertEqual("DELETED", self.ok("work_project.delete", {"confirm_name": "Kept for later"})["state"], "an archived project can be deleted")
        self.assertEqual("ARCHIVED", self.ok("work_project.recover")["state"], "and recovering it puts it back as archived")
        self.assertEqual("ACTIVE", self.ok("work_project.unarchive")["state"])

    def test_a_queued_instruction_does_not_start_in_an_archived_project(self) -> None:
        """Archiving needs no queued instruction, but one that is queued some other way (a race) is judged again where it starts: the project must be active."""
        queued = self.queue_instruction()
        self.raw("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=?", WP)
        row = self.db.query("SELECT * FROM project_instructions WHERE instruction_id=?", (queued,))[0]
        self.assertEqual(("withdrawn", "project_inactive"), self.service._start_instruction(dict(row))[:2])


class DispatchTests(LifecycleWorld):
    """Nothing of an archived (or deleted) project is dispatched, even a finished step that someone sent back; other projects' tasks move."""

    def test_no_task_of_an_archived_project_is_chosen_or_started(self) -> None:
        from unittest.mock import patch
        from forgecommand.project_holds import ProjectPaused
        from forgecommand.task_holds import TaskHeld
        self.ok("work_project.archive")
        self.set_state("T1", "QUEUED")      # (a step that was sent back after the archive)
        self.set_state("T2", "QUEUED")
        self.assertEqual(["T3", "T4"], sorted(self.controller.refresh_ready()), "only other projects' tasks are made ready")
        self.assertEqual(("QUEUED", "QUEUED"), (self.state("T1"), self.state("T2")))
        with self.assertRaisesRegex(TaskHeld, "work project that is archived, so no new step starts"):
            self.controller.dispatch_task("T1")
        with self.assertRaises(ProjectPaused):
            self.controller.create_attempt("T2")
        self.assertEqual((0, 0), (self.attempts("T1"), self.attempts("T2")))
        self.assertEqual([], self.deferrals("T1") + self.deferrals("T2"))
        self.ok("work_project.unarchive")
        self.assertEqual(["T1", "T2"], sorted(self.controller.refresh_ready()), "unarchived: they move again")


class DeleteTests(LifecycleWorld):
    def test_delete_needs_the_exact_current_name_and_a_wrong_name_changes_nothing(self) -> None:
        self.raw("UPDATE work_projects SET name='Tidy the docs' WHERE work_project_id=?", WP)
        for wrong in ("tidy the docs", "Tidy the doc", "Tidy the docs!", "Docs"):
            with self.subTest(typed=wrong):
                self.assertRegex(self.refused("work_project.delete", {"confirm_name": wrong}), r"not this project's current name.*Nothing was changed")
        self.assertEqual(("ACTIVE", None), (self.pstate(), self.row()["deleted_at"]))
        self.assertEqual(0, len(self.db.query("SELECT 1 FROM work_project_events")))
        for missing in ({}, {"confirm_name": "   "}):
            with self.assertRaises(IntentInvalid):
                self.life("work_project.delete", missing)
        self.assertRegex(self.refused("work_project.delete", {"confirm_name": "  Tidy   the docs "}), r"not this project's current name")      # (exactly: spaces are not collapsed or trimmed)
        result = self.ok("work_project.delete", {"confirm_name": "Tidy the docs"})
        self.assertEqual("DELETED", result["state"])

    def test_delete_records_the_state_the_date_the_event_and_the_audit_and_says_when_it_can_be_purged(self) -> None:
        result = self.ok("work_project.delete", {"confirm_name": WP})
        row = self.row()
        self.assertEqual(("DELETED", 90), (row["state"], row["retention_days"]))
        self.assertTrue(row["deleted_at"])
        self.assertEqual(result["purge_on"], self.service.work_projects.purge_due(row))
        self.assertIn(result["purge_on"], result["message"])
        event, = self.db.query("SELECT detail_json FROM work_project_events WHERE kind='STATE'")
        self.assertEqual({"from": "ACTIVE", "to": "DELETED", "action": "delete"}, json.loads(event["detail_json"]))
        self.assertIn("A person deleted the project. Its owner can recover it until its purge date.", self.thread())
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='WORK_PROJECT_DELETED'")))

    def test_delete_is_refused_with_live_work_in_the_same_words_as_archive(self) -> None:
        self.set_state("T1", "QUEUED")
        message = self.refused("work_project.delete", {"confirm_name": WP})
        self.assertRegex(message, r"1 unfinished step\), so it cannot be deleted\. End the project to stop them, then delete it\. Nothing was changed\.")
        self.assertEqual("ACTIVE", self.pstate())

    def test_a_deleted_project_is_gone_for_every_other_change_and_recover_restores_the_state(self) -> None:
        self.raw("UPDATE work_projects SET state='ENDED',closed_at=? WHERE work_project_id=?", NOW, WP)
        self.ok("work_project.delete", {"confirm_name": WP})
        for name, params in (("work_project.rename", {"name": "x"}), ("work_project.archive", {}), ("work_project.end", {"reason": "r"}), ("work_project.pause", {}), ("work_project.continue", {}),
                             ("work_project.delete", {"confirm_name": WP})):
            with self.subTest(intent=name):
                self.assertEqual("That project is not known to you.", self.refused(name, params))
        again = self.ok("work_project.recover")
        self.assertEqual("ENDED", again["state"])
        row = self.row()
        self.assertEqual(("ENDED", None, NOW), (row["state"], row["deleted_at"], row["closed_at"]))
        self.assertIn("A person recovered the project. It is back in the state it had.", self.thread())
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='WORK_PROJECT_RECOVERED'")))
        self.assertIn("not deleted", self.refused("work_project.recover"))

    def test_recover_works_until_the_purge_date_and_is_refused_after_it(self) -> None:
        self.ok("work_project.delete", {"confirm_name": WP})
        self.clock.advance(days=89, hours=23)
        self.assertEqual("ACTIVE", self.ok("work_project.recover")["state"])
        self.ok("work_project.delete", {"confirm_name": WP})
        self.clock.advance(days=91)
        message = self.refused("work_project.recover")
        self.assertEqual("This project is past its recovery date and is waiting to be purged, so it cannot be recovered. Nothing was changed.", message)
        self.assertEqual("DELETED", self.pstate())


class ListTests(ProjectWorld):
    """The deleted list, the roles, and the list's member counts."""

    def make(self, text: str = "Tidy the docs") -> str:
        project = self.begin(text=text)["work_project_id"]
        self.assertEqual(200, self.intent("alice-phone", "work_project.end", project, reason="Done")[0])      # (ends the request; a project with live work cannot be deleted)
        return project

    def delete(self, project: str, device: str = "alice-phone", name: str = "Tidy the docs") -> tuple[int, dict]:
        return self.intent(device, "work_project.delete", project, confirm_name=name)

    def backdate(self, project: str, days: int) -> None:
        """Pretend the project was deleted ``days`` days ago (the sign-in tokens of a test world do not outlive a moved clock, so the date moves instead)."""
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET deleted_at=? WHERE work_project_id=?", ((datetime.now(UTC) - timedelta(days=days)).isoformat(timespec="seconds"), project))
            connection.commit()

    def listed(self, device: str, state: str | None = None) -> list[dict]:
        status, body = self.read(device, "/api/v1/work-projects" + ("" if state is None else f"?state={state}"))
        self.assertEqual(200, status, body)
        return body["work_projects"]

    def test_a_deleted_project_is_found_only_by_its_owner_and_an_administrator(self) -> None:
        project = self.make()
        self.share(project, "Bob", "collaborator")
        status, body = self.delete(project)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([], self.listed("alice-phone"), "it leaves the ordinary list")
        self.assertEqual([], self.listed("root-phone"))
        deleted = self.listed("alice-phone", "deleted")
        self.assertEqual([project], [item["work_project_id"] for item in deleted])
        self.assertTrue(deleted[0]["purge_on"] and deleted[0]["recoverable"] and deleted[0]["deleted_at"])
        self.assertEqual("DELETED", deleted[0]["state"])
        self.assertEqual([project], [item["work_project_id"] for item in self.listed("root-phone", "deleted")], "an administrator sees every deleted project")
        self.assertEqual([], self.listed("bob-phone", "deleted"), "a member who is not the owner does not")
        self.assertEqual([], self.listed("dana-phone", "deleted"))
        for device in ("alice-phone", "bob-phone", "root-phone"):
            status, body = self.read(device, f"/api/v1/work-projects/{project}")
            self.assertEqual(404, status, (device, body))
        for path in ("messages", "instructions", "activity"):
            status, _body = self.read("bob-phone", f"/api/v1/work-projects/{project}/{path}")
            self.assertEqual(404, status, path)
        status, body = self.try_intent("bob-phone", "work_project.recover", project)
        self.assertEqual(404, status, body)
        self.assertEqual("DELETED", self.sql("SELECT state FROM work_projects")[0][0])

    def test_only_the_option_deleted_exists(self) -> None:
        for path in ("/api/v1/work-projects?state=archived", "/api/v1/work-projects?state=", "/api/v1/work-projects?kind=deleted"):
            status, body = self.read("alice-phone", path)
            self.assertEqual(400, status, (path, body))

    def test_the_owner_recovers_and_a_wrong_name_changes_nothing(self) -> None:
        project = self.make()
        status, body = self.delete(project, name="Tidy")
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual("ENDED", self.sql("SELECT state FROM work_projects")[0][0])
        self.delete(project)
        status, body = self.intent("alice-phone", "work_project.recover", project)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(("ENDED", None), self.sql("SELECT state,deleted_at FROM work_projects")[0])
        self.assertEqual([project], [item["work_project_id"] for item in self.listed("alice-phone")])

    def test_recover_after_the_date_is_refused_and_the_list_says_so(self) -> None:
        project = self.make()
        self.delete(project)
        self.backdate(project, 91)
        status, body = self.intent("alice-phone", "work_project.recover", project)
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertIn("past its recovery date", json.dumps(body))
        item, = self.listed("alice-phone", "deleted")
        self.assertFalse(item["recoverable"])

    def test_a_project_with_live_work_cannot_be_archived_or_deleted_from_the_page(self) -> None:
        project = self.begin()["work_project_id"]
        for name, params, action in (("work_project.archive", {}, "archive"), ("work_project.delete", {"confirm_name": "Tidy the docs"}, "delete")):
            status, body = self.intent("alice-phone", name, project, **params)
            self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
            self.assertIn(f"End the project to stop them, then {action} it.", json.dumps(body))
        self.assertEqual("ACTIVE", self.sql("SELECT state FROM work_projects")[0][0])

    def test_the_list_shows_archived_projects_and_how_many_members_each_has(self) -> None:
        project = self.make()
        self.assertEqual(1, self.listed("alice-phone")[0]["member_count"])
        self.share(project, "Bob", "viewer")
        self.assertEqual(200, self.intent("alice-phone", "work_project.archive", project)[0])
        item, = self.listed("alice-phone")
        self.assertEqual(("ARCHIVED", 2), (item["state"], item["member_count"]))
        self.assertEqual("ARCHIVED", self.listed("bob-phone")[0]["state"])


class RoleTests(ProjectWorld):
    """Archive, unarchive, delete and recover need the owner (or an administrator); automation is refused; a non-member is told the project is not known."""

    INTENTS = {
        "work_project.archive": lambda w: {},
        "work_project.unarchive": lambda w: {},
        "work_project.delete": lambda w: {"confirm_name": "Tidy the docs"},
        "work_project.recover": lambda w: {},
    }
    BEFORE = {"work_project.archive": ("ENDED", None), "work_project.unarchive": ("ARCHIVED", None), "work_project.delete": ("ENDED", None), "work_project.recover": ("DELETED", "2099-01-01T00:00:00+00:00")}

    def prepare(self, project: str, name: str) -> None:
        state, deleted_at = self.BEFORE[name]
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state=?,deleted_at=? WHERE work_project_id=?", (state, deleted_at, project))
            connection.commit()

    def test_each_intent_by_role(self) -> None:
        project = self.begin()["work_project_id"]
        self.assertEqual(200, self.intent("alice-phone", "work_project.end", project, reason="Done")[0])
        self.share(project, "Bob", "viewer")
        for name, params in self.INTENTS.items():
            for role in ("viewer", "collaborator", "owner"):
                with self.subTest(intent=name, role=role):
                    if role != "owner":
                        self.prepare(project, "work_project.archive")      # (an ended project: members can be changed)
                        self.share(project, "Bob", role)
                    self.prepare(project, name)
                    if role == "owner":
                        status, body = self.try_intent("alice-phone", name, project, params(self))
                    else:
                        status, body = self.try_intent("bob-phone", name, project, params(self))
                    if name == "work_project.recover" and role != "owner":
                        self.assertEqual(404, status, (name, role, body))      # (a deleted project is not known to a member who is not the owner)
                    elif role == "owner":
                        self.assertEqual(200, status, (name, role, body))
                    else:
                        self.assertEqual(403, status, (name, role, body))
                        self.assertIn("does not allow that", json.dumps(body))
            with self.subTest(intent=name, role="administrator"):
                self.prepare(project, name)
                self.assertEqual(200, self.try_intent("root-phone", name, project, params(self))[0], name)
            with self.subTest(intent=name, role="non-member"):
                self.prepare(project, name)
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

    def test_the_intents_are_bound_to_the_state_shown(self) -> None:
        project = self.begin()["work_project_id"]
        self.assertEqual(200, self.intent("alice-phone", "work_project.end", project, reason="Done")[0])
        _s, _h, reading = self.get(f"/api/v1/intents/precondition?type=work_project.archive&target={project}", self.people["alice-phone"])
        self.assertEqual(200, self.intent("alice-phone", "work_project.archive", project)[0])
        envelope = self.service.new_envelope("work_project.archive", project, {}, idempotency_key="stale-archive", precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["alice-phone"])
        self.assertEqual(412, status, body)
        envelope = self.service.new_envelope("work_project.unarchive", project, {}, idempotency_key="no-digest-unarchive")
        status, _h, body = self.post(envelope, self.people["alice-phone"])
        self.assertEqual(400, status, "a human decision needs its precondition digest")


class SharingTests(ProjectWorld):
    def test_the_members_are_named_in_the_read_and_an_account_is_found_by_its_exact_name_or_id(self) -> None:
        project = self.begin()["work_project_id"]
        status, body = self.intent("alice-phone", "work_project.member_set", project, member_id="Bob", role="collaborator")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(self.account_ids["Bob"], body["result"]["member_id"], "the name was resolved to the account id")
        self.assertEqual([(self.account_ids["Bob"], "collaborator")], self.sql("SELECT member_id,role FROM work_project_members WHERE role<>'owner'"))
        status, body = self.intent("alice-phone", "work_project.member_set", project, member_id=self.account_ids["Dana"], role="viewer")
        self.assertEqual("SUCCEEDED", body.get("outcome"), body)
        for device in ("alice-phone", "bob-phone", "dana-phone"):      # every member sees who is in the project
            shown = self.read(device, f"/api/v1/work-projects/{project}")[1]["work_project"]
            self.assertEqual([("Alice", "owner"), ("Bob", "collaborator"), ("Dana", "viewer")], [(item["name"], item["role"]) for item in shown["members"]], device)
            self.assertEqual(self.account_ids["Alice"], shown["members"][0]["member_id"])
        self.assertEqual(3, self.read("alice-phone", "/api/v1/work-projects")[1]["work_projects"][0]["member_count"])

    def test_an_unknown_or_partial_name_gets_the_one_not_known_answer_and_no_account_is_listed(self) -> None:
        project = self.begin()["work_project_id"]
        answers = set()
        for typed in ("Bo", "bob2", "Nobody", "ac-0123456789abcdef", "*", "%"):
            status, body = self.intent("alice-phone", "work_project.member_set", project, member_id=typed, role="viewer")
            self.assertNotEqual("SUCCEEDED", body.get("outcome"), (typed, body))
            answers.add(body["error"]["message"])
            for name in ("Alice", "Bob", "Dana", "Root"):
                self.assertNotIn(name, json.dumps(body), "the answer never names an account")
        self.assertEqual(1, len(answers), answers)
        self.assertIn("not known to the controller", next(iter(answers)))
        self.assertEqual([], self.sql("SELECT 1 FROM work_project_members WHERE role<>'owner'"))

    def test_only_the_owner_changes_members(self) -> None:
        project = self.begin()["work_project_id"]
        self.share(project, "Bob", "collaborator")
        status, body = self.try_intent("bob-phone", "work_project.member_set", project, {"member_id": "Dana", "role": "viewer"})
        self.assertEqual(403, status, body)
        status, body = self.try_intent("bob-phone", "work_project.member_remove", project, {"member_id": self.account_ids["Bob"]})
        self.assertEqual(403, status, body)
        status, body = self.try_intent("dana-phone", "work_project.member_set", project, {"member_id": "Dana", "role": "viewer"})
        self.assertEqual(404, status, body)
        status, body = self.intent("alice-phone", "work_project.member_remove", project, member_id=self.account_ids["Bob"])
        self.assertEqual(True, body["result"]["removed"], body)

    def test_the_role_owner_is_refused_before_anything_runs(self) -> None:
        project = self.begin()["work_project_id"]
        status, body = self.intent("alice-phone", "work_project.member_set", project, member_id="Bob", role="owner")
        self.assertEqual(400, status, body)
        self.assertIn("viewer or collaborator", json.dumps(body))


# ============================================================================================ tester probes (FC-32.1a verification pass)
class TesterAuthorityTests(ProjectWorld):
    """Owner-only intents, by every role the contract names: a collaborator, a viewer, a viewer whose account is disabled (blocked), a non-member and an automation principal are refused,
    nothing changes; the owner and an administrator are allowed.  Rename and the member changes are included (archive, unarchive, delete and recover are in RoleTests)."""

    def prepare_state(self, name: str, project: str) -> None:
        state, deleted_at = {"work_project.rename": ("ACTIVE", None), "work_project.member_set": ("ACTIVE", None), "work_project.member_remove": ("ACTIVE", None),
                             "work_project.archive": ("ENDED", None), "work_project.unarchive": ("ARCHIVED", None), "work_project.delete": ("ENDED", None),
                             "work_project.recover": ("DELETED", "2099-01-01T00:00:00+00:00")}[name]
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state=?,deleted_at=?,name='Tidy the docs' WHERE work_project_id=?", (state, deleted_at, project))
            connection.commit()

    def snapshot(self, project: str) -> tuple:
        return (self.sql("SELECT name,state,deleted_at FROM work_projects WHERE work_project_id=?", project),
                self.sql("SELECT member_id,role FROM work_project_members WHERE work_project_id=? ORDER BY member_id", project))

    def params_for(self, name: str) -> dict:
        return {"work_project.rename": {"name": "Renamed by someone else"}, "work_project.member_set": {"member_id": "Dana", "role": "viewer"},
                "work_project.member_remove": {"member_id": None}, "work_project.delete": {"confirm_name": "Tidy the docs"}}.get(name, {})

    def test_every_owner_only_intent_refuses_collaborator_viewer_blocked_and_non_member(self) -> None:
        project = self.begin()["work_project_id"]
        self.assertEqual(200, self.intent("alice-phone", "work_project.end", project, reason="Done")[0])
        bob = self.account_ids["Bob"]
        for name in ("work_project.rename", "work_project.member_set", "work_project.member_remove", "work_project.archive", "work_project.unarchive", "work_project.delete", "work_project.recover"):
            params = dict(self.params_for(name))
            if name == "work_project.member_remove":
                params["member_id"] = bob      # (Bob is a member in every role below except the non-member's, where the target is still Bob)
            for role in ("collaborator", "viewer", "blocked", "non-member"):
                with self.subTest(intent=name, who=role):
                    self.prepare_state("work_project.archive", project)      # (an ended project: a member can be added; a deleted one is not known to its members)
                    self.share(project, "Bob", "collaborator" if role == "collaborator" else "viewer")
                    self.prepare_state(name, project)
                    if role == "blocked":
                        self.accounts.set_state("Bob", "disabled", actor="test")
                    before = self.snapshot(project)
                    device = "dana-phone" if role == "non-member" else "bob-phone"
                    status, body = self.try_intent(device, name, project, params)
                    self.assertGreaterEqual(status, 400, (name, role, body))
                    self.assertNotEqual("SUCCEEDED", body.get("outcome"), (name, role, body))
                    self.assertEqual(before, self.snapshot(project), (name, role, "a refused change must not write"))
                    self.accounts.set_state("Bob", "active", actor="test")

    def test_the_owner_and_an_administrator_are_allowed_each_owner_only_intent(self) -> None:
        project = self.begin()["work_project_id"]
        self.assertEqual(200, self.intent("alice-phone", "work_project.end", project, reason="Done")[0])      # (no unfinished request: archive and delete need none)
        for name in ("work_project.rename", "work_project.member_set", "work_project.archive", "work_project.unarchive", "work_project.delete", "work_project.recover"):
            for device in ("alice-phone", "root-phone"):
                with self.subTest(intent=name, who=device):
                    self.prepare_state(name, project)
                    status, body = self.try_intent(device, name, project, self.params_for(name))
                    self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), (name, device, body))

    def test_automation_is_refused_for_rename_member_set_and_member_remove(self) -> None:
        project = self.begin()["work_project_id"]
        for name, params in (("work_project.rename", {"name": "Robot name"}), ("work_project.member_set", {"member_id": "Dana", "role": "viewer"}),
                             ("work_project.member_remove", {"member_id": self.account_ids["Bob"]})):
            with self.subTest(intent=name):
                status, _h, reading = self.get(f"/api/v1/intents/precondition?type={name}&target={project}", self.people["alice-phone"])
                envelope = self.service.new_envelope(name, project, params, idempotency_key="robot-" + name, precondition_digest=reading["precondition_digest"])
                status, _h, body = self.post(envelope, self.robot_token)
                self.assertEqual(403, status, (name, body))
        self.assertEqual("Tidy the docs", self.sql("SELECT name FROM work_projects")[0][0])

    def test_an_unknown_name_and_an_unknown_id_and_a_wrong_case_name_give_the_same_answer(self) -> None:
        project = self.begin()["work_project_id"]
        answers = []
        for typed in ("Nobody Here", "ac-0123456789abcdef", "Nobody_Here", "ac-fedcba9876543210"):
            status, body = self.try_intent("alice-phone", "work_project.member_set", project, {"member_id": typed, "role": "viewer"})
            answers.append((status, json.dumps(body.get("error"), sort_keys=True)))
        self.assertEqual(1, len(set(answers)), answers)
        self.assertEqual([], self.sql("SELECT 1 FROM work_project_members WHERE role<>'owner'"))


class TesterRecoverBoundaryTests(LifecycleWorld):
    """Recover at exactly deleted_at + retention_days, and one second before and after (the clock is passed to WorkProjects directly)."""

    def test_recover_one_second_before_is_allowed_and_at_and_after_the_date_are_refused(self) -> None:
        from forgecommand.projects import WorkProjects, WorkProjectError
        deleted = datetime(2026, 10, 1, 9, 0, 0, tzinfo=UTC)
        due = deleted + timedelta(days=90)
        for moment, allowed in ((due - timedelta(seconds=1), True), (due, False), (due + timedelta(seconds=1), False)):
            with self.subTest(at=moment.isoformat(), allowed=allowed):
                self.raw("UPDATE work_projects SET state='DELETED',deleted_at=?,retention_days=90 WHERE work_project_id=?", deleted.isoformat(timespec="seconds"), WP)
                self.raw("INSERT INTO work_project_events(work_project_id,kind,detail_json,actor,intent_id,created_at) VALUES(?,'STATE','{\"from\":\"ENDED\",\"to\":\"DELETED\",\"action\":\"delete\"}','alice','none',?)", WP, NOW)
                store = WorkProjects(self.db, clock=lambda moment=moment: moment)
                if allowed:
                    result = store.recover(WP, "alice")
                    self.assertEqual("ENDED", result["state"])
                    self.assertEqual(("ENDED", None), (self.pstate(), self.row()["deleted_at"]))
                else:
                    with self.assertRaisesRegex(WorkProjectError, "past its recovery date"):
                        store.recover(WP, "alice")
                    self.assertEqual("DELETED", self.pstate())


class TesterDeletedReadTests(ProjectWorld):
    """A former viewer gets "not found" on every read of a deleted project; an unknown ?state= value is refused (only deleted exists)."""

    def test_a_former_viewer_gets_not_found_on_every_read_and_state_values_are_strict(self) -> None:
        project = self.begin()["work_project_id"]
        self.share(project, "Bob", "viewer")
        self.assertEqual(200, self.intent("alice-phone", "work_project.end", project, reason="Done")[0])
        self.assertEqual(200, self.intent("alice-phone", "work_project.delete", project, confirm_name="Tidy the docs")[0])
        for path in (f"/api/v1/work-projects/{project}", f"/api/v1/work-projects/{project}/messages", f"/api/v1/work-projects/{project}/activity", f"/api/v1/work-projects/{project}/instructions"):
            status, body = self.read("bob-phone", path)
            self.assertEqual(404, status, (path, body))
        for value in ("ENDED", "DELETED", "all", "deleted,ended"):
            status, body = self.read("alice-phone", f"/api/v1/work-projects?state={value}")
            self.assertEqual(400, status, (value, body))
        for device in ("alice-phone", "root-phone"):      # the owner and an administrator see it only in the deleted list, never by its own reads
            for path in (f"/api/v1/work-projects/{project}/messages", f"/api/v1/work-projects/{project}/activity", f"/api/v1/work-projects/{project}/instructions"):
                status, body = self.read(device, path)
                self.assertEqual(404, status, (device, path, body))
        status, body = self.read("alice-phone", "/api/v1/work-projects?state=deleted")
        self.assertEqual([project], [item["work_project_id"] for item in body["work_projects"]])


class TesterArchivedTaskRetryTests(LifecycleWorld):
    """A step of an archived project that a person asks to retry (task.retry) is not started: either the request is refused in the archived words, or the step is not made ready and
    cannot be dispatched."""

    def test_task_retry_of_a_step_in_an_archived_project_does_not_start_it(self) -> None:
        from forgecommand.project_holds import ProjectPaused
        from forgecommand.task_holds import TaskHeld
        self.ok("work_project.archive")
        self.set_state("T2", "BLOCKED")      # (retry applies only to BLOCKED, BLOCKED_REMOTE_CONNECTIVITY, REWORK and STALLED)
        outcome = self.control("task.retry", "T2", {"reason": "Try again"})
        if outcome["outcome"] == "FAILED":
            self.assertIn(ARCHIVED, outcome["error"]["message"])
        else:
            self.assertNotIn("T2", self.controller.refresh_ready(), "a retried step of an archived project is not made ready")
            with self.assertRaises((TaskHeld, ProjectPaused)):
                self.controller.dispatch_task("T2")
        self.assertEqual(0, self.attempts("T2"))


class TesterDeleteNameTests(LifecycleWorld):
    """Delete with a wrong-case or whitespace-padded name changes nothing (test plan, FC-32.1a).  The padded case records a product defect when it fails."""

    def test_delete_with_a_wrong_case_name_changes_nothing(self) -> None:
        self.raw("UPDATE work_projects SET name='Tidy the docs' WHERE work_project_id=?", WP)
        self.assertNotEqual("SUCCEEDED", self.life("work_project.delete", {"confirm_name": "tidy the docs"}).get("outcome"))
        self.assertEqual(("ACTIVE", None), (self.pstate(), self.row()["deleted_at"]))

    def test_delete_with_a_whitespace_padded_name_changes_nothing(self) -> None:
        self.raw("UPDATE work_projects SET name='Tidy the docs' WHERE work_project_id=?", WP)
        for padded in ("  Tidy the docs", "Tidy the docs  ", "\tTidy the docs\n"):
            with self.subTest(typed=padded):
                self.raw("UPDATE work_projects SET state='ACTIVE',deleted_at=NULL WHERE work_project_id=?", WP)
                self.assertNotEqual("SUCCEEDED", self.life("work_project.delete", {"confirm_name": padded}).get("outcome"))
        self.assertEqual(("ACTIVE", None), (self.pstate(), self.row()["deleted_at"]))


class TesterStaleAndReplayTests(ProjectWorld):
    """Each new intent with an old precondition digest gets 412 and changes nothing; the same idempotency key sent again is a replay, not a second change (over HTTP, as the page sends)."""

    def digest(self, name: str, project: str, device: str = "alice-phone") -> str:
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type={name}&target={project}", self.people[device])
        self.assertEqual(200, status, reading)
        return reading["precondition_digest"]

    def send(self, name: str, project: str, params: dict, key: str, digest: str, device: str = "alice-phone") -> tuple[int, dict]:
        envelope = self.service.new_envelope(name, project, params, idempotency_key=key, precondition_digest=digest)
        status, _h, body = self.post(envelope, self.people[device])
        return status, body

    def ended_project(self) -> str:
        project = self.begin()["work_project_id"]
        self.assertEqual(200, self.intent("alice-phone", "work_project.end", project, reason="Done")[0])
        return project

    def test_a_stale_digest_gets_412_and_changes_nothing_for_each_new_intent(self) -> None:
        project = self.ended_project()
        # archive: read at ENDED, then archived by a fresh digest, then the stale read is sent
        stale = self.digest("work_project.archive", project)
        self.assertEqual(200, self.intent("alice-phone", "work_project.archive", project)[0])
        status, body = self.send("work_project.archive", project, {}, "stale-archive", stale)
        self.assertEqual(412, status, body)
        self.assertEqual("ARCHIVED", self.sql("SELECT state FROM work_projects")[0][0])
        # unarchive: read at ARCHIVED, unarchived by a fresh digest, then the stale read is sent
        stale = self.digest("work_project.unarchive", project)
        self.assertEqual(200, self.intent("alice-phone", "work_project.unarchive", project)[0])
        status, body = self.send("work_project.unarchive", project, {}, "stale-unarchive", stale)
        self.assertEqual(412, status, body)
        self.assertEqual("ENDED", self.sql("SELECT state FROM work_projects")[0][0])
        # delete: read at ENDED under the old name, renamed by a fresh write, then the stale read is sent with the old name
        stale = self.digest("work_project.delete", project)
        self.assertEqual(200, self.intent("alice-phone", "work_project.rename", project, name="Renamed meanwhile")[0])
        status, body = self.send("work_project.delete", project, {"confirm_name": "Tidy the docs"}, "stale-delete", stale)
        self.assertEqual(412, status, body)
        self.assertEqual(("ENDED", None, "Renamed meanwhile"), self.sql("SELECT state,deleted_at,name FROM work_projects")[0])
        # recover: read while deleted, recovered by a fresh digest, then the stale read is sent
        self.assertEqual(200, self.intent("alice-phone", "work_project.delete", project, confirm_name="Renamed meanwhile")[0])
        stale = self.digest("work_project.recover", project)
        self.assertEqual(200, self.intent("alice-phone", "work_project.recover", project)[0])
        status, body = self.send("work_project.recover", project, {}, "stale-recover", stale)
        self.assertEqual(412, status, body)
        self.assertEqual(("ENDED", None), self.sql("SELECT state,deleted_at FROM work_projects")[0])

    def test_the_same_key_sent_again_is_a_replay_and_changes_nothing_twice(self) -> None:
        project = self.ended_project()
        digest = self.digest("work_project.archive", project)
        status, body = self.send("work_project.archive", project, {}, "replay-archive-1", digest)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        status, again = self.send("work_project.archive", project, {}, "replay-archive-1", digest)
        self.assertEqual(200, status, again)
        self.assertEqual((True, "SUCCEEDED"), (again.get("idempotent_replay"), again.get("outcome")), again)
        self.assertEqual(body["intent_id"], again["intent_id"], "the same intent, not a second one")
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM work_project_events WHERE kind='STATE' AND detail_json LIKE '%ARCHIVED%'")[0][0])      # (the end before it wrote its own STATE event)
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM audit_events WHERE event_type='WORK_PROJECT_ARCHIVED'")[0][0])
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM project_messages WHERE body LIKE 'A person archived the project%'")[0][0])


if __name__ == "__main__":
    unittest.main()
