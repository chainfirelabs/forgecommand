"""FC-32.1b (D-093): what a work project was started on (its subject), who may be told which group it was, and the links that follow the group.

* The subject (a repository, a repository group or a new project) comes from the project's first request and is set once: the trigger refuses any later change.  A project that has none is filled in from its
  earliest request file when that file says (never guessed), and otherwise stays "not recorded".
* A reader who may not see the group (an administrator sees every group; a person sees the groups they may ask for work across) is told ``A repository group`` and nothing else: no id, no label, no member.
  The same answer is given for a group that was deleted or made again.
* The links of a group project follow the group: a repository added to the group is linked, one removed is unlinked only when the group had linked it, a deleted or replaced group ends the following with
  one message and unlinks nothing.  The step is idempotent and bounded, respects the limit on links, and is a record only: it adds no access.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
import unittest.mock
import uuid
from contextlib import closing

from forgecommand import project_messages as pm
from forgecommand import projects
from forgecommand.groups import Groups
from forgecommand.project_messages import WORDING
from forgecommand.projects import HIDDEN_GROUP, Subject, WorkProjects, new_id, subject_of
from forgecommand.request_flow import SCHEMA, _write
from tests import fast_fixtures
from tests.account_world import SECOND
from tests.group_world import FOURTH, GROUP, THIRD
from tests.intent_world import REPOSITORY
from tests.test_work_projects import ProjectWorld

LABEL = "Example group"
ALICE = "alice-phone"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SubjectOfTests(unittest.TestCase):
    def test_a_request_file_gives_its_subject_and_a_file_that_does_not_say_gives_none(self) -> None:
        group = {"group_id": "example-group", "created_event": 7, "members": ["a/b"]}
        self.assertEqual(Subject("group", "example-group", 7), subject_of({"group": group, "repository_id": None}))
        self.assertEqual(Subject("new", "my-notes"), subject_of({"new_project": "my-notes", "repository_id": "local/my-notes"}))
        self.assertEqual(Subject("repository", "example/example-project"), subject_of({"repository_id": "example/example-project", "new_project": None}))
        for unknown in (None, {}, {"repository_id": None}, {"repository_id": ""}, {"new_project": ""}, {"group": None, "repository_id": None}):
            with self.subTest(unknown=unknown):
                self.assertIsNone(subject_of(unknown))

    def test_a_group_record_that_cannot_be_read_is_never_turned_into_a_repository(self) -> None:
        for bad in ({"group_id": "Example Group", "created_event": 1}, {"group_id": "g", "created_event": 0}, {"group_id": "g", "created_event": True}, {"group_id": "g"}, {"created_event": 3}, "g"):
            with self.subTest(bad=bad):
                self.assertIsNone(subject_of({"group": bad, "repository_id": "example/example-project"}))


class DocTests(unittest.TestCase):
    def test_the_contract_says_what_the_code_does(self) -> None:
        from pathlib import Path
        from forgecommand import ui_layouts
        doc = " ".join((Path(__file__).resolve().parents[1] / "docs" / "contracts" / "work-projects-v1.md").read_text(encoding="utf-8").split())
        self.assertIn(f"`{HIDDEN_GROUP}`", doc)
        self.assertIn(f"| Group-follow step | {projects.FOLLOW_PROJECTS_PER_PASS} projects and {projects.FOLLOW_CHANGES_PER_PASS} link changes in a pass |", doc)
        self.assertIn(f"| Subject recording | {pm.SUBJECTS_PER_PASS} projects looked at in a pass |", doc)
        self.assertIn(f"| Sidebar folders | {ui_layouts.MAX_FOLDERS} folders; {ui_layouts.MAX_FOLDER_PROJECTS} projects in a folder and {ui_layouts.MAX_FOLDERED_PROJECTS:,} in all; a name of 1 to {ui_layouts.FOLDER_NAME_MAX} characters |", doc)
        for kind in projects.SUBJECT_KINDS:
            self.assertIn(f"`{kind}`", doc)
        self.assertEqual(("repository", "group", "new"), projects.SUBJECT_KINDS)
        self.assertEqual(("ACTIVE", "COMPLETED", "ENDED"), projects.FOLLOW_STATES)
        self.assertIn("Only `ACTIVE`, `COMPLETED` and `ENDED` projects are followed", doc)


class SubjectWorld(ProjectWorld):
    """Alice owns every repository and may ask across the group; Bob may edit only the first; Dana has no access; Root is an administrator.  The group has the first two repositories."""

    EXTRA_REPOSITORIES = (SECOND, THIRD, FOURTH)

    def setUp(self) -> None:
        super().setUp()
        for repository in (THIRD, FOURTH):
            self.accounts.set_owner(repository, "Alice", actor="test")
        self.groups = Groups(self.db)
        self.groups.create(GROUP, LABEL, actor="test")
        self.groups.set_members(GROUP, [REPOSITORY, SECOND], add=True, actor="test")
        self.projector = self.service.project_projector
        self.alice = self.account_ids["Alice"]

    # ---- records, as the controller would have written them
    def write_request(self, **fields: object) -> tuple[str, dict]:
        request_id = "rq-" + uuid.uuid4().hex[:16]
        record = {"schema": SCHEMA, "request_id": request_id, "principal_id": ALICE, "text": "Rename the shared field", "risk": "LOW", "repository_id": None, "created_at": "2026-01-01T00:00:00+00:00",
                  "state": "PLAN_READY", "state_at": "2026-01-01T00:00:00+00:00", "kind": "WORK", "history": [], **fields}
        flow = self.service._requests()
        flow._directory(create=True)
        _write(flow._path(request_id), record, replace=False)
        return request_id, record

    def audit_row(self, event_type: str, **details: object) -> int:
        with self.db.transaction() as connection:
            return self.db.audit(connection, actor="controller", event_type=event_type, reason="test", controller_version="test", policy_version="test", details=dict(details))

    def begin_on(self, *, confirm: bool = True, **fields: object) -> str:
        """A project whose first request is the one given (a request across the group by default), submitted as the controller does, and, with ``confirm``, projected after its plan was confirmed."""
        if "group" not in fields and "repository_id" not in fields and "new_project" not in fields:
            fields["group"] = self.groups.snapshot(GROUP)
        request_id, record = self.write_request(**fields)
        project = new_id()
        self.store.register_submitted(request_id, project, record["text"], self.alice, ALICE, subject=subject_of(record))
        if confirm:
            self.audit_row("REQUEST_CONFIRMED", request_id=request_id, objective_plan_id="plan-" + request_id)
            self.projector.run_once()
        return project

    def sql_row(self, statement: str, *args: object) -> list[sqlite3.Row]:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            return connection.execute(statement, args).fetchall()

    def subject_row(self, project: str) -> tuple:
        return tuple(self.sql("SELECT subject_kind,subject_ref,subject_group_event FROM work_projects WHERE work_project_id=?", project)[0])

    def links(self, project: str) -> list[str]:
        return WorkProjects(self.db).current_repositories(project)      # (sorted by repository id)

    def link_rows(self, project: str) -> list[tuple]:
        return self.sql("SELECT repository_id,kind,source,actor FROM work_project_repositories WHERE work_project_id=? ORDER BY event_id", project)

    def thread(self, project: str) -> list[str]:
        return [body for (body,) in self.sql("SELECT body FROM project_messages WHERE work_project_id=? ORDER BY seq", project)]

    def follow_messages(self, project: str) -> list[str]:
        return [body for body in self.thread(project) if "repository group" in body.lower()]

    def raw(self, statement: str, *args: object) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute(statement, args)
            connection.commit()

    def shown(self, device: str, project: str) -> dict:
        status, body = self.read(device, f"/api/v1/work-projects/{project}")
        self.assertEqual(200, status, body)
        return body["work_project"]


class RecordingTests(SubjectWorld):
    def test_a_project_started_on_a_group_records_the_group_its_id_and_its_incarnation(self) -> None:
        project = self.begin_on(confirm=False)
        self.assertEqual(("group", GROUP, self.groups.snapshot(GROUP)["created_event"]), self.subject_row(project))

    def test_a_project_started_on_a_repository_or_as_a_new_project_records_that(self) -> None:
        self.assertEqual(("repository", REPOSITORY, None), self.subject_row(self.begin_on(confirm=False, repository_id=REPOSITORY)))
        self.assertEqual(("new", "my-notes", None), self.subject_row(self.begin_on(confirm=False, new_project="my-notes", repository_id="local/my-notes")))

    def test_a_submit_over_http_records_the_repository_and_the_read_shows_it(self) -> None:
        project = self.begin()["work_project_id"]
        self.assertEqual(("repository", REPOSITORY, None), self.subject_row(project))
        self.assertEqual({"kind": "repository", "label": REPOSITORY}, self.shown(ALICE, project)["subject"])
        listed = self.read(ALICE, "/api/v1/work-projects")[1]["work_projects"]
        self.assertEqual({"kind": "repository", "label": REPOSITORY}, listed[0]["subject"])

    def test_a_request_that_does_not_say_yet_records_nothing_and_the_read_says_not_recorded(self) -> None:
        project = self.begin_on(confirm=False, repository_id=None, state="SORTING", kind="UNDECIDED")
        self.assertEqual((None, None, None), self.subject_row(project))
        self.assertIsNone(self.shown(ALICE, project)["subject"])

    def test_the_subject_is_set_once_and_the_trigger_refuses_every_later_change(self) -> None:
        project = self.begin_on(confirm=False)
        before = self.subject_row(project)
        for assignment in ("subject_kind='repository',subject_ref='example/example-project',subject_group_event=NULL", "subject_ref='other-group'", "subject_group_event=99",
                           "subject_kind=NULL,subject_ref=NULL,subject_group_event=NULL"):
            with self.subTest(assignment=assignment), self.assertRaisesRegex(sqlite3.DatabaseError, "set once and never changes|CHECK constraint"):
                self.raw(f"UPDATE work_projects SET {assignment} WHERE work_project_id=?", project)
        self.assertEqual(before, self.subject_row(project))
        self.raw("UPDATE work_projects SET name='Renamed' WHERE work_project_id=?", project)      # (everything else about the project changes as before)
        self.raw("UPDATE work_projects SET subject_kind='group',subject_ref=?,subject_group_event=? WHERE work_project_id=?", before[1], before[2], project)      # (the same value is not a change)

    def test_the_columns_hold_together(self) -> None:
        for assignment in ("subject_kind='group',subject_ref='g'", "subject_kind='repository',subject_ref='r',subject_group_event=3", "subject_kind='other',subject_ref='r'", "subject_kind='new'",
                           "subject_ref='r'", "subject_group_event=2", "subject_kind='new',subject_ref=''"):
            project = self.begin_on(confirm=False, repository_id=None, state="SORTING", kind="UNDECIDED")
            with self.subTest(assignment=assignment), self.assertRaises(sqlite3.IntegrityError):
                self.raw(f"UPDATE work_projects SET {assignment} WHERE work_project_id=?", project)


class BackfillTests(SubjectWorld):
    def test_an_older_project_is_filled_in_from_its_earliest_readable_request(self) -> None:
        request_id, record = self.write_request(repository_id=REPOSITORY, state="CONFIRMED")
        project = new_id()
        self.store.register_submitted(request_id, project, record["text"], self.alice, ALICE)      # (as a project made before schema 75: no subject)
        self.assertEqual((None, None, None), self.subject_row(project))
        later, _ = self.write_request(repository_id=SECOND, state="CONFIRMED")
        self.store.register_submitted(later, project, "A later request", self.alice, ALICE)
        self.assertEqual(1, self.projector.run_once()["subjects"])
        self.assertEqual(("repository", REPOSITORY, None), self.subject_row(project), "the earliest request decides, not a later one")
        self.assertNotIn("subjects", self.projector.run_once(), "a recorded project is not looked at again")

    def test_a_group_request_is_backfilled_with_its_incarnation(self) -> None:
        snapshot = self.groups.snapshot(GROUP)
        request_id, record = self.write_request(group=snapshot, state="CONFIRMED")
        project = new_id()
        self.store.register_submitted(request_id, project, record["text"], self.alice, ALICE)
        self.projector.run_once()
        self.assertEqual(("group", GROUP, snapshot["created_event"]), self.subject_row(project))

    def test_nothing_is_guessed_a_request_that_is_still_being_sorted_is_looked_at_again_and_one_that_ended_without_saying_is_not(self) -> None:
        request_id, record = self.write_request(state="SORTING", kind="UNDECIDED")
        project = new_id()
        self.store.register_submitted(request_id, project, record["text"], self.alice, ALICE)
        self.projector.run_once()
        self.assertEqual((None, None, None), self.subject_row(project))
        flow = self.service._requests()
        _write(flow._path(request_id), {**record, "state": "PLAN_READY", "repository_id": SECOND}, replace=True)      # (the sort decided)
        self.projector.run_once()
        self.assertEqual(("repository", SECOND, None), self.subject_row(project))
        answered, record = self.write_request(state="ANSWERED", kind="QUESTION")
        question = new_id()
        self.store.register_submitted(answered, question, record["text"], self.alice, ALICE)
        with unittest.mock.patch.object(self.projector.requests, "load", wraps=self.projector.requests.load) as load:
            self.projector.run_once()
            self.projector.run_once()
        self.assertEqual((None, None, None), self.subject_row(question), "a question has no subject")
        self.assertLessEqual([call.args[0] for call in load.call_args_list].count(answered), 1, "a finished request that does not say is not read on every pass")

    def test_an_unreadable_earliest_request_leaves_the_project_not_recorded(self) -> None:
        project = new_id()
        self.store.register_submitted("rq-" + "0" * 16, project, "Old", self.alice, ALICE)
        self.projector.run_once()
        self.assertEqual((None, None, None), self.subject_row(project))

    def test_the_linker_records_the_subject_of_the_project_it_creates(self) -> None:
        snapshot = self.groups.snapshot(GROUP)
        request_id, _record = self.write_request(group=snapshot, state="CONFIRMED")
        self.projector.run_once()
        project = self.sql("SELECT work_project_id FROM work_project_requests WHERE request_id=?", request_id)[0][0]
        self.assertEqual(("group", GROUP, snapshot["created_event"]), self.subject_row(project))
        self.assertEqual({(REPOSITORY, "backfill", f"group:{GROUP}"), (SECOND, "backfill", f"group:{GROUP}")}, {(name, source, actor) for name, kind, source, actor in self.link_rows(project)})


class VisibilityTests(SubjectWorld):
    def setUp(self) -> None:
        super().setUp()
        self.project = self.begin_on()
        self.share(self.project, "Bob", "viewer")
        self.share(self.project, "Dana", "viewer")

    def test_a_reader_who_may_see_the_group_is_told_its_label_and_nothing_more(self) -> None:
        for device in (ALICE, "root-phone"):      # (a person who may ask across every member; an administrator)
            with self.subTest(device=device):
                self.assertEqual({"kind": "group", "label": LABEL}, self.shown(device, self.project)["subject"])
                listed = self.read(device, "/api/v1/work-projects")[1]["work_projects"]
                self.assertEqual({"kind": "group", "label": LABEL}, next(item for item in listed if item["work_project_id"] == self.project)["subject"])

    def test_a_reader_who_may_not_see_the_group_gets_no_id_no_label_and_no_member(self) -> None:
        for device in ("bob-phone", "dana-phone"):      # (Bob may edit only the first member; Dana none)
            with self.subTest(device=device):
                body = self.read(device, f"/api/v1/work-projects/{self.project}")[1]
                self.assertEqual({"kind": "group", "label": HIDDEN_GROUP}, body["work_project"]["subject"])
                listed = self.read(device, "/api/v1/work-projects")[1]
                self.assertEqual({"kind": "group", "label": HIDDEN_GROUP}, listed["work_projects"][0]["subject"])
                for text in (json.dumps(body), json.dumps(listed)):
                    self.assertNotIn(GROUP, text)
                    self.assertNotIn(LABEL, text)

    def test_a_person_who_gains_edit_on_every_member_sees_the_label_and_one_who_loses_it_stops(self) -> None:
        self.accounts.grant(SECOND, "Bob", "edit", actor="test")
        self.assertEqual(LABEL, self.shown("bob-phone", self.project)["subject"]["label"])
        self.accounts.revoke(SECOND, "Bob", actor="test")
        self.assertEqual(HIDDEN_GROUP, self.shown("bob-phone", self.project)["subject"]["label"])

    def test_a_deleted_or_replaced_group_is_a_repository_group_for_everyone(self) -> None:
        self.groups.delete(GROUP, actor="test")
        for device in (ALICE, "root-phone", "bob-phone"):
            self.assertEqual({"kind": "group", "label": HIDDEN_GROUP}, self.shown(device, self.project)["subject"])
        self.groups.create(GROUP, "Another label", actor="test")
        self.groups.set_members(GROUP, [REPOSITORY, SECOND], add=True, actor="test")
        for device in (ALICE, "root-phone"):
            self.assertEqual({"kind": "group", "label": HIDDEN_GROUP}, self.shown(device, self.project)["subject"], "a group made again is another group")
        self.assertNotIn("Another label", json.dumps(self.read(ALICE, f"/api/v1/work-projects/{self.project}")[1]))

    def test_a_reader_never_learns_the_group_from_the_thread(self) -> None:
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.projector.run_once()
        self.assertTrue(self.follow_messages(self.project))
        for device in ("bob-phone", "dana-phone"):
            status, body = self.read(device, f"/api/v1/work-projects/{self.project}/messages")
            self.assertEqual(200, status, body)
            text = json.dumps(body)
            self.assertNotIn(GROUP, text)
            self.assertNotIn(LABEL, text)


class FollowTests(SubjectWorld):
    def setUp(self) -> None:
        super().setUp()
        self.project = self.begin_on()
        self.actor = f"group:{GROUP}"

    def test_the_members_of_a_group_request_are_linked_as_the_groups_links(self) -> None:
        self.assertEqual(sorted([REPOSITORY, SECOND]), self.links(self.project))
        self.assertEqual([(SECOND, "LINKED", "request", self.actor), (REPOSITORY, "LINKED", "request", self.actor)], self.link_rows(self.project), "in the order of the snapshot, which is sorted")
        self.assertEqual([], self.follow_messages(self.project), "the founding links need no message of their own")

    def test_a_repository_added_to_the_group_is_linked_with_one_message_and_a_second_pass_changes_nothing(self) -> None:
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.assertEqual(1, self.projector.run_once()["group_links"])
        self.assertEqual(sorted([REPOSITORY, SECOND, THIRD]), self.links(self.project))
        self.assertEqual((THIRD, "LINKED", "request", self.actor), self.link_rows(self.project)[-1])
        self.assertEqual([WORDING["group_joined"].format(repository=THIRD)], self.follow_messages(self.project))
        rows, thread = self.link_rows(self.project), self.thread(self.project)
        self.assertNotIn("group_links", self.projector.run_once())
        self.assertEqual((rows, thread), (self.link_rows(self.project), self.thread(self.project)))
        audited = [json.loads(item[0]) for item in self.sql("SELECT details_json FROM audit_events WHERE event_type='WORK_PROJECT_REPOSITORY_LINKED' ORDER BY audit_id")]
        self.assertEqual(THIRD, audited[-1]["repository_id"])

    def test_a_repository_removed_from_the_group_is_unlinked_with_one_message_and_comes_back_when_the_group_takes_it_back(self) -> None:
        self.groups.set_members(GROUP, [SECOND], add=False, actor="test")
        self.projector.run_once()
        self.assertEqual([REPOSITORY], self.links(self.project))
        self.assertEqual((SECOND, "UNLINKED", "request", self.actor), self.link_rows(self.project)[-1])
        self.assertEqual([WORDING["group_left"].format(repository=SECOND)], self.follow_messages(self.project))
        self.projector.run_once()
        self.assertEqual(1, len(self.follow_messages(self.project)))
        self.groups.set_members(GROUP, [SECOND], add=True, actor="test")
        self.projector.run_once()
        self.assertEqual(sorted([REPOSITORY, SECOND]), self.links(self.project))
        self.assertEqual([WORDING["group_left"].format(repository=SECOND), WORDING["group_joined"].format(repository=SECOND)], self.follow_messages(self.project))

    def test_a_link_a_person_made_stays_and_so_does_a_link_a_person_removed(self) -> None:
        self.assertEqual(200, self.intent(ALICE, "work_project.repository_link", self.project, repository_id=FOURTH)[0])      # (a person's link of a repository outside the group)
        self.assertEqual(200, self.intent(ALICE, "work_project.repository_unlink", self.project, repository_id=SECOND)[0])      # (a person removes one the group linked)
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.projector.run_once()
        self.groups.set_members(GROUP, [REPOSITORY], add=False, actor="test")
        self.projector.run_once()
        self.assertEqual([FOURTH, THIRD], sorted(self.links(self.project)), "the person's link stays; the removed one is not put back; the group's other link follows the group")
        self.assertEqual(SECOND, next(name for name, kind, source, actor in self.link_rows(self.project) if kind == "UNLINKED" and actor != self.actor))

    def test_a_link_made_for_a_later_request_is_not_the_groups_to_remove(self) -> None:
        request_id, _record = self.write_request(repository_id=FOURTH, state="CONFIRMED")
        self.store.register_submitted(request_id, self.project, "Another thing", self.alice, ALICE)
        self.audit_row("REQUEST_CONFIRMED", request_id=request_id, objective_plan_id="plan-later")
        self.projector.run_once()
        self.assertIn(FOURTH, self.links(self.project))
        self.groups.set_members(GROUP, [REPOSITORY, SECOND], add=False, actor="test")
        self.projector.run_once()
        self.assertEqual([FOURTH], self.links(self.project))

    def test_a_deleted_group_ends_the_following_with_one_message_and_unlinks_nothing(self) -> None:
        self.groups.delete(GROUP, actor="test")
        for _ in range(3):
            self.projector.run_once()
        self.assertEqual(sorted([REPOSITORY, SECOND]), self.links(self.project))
        self.assertEqual([WORDING["group_gone"]], self.follow_messages(self.project))
        self.assertEqual("The repository group this project was started on was deleted or replaced. The project keeps its repositories; link or unlink them by hand.", WORDING["group_gone"])
        self.assertEqual(2, len(self.link_rows(self.project)))

    def test_a_group_made_again_is_not_followed_and_nothing_is_unlinked(self) -> None:
        self.groups.delete(GROUP, actor="test")
        self.groups.create(GROUP, LABEL, actor="test")
        self.groups.set_members(GROUP, [THIRD, FOURTH], add=True, actor="test")
        for _ in range(3):
            self.projector.run_once()
        self.assertEqual(sorted([REPOSITORY, SECOND]), self.links(self.project))
        self.assertEqual([WORDING["group_gone"]], self.follow_messages(self.project))

    def test_a_project_with_no_link_made_for_its_group_is_left_alone(self) -> None:
        unconfirmed = self.begin_on(confirm=False)
        older = new_id()
        request_id, record = self.write_request(group=self.groups.snapshot(GROUP), state="CONFIRMED")
        self.store.register_submitted(request_id, older, record["text"], self.alice, ALICE)      # (a project of schema 74: no subject yet, and links made by "controller")
        self.raw("INSERT INTO work_project_repositories(work_project_id,repository_id,kind,source,actor,intent_id,created_at) VALUES(?,?,'LINKED','request','controller',NULL,'2026-01-01T00:00:00+00:00')", older, REPOSITORY)
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.groups.set_members(GROUP, [REPOSITORY], add=False, actor="test")
        self.projector.run_once()
        self.assertEqual([], self.links(unconfirmed))
        self.assertEqual([REPOSITORY], self.links(older), "links the group did not make are never removed by it")
        self.groups.delete(GROUP, actor="test")
        self.projector.run_once()
        self.assertEqual([], [body for body in self.thread(unconfirmed) if "deleted or replaced" in body])

    def test_an_archived_project_is_not_followed_until_it_is_unarchived(self) -> None:
        self.raw("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=?", self.project)
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.projector.run_once()
        self.assertEqual(sorted([REPOSITORY, SECOND]), self.links(self.project))
        self.raw("UPDATE work_projects SET state='ACTIVE' WHERE work_project_id=?", self.project)
        self.projector.run_once()
        self.assertEqual(sorted([REPOSITORY, SECOND, THIRD]), self.links(self.project))

    def test_the_limit_on_links_is_respected_and_the_thread_says_so_once(self) -> None:
        with unittest.mock.patch.object(projects, "MAX_LINKS", 3):
            self.groups.set_members(GROUP, [THIRD, FOURTH], add=True, actor="test")
            for _ in range(3):
                self.projector.run_once()
            self.assertEqual(sorted([REPOSITORY, SECOND, FOURTH]), self.links(self.project), "the new members are taken in order of their ids until the limit")
            self.assertEqual([WORDING["group_joined"].format(repository=FOURTH), WORDING["group_links_capped"].format(limit=3)], self.follow_messages(self.project))
            self.groups.set_members(GROUP, [SECOND], add=False, actor="test")      # (room again: the next one follows)
            self.projector.run_once()
            self.projector.run_once()
            self.assertEqual(sorted([FOURTH, REPOSITORY, THIRD]), self.links(self.project))
            self.assertEqual(1, sum(1 for body in self.thread(self.project) if body == WORDING["group_links_capped"].format(limit=3)))

    def test_a_pass_makes_a_bounded_number_of_changes_and_the_next_pass_goes_on(self) -> None:
        self.groups.set_members(GROUP, [THIRD, FOURTH], add=True, actor="test")
        with unittest.mock.patch.object(projects, "FOLLOW_CHANGES_PER_PASS", 1):
            self.assertEqual(1, self.projector.run_once()["group_links"])
            self.assertEqual(sorted([REPOSITORY, SECOND, FOURTH]), self.links(self.project), "the first of the two new members, in order")
            self.assertEqual(1, self.projector.run_once()["group_links"])
            self.assertNotIn("group_links", self.projector.run_once())
        self.assertEqual([REPOSITORY, SECOND, THIRD, FOURTH], sorted(self.links(self.project), key=[REPOSITORY, SECOND, THIRD, FOURTH].index))

    def test_a_pass_looks_at_a_bounded_number_of_projects_and_the_cursor_comes_round(self) -> None:
        others = [self.begin_on() for _ in range(2)]
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        with unittest.mock.patch.object(projects, "FOLLOW_PROJECTS_PER_PASS", 1):
            counts = [self.projector.run_once().get("group_links", 0) for _ in range(5)]
        self.assertEqual(3, sum(counts), counts)
        for project in [self.project, *others]:
            self.assertIn(THIRD, self.links(project))

    def test_the_following_is_a_record_and_gives_nobody_access(self) -> None:
        self.share(self.project, "Bob", "collaborator")
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.projector.run_once()
        self.assertIn(THIRD, self.links(self.project))
        status, body = self.attempt("bob-phone", "work.submit", "work", {"request": "Bob tries", "work_project_id": self.project, "repository_id": THIRD, "risk": "LOW"})
        self.assertEqual(403, status, body)
        self.assertNotIn(THIRD, [name for (name,) in self.sql("SELECT repository_id FROM work_project_requests r JOIN work_project_repositories l ON l.work_project_id=r.work_project_id WHERE 0")])

    def test_the_snapshot_of_a_request_is_not_touched(self) -> None:
        request_id = self.sql("SELECT request_id FROM work_project_requests WHERE work_project_id=?", self.project)[0][0]
        before = self.service._requests()._load(request_id)["group"]
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.groups.set_members(GROUP, [SECOND], add=False, actor="test")
        self.projector.run_once()
        self.assertEqual(before, self.service._requests()._load(request_id)["group"])


class ProbeLeakageTests(SubjectWorld):
    """Verification probe (FC-32.1b): a member who cannot ask across the group gets no group id, label or member from any read, error or thread text."""

    def setUp(self) -> None:
        super().setUp()
        self.project = self.begin_on()
        self.share(self.project, "Bob", "viewer")
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.projector.run_once()

    def assert_clean(self, text: str, where: str) -> None:
        for secret in (GROUP, LABEL):
            self.assertNotIn(secret, text, f"{secret!r} leaked through {where}")

    def test_probe_every_read_a_viewer_gets_is_free_of_the_group(self) -> None:
        base = "/api/v1/work-projects"
        paths = [f"{base}/{self.project}", base, f"{base}/{self.project}/messages", f"{base}/{self.project}/messages/search?q=repository",
                 f"{base}/{self.project}/activity", f"{base}/{self.project}/instructions", f"{base}/{self.project}/messages?limit=100"]
        for path in paths:
            with self.subTest(path=path):
                status, body = self.read("bob-phone", path)
                self.assertEqual(200, status, body)
                self.assert_clean(json.dumps(body), path)
                if path.endswith(self.project):
                    self.assertEqual({"kind": "group", "label": HIDDEN_GROUP}, body["work_project"]["subject"])
        for (text,) in self.sql("SELECT body FROM project_messages WHERE work_project_id=?", self.project):
            self.assert_clean(text, "a thread message")
        for (detail,) in self.sql("SELECT detail_json FROM work_project_events WHERE work_project_id=?", self.project):
            self.assert_clean(detail, "a project event")

    def test_probe_deleted_list_and_a_deleted_project_for_a_viewer(self) -> None:
        self.raw("UPDATE work_projects SET state='DELETED',deleted_at='2026-10-01T00:00:00+00:00' WHERE work_project_id=?", self.project)      # (the read path only: the intent refuses a project with unfinished work)
        status, body = self.read("bob-phone", f"/api/v1/work-projects/{self.project}")
        self.assertEqual(404, status, body)
        self.assert_clean(json.dumps(body), "a deleted project read by a viewer")
        status, body = self.read("bob-phone", "/api/v1/work-projects?state=deleted")
        self.assert_clean(json.dumps(body), "the deleted list of a viewer")
        self.assertNotIn(self.project, json.dumps(body))
        status, body = self.read("alice-phone", "/api/v1/work-projects?state=deleted")
        self.assertEqual(200, status, body)
        self.assertEqual({"kind": "group", "label": LABEL}, body["work_projects"][0]["subject"], "the owner, who may ask across the group, sees its label")

    def test_probe_refusals_name_no_group(self) -> None:
        for name, params in (("work_project.rename", {"name": "Renamed"}), ("work_project.repository_link", {"repository_id": THIRD}),
                             ("work_project.member_set", {"member_id": self.account_ids["Dana"], "role": "viewer"}), ("work_project.archive", {}), ("work_project.pause", {"reason": "wait"})):
            with self.subTest(intent=name):
                status, body = self.intent("bob-phone", name, self.project, **params)
                self.assertNotEqual(200, status, body)
                self.assert_clean(json.dumps(body), f"the refusal of {name}")
                self.assertNotIn(LABEL, str(body))

    def test_probe_the_follow_message_names_neither_the_id_nor_the_label(self) -> None:
        self.groups.set_members(GROUP, [FOURTH], add=True, actor="test")
        self.projector.run_once()
        self.groups.set_members(GROUP, [THIRD], add=False, actor="test")
        self.projector.run_once()
        follow = self.follow_messages(self.project)
        self.assertGreaterEqual(len(follow), 2)
        for body in follow:
            self.assert_clean(body, "a follow message")
        self.groups.delete(GROUP, actor="test")
        self.projector.run_once()
        self.assert_clean(" ".join(self.thread(self.project)), "the thread after the group was deleted")


class ProbeSetOnceTests(SubjectWorld):
    """Verification probe (FC-32.1b): the subject is set once at the SQL level, and no intent can change it."""

    def setUp(self) -> None:
        super().setUp()
        self.project = self.begin_on()

    def test_probe_every_later_change_of_a_subject_column_is_refused(self) -> None:
        before = self.subject_row(self.project)
        statements = ("UPDATE work_projects SET subject_kind='new' WHERE work_project_id=?",
                      "UPDATE work_projects SET subject_ref='someone-else' WHERE work_project_id=?",
                      "UPDATE work_projects SET subject_group_event=99 WHERE work_project_id=?",
                      "UPDATE work_projects SET subject_kind=NULL,subject_ref=NULL,subject_group_event=NULL WHERE work_project_id=?",
                      "UPDATE work_projects SET subject_kind='repository',subject_ref=?,subject_group_event=NULL WHERE work_project_id=?")
        for statement in statements:
            with self.subTest(statement=statement):
                args = (REPOSITORY, self.project) if statement.count("?") == 2 else (self.project,)
                with self.assertRaises(sqlite3.IntegrityError) as caught:
                    self.raw(statement, *args)
                self.assertIn("set once", str(caught.exception))
        self.assertEqual(before, self.subject_row(self.project))

    def test_probe_same_value_and_other_columns_are_accepted(self) -> None:
        before = self.subject_row(self.project)
        self.raw("UPDATE work_projects SET subject_kind=subject_kind,subject_ref=subject_ref,subject_group_event=subject_group_event WHERE work_project_id=?", self.project)
        self.raw("UPDATE work_projects SET name='Renamed by SQL' WHERE work_project_id=?", self.project)
        self.assertEqual(before, self.subject_row(self.project))

    def test_probe_a_null_subject_is_set_once_and_then_fixed(self) -> None:
        other = new_id()
        self.raw("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,?,?,?)", other, "Old", self.alice, "ACTIVE", "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00")
        self.assertEqual((None, None, None), self.subject_row(other))
        self.raw("UPDATE work_projects SET subject_kind='repository',subject_ref=? WHERE work_project_id=?", REPOSITORY, other)
        with self.assertRaises(sqlite3.IntegrityError):
            self.raw("UPDATE work_projects SET subject_kind='new',subject_ref='Later' WHERE work_project_id=?", other)
        self.assertEqual(("repository", REPOSITORY, None), self.subject_row(other))
        with self.store.db.transaction() as connection:
            self.assertFalse(self.store.record_subject(connection, other, projects.Subject("new", "Later")))
        self.assertEqual(("repository", REPOSITORY, None), self.subject_row(other))

    def test_probe_check_constraints_refuse_half_a_subject(self) -> None:
        other = new_id()
        base = "INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at,subject_kind,subject_ref,subject_group_event) VALUES(?,?,?,?,?,?,?,?,?)"
        stamp = ("2026-01-01T00:00:00+00:00",) * 2
        for kind, ref, event in (("group", GROUP, None), ("repository", REPOSITORY, 3), ("new", None, None), ("group", "", 1), ("other", "x", None), ("group", GROUP, 0)):
            with self.subTest(kind=kind, ref=ref, event=event):
                with self.assertRaises(sqlite3.IntegrityError):
                    self.raw(base, new_id(), "X", self.alice, "ACTIVE", *stamp, kind, ref, event)

    def test_probe_no_intent_can_change_the_subject(self) -> None:
        before = self.subject_row(self.project)
        extra = {"subject_kind": "new", "subject_ref": "Hijacked", "subject_group_event": 7, "subject": {"kind": "new", "label": "x"}}
        for name, params in (("work_project.rename", {"name": "Renamed"}), ("work_project.pause", {"reason": "wait"}), ("work_project.archive", {}),
                             ("work_project.member_set", {"member_id": self.account_ids["Dana"], "role": "viewer"}), ("work_project.repository_link", {"repository_id": THIRD})):
            with self.subTest(intent=name):
                status, body = self.intent("alice-phone", name, self.project, **params, **extra)
                self.assertEqual(before, self.subject_row(self.project), (status, body))
        status, body = self.intent("alice-phone", "work_project.rename", self.project, name="Renamed")
        self.assertEqual(200, status, body)
        self.assertEqual(before, self.subject_row(self.project))


class ProbeFollowTests(SubjectWorld):
    """Verification probe (FC-32.1b): the group-follow step under add, remove, re-add, person links, deletion, repetition and the cap."""

    def setUp(self) -> None:
        super().setUp()
        self.project = self.begin_on()
        self.actor = f"group:{GROUP}"

    def kinds(self, repository: str) -> list[str]:
        return [kind for (name, kind, _s, _a) in self.link_rows(self.project) if name == repository]

    def test_probe_add_remove_readd_one_message_each_and_idempotent(self) -> None:
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.projector.run_once()
        self.projector.run_once()
        self.assertEqual(["LINKED"], self.kinds(THIRD)[-1:])
        self.assertEqual(1, len([m for m in self.follow_messages(self.project) if "joined" in m]))
        self.groups.set_members(GROUP, [THIRD], add=False, actor="test")
        self.projector.run_once()
        self.projector.run_once()
        self.assertEqual("UNLINKED", self.kinds(THIRD)[-1])
        self.assertEqual(1, len([m for m in self.follow_messages(self.project) if "left" in m]))
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.projector.run_once()
        self.projector.run_once()
        self.assertEqual(["LINKED", "UNLINKED", "LINKED"], self.kinds(THIRD))
        self.assertEqual(2, len([m for m in self.follow_messages(self.project) if "joined" in m]))
        self.assertEqual(3, len(self.follow_messages(self.project)))
        self.assertEqual(sorted([REPOSITORY, SECOND, THIRD]), self.links(self.project))

    def test_probe_a_link_a_person_made_for_a_group_member_stays_when_the_group_removes_it(self) -> None:
        self.assertEqual(200, self.intent("alice-phone", "work_project.repository_unlink", self.project, repository_id=REPOSITORY)[0])
        self.assertEqual(200, self.intent("alice-phone", "work_project.repository_link", self.project, repository_id=REPOSITORY)[0])
        latest = self.link_rows(self.project)[-1]
        self.assertEqual(REPOSITORY, latest[0])
        self.assertEqual(("LINKED", "selected"), (latest[1], latest[2]))
        self.groups.set_members(GROUP, [REPOSITORY], add=False, actor="test")
        self.projector.run_once()
        self.projector.run_once()
        self.assertIn(REPOSITORY, self.links(self.project))
        self.assertEqual([], [m for m in self.follow_messages(self.project) if "left" in m and REPOSITORY in m])

    def test_probe_a_repository_a_person_unlinked_is_not_put_back_when_the_group_takes_it_back(self) -> None:
        self.assertEqual(200, self.intent("alice-phone", "work_project.repository_unlink", self.project, repository_id=SECOND)[0])
        self.groups.set_members(GROUP, [SECOND], add=False, actor="test")
        self.projector.run_once()
        self.groups.set_members(GROUP, [SECOND], add=True, actor="test")
        self.projector.run_once()
        self.projector.run_once()
        self.assertNotIn(SECOND, self.links(self.project))
        self.assertEqual("UNLINKED", self.kinds(SECOND)[-1])
        self.assertEqual([], [m for m in self.follow_messages(self.project) if "joined" in m and SECOND in m])

    def test_probe_a_deleted_group_unlinks_nothing_and_says_so_once_however_often_the_step_runs(self) -> None:
        before = self.links(self.project)
        self.groups.delete(GROUP, actor="test")
        for _ in range(3):
            self.projector.run_once()
        self.assertEqual({}, WorkProjects(self.db).follow_groups())
        self.assertEqual({}, WorkProjects(self.db).follow_groups())
        self.assertEqual(before, self.links(self.project))
        gone = [m for m in self.thread(self.project) if "was deleted or replaced" in m]
        self.assertEqual(1, len(gone), gone)
        self.assertEqual(WORDING["group_gone"], gone[0])
        self.groups.create(GROUP, LABEL, actor="test")
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.projector.run_once()
        self.assertEqual(before, self.links(self.project), "a group made again is not followed, so THIRD is not linked")
        self.assertEqual(1, len([m for m in self.thread(self.project) if "was deleted or replaced" in m]))

    def test_probe_a_second_run_changes_nothing(self) -> None:
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.projector.run_once()
        before = (self.link_rows(self.project), self.thread(self.project), self.sql("SELECT COUNT(*) FROM audit_events")[0][0])
        self.assertEqual({}, WorkProjects(self.db).follow_groups())
        self.assertEqual({}, WorkProjects(self.db).follow_groups())
        self.projector.run_once()
        self.assertEqual(before, (self.link_rows(self.project), self.thread(self.project), self.sql("SELECT COUNT(*) FROM audit_events")[0][0]))

    def test_probe_the_cap_message_comes_once_however_many_passes_and_adds(self) -> None:
        with unittest.mock.patch.object(projects, "MAX_LINKS", 2):      # (two are linked already: the cap is reached)
            self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
            for _ in range(3):
                self.projector.run_once()
            self.assertNotIn(THIRD, self.links(self.project))
            self.groups.set_members(GROUP, [FOURTH], add=True, actor="test")
            for _ in range(2):
                self.projector.run_once()
            self.assertNotIn(FOURTH, self.links(self.project))
            capped = [m for m in self.thread(self.project) if "more repositories than a project can link" in m]
            self.assertEqual(1, len(capped), capped)
            self.assertEqual(WORDING["group_links_capped"].format(limit=2), capped[0])
            self.assertEqual(2, len(self.links(self.project)))


if __name__ == "__main__":
    unittest.main()
