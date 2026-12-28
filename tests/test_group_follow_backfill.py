"""FC-32.1c (D-094): the operator-run backfill that lets group projects from before schema 75 follow their group.

Before schema 75 the links made for a group request were recorded as ``controller``'s, so the follow step (which only follows a project that has a link made by ``group:<id>``) left those projects
alone.  ``forgecommand work-projects backfill-group-links [--apply]`` marks the right links as the group's own.  These tests build the projects the way the old code wrote them (a request file, a
``work_sets`` snapshot, links with actor ``controller``) over a database made by the real migrations, and check every rule: what is marked, what never is, that a dry run writes nothing, that a second
run writes nothing, and that the normal follow step then does the rest.
"""
from __future__ import annotations

import io
import json
import os
import unittest
import unittest.mock
import uuid
from contextlib import redirect_stdout

from forgecommand import cli, projects
from forgecommand import project_messages as pm
from forgecommand.project_messages import WORDING
from forgecommand.projects import WorkProjects, new_id, subject_of
from tests import fast_fixtures
from tests import test_work_project_subjects as subjects
from tests.group_world import FOURTH, GROUP, THIRD
from tests.intent_world import REPOSITORY
from tests.account_world import SECOND

ALICE = subjects.ALICE
ACTOR = f"group:{GROUP}"
OPERATOR = "local:uid:test"
AUDIT = "WORK_PROJECT_GROUP_LINKS_BACKFILLED"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class BackfillWorld(subjects.SubjectWorld):
    """The group has the first two repositories.  ``legacy`` makes a group project as the code before schema 75 left it."""

    def legacy(self, *, snapshot: tuple[str, ...] = (REPOSITORY, SECOND), linked: tuple[str, ...] = (REPOSITORY, SECOND), group_created_event: int | None = None, subject: bool = True, plain_ids: bool = False) -> str:
        current = self.groups.snapshot(GROUP)
        request_id, record = self.write_request(group=current, state="CONFIRMED")
        project = new_id()
        self.store.register_submitted(request_id, project, record["text"], self.alice, ALICE, subject=subject_of(record) if subject else None)
        members = json.dumps(sorted(snapshot) if plain_ids else [{"repository_id": name, "base_sha": "a" * 40} for name in snapshot])      # (a plain list of ids, or objects: both shapes are read)
        self.raw("INSERT INTO work_sets(set_id,request_id,group_id,group_created_event,members_json,planner_cloud,created_at,created_by) VALUES(?,?,?,?,?,0,?,?)",
                 "set-" + uuid.uuid4().hex[:16], request_id, GROUP, group_created_event or current["created_event"], members, "2026-01-01T00:00:00+00:00", "test")
        for name in linked:
            self.link_row(project, name, "LINKED", "request", "controller")
        return project

    def link_row(self, project: str, repository: str, kind: str, source: str, actor: str) -> None:
        self.raw("INSERT INTO work_project_repositories(work_project_id,repository_id,kind,source,actor,intent_id,created_at) VALUES(?,?,?,?,?,NULL,'2026-01-01T00:00:00+00:00')",
                 project, repository, kind, source, actor)

    def counts(self) -> tuple[int, int, int]:
        return tuple(self.sql(f"SELECT count(*) FROM {table}")[0][0] for table in ("work_project_repositories", "audit_events", "project_messages"))

    def backfill(self, *, apply: bool = False) -> dict:
        return self.store.backfill_group_links(actor=OPERATOR, apply=apply, requests=self.projector.requests.load)

    def entry(self, result: dict, project: str) -> dict:
        found = [item for item in result["projects"] if item["work_project_id"] == project]
        self.assertEqual(1, len(found), f"{project} is listed once")
        return found[0]

    def groups_rows(self, project: str) -> list[tuple]:
        return [row for row in self.link_rows(project) if row[3] == ACTOR]


class DryRunTests(BackfillWorld):
    def test_a_dry_run_writes_nothing_and_lists_exactly_the_repositories_it_would_mark(self) -> None:
        project = self.legacy()
        self.link_row(project, FOURTH, "LINKED", "selected", "alice-phone")      # (a person's link of a repository outside the group)
        before = self.counts()
        result = self.backfill()
        self.assertEqual(before, self.counts())
        self.assertTrue(result["dry_run"])
        self.assertEqual({"examined": 1, "would_mark": 1, "skipped": 0, "already_following": 0}, result["totals"])
        item = self.entry(result, project)
        self.assertEqual((sorted([REPOSITORY, SECOND]), None, GROUP, False), (item["mark"], item["skipped_reason"], item["group_id"], item["applied"]))
        self.assertEqual({"link": [], "unlink": [], "cap_message": None}, item["then_follow"])
        self.assertEqual(0, result["not_listed"])

    def test_then_follow_says_what_the_next_pass_will_link_without_writing(self) -> None:
        project = self.legacy()
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")      # (joined the group after the project started)
        before = self.counts()
        item = self.entry(self.backfill(), project)
        self.assertEqual([THIRD], item["then_follow"]["link"])
        self.assertEqual(before, self.counts())

    def test_the_cap_message_is_reported_when_the_group_has_more_than_a_project_can_link(self) -> None:
        project = self.legacy()
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        with unittest.mock.patch.object(projects, "MAX_LINKS", 2):
            item = self.entry(self.backfill(), project)
        self.assertEqual([], item["then_follow"]["link"])
        self.assertEqual(WORDING["group_links_capped"].format(limit=2), item["then_follow"]["cap_message"])

    def test_the_report_lists_at_most_the_bound_and_says_how_many_more(self) -> None:
        for _ in range(3):
            self.legacy()
        with unittest.mock.patch.object(projects, "BACKFILL_LISTED", 2):
            result = self.backfill()
        self.assertEqual((2, 1, 3), (len(result["projects"]), result["not_listed"], result["totals"]["examined"]))


class ApplyTests(BackfillWorld):
    def test_apply_marks_them_and_the_follow_step_then_links_joiners_and_unlinks_a_marked_one_that_leaves(self) -> None:
        project = self.legacy()
        self.link_row(project, FOURTH, "LINKED", "selected", "alice-phone")
        self.projector.run_once()
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        self.assertNotIn("group_links", self.projector.run_once(), "before the backfill the project is left alone")
        self.assertNotIn(THIRD, self.links(project))
        result = self.backfill(apply=True)
        self.assertEqual({"examined": 1, "marked": 1, "skipped": 0, "already_following": 0}, result["totals"])
        self.assertTrue(self.entry(result, project)["applied"])
        self.assertEqual([(name, "LINKED", "backfill", ACTOR) for name in sorted([REPOSITORY, SECOND])], self.groups_rows(project))
        self.assertEqual(1, self.projector.run_once()["group_links"])
        self.assertEqual(sorted([REPOSITORY, SECOND, THIRD, FOURTH]), self.links(project), "the group's new member is linked and the person's link stays")
        self.groups.set_members(GROUP, [SECOND], add=False, actor="test")
        self.projector.run_once()
        self.assertEqual(sorted([REPOSITORY, THIRD, FOURTH]), self.links(project), "a marked repository that leaves the group is unlinked; the selected one stays")
        self.assertEqual((SECOND, "UNLINKED", "request", ACTOR), self.link_rows(project)[-1])

    def test_a_link_a_person_selected_and_a_repository_a_person_unlinked_stay_as_they_were(self) -> None:
        project = self.legacy(snapshot=(REPOSITORY, SECOND), linked=(REPOSITORY,))
        self.link_row(project, SECOND, "UNLINKED", "selected", "alice-phone")      # (a person removed it)
        self.link_row(project, THIRD, "LINKED", "selected", "alice-phone")
        self.assertEqual(sorted([REPOSITORY, THIRD]), self.links(project))
        self.backfill(apply=True)
        self.assertEqual([(REPOSITORY, "LINKED", "backfill", ACTOR)], self.groups_rows(project))
        self.projector.run_once()
        self.assertEqual(sorted([REPOSITORY, THIRD]), self.links(project), "the person's unlink is not undone and nothing is unlinked")
        self.assertEqual("UNLINKED", [row for row in self.link_rows(project) if row[0] == SECOND][-1][1])

    def test_apply_writes_the_audit_row_and_the_thread_message_once_for_a_project(self) -> None:
        project = self.legacy()
        self.backfill(apply=True)
        audited = self.sql("SELECT actor,details_json FROM audit_events WHERE event_type=?", AUDIT)
        self.assertEqual(1, len(audited))
        self.assertEqual(OPERATOR, audited[0][0])
        self.assertEqual({"work_project_id": project, "group_id": GROUP, "repositories": sorted([REPOSITORY, SECOND])}, json.loads(audited[0][1]))
        self.assertEqual([WORDING["group_follow_backfill"]], [body for body in self.thread(project) if body == WORDING["group_follow_backfill"]])
        self.assertEqual(1, self.sql("SELECT count(*) FROM project_messages WHERE source_event=?", f"group_follow_backfill:{project}")[0][0])
        self.assertIn("Links a person made stay", WORDING["group_follow_backfill"])

    def test_a_second_apply_marks_and_writes_nothing_and_each_repository_is_shown_once(self) -> None:
        project = self.legacy()
        self.backfill(apply=True)
        after = self.counts()
        again = self.backfill(apply=True)
        self.assertEqual(after, self.counts())
        self.assertEqual({"examined": 1, "marked": 0, "skipped": 0, "already_following": 1}, again["totals"])
        self.assertEqual([], again["projects"])
        shown = self.shown(ALICE, project)
        names = [item["repository_id"] if isinstance(item, dict) else item for item in shown["repositories"]]
        self.assertEqual(sorted([REPOSITORY, SECOND]), sorted(names))
        listed = self.read(ALICE, "/api/v1/work-projects")[1]["work_projects"]
        self.assertEqual(1, len([item for item in listed if item["work_project_id"] == project]))
        self.assertEqual(sorted([REPOSITORY, SECOND]), self.links(project))

    def test_a_project_that_changes_between_the_look_and_the_write_is_judged_again_and_left_alone(self) -> None:
        project = self.legacy()
        seen = self.entry(self.backfill(), project)
        self.link_row(project, REPOSITORY, "LINKED", "backfill", ACTOR)      # (a concurrent run got there first)
        before = self.counts()
        done = self.store._backfill_apply(project, OPERATOR, seen, self.projector.requests.load)
        self.assertEqual((False, []), (done["applied"], done["mark"]))
        self.assertIn("changed while the command ran", done["skipped_reason"])
        self.assertEqual(before, self.counts())


class NotMarkedTests(BackfillWorld):
    def assertLeftAlone(self, project: str, *, listed: bool = True, reason: str = "") -> None:  # noqa: N802 - named like unittest's assertions, as its callers expect
        before = self.counts()
        result = self.backfill(apply=True)
        self.assertEqual(before, self.counts(), "nothing is written")
        self.assertEqual([], self.groups_rows(project))
        if listed:
            item = self.entry(result, project)
            self.assertEqual([], item["mark"])
            self.assertIn(reason, item["skipped_reason"])
            self.assertIsNone(item["then_follow"])

    def test_a_project_that_already_follows_is_counted_and_not_touched(self) -> None:
        project = self.begin_on()      # (made by the code of schema 75: the group's own links)
        self.assertEqual(sorted([REPOSITORY, SECOND]), self.links(project))
        before = self.counts()
        result = self.backfill(apply=True)
        self.assertEqual(before, self.counts())
        self.assertEqual({"examined": 1, "marked": 0, "skipped": 0, "already_following": 1}, result["totals"])

    def test_an_archived_or_deleted_project_is_not_looked_at(self) -> None:
        archived, deleted = self.legacy(), self.legacy()
        self.raw("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=?", archived)
        self.raw("UPDATE work_projects SET state='DELETED',deleted_at='2026-10-01T00:00:00+00:00' WHERE work_project_id=?", deleted)
        before = self.counts()
        result = self.backfill(apply=True)
        self.assertEqual(before, self.counts())
        self.assertEqual(0, result["totals"]["examined"])
        self.assertEqual([], self.groups_rows(archived) + self.groups_rows(deleted))

    def test_a_group_made_again_is_reported_and_not_marked(self) -> None:
        project = self.legacy()
        self.groups.delete(GROUP, actor="test")
        self.groups.create(GROUP, "Example group", actor="test")
        self.groups.set_members(GROUP, [REPOSITORY, SECOND], add=True, actor="test")
        self.assertLeftAlone(project, reason="deleted or made again")

    def test_a_deleted_group_is_reported_and_not_marked(self) -> None:
        project = self.legacy()
        self.groups.delete(GROUP, actor="test")
        self.assertLeftAlone(project, reason="deleted or made again")

    def test_a_project_whose_subject_is_not_recorded_yet_is_reported_and_not_marked(self) -> None:
        project = self.legacy(subject=False)
        self.assertEqual((None, None, None), self.subject_row(project))
        self.assertLeftAlone(project, reason="subject is not recorded yet")
        self.assertEqual((None, None, None), self.subject_row(project), "a subject is never set by this command")

    def test_a_project_with_no_group_request_and_no_subject_is_not_listed(self) -> None:
        plain = self.begin_on(confirm=False, repository_id=None, state="SORTING", kind="UNDECIDED")
        self.assertEqual(0, self.backfill()["totals"]["examined"])
        self.assertEqual((None, None, None), self.subject_row(plain))

    def test_links_that_are_not_the_groups_are_never_marked(self) -> None:
        # the snapshot has the first two; a person linked the second; a later repository request linked the third (not in the snapshot); the fourth is neither in the group nor the snapshot
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        project = self.legacy(snapshot=(REPOSITORY, SECOND), linked=(REPOSITORY, THIRD, FOURTH))
        self.link_row(project, SECOND, "LINKED", "selected", "alice-phone")
        item = self.entry(self.backfill(apply=True), project)
        self.assertEqual([REPOSITORY], item["mark"])
        self.assertEqual([(REPOSITORY, "LINKED", "backfill", ACTOR)], self.groups_rows(project))

    def later_request(self, project: str, **fields: object) -> str:
        """A request of the project that is not across the group (a repository request, as a person makes later), with its request file."""
        request_id, _record = self.write_request(state="CONFIRMED", **fields)
        self.raw("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,?)", request_id, project, "2026-02-01T00:00:00+00:00", "submit")
        return request_id

    def test_a_repository_that_a_later_repository_request_of_the_project_ran_on_is_not_marked(self) -> None:
        project = self.legacy(snapshot=(REPOSITORY, SECOND), linked=(REPOSITORY,))
        self.later_request(project, repository_id=SECOND)
        with self.db.transaction() as connection:
            self.assertTrue(self.store.link_planned_repository(connection, project, SECOND), "the real write links it as the controller's request link")
        item = self.entry(self.backfill(apply=True), project)
        self.assertEqual([REPOSITORY], item["mark"])
        self.assertEqual([(REPOSITORY, "LINKED", "backfill", ACTOR)], self.groups_rows(project))

    def test_a_request_of_the_project_that_cannot_be_read_stops_that_project_and_nothing_is_written(self) -> None:
        project = self.legacy()
        request_id = self.later_request(project, repository_id=FOURTH)
        self.service._requests()._path(request_id).unlink()      # (the request file is gone)
        other = self.legacy()      # (another project is still judged on its own)
        before = self.counts()
        result = self.backfill(apply=True)
        item = self.entry(result, project)
        self.assertEqual(([], "A request of this project could not be read, so it is not known which links came from the group; link or unlink its repositories by hand. Nothing was changed."),
                         (item["mark"], item["skipped_reason"]))
        self.assertEqual([], self.groups_rows(project))
        self.assertEqual(sorted([REPOSITORY, SECOND]), self.entry(result, other)["mark"])
        self.assertEqual(before[1] + 1, self.counts()[1], "one audit row, for the other project only")

    def test_a_snapshot_that_is_a_plain_list_of_ids_is_read(self) -> None:
        project = self.legacy(plain_ids=True)
        self.assertEqual(sorted([REPOSITORY, SECOND]), self.entry(self.backfill(), project)["mark"])

    def test_a_repository_that_has_left_the_group_is_not_marked(self) -> None:
        project = self.legacy()
        self.groups.set_members(GROUP, [SECOND], add=False, actor="test")
        item = self.entry(self.backfill(apply=True), project)
        self.assertEqual([REPOSITORY], item["mark"])
        self.assertEqual(sorted([REPOSITORY, SECOND]), self.links(project), "nothing is unlinked either")

    def test_a_repository_that_a_later_unlink_by_the_controller_removed_is_not_marked(self) -> None:
        project = self.legacy()
        self.link_row(project, SECOND, "UNLINKED", "request", "controller")
        self.assertEqual([REPOSITORY], self.entry(self.backfill(), project)["mark"])

    def test_a_snapshot_of_another_incarnation_of_the_group_does_not_count(self) -> None:
        project = self.legacy(group_created_event=self.groups.snapshot(GROUP)["created_event"] + 1000)
        self.assertLeftAlone(project, reason="None of this project's linked repositories")

    def test_nothing_to_mark_is_a_skip_with_a_reason_and_writes_nothing(self) -> None:
        project = self.legacy(linked=())
        self.link_row(project, REPOSITORY, "LINKED", "selected", "alice-phone")
        self.assertLeftAlone(project, reason="Links a person made")

    def test_an_unreadable_snapshot_names_nothing(self) -> None:
        self.assertEqual(set(), WorkProjects._snapshot_members("not json"))
        self.assertEqual(set(), WorkProjects._snapshot_members('{"repository_id": "a/b"}'))
        self.assertEqual({"a/b", "c/d"}, WorkProjects._snapshot_members('[{"repository_id": "a/b"}, "c/d", {"x": 1}, 7, {"repository_id": ""}]'))


class CommandTests(BackfillWorld):
    def command(self, *arguments: str, plain: bool = False) -> tuple[int, str]:
        environment = {key: value for key, value in os.environ.items() if key != "FORGECOMMAND_OUTPUT"}
        buffer = io.StringIO()
        with unittest.mock.patch.dict(os.environ, environment, clear=True), redirect_stdout(buffer):
            status = cli.main(["--root", str(self.root), *([] if plain else ["--json"]), "work-projects", "backfill-group-links", *arguments])
        return status, buffer.getvalue()

    def test_the_command_line_parses_and_is_a_dry_run_unless_apply_is_given(self) -> None:
        parser = cli.build_parser()
        self.assertFalse(parser.parse_args(["work-projects", "backfill-group-links"]).apply)
        self.assertTrue(parser.parse_args(["work-projects", "backfill-group-links", "--apply"]).apply)
        self.assertEqual("/tmp/example-root", parser.parse_args(["--root", "/tmp/example-root", "work-projects", "backfill-group-links"]).root)
        for bad in (["work-projects"], ["work-projects", "backfill-group-links", "--force"], ["work-projects", "unknown"]):
            with self.subTest(bad=bad), self.assertRaises(SystemExit) as raised, redirect_stdout(io.StringIO()), unittest.mock.patch("sys.stderr", io.StringIO()):
                parser.parse_args(bad)
            self.assertEqual(2, raised.exception.code)

    def test_the_command_takes_no_controller_lock(self) -> None:
        self.assertIsNone(cli._exclusive_command_name(cli.build_parser().parse_args(["work-projects", "backfill-group-links", "--apply"])))

    def test_without_apply_it_writes_nothing_and_with_apply_it_marks_and_exits_zero(self) -> None:
        project = self.legacy()
        before = self.counts()
        status, text = self.command()
        self.assertEqual(0, status)
        self.assertEqual(before, self.counts())
        report = json.loads(text)
        self.assertTrue(report["dry_run"])
        self.assertEqual({"examined": 1, "would_mark": 1, "skipped": 0, "already_following": 0}, report["totals"])
        self.assertIn("--apply", report["next"][0])
        self.assertIn(str(self.root), report["next"][0])
        self.assertNotRegex(report["next"][0], r"<[A-Za-z_ -]+>|\bROOT\b|\bPATH\b", "the recommended command has concrete values")
        status, text = self.command("--apply")
        self.assertEqual(0, status)
        self.assertEqual({"examined": 1, "marked": 1, "skipped": 0, "already_following": 0}, json.loads(text)["totals"])
        self.assertEqual(2, len(self.groups_rows(project)))
        audited = self.sql("SELECT actor FROM audit_events WHERE event_type=?", AUDIT)
        self.assertEqual([(f"local:uid:{os.geteuid()}",)], audited, "the audit row names the local operator the way the other operator commands do")
        after = self.counts()
        status, text = self.command("--apply")
        self.assertEqual((0, after), (status, self.counts()))
        self.assertEqual(0, json.loads(text)["totals"]["marked"])

    def test_plain_output_says_what_it_did_and_what_to_do_next(self) -> None:
        self.legacy()
        status, text = self.command(plain=True)
        self.assertEqual(0, status)
        self.assertIn("Dry run, nothing was changed.", text)
        self.assertIn("would mark", text)
        self.assertIn("What to do next:", text)
        self.assertIn("work-projects backfill-group-links --apply", text)
        status, text = self.command("--apply", plain=True)
        self.assertIn("1 marked", text)
        self.assertNotIn("What to do next:", text)
        status, text = self.command("--apply", plain=True)
        self.assertIn("0 marked", text)

    def test_a_missing_database_is_refused_in_plain_words_with_a_non_zero_exit_and_creates_nothing(self) -> None:
        import shutil
        import tempfile
        from pathlib import Path
        empty = Path(tempfile.mkdtemp(prefix="fc32-1c-"))
        self.addCleanup(shutil.rmtree, empty, True)
        shutil.copytree(self.root / "config", empty / "config")      # (a root with its configuration but no database yet)
        for arguments in (("--apply",), ()):
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                status = cli.main(["--root", str(empty), "--json", "work-projects", "backfill-group-links", *arguments])
            self.assertEqual(1, status)
            error = json.loads(buffer.getvalue())["error"]
            self.assertEqual("DATABASE_MISSING", error["code"])
            self.assertIn("No controller database exists at", error["message"])
            self.assertIn("work-projects backfill-group-links", error["message"])
            self.assertIn("never creates one", error["message"])
        self.assertFalse(any(empty.rglob("*.db")) or any(empty.rglob("*.sqlite*")), "no database was created")

    def test_a_failure_while_writing_is_explained_and_exits_non_zero(self) -> None:
        self.legacy()
        buffer = io.StringIO()
        import sqlite3
        with unittest.mock.patch.object(WorkProjects, "backfill_group_links", side_effect=sqlite3.OperationalError("database is locked")), redirect_stdout(buffer):
            status = cli.main(["--root", str(self.root), "--json", "work-projects", "backfill-group-links", "--apply"])
        self.assertEqual(1, status)
        error = json.loads(buffer.getvalue())["error"]
        self.assertEqual("WORK_PROJECTS_BACKFILL_FAILED", error["code"])
        self.assertIn("safe to repeat", error["message"])
        self.assertIn("own transaction", error["message"])


class DocsTests(unittest.TestCase):
    def test_the_operator_guide_gives_both_command_lines(self) -> None:
        from pathlib import Path
        text = (Path(__file__).resolve().parents[1] / "docs" / "recovery" / "README.md").read_text(encoding="utf-8")
        self.assertTrue("\nforgecommand work-projects backfill-group-links\n" in text, "the dry-run line is in the guide")
        self.assertTrue("\nforgecommand work-projects backfill-group-links --apply\n" in text, "the apply line is in the guide")

    def test_the_sentence_is_in_the_wording_table_and_neutral(self) -> None:
        self.assertIn("group_follow_backfill", pm.WORDING)
        self.assertNotIn("<", pm.WORDING["group_follow_backfill"])


if __name__ == "__main__":
    unittest.main()
