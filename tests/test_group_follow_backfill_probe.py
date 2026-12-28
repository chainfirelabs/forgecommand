"""FC-32.1c tester probes (independent of the implementor's tests): try to break the backfill command against its frozen contract.

Built on the implementor's ``BackfillWorld`` fixture (real migrations, real request and snapshot records); these tests add cases the implementor's file does not reach.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
import unittest.mock
import uuid
from contextlib import closing, redirect_stdout
from pathlib import Path

from forgecommand import cli, projects
from forgecommand.projects import WorkProjects
from tests import fast_fixtures
from tests.group_world import FOURTH, GROUP, THIRD
from tests.intent_world import REPOSITORY
from tests.account_world import SECOND
from tests.test_group_follow_backfill import ACTOR, AUDIT, OPERATOR, BackfillWorld

ODD = "acme/<b>odd</b>&amp;"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ProbeWorld(BackfillWorld):
    def all_rows(self) -> dict[str, list[str]]:
        """Every table's full content (not just counts), so an UPDATE or a changed value is seen too."""
        with closing(sqlite3.connect(self.db.path)) as connection:
            tables = [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            return {table: sorted(repr(row) for row in connection.execute(f'SELECT * FROM "{table}"').fetchall()) for table in tables}

    def inject_member(self, name: str) -> None:
        """Pretend the group has an id the id rule would refuse (patched in ``Groups.state`` only; nothing is written)."""
        from forgecommand.groups import Groups
        real = Groups.state
        def state(groups_self, connection=None):
            folded = real(groups_self, connection)
            folded[GROUP]["members"] = sorted(set(folded[GROUP]["members"]) | {name})
            return folded
        patcher = unittest.mock.patch.object(Groups, "state", state)
        patcher.start()
        self.addCleanup(patcher.stop)

    def register_raw(self, name: str) -> None:
        """A registered repository row written directly (a copy of an existing one under another id), so an odd id can reach the group and the report."""
        with closing(sqlite3.connect(self.db.path)) as connection:
            columns = [row[1] for row in connection.execute("PRAGMA table_info(repositories)")]
            source = connection.execute("SELECT * FROM repositories WHERE repository_id=?", (REPOSITORY,)).fetchone()
            values = [name if column == "repository_id" else value for column, value in zip(columns, source)]
            connection.execute(f"INSERT INTO repositories({','.join(columns)}) VALUES({','.join('?' * len(columns))})", values)
            connection.commit()

    def run_cli(self, root: Path, *arguments: str, plain: bool = False) -> tuple[int, str]:
        environment = {key: value for key, value in os.environ.items() if key != "FORGECOMMAND_OUTPUT"}
        buffer = io.StringIO()
        with unittest.mock.patch.dict(os.environ, environment, clear=True), redirect_stdout(buffer):
            status = cli.main(["--root", str(root), *([] if plain else ["--json"]), "work-projects", "backfill-group-links", *arguments])
        return status, buffer.getvalue()

    def second_request(self, project: str, *, group_created_event: int, members: tuple[str, ...]) -> str:
        """A second group request on the same project, across another incarnation of the group, with its own snapshot."""
        current = self.groups.snapshot(GROUP)
        request_id, _record = self.write_request(group={**current, "created_event": group_created_event}, state="CONFIRMED")
        self.raw("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,?)", request_id, project, "2026-01-01T00:00:00+00:00", "submit")
        self.raw("INSERT INTO work_sets(set_id,request_id,group_id,group_created_event,members_json,planner_cloud,created_at,created_by) VALUES(?,?,?,?,?,0,?,?)",
                 "set-" + uuid.uuid4().hex[:16], request_id, GROUP, group_created_event,
                 json.dumps([{"repository_id": name, "base_sha": "a" * 40} for name in members]), "2026-01-01T00:00:00+00:00", "test")
        return request_id


class ContractProbes(ProbeWorld):
    # --- two group requests on different incarnations (rule 2(c): the snapshot must be the same incarnation)
    def test_two_group_requests_on_different_incarnations_only_the_current_snapshot_counts(self) -> None:
        current_event = self.groups.snapshot(GROUP)["created_event"]
        project = self.legacy(snapshot=(REPOSITORY, SECOND), linked=(REPOSITORY, SECOND))
        self.second_request(project, group_created_event=current_event + 1000, members=(REPOSITORY, SECOND, THIRD))
        self.link_row(project, THIRD, "LINKED", "request", "controller")      # (linked by the other incarnation's request)
        item = self.entry(self.backfill(), project)
        self.assertEqual(sorted([REPOSITORY, SECOND]), item["mark"], "THIRD is only in the other incarnation's snapshot and must not be marked")

    def test_two_group_requests_on_the_current_incarnation_union_their_snapshots(self) -> None:
        current_event = self.groups.snapshot(GROUP)["created_event"]
        project = self.legacy(snapshot=(REPOSITORY,), linked=(REPOSITORY, SECOND))
        self.second_request(project, group_created_event=current_event, members=(REPOSITORY, SECOND))
        item = self.entry(self.backfill(), project)
        self.assertEqual(sorted([REPOSITORY, SECOND]), item["mark"], "rule 2(c) says at least one request's snapshot; both same-incarnation snapshots count")

    # --- a person's selected links, unlink and relink (rule: a person's link is never marked)
    def test_linked_then_unlinked_then_linked_again_by_a_person_is_not_marked(self) -> None:
        project = self.legacy(snapshot=(REPOSITORY, SECOND), linked=(REPOSITORY, SECOND))
        self.store.unlink_repository(project, SECOND, "alice-phone")
        self.store.link_repository(project, SECOND, "alice-phone")
        self.assertEqual("selected", self.link_rows(project)[-1][2])
        item = self.entry(self.backfill(), project)
        self.assertEqual([REPOSITORY], item["mark"], "the repository whose newest link a person made must not be marked")
        self.backfill(apply=True)
        self.groups.set_members(GROUP, [REPOSITORY], add=False, actor="test")
        self.projector.run_once()
        self.assertIn(SECOND, self.links(project), "the person's relink is not unlinked when the group drops it")

    # --- rule 2(b)/AC3: a repository linked by a later repository request (not by the group)
    def test_a_repository_linked_by_a_later_repository_request_is_not_marked(self) -> None:
        project = self.legacy(snapshot=(REPOSITORY, SECOND), linked=(REPOSITORY,))
        later_id, _record = self.write_request(repository_id=SECOND, state="CONFIRMED")      # (FC-32.1c repair 1: the later repository request really belongs to the project, as the real write needs)
        self.raw("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,?)", later_id, project, "2026-02-01T00:00:00+00:00", "submit")
        with self.db.transaction() as connection:
            self.assertTrue(self.store.link_planned_repository(connection, project, SECOND), "the real planned-repository write links it")
        self.assertEqual((SECOND, "LINKED", "request", "controller"), self.link_rows(project)[-1], "same ledger shape as a group link")
        item = self.entry(self.backfill(), project)
        self.assertEqual([REPOSITORY], item["mark"], "AC3: a repository linked by a later repository request is not marked")

    # --- MAX_LINKS
    def test_a_project_at_max_links_marks_its_links_and_reports_the_cap_and_does_not_exceed_it(self) -> None:
        project = self.legacy(snapshot=(REPOSITORY, SECOND), linked=(REPOSITORY, SECOND))
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        with unittest.mock.patch.object(projects, "MAX_LINKS", 2):
            item = self.entry(self.backfill(), project)
            self.assertEqual(sorted([REPOSITORY, SECOND]), item["mark"])
            self.assertEqual([], item["then_follow"]["link"])
            self.assertIsNotNone(item["then_follow"]["cap_message"])
            self.backfill(apply=True)
            self.projector.run_once()
            self.projector.run_once()
        self.assertEqual(sorted([REPOSITORY, SECOND]), self.links(project), "no link beyond the cap")
        self.assertEqual(1, sum(1 for body in self.thread(project) if body == WORDING_CAP(2)), "the cap message is written once")

    def test_marking_at_a_lowered_cap_is_reported_honestly(self) -> None:
        # Observation probe: what happens when a project already holds more links than MAX_LINKS (the cap was lowered after linking).
        project = self.legacy(snapshot=(REPOSITORY, SECOND), linked=(REPOSITORY, SECOND))
        before = self.links(project)
        with unittest.mock.patch.object(projects, "MAX_LINKS", 1):
            item = self.entry(self.backfill(), project)
            self.backfill(apply=True)
            after = self.links(project)
        self.assertEqual(sorted([REPOSITORY, SECOND]), item["mark"])
        self.assertEqual(before, after, "marking adds no link: the current set is the same before and after")

    # --- the snapshot shape the real writer uses (run.py: json.dumps(group["members"]) = a plain list of ids), not the fixture's objects
    def test_a_snapshot_written_the_way_the_real_writer_writes_it_is_read(self) -> None:
        current = self.groups.snapshot(GROUP)
        project = self.legacy(snapshot=(), linked=(REPOSITORY, SECOND))
        request_id, _record = self.write_request(group=current, state="CONFIRMED")
        self.raw("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,?)", request_id, project, "2026-01-01T00:00:00+00:00", "submit")
        self.raw("INSERT INTO work_sets(set_id,request_id,group_id,group_created_event,members_json,planner_cloud,created_at,created_by) VALUES(?,?,?,?,?,0,?,?)",
                 "set-" + uuid.uuid4().hex[:16], request_id, GROUP, current["created_event"], json.dumps(sorted([REPOSITORY, SECOND]), sort_keys=True), "2026-01-01T00:00:00+00:00", "test")
        item = self.entry(self.backfill(), project)
        self.assertEqual(sorted([REPOSITORY, SECOND]), item["mark"])

    # --- a later follow pass does what the dry run said (then_follow is computed by the same plan)
    def test_then_follow_matches_what_the_follow_step_really_does(self) -> None:
        project = self.legacy()
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        predicted = self.entry(self.backfill(), project)["then_follow"]["link"]
        self.backfill(apply=True)
        self.projector.run_once()
        self.assertEqual(predicted, [name for name in self.links(project) if name not in (REPOSITORY, SECOND)])
        self.assertEqual([THIRD], predicted)

    # --- states and subjects
    def test_ended_and_completed_projects_are_marked_and_archived_ones_are_not(self) -> None:
        ended, completed = self.legacy(), self.legacy()
        self.raw("UPDATE work_projects SET state='ENDED' WHERE work_project_id=?", ended)
        self.raw("UPDATE work_projects SET state='COMPLETED' WHERE work_project_id=?", completed)
        result = self.backfill(apply=True)
        self.assertEqual(2, result["totals"]["marked"])
        self.assertEqual((2, 2), (len(self.groups_rows(ended)), len(self.groups_rows(completed))))

    def test_a_repository_subject_project_is_never_a_candidate_even_with_legacy_links_in_the_group(self) -> None:
        project = self.begin_on(repository_id=REPOSITORY, confirm=False)
        self.assertEqual("repository", self.subject_row(project)[0])
        self.link_row(project, SECOND, "LINKED", "request", "controller")
        self.link_row(project, THIRD, "LINKED", "request", "controller")
        self.groups.set_members(GROUP, [THIRD], add=True, actor="test")
        result = self.backfill(apply=True)
        self.assertEqual(0, result["totals"]["examined"])
        self.assertEqual([], self.groups_rows(project))

    # --- dry run and repeated apply write nothing: full content, not counts
    def test_a_dry_run_leaves_every_table_byte_for_byte_the_same(self) -> None:
        self.legacy()
        self.legacy(subject=False)
        self.legacy(snapshot=(REPOSITORY,), linked=(REPOSITORY,))
        before = self.all_rows()
        result = self.backfill()
        self.assertEqual(before, self.all_rows(), "no table changed in a dry run")
        self.assertEqual(2, result["totals"]["would_mark"])

    def test_apply_twice_leaves_every_table_the_same_after_the_second_run(self) -> None:
        self.legacy()
        self.legacy(snapshot=(REPOSITORY,), linked=(REPOSITORY,))
        self.backfill(apply=True)
        after_first = self.all_rows()
        second = self.backfill(apply=True)
        self.assertEqual(after_first, self.all_rows(), "a second apply changes no table")
        self.assertEqual(0, second["totals"]["marked"])

    # --- markup and odd characters in repository ids (plain output)
    def test_plain_output_prints_markup_and_odd_repository_ids_as_text(self) -> None:
        project = self.legacy(snapshot=(REPOSITORY, SECOND, ODD), linked=(REPOSITORY, SECOND, ODD))
        self.inject_member(ODD)
        status, text = self.run_cli(self.root, plain=True)
        self.assertEqual(0, status)
        self.assertIn(ODD, text, "the id appears as typed")
        self.assertNotIn("&lt;", text, "no HTML escaping in terminal output")
        status, text = self.run_cli(self.root, "--apply", plain=True)
        self.assertEqual(0, status)
        self.assertIn(ODD, text)

    def test_plain_output_with_a_control_character_in_a_repository_id_prints_no_raw_control_character(self) -> None:
        name = "acme/ctl\x1b[2Jx"
        self.legacy(snapshot=(REPOSITORY, name), linked=(REPOSITORY, name))
        self.inject_member(name)
        status, text = self.run_cli(self.root, plain=True)
        self.assertNotIn("\x1b", text, "an escape sequence in a repository id must not reach the terminal")

    # --- error paths
    def test_a_missing_database_is_a_plain_message_with_a_non_zero_exit_in_plain_output(self) -> None:
        empty = Path(tempfile.mkdtemp(prefix="fc32-1c-probe-"))
        self.addCleanup(shutil.rmtree, empty, True)
        shutil.copytree(self.root / "config", empty / "config")      # (a root with a config but no database yet)
        status, text = self.run_cli(empty, "--apply", plain=True)
        self.assertEqual(1, status)
        self.assertNotIn("Traceback", text)
        self.assertIn("No controller database exists", text)
        self.assertFalse(any(empty.rglob("*.db")) or any(empty.rglob("*.sqlite*")), "nothing was created")

    def test_a_database_of_another_schema_is_refused_in_both_modes_and_nothing_changes(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="fc32-1c-probe-"))
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copytree(self.root, root, dirs_exist_ok=True)
        with closing(sqlite3.connect(Settings_database(root))) as connection:
            connection.execute("PRAGMA user_version=74")
            connection.commit()
        before = Settings_database(root).read_bytes()
        for arguments in ((), ("--apply",)):
            status, text = self.run_cli(root, *arguments, plain=True)
            self.assertEqual(1, status, arguments)
            self.assertNotIn("Traceback", text)
        self.assertEqual(before, Settings_database(root).read_bytes(), "the database file is byte-for-byte unchanged")

    def test_a_corrupt_database_gives_a_plain_message_and_exit_one(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="fc32-1c-probe-"))
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copytree(self.root, root, dirs_exist_ok=True)
        Settings_database(root).write_bytes(b"not a database at all" * 100)
        for arguments in ((), ("--apply",)):
            status, text = self.run_cli(root, *arguments, plain=True)
            self.assertEqual(1, status, arguments)
            self.assertNotIn("Traceback", text)
            self.assertIn("database", text.lower())

    # --- the dry run is the same report the command gives after --apply has run
    def test_the_report_after_apply_is_the_dry_run_report_with_the_work_done(self) -> None:
        self.legacy()
        dry = self.backfill()
        applied = self.backfill(apply=True)
        self.assertEqual(dry["totals"]["would_mark"], applied["totals"]["marked"])
        self.assertEqual([item["mark"] for item in dry["projects"]], [item["mark"] for item in applied["projects"]])


def WORDING_CAP(limit: int) -> str:  # noqa: N802 - named after the value it stands for; callers use it by name
    from forgecommand.project_messages import WORDING
    return WORDING["group_links_capped"].format(limit=limit)


def Settings_database(root: Path) -> Path:  # noqa: N802 - named after the value it stands for; callers use it by name
    from forgecommand.config import Settings
    return Path(Settings.from_root(root).database)


if __name__ == "__main__":
    unittest.main()
