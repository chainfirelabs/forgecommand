"""FC-32.1b (D-093): a person's sidebar folders (the page ``sidebar-folders`` of the saved layouts) and migration 075.

* ``clean_folders`` is pure: at most 30 folders, 200 projects in a folder and 2,000 in all, a name of 1 to 60 characters, ids of the shape the sidebar makes, a project in at most one folder.
* Round trip over HTTP with the same intents as the Agent Map (``ui.layout.save``, ``ui.layout.reset``) and the same read: a save is version + 1, a stale version is 409 with the folders' own words, and
  the folders of one person are never readable by another.
* Folders grant nothing and confirm nothing: a project the reader cannot read now (missing, deleted, no longer shared) is left out of a read, and a save that names one is refused in the same words for a
  project that is missing as for one that is not shared, so a folder never shows that a project exists.
* Migration 075 keeps every saved Agent Map layout byte for byte (rows, row order and versions), widens the page list, adds the three subject columns and their set-once trigger, and ends in the same shape
  as a fresh install.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import unittest
import unittest.mock
from contextlib import closing
from pathlib import Path

from forgecommand import database as database_module
from forgecommand import ui_layouts
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from forgecommand.ui_layouts import LayoutInvalid, clean_folders
from tests import fast_fixtures
from tests.schema_downgrade import SCHEMA75_CHANGED_KEYS, SCHEMA76_NEW_KEYS, drop_schema75_objects
from tests.test_schema_upgrade_equivalence import _migrate_to as _migrate_scripts_to
from tests.test_schema_upgrade_equivalence import _normalize_sql
from tests.test_work_projects import ProjectWorld

ROUTE = "/api/v1/ui-layouts"
PAGE = "sidebar-folders"
SCRIPT = Path(database_module.__file__).parent / "migrations" / "075_work_project_subjects_and_folders.sql"
A, B, C = "pj-" + "a" * 16, "pj-" + "b" * 16, "pj-" + "c" * 16
NOT_KNOWN = ui_layouts.NOT_KNOWN


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def folder(folder_id: str = "f-0123abcd", name: str = "Docs", projects: list[str] | None = None, is_open: bool = True) -> dict:
    return {"id": folder_id, "name": name, "open": is_open, "projects": list(projects or [])}


class CleanerTests(unittest.TestCase):
    def test_good_folders_are_returned_in_order_with_the_name_on_one_line(self) -> None:
        given = [folder("f-00000001", "  Release   notes ", [A, B], False), folder("f-00000002", "Docs", [C])]
        self.assertEqual([folder("f-00000001", "Release notes", [A, B], False), folder("f-00000002", "Docs", [C])], clean_folders(given))
        self.assertEqual([], clean_folders([]))
        self.assertEqual("line break", clean_folders([folder(name="line\nbreak")])[0]["name"], "white space of any kind is one space")
        self.assertEqual([folder("f-ffffffff", "é" * 60)], clean_folders([folder("f-ffffffff", "é" * 60)]))

    def test_the_shape_is_exact(self) -> None:
        good = folder()
        for bad in (None, {}, "x", [good, "x"], [{**good, "extra": 1}], [{key: value for key, value in good.items() if key != "open"}], [[]]):
            with self.subTest(bad=bad), self.assertRaises(LayoutInvalid):
                clean_folders(bad)

    def test_ids_names_open_and_projects(self) -> None:
        for field, values in (("id", ("f-1234567", "f-123456789", "F-0123abcd", "f-0123ABCD", "g-0123abcd", "", 7, None)),
                              ("name", ("", "   ", "x" * 61, "bell\x07", "nul\x00", 7, None)), ("open", ("yes", 1, None)),
                              ("projects", ("pj-" + "a" * 16, None, [A, A], ["pj-" + "g" * 16], ["pj-" + "a" * 15], ["PJ-" + "a" * 16], [7], ["pj-" + "a" * 16 + "0"]))):
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(LayoutInvalid):
                    clean_folders([{**folder(), field: value}])

    def test_a_folder_id_is_unique_and_a_project_is_in_at_most_one_folder(self) -> None:
        with self.assertRaisesRegex(LayoutInvalid, "its own"):
            clean_folders([folder("f-00000001"), folder("f-00000001", "Other")])
        with self.assertRaisesRegex(LayoutInvalid, "only one folder"):
            clean_folders([folder("f-00000001", "One", [A]), folder("f-00000002", "Two", [A])])

    def test_the_limits(self) -> None:
        ids = [f"pj-{number:016x}" for number in range(2_400)]
        self.assertEqual(30, len(clean_folders([folder(f"f-{number:08x}", f"Folder {number}") for number in range(30)])))
        with self.assertRaisesRegex(LayoutInvalid, "at most 30 folders"):
            clean_folders([folder(f"f-{number:08x}", f"Folder {number}") for number in range(31)])
        self.assertEqual(200, len(clean_folders([folder(projects=ids[:200])])[0]["projects"]))
        with self.assertRaisesRegex(LayoutInvalid, "at most 200"):
            clean_folders([folder(projects=ids[:201])])
        ten = [folder(f"f-{number:08x}", f"Folder {number}", ids[number * 200:(number + 1) * 200]) for number in range(10)]
        self.assertEqual(2_000, sum(len(item["projects"]) for item in clean_folders(ten)))
        with self.assertRaisesRegex(LayoutInvalid, "at most 2000 projects in all"):
            clean_folders(ten + [folder("f-0000000a", "Eleventh", ids[2_000:2_001])])
        self.assertLess(len(json.dumps({"folders": clean_folders(ten)}, separators=(",", ":"))), ui_layouts.MAX_BYTES, "the largest allowed document fits the table")

    def test_the_pages(self) -> None:
        self.assertEqual(("agent-map", "sidebar-folders"), ui_layouts.PAGES)
        self.assertEqual("sidebar-folders", ui_layouts.clean_page("sidebar-folders"))
        with self.assertRaises(LayoutInvalid):
            ui_layouts.clean_page("sidebar")


class FolderWorld(ProjectWorld):
    """Alice owns three projects; Bob is a viewer in the first; Dana is in none."""

    def setUp(self) -> None:
        super().setUp()
        self.mine = [self.begin(text=f"Project number {number}")["work_project_id"] for number in range(3)]
        self.share(self.mine[0], "Bob", "viewer")
        self.missing = "pj-" + "9" * 16

    def save(self, device: str, folders: object, expected: int, *, token: str | None = None, key: str | None = None, **extra: object) -> tuple[int, dict]:
        envelope = self.service.new_envelope("ui.layout.save", PAGE, {"folders": folders, "expected_version": expected, **extra}, idempotency_key=key or "fo-" + os.urandom(8).hex())
        status, _headers, body = self.post(envelope, token if token is not None else self.people[device])
        return status, body

    def reset(self, device: str, *, token: str | None = None, **extra: object) -> tuple[int, dict]:
        envelope = self.service.new_envelope("ui.layout.reset", PAGE, dict(extra), idempotency_key="fo-" + os.urandom(8).hex())
        status, _headers, body = self.post(envelope, token if token is not None else self.people[device])
        return status, body

    def folders(self, device: str, query: str = f"?page={PAGE}", *, token: str | None = None) -> tuple[int, dict]:
        status, _headers, body = self.get(ROUTE + query, token if token is not None else self.people[device])
        return status, body

    def must_save(self, device: str, folders: object, expected: int) -> dict:
        status, body = self.save(device, folders, expected)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return body["result"]

    def must_save_with(self, device: str, folders: object, expected: int, **extra: object) -> dict:
        status, body = self.save(device, folders, expected, **extra)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return body["result"]

    def raw(self, statement: str, *args: object) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute(statement, args)
            connection.commit()

    def stored(self) -> list[tuple]:
        return self.sql("SELECT owner_id,project_id,page,layout_json,version FROM ui_layouts ORDER BY owner_id,project_id,page")


class RoundTripTests(FolderWorld):
    def test_a_read_with_nothing_saved_is_no_folders_at_version_0(self) -> None:
        status, body = self.folders("alice-phone")
        self.assertEqual((200, {"schema_version": "1.0", "page": PAGE, "project": None, "folders": [], "version": 0, "updated_at": None}), (status, body))

    def test_a_save_is_read_back_in_order_with_version_plus_one(self) -> None:
        given = [folder("f-00000002", "Second", [self.mine[1]], False), folder("f-00000001", "First", [self.mine[0], self.mine[2]])]
        result = self.must_save("alice-phone", given, 0)
        self.assertEqual((1, 2, 3, PAGE, None), (result["version"], result["folders"], result["projects"], result["page"], result["project"]))
        status, body = self.folders("alice-phone")
        self.assertEqual((200, given, 1), (status, body["folders"], body["version"]))
        self.assertTrue(body["updated_at"].startswith("20"))
        self.assertEqual(2, self.must_save("alice-phone", [given[1]], 1)["version"])
        self.assertEqual([given[1]], self.folders("alice-phone")[1]["folders"])
        self.assertEqual(PAGE, self.stored()[0][2])
        self.assertEqual("", self.stored()[0][1], "one document for each person, kept under the empty project")

    def test_a_person_has_one_document_on_every_device_and_nobody_reads_anothers(self) -> None:
        self.must_save("alice-phone", [folder(projects=[self.mine[0]])], 0)
        self.assertEqual([folder(projects=[self.mine[0]])], self.folders("alice-laptop")[1]["folders"], "the devices of an account share the folders")
        self.assertEqual([], self.folders("bob-phone")[1]["folders"])
        self.assertEqual(0, self.folders("bob-phone")[1]["version"])
        self.must_save("bob-phone", [folder("f-0000000b", "Bob's", [self.mine[0]])], 0)
        self.assertEqual("Docs", self.folders("alice-phone")[1]["folders"][0]["name"])
        self.assertEqual(2, len(self.stored()))

    def test_a_stale_save_is_409_with_the_folders_own_words_and_nothing_is_written(self) -> None:
        self.must_save("alice-phone", [folder()], 0)
        self.must_save("alice-phone", [folder(name="Renamed")], 1)
        before = self.stored()
        for expected in (1, 0):
            status, body = self.save("alice-laptop", [folder(name="Other")], expected)
            self.assertEqual((409, "conflict"), (status, body["error"]))
            self.assertIn("Your folders changed in another window; they were reloaded.", body["message"])
            self.assertIn("version 2", body["message"])
            self.assertEqual(before, self.stored())
        self.must_save("alice-laptop", [folder(name="Other")], 2)

    def test_reset_removes_the_folders_and_the_agent_map_layouts_are_a_separate_page(self) -> None:
        self.must_save("alice-phone", [folder()], 0)
        envelope = self.service.new_envelope("ui.layout.save", "agent-map", {"positions": {"task:T-1": {"x": 1, "y": 2}}, "expected_version": 0}, idempotency_key="fo-" + os.urandom(8).hex())
        self.assertEqual(200, self.post(envelope, self.people["alice-phone"])[0])
        status, body = self.reset("alice-phone")
        self.assertEqual((200, True, 0), (status, body["result"]["reset"], body["result"]["version"]))
        self.assertEqual([], self.folders("alice-phone")[1]["folders"])
        self.assertEqual({"task:T-1": {"x": 1, "y": 2}}, self.folders("alice-phone", "?page=agent-map&project=")[1]["positions"])
        self.assertEqual(["agent-map"], [row[2] for row in self.stored()])
        self.assertEqual((200, False), (lambda r: (r[0], r[1]["result"]["reset"]))(self.reset("alice-phone")))

    def test_the_parameters_of_each_page_are_its_own(self) -> None:
        for extra in ({"positions": {}}, {"project": "example/example-project"}, {"nope": 1}):
            with self.subTest(extra=extra):
                status, body = self.save("alice-phone", [folder()], 0, **extra)
                self.assertEqual(400, status, body)
        envelope = self.service.new_envelope("ui.layout.save", "agent-map", {"positions": {}, "folders": [], "expected_version": 0}, idempotency_key="fo-" + os.urandom(8).hex())
        self.assertEqual(400, self.post(envelope, self.people["alice-phone"])[0])
        self.assertEqual(400, self.reset("alice-phone", project="example/example-project")[0])
        self.assertEqual(400, self.folders("alice-phone", f"?page={PAGE}&project=example/example-project")[0])
        self.assertEqual(400, self.save("alice-phone", [folder(projects=[A, A])], 0)[0])
        self.assertEqual(400, self.save("alice-phone", [folder()], -1)[0])
        self.assertEqual([], self.stored())

    def test_the_contract_example_has_the_shape_of_the_real_read(self) -> None:
        doc = (Path(__file__).resolve().parents[1] / "docs" / "contracts" / "work-projects-v1.md").read_text(encoding="utf-8")
        example = json.loads(re.search(r"<!-- ui-layout-folders -->\n```json\n(.*?)\n```", doc, re.S).group(1))
        self.must_save("alice-phone", [folder(projects=[self.mine[0]])], 0)
        real = self.folders("alice-phone")[1]
        self.assertEqual(sorted(example), sorted(real))
        self.assertEqual(sorted(example["folders"][0]), sorted(real["folders"][0]))
        self.assertEqual((example["schema_version"], example["page"], example["project"]), (real["schema_version"], real["page"], real["project"]))
        for text in ("Your folders changed in another window; they were reloaded.", NOT_KNOWN, "30 folders", "200 projects in a", "2,000 in all"):
            self.assertIn(text.replace("\n", " "), " ".join(doc.split()), text)

    def test_every_save_is_audited_with_counts_and_no_names(self) -> None:
        self.must_save("alice-phone", [folder(name="A secret plan", projects=[self.mine[0], self.mine[1]])], 0)
        rows = self.sql("SELECT details_json FROM audit_events WHERE event_type='UI_LAYOUT_SAVED'")
        self.assertEqual(1, len(rows))
        self.assertEqual({"page": PAGE, "folders": 1, "projects": 2, "version": 1}, json.loads(rows[0][0]))
        self.assertNotIn("secret", rows[0][0])

    def test_an_automation_credential_has_no_folders(self) -> None:
        status, body = self.save("alice-phone", [folder()], 0, token=self.robot_token)
        self.assertEqual(403, status, body)
        self.assertEqual(403, self.folders("alice-phone", token=self.robot_token)[0])
        self.assertEqual([], self.stored())


class ProjectsOpenTests(FolderWorld):
    """FC-32.1d: the optional top-level key ``projects_open`` of the document (whether "Your projects" is left open); absent means open."""

    def test_the_value_is_exactly_true_or_false_and_is_read_back_with_the_folders(self) -> None:
        self.assertNotIn("projects_open", self.folders("alice-phone")[1], "nothing saved: absent, which means open")
        for value in (False, True):
            version = self.folders("alice-phone")[1]["version"]
            result = self.must_save_with("alice-phone", [folder()], version, projects_open=value)
            self.assertEqual((version + 1, value), (result["version"], result["projects_open"]))
            body = self.folders("alice-phone")[1]
            self.assertEqual((value, [folder()], version + 1), (body["projects_open"], body["folders"], body["version"]))
        self.assertEqual({"folders": [folder()], "projects_open": True}, json.loads(self.stored()[0][3]), "the document keeps the key at its top level")

    def test_a_save_that_leaves_it_out_keeps_what_is_stored_and_a_document_without_it_reads_as_open(self) -> None:
        self.must_save("alice-phone", [folder()], 0)
        self.assertNotIn("projects_open", self.folders("alice-phone")[1])
        self.assertNotIn("projects_open", json.loads(self.stored()[0][3]))
        self.must_save_with("alice-phone", [folder()], 1, projects_open=False)
        self.must_save("alice-phone", [folder(name="Renamed")], 2)      # (a save from a page that does not know the key)
        body = self.folders("alice-phone")[1]
        self.assertEqual((False, "Renamed", 3), (body["projects_open"], body["folders"][0]["name"], body["version"]))

    def test_a_value_that_is_not_true_or_false_and_any_other_unknown_key_are_refused_in_plain_words_and_nothing_is_stored(self) -> None:
        self.must_save("alice-phone", [folder()], 0)
        before = self.stored()
        for value in ("false", "no", 0, 1, None, [], {}, 1.0):
            with self.subTest(value=value):
                status, body = self.save("alice-phone", [folder()], 1, projects_open=value)
                self.assertEqual(400, status, body)
                self.assertIn("projects_open must be true or false", json.dumps(body))
        for extra in ({"projects_shown": True}, {"Projects_open": True}, {"projects_open": True, "other": 1}):
            with self.subTest(extra=extra):
                self.assertEqual(400, self.save("alice-phone", [folder()], 1, **extra)[0])
        self.assertEqual(before, self.stored())

    def test_a_stale_save_that_carries_it_is_409_and_nothing_is_written(self) -> None:
        self.must_save_with("alice-phone", [folder()], 0, projects_open=True)
        self.must_save_with("alice-laptop", [folder()], 1, projects_open=False)
        before = self.stored()
        status, body = self.save("alice-phone", [folder()], 1, projects_open=True)
        self.assertEqual((409, "conflict"), (status, body["error"]))
        self.assertEqual(before, self.stored())
        self.assertFalse(self.folders("alice-phone")[1]["projects_open"], "the latest choice stays")

    def test_the_value_belongs_to_the_person_and_is_audited_as_a_count_and_a_flag(self) -> None:
        self.must_save_with("alice-phone", [folder()], 0, projects_open=False)
        self.assertNotIn("projects_open", self.folders("bob-phone")[1])
        rows = self.sql("SELECT details_json FROM audit_events WHERE event_type='UI_LAYOUT_SAVED' ORDER BY audit_id")
        self.assertEqual({"page": PAGE, "folders": 1, "projects": 0, "projects_open": False, "version": 1}, json.loads(rows[-1][0]))

    def test_a_stored_value_that_is_not_true_or_false_reads_as_absent(self) -> None:
        self.must_save("alice-phone", [folder()], 0)
        self.raw("UPDATE ui_layouts SET layout_json=? WHERE page=?", json.dumps({"folders": [folder()], "projects_open": "no"}), PAGE)
        body = self.folders("alice-phone")[1]
        self.assertEqual(([folder()], False), (body["folders"], "projects_open" in body))

    def test_a_document_carrying_the_key_is_still_read_by_the_folder_checks_as_before(self) -> None:
        """What an older release does: it reads only ``folders`` of the document (the key is ignored, so the folders still show) and its next save writes the document without the key."""
        self.must_save_with("alice-phone", [folder()], 0, projects_open=False)
        document = json.loads(self.stored()[0][3])
        self.assertEqual([folder()], clean_folders(document.get("folders")))


class ReadableOnlyTests(FolderWorld):
    def test_a_project_the_reader_can_no_longer_read_is_left_out_of_a_read(self) -> None:
        self.must_save("alice-phone", [folder(projects=[self.mine[0], self.mine[1]])], 0)
        self.must_save("bob-phone", [folder("f-0000000b", "Shared", [self.mine[0]])], 0)
        self.assertEqual([self.mine[0]], self.folders("bob-phone")[1]["folders"][0]["projects"])
        self.assertEqual(200, self.intent("alice-phone", "work_project.member_remove", self.mine[0], member_id=self.account_ids["Bob"])[0])      # (the share ends)
        status, body = self.folders("bob-phone")
        self.assertEqual((200, [folder("f-0000000b", "Shared", [])], 1), (status, body["folders"], body["version"]), "the folder stays, empty; the project is not named")
        self.assertNotIn(self.mine[0], json.dumps(body))
        self.assertEqual([self.mine[0], self.mine[1]], self.folders("alice-phone")[1]["folders"][0]["projects"], "the owner's folder is unchanged")

    def test_a_deleted_or_missing_project_is_left_out_even_for_its_owner(self) -> None:
        self.must_save("alice-phone", [folder(projects=[self.mine[0], self.mine[1]])], 0)
        self.raw("UPDATE work_projects SET state='DELETED',deleted_at='2026-10-01T00:00:00+00:00' WHERE work_project_id=?", self.mine[1])
        self.assertEqual([self.mine[0]], self.folders("alice-phone")[1]["folders"][0]["projects"])
        self.raw("UPDATE ui_layouts SET layout_json=? WHERE page=?", json.dumps({"folders": [folder(projects=[self.missing, self.mine[0]])]}), PAGE)
        self.assertEqual([self.mine[0]], self.folders("alice-phone")[1]["folders"][0]["projects"])

    def test_an_administrator_reads_every_live_project_and_a_stored_document_that_cannot_be_read_is_empty(self) -> None:
        self.must_save("root-phone", [folder(projects=self.mine)], 0)
        self.assertEqual(self.mine, self.folders("root-phone")[1]["folders"][0]["projects"])
        self.raw("UPDATE ui_layouts SET layout_json='{\"folders\": 5}' WHERE page=?", PAGE)
        status, body = self.folders("root-phone")
        self.assertEqual((200, [], 1), (status, body["folders"], body["version"]))

    def test_a_save_that_names_a_project_the_person_cannot_read_is_refused_in_the_same_words_as_one_that_does_not_exist(self) -> None:
        refused = []
        for project in (self.mine[1], self.missing):      # (Bob is not a member of the second project; the other does not exist)
            status, body = self.save("bob-phone", [folder(projects=[project])], 0)
            self.assertEqual(400, status, body)
            self.assertIn(NOT_KNOWN, body["message"])
            refused.append((status, body["error"], body["message"]))
        self.assertEqual(refused[0], refused[1])
        self.assertEqual(400, self.save("bob-phone", [folder(projects=[self.mine[0], self.mine[1]])], 0)[0], "one unreadable id refuses the whole save")
        self.assertEqual([], self.stored())
        self.assertEqual(0, len(self.sql("SELECT 1 FROM audit_events WHERE event_type='UI_LAYOUT_SAVED'")))
        self.assertEqual(200, self.save("bob-phone", [folder(projects=[self.mine[0]])], 0)[0])      # (the one Bob may read is accepted)

    def test_a_deleted_project_cannot_be_filed(self) -> None:
        self.raw("UPDATE work_projects SET state='DELETED',deleted_at='2026-10-01T00:00:00+00:00' WHERE work_project_id=?", self.mine[2])
        status, body = self.save("alice-phone", [folder(projects=[self.mine[2]])], 0)
        self.assertEqual((400, NOT_KNOWN in body["message"]), (status, True))

    def test_filing_a_project_changes_nothing_about_the_project(self) -> None:
        before = self.sql("SELECT * FROM work_projects ORDER BY work_project_id"), self.sql("SELECT * FROM work_project_members ORDER BY work_project_id,member_id")
        self.must_save("alice-phone", [folder(projects=self.mine)], 0)
        self.reset("alice-phone")
        self.assertEqual(before, (self.sql("SELECT * FROM work_projects ORDER BY work_project_id"), self.sql("SELECT * FROM work_project_members ORDER BY work_project_id,member_id")))
        self.assertEqual(404, self.read("dana-phone", f"/api/v1/work-projects/{self.mine[0]}")[0], "a person who is not a member still does not know the project")


# ====================================================================================================== migration 075
def _migrate_to(path: Path, version: int) -> None:
    with unittest.mock.patch.object(Database, "_migrate_unlocked", fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _migrate_scripts_to(path, version)


LAYOUTS = (
    ("acc-0123456789abcdef", "", "agent-map", json.dumps({"task:T-1": {"x": 120, "y": 80}, "machine:machine-1": {"x": -40.5, "y": 300}}), 3, "2026-10-20T12:00:00+00:00"),
    ("acc-0123456789abcdef", "example/example-project", "agent-map", '{"task:T-1":{"x":2,"y":2}}', 1, "2026-10-21T12:00:00+00:00"),
    ("acc-fedcba9876543210", "", "agent-map", '{ "attempt:att-1" : { "y": 1.5 , "x": 2 } }', 12, "2026-10-22T12:00:00+00:00"),
    ("alice-phone", "example/other", "agent-map", "{}", 1, "2026-10-23T12:00:00+00:00"),
)
PROJECT = ("pj-0123456789abcdef", "Tidy the docs", "acc-0123456789abcdef", "ACTIVE", "2026-10-20T12:00:00+00:00", "2026-10-20T12:00:00+00:00")


class Schema74File(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        _migrate_to(self.path, 74)
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executemany("INSERT INTO ui_layouts(owner_id,project_id,page,layout_json,version,updated_at) VALUES(?,?,?,?,?,?)", LAYOUTS)
            connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,?,?,?)", PROJECT)
            connection.commit()

    def layouts(self, path: Path | None = None) -> list[tuple]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            return list(connection.execute("SELECT rowid,owner_id,project_id,page,layout_json,version,updated_at FROM ui_layouts ORDER BY rowid"))

    def objects(self, path: Path | None = None) -> dict[tuple[str, str], tuple[str, str | None]]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            return {(kind, name): (table, _normalize_sql(sql)) for kind, name, table, sql in connection.execute("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}


class MigrationTests(Schema74File):
    def test_the_script_is_pinned_atomic_and_verified(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[75])
        self.assertEqual(("_verify_work_project_subjects_shape",), MIGRATION_STEPS[75].verifiers)
        self.assertTrue(MIGRATION_STEPS[75].atomic)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 75;"))

    def test_an_upgrade_keeps_every_agent_map_layout_byte_for_byte_and_every_project(self) -> None:
        before = self.layouts()
        with closing(sqlite3.connect(self.path)) as connection:
            project_before = list(connection.execute("SELECT work_project_id,name,owner_id,state,created_at,last_activity_at,closed_at,deleted_at,retention_days FROM work_projects"))
        Database(self.path).migrate()
        self.assertEqual(before, self.layouts(), "the same rows, the same row numbers, the same text and versions")
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual(project_before, list(connection.execute("SELECT work_project_id,name,owner_id,state,created_at,last_activity_at,closed_at,deleted_at,retention_days FROM work_projects")))
            self.assertEqual([(None, None, None)], list(connection.execute("SELECT subject_kind,subject_ref,subject_group_event FROM work_projects")), "an older project is not guessed at")
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_the_rebuilt_table_keeps_its_columns_checks_and_key_and_takes_the_folders_page(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            columns = [(row[1], row[2], row[3], row[5]) for row in connection.execute("PRAGMA table_info(ui_layouts)")]
            self.assertEqual([("owner_id", "TEXT", 1, 1), ("project_id", "TEXT", 1, 2), ("page", "TEXT", 1, 3), ("layout_json", "TEXT", 1, 0), ("version", "INTEGER", 1, 0), ("updated_at", "TEXT", 1, 0)], columns)
            connection.execute("INSERT INTO ui_layouts VALUES('acc-1','',?,?,1,'2026-10-20T12:00:00+00:00')", (PAGE, json.dumps({"folders": []})))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO ui_layouts VALUES('acc-1','','other','{}',1,'2026-10-20T12:00:00+00:00')")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO ui_layouts VALUES('acc-1','',?,'{}',1,'2026-10-20T12:00:00+00:00')", (PAGE,))      # (one row for each person, project and page)
            for bad in ("'{nope'", "'[]'", f"'{json.dumps({'k': 'v' * 66000})}'"):
                with self.assertRaises(sqlite3.IntegrityError):
                    connection.execute(f"INSERT INTO ui_layouts VALUES('acc-2','','agent-map',{bad},1,'2026-10-20T12:00:00+00:00')")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO ui_layouts VALUES('acc-2','','agent-map','{}',0,'2026-10-20T12:00:00+00:00')")
            self.assertEqual([], [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE name LIKE 'ui_layouts%' AND name NOT IN ('ui_layouts','sqlite_autoindex_ui_layouts_1')")], "no leftover table")

    def test_the_subject_columns_and_their_set_once_trigger(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(["subject_kind", "subject_ref", "subject_group_event"], [row[1] for row in connection.execute("PRAGMA table_info(work_projects)")][-3:])
            trigger = connection.execute("SELECT tbl_name FROM sqlite_master WHERE type='trigger' AND name='work_projects_subject_once'").fetchone()
            self.assertEqual(("work_projects",), trigger)
            project = PROJECT[0]
            connection.execute("UPDATE work_projects SET subject_kind='group',subject_ref='example-group',subject_group_event=4 WHERE work_project_id=?", (project,))
            for assignment in ("subject_kind='new'", "subject_ref='other'", "subject_group_event=5", "subject_kind=NULL,subject_ref=NULL,subject_group_event=NULL"):
                with self.assertRaises(sqlite3.IntegrityError, msg=assignment):
                    connection.execute(f"UPDATE work_projects SET {assignment} WHERE work_project_id=?", (project,))
            connection.execute("UPDATE work_projects SET name='Renamed' WHERE work_project_id=?", (project,))

    def test_every_existing_trigger_of_the_work_projects_is_kept(self) -> None:
        before = {key for key in self.objects() if key[0] == "trigger"}
        Database(self.path).migrate()
        after = {key for key in self.objects() if key[0] == "trigger"}
        self.assertEqual({("trigger", "work_projects_subject_once")} | {key for key in SCHEMA76_NEW_KEYS if key[0] == "trigger"}, after - before)      # (the upgrade goes on to schema 76)
        self.assertEqual(set(), before - after)

    def test_the_pre_upgrade_backup_is_written_first_with_the_old_table(self) -> None:
        Database(self.path).migrate()
        (backup,) = sorted(self.path.parent.glob(f"{self.path.name}.pre-v74-*.sqlite"))
        with closing(sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(74, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertNotIn("subject_kind", [row[1] for row in connection.execute("PRAGMA table_info(work_projects)")])
            self.assertIn("CHECK(page IN ('agent-map'))", connection.execute("SELECT sql FROM sqlite_master WHERE name='ui_layouts'").fetchone()[0])
        self.assertEqual(self.layouts(backup), list(LAYOUTS_WITH_ROWID))

    def test_an_upgrade_equals_a_fresh_install(self) -> None:
        Database(self.path).migrate()
        fresh = Path(self.temp.name) / "fresh.sqlite3"
        Database(fresh).migrate()
        self.assertEqual(self.objects(fresh), self.objects())

    def test_an_older_build_refuses_schema_75(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 74]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 74):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added_and_keeps_the_agent_map_rows(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO ui_layouts VALUES('acc-1','',?,?,1,'2026-10-20T12:00:00+00:00')", (PAGE, json.dumps({"folders": []})))
            connection.commit()
        fresh = self.objects()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema75_objects(connection)
            connection.execute("PRAGMA user_version=74")
            connection.commit()
        gone = self.objects()
        self.assertEqual({("trigger", "work_projects_subject_once")} | SCHEMA76_NEW_KEYS, set(fresh) - set(gone))      # (the helper takes schema 76 off first)
        self.assertEqual({key: value for key, value in fresh.items() if key not in SCHEMA75_CHANGED_KEYS and key != ("trigger", "work_projects_subject_once") and key not in SCHEMA76_NEW_KEYS},
                         {key: value for key, value in gone.items() if key not in SCHEMA75_CHANGED_KEYS})
        self.assertEqual(list(LAYOUTS_WITH_ROWID), self.layouts(), "the folders page is gone and the Agent Map rows are as they were")
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertNotIn("subject_kind", [row[1] for row in connection.execute("PRAGMA table_info(work_projects)")])
        Database(self.path).migrate()
        self.assertEqual(fresh, self.objects())


LAYOUTS_WITH_ROWID = tuple((number, *row) for number, row in enumerate(LAYOUTS, start=1))


class VerifierTests(Schema74File):
    def tampered(self, name: str, old: str, new: str) -> Path:
        path = Path(self.temp.name) / (hashlib.sha256((name + old + new).encode()).hexdigest()[:12] + ".sqlite3")
        shutil.copy(self.path, path)
        Database(path).migrate()
        with closing(sqlite3.connect(path)) as connection:
            self.assertIn(old, connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (name,)).fetchone()[0])
            connection.execute("PRAGMA writable_schema=ON")
            connection.execute("UPDATE sqlite_master SET sql=replace(sql,?,?) WHERE name=?", (old, new, name))
            connection.execute("PRAGMA writable_schema=OFF")
            connection.commit()
        return path

    def test_a_weakened_subject_column_a_weakened_page_list_or_a_weakened_trigger_is_refused(self) -> None:
        for name, old, new in (
                ("work_projects", "subject_kind IN ('repository','group','new')", "subject_kind IN ('repository','group','new','other')"),
                ("work_projects", "length(subject_ref) BETWEEN 1 AND 200", "length(subject_ref) >= 0"),
                ("work_projects", "subject_group_event >= 1", "subject_group_event >= 0"),
                ("ui_layouts", "page IN ('agent-map','sidebar-folders')", "page IN ('agent-map','sidebar-folders','x')"),
                ("work_projects_subject_once", "NEW.subject_ref IS NOT OLD.subject_ref OR ", ""),
                ("work_projects_subject_once", "BEFORE UPDATE", "BEFORE INSERT")):
            with self.subTest(name=name, old=old):
                path = self.tampered(name, old, new)
                with self.assertRaises(ConfigurationError):
                    Database(path).migrate()

    def test_a_missing_trigger_or_column_is_refused(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("DROP TRIGGER work_projects_subject_once")
        with self.assertRaisesRegex(ConfigurationError, "work_projects_subject_once is missing or not exact"):
            Database(self.path).migrate()
        fresh = Path(self.temp.name) / "fresh.sqlite3"
        Database(fresh).migrate()
        with closing(sqlite3.connect(fresh)) as connection:
            connection.execute("DROP TRIGGER work_projects_subject_once")
            connection.execute("ALTER TABLE work_projects DROP COLUMN subject_group_event")
        with self.assertRaisesRegex(ConfigurationError, "subjects shape is incomplete"):
            Database(fresh).migrate()


class FolderProbeTests(FolderWorld):
    """Verification probe (FC-32.1b): other people's folders, refusals that do not confirm a project, removal from a project, limits, and the page check."""

    def test_probe_another_persons_folders_are_unreadable_with_any_page_or_project_value(self) -> None:
        self.must_save("alice-phone", [folder("f-0123abcd", "Alice secret", [self.mine[0]])], 0)
        queries = ["", f"?page={PAGE}", f"?page={PAGE}&project={self.mine[0]}", f"?page={PAGE}&project={self.missing}", f"?page={PAGE}&project=",
                   "?page=agent-map", f"?page=agent-map&project={self.mine[0]}", f"?page=agent-map&project={self.missing}", "?page=bogus", "?page=sidebar-folders&page=agent-map"]
        for device in ("bob-phone", "dana-phone", "root-phone"):
            for query in queries:
                with self.subTest(device=device, query=query):
                    status, body = self.folders(device, "?page=sidebar-folders" if query == "" else query)
                    text = json.dumps(body)
                    self.assertNotIn("Alice secret", text)
                    self.assertNotIn(self.mine[0], text)
                    self.assertNotIn("f-0123abcd", text)
        self.assertEqual([], self.folders("bob-phone")[1]["folders"])
        self.assertEqual(1, self.folders("alice-phone")[1]["version"])

    def test_probe_refusal_of_an_unreadable_or_missing_project_is_byte_identical(self) -> None:
        random_missing = "pj-" + os.urandom(8).hex()
        answers = {}
        for device in ("bob-phone", "dana-phone"):
            for label, project in (("other", self.mine[1]), ("missing", self.missing), ("random", random_missing)):
                status, body = self.save(device, [folder(projects=[project])], 0)
                answers.setdefault(device, {})[label] = (status, json.dumps(body, sort_keys=True).replace(project, "PROJECT"))
            self.assertEqual(answers[device]["other"], answers[device]["missing"], "the same answer as a project that does not exist")
            self.assertEqual(answers[device]["other"], answers[device]["random"])
        self.assertEqual(answers["bob-phone"]["other"], answers["dana-phone"]["other"])
        self.assertEqual([], self.stored(), "nothing is stored by a refusal")
        self.assertEqual(0, len(self.sql("SELECT 1 FROM audit_events WHERE event_type='UI_LAYOUT_SAVED'")))

    def test_probe_a_person_removed_from_a_project_loses_it_from_the_folders(self) -> None:
        self.assertEqual(200, self.save("bob-phone", [folder("f-0000000b", "Bob", [self.mine[0]])], 0)[0])
        self.assertEqual([self.mine[0]], self.folders("bob-phone")[1]["folders"][0]["projects"])
        self.assertEqual(200, self.intent("alice-phone", "work_project.member_remove", self.mine[0], member_id=self.account_ids["Bob"])[0])
        status, body = self.folders("bob-phone")
        self.assertEqual(200, status)
        self.assertEqual([], body["folders"][0]["projects"])
        self.assertNotIn(self.mine[0], json.dumps(body))
        status, body = self.save("bob-phone", [folder("f-0000000b", "Bob", [self.mine[0]])], 1)
        self.assertEqual(400, status)
        self.assertIn(NOT_KNOWN, body["message"])

    def test_probe_limits_and_shape_refused_over_http_and_nothing_stored(self) -> None:
        self.must_save("alice-phone", [folder("f-0123abcd", "Ok", [])], 0)
        before = self.stored()
        def ids(count, start=0):
            return [f"pj-{number:016x}" for number in range(start, start + count)]
        cases = {
            "thirty-one folders": [folder(f"f-{number:08x}", f"F{number}") for number in range(31)],
            "201 ids in one folder": [folder("f-00000001", "Big", ids(201))],
            "2,001 ids in all": [folder(f"f-{number:08x}", f"G{number}", ids(200, number * 200)) for number in range(10)] + [folder("f-0000000a", "Last", ids(1, 2000))],
            "the same project in two folders": [folder("f-00000001", "A", [self.mine[0]]), folder("f-00000002", "B", [self.mine[0]])],
            "the same folder id twice": [folder("f-00000001", "A"), folder("f-00000001", "B")],
            "upper-case folder id": [folder("f-0123ABCD", "A")],
            "folder id too short": [folder("f-0123abc", "A")],
            "upper-case project id": [folder("f-00000001", "A", ["pj-ABCDEF0123456789"])],
            "project id one short": [folder("f-00000001", "A", ["pj-0123456789abcde"])],
            "name of zero characters": [folder("f-00000001", "")],
            "name of only spaces": [folder("f-00000001", "   ")],
            "name of 61 characters": [folder("f-00000001", "n" * 61)],
            "open not a boolean": [{"id": "f-00000001", "name": "A", "open": "yes", "projects": []}],
            "an extra key": [{"id": "f-00000001", "name": "A", "open": True, "projects": [], "color": "red"}],
            "projects not a list": [{"id": "f-00000001", "name": "A", "open": True, "projects": "pj-0123456789abcdef"}],
        }
        for label, folders in cases.items():
            with self.subTest(case=label):
                status, body = self.save("alice-phone", folders, 1)
                self.assertEqual(400, status, body)
                self.assertEqual(before, self.stored())
        status, body = self.save("alice-phone", [folder("f-00000001", "n" * 60)], 1)
        self.assertEqual(200, status, body)
        for label, words in (("thirty-one folders", "at most 30 folders"), ("2,001 ids in all", "at most 2000 projects in all")):
            with self.subTest(case=label):
                status, body = self.save("alice-phone", cases[label], 1)
                self.assertIn(words, body["message"])

    def test_probe_the_folder_page_refuses_a_stale_save_and_an_unknown_page_stays_refused(self) -> None:
        self.must_save("alice-phone", [folder()], 0)
        status, body = self.save("alice-phone", [folder("f-00000002", "New")], 0)
        self.assertEqual(409, status)
        self.assertEqual("Your folders changed in another window; they were reloaded.", body["message"].split(" (")[0])
        envelope = self.service.new_envelope("ui.layout.save", "sidebar", {"folders": [], "expected_version": 0}, idempotency_key="bogus-" + os.urandom(8).hex())
        status, _headers, body = self.post(envelope, self.people["alice-phone"])
        self.assertEqual(400, status, body)
        with self.assertRaises(sqlite3.IntegrityError):
            self.raw("INSERT INTO ui_layouts(owner_id,project_id,page,layout_json,version,updated_at) VALUES(?,?,?,?,?,?)", "someone", "", "sidebar", "{}", 1, "2026-01-01T00:00:00+00:00")
        status, body = self.folders("alice-phone", "?page=sidebar")
        self.assertEqual(400, status, body)


    def test_probe_an_archived_project_can_be_removed_from_a_folder_but_not_added(self) -> None:
        self.raw("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=?", self.mine[2])
        status, body = self.save("alice-phone", [folder("f-0000000c", "Old", [self.mine[2]])], 0)
        self.assertEqual(400, status, "an archived project can be removed from a folder but not added")
        self.assertIn(ui_layouts.ARCHIVED_FILE, body["message"])
        self.assertEqual("An archived project can be taken out of a folder, but not filed. Unarchive it first. Nothing was changed.", ui_layouts.ARCHIVED_FILE)
        self.assertEqual([], self.stored())
        self.assertEqual(0, len(self.sql("SELECT 1 FROM audit_events WHERE event_type='UI_LAYOUT_SAVED'")))

    def test_an_archived_project_the_person_cannot_read_gets_the_generic_not_known_answer(self) -> None:
        self.raw("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=?", self.mine[1])      # (Bob is not a member of it)
        unreadable = self.save("bob-phone", [folder(projects=[self.mine[1]])], 0)
        missing = self.save("bob-phone", [folder(projects=[self.missing])], 0)
        self.assertEqual(400, unreadable[0])
        self.assertIn(NOT_KNOWN, unreadable[1]["message"])
        self.assertNotIn("archived", unreadable[1]["message"].lower())
        self.assertEqual((unreadable[0], unreadable[1]["error"], unreadable[1]["message"]), (missing[0], missing[1]["error"], missing[1]["message"]))
        self.assertEqual([], self.stored())

    def test_an_archived_project_is_refused_in_the_executor_too_and_a_mixed_save_changes_nothing(self) -> None:
        self.raw("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=?", self.mine[2])
        with self.assertRaisesRegex(LayoutInvalid, "taken out of a folder, but not filed"):
            self.service.ui_layouts.save_folders(self.account_ids["Alice"], [folder(projects=[self.mine[0], self.mine[2]])], 0, actor="test",
                                                 readable=lambda ids: set(ids), archived=self.service.work_projects.archived_among)
        self.assertEqual([], self.stored())
        self.assertEqual(400, self.save("alice-phone", [folder(projects=[self.mine[0], self.mine[2]])], 0)[0], "one archived project refuses the whole save")
        self.assertEqual(200, self.save("alice-phone", [folder(projects=[self.mine[0]])], 0)[0])

    def test_probe_an_archived_project_already_filed_stays_filed_and_can_be_taken_out(self) -> None:
        self.raw("UPDATE work_projects SET state='ACTIVE' WHERE work_project_id=?", self.mine[2])
        self.must_save("alice-phone", [folder("f-0000000c", "Old", [self.mine[2]])], 0)
        self.raw("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=?", self.mine[2])
        self.assertEqual(200, self.save("alice-phone", [folder("f-0000000c", "Old", [self.mine[2]])], 1)[0])
        self.assertEqual(200, self.save("alice-phone", [folder("f-0000000c", "Old", [])], 2)[0])
        self.assertEqual([folder("f-0000000c", "Old", [])], self.folders("alice-phone")[1]["folders"])


if __name__ == "__main__":
    unittest.main()
