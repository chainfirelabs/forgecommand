"""FC-37.13d2b3: an import meets what a write to a person's folder leaves, or a write that starts while it reads.

* An unfinished write (``STARTED``, ``RESTORE_STARTED``) refuses check, judge, plan and confirm, naming the write and its step; rule 2 is judged first; a recorded end refuses nothing.
* A write that starts while the folder is read gives ``FolderChanged`` for check, plan and confirm, and moves nothing.
* A write's temporary names are left out in any state, unread, with a reason; a person's near-miss names are imported.
Everything runs in a throwaway tree with a real database and real Git; no port, no network, no model.
"""
from __future__ import annotations

import os
from unittest import mock

from forgecommand import folder_import as fi
from tests.test_folder_import import World, git, setUpModule  # noqa: F401

HEX = "a" * 32
WRITE = "write-" + HEX
STEP = "step-77"
SECRET = b"TOKEN=SECRET-LOOKING-CONTENT-4455\n"


class Leftovers(World):
    def setUp(self) -> None:
        super().setUp()
        self.put(self.ana_dir, "a.txt")
        self.confirm(self.plan())                  # (the folder is bound and registered: a later import is next)
        self.repository = fi.folder_repository_id(str(self.ana_dir))

    def start(self, write_id: str, events: tuple[str, ...]) -> None:
        details = os.stat(self.ana_dir)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO folder_writes(write_id,repository_id,task_id,attempt_id,candidate_sha,base_sha,route,path,device,inode,actor,manifest_json,manifest_digest,created_at) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (write_id, self.repository, STEP, "attempt", "c" * 40, "d" * 40, "FILES", str(self.ana_dir), str(details.st_dev), str(details.st_ino),
                                                                      "tester", "{}", "e" * 64, "2026-11-05T00:00:00Z"))
            for event in events:
                connection.execute("INSERT INTO folder_write_events(write_id,event,actor,detail_json,occurred_at) VALUES(?,?,?,?,?)", (write_id, event, "tester", "{}", "2026-11-05T00:00:00Z"))

    def reads(self, plan: dict, viewer: object | None = None) -> dict:
        who = viewer or self.as_ana
        path = str(self.ana_dir)
        return {"check": lambda: fi.check_folder(self.controller, path, self.folders, who, scratch_root=self.scratch),
                "judge": lambda: fi.judge(self.controller, path, self.folders, who),
                "plan": lambda: self.plan(viewer=who),
                "confirm": lambda: self.confirm(plan, who)}

    def main(self) -> str:
        return git(self.managed(), "rev-parse", "main").decode().strip()


class UnfinishedWriteTests(Leftovers):
    def test_each_read_is_refused_for_a_started_write_and_for_a_started_restore_naming_the_write_and_step(self) -> None:
        self.put(self.ana_dir, "b.txt")
        plan = self.plan()
        before = self.main()
        for events, words in ((("STARTED",), "may have been cut short and left the folder partly written"),
                              (("STARTED", "DONE", "RESTORE_STARTED"), "may have been cut short and left the folder partly put back")):
            write_id = WRITE if events == ("STARTED",) else "write-" + "b" * 32
            self.start(write_id, events)
            for name, call in self.reads(plan).items():
                with self.subTest(events=events[-1], read=name):
                    with self.assertRaises(fi.FolderImportError) as caught:
                        call()
                    text = str(caught.exception)
                    self.assertNotIsInstance(caught.exception, fi.FolderChanged)
                    for expected in (write_id, f"step {STEP}", "may be running now", words, "Nothing was imported, and this did not touch the folder", "folder.restore"):
                        self.assertIn(expected, text)
            with self.db.transaction() as connection:        # (the next subject starts from a recorded end of this one)
                connection.execute("INSERT INTO folder_write_events(write_id,event,actor,detail_json,occurred_at) VALUES(?,?,?,?,?)",
                                   (write_id, "FAILED" if events == ("STARTED",) else "RESTORE_FAILED", "tester", "{}", "2026-11-05T00:00:01Z"))
        self.assertEqual(before, self.main())

    def test_someone_refused_by_rule_two_sees_that_refusal_and_not_the_write(self) -> None:
        plan = self.plan()
        refused = {}
        for name, call in self.reads(plan, self.as_bob).items():
            with self.assertRaises(Exception) as caught:
                call()
            refused[name] = str(caught.exception)
        self.start(WRITE, ("STARTED",))
        for name, call in self.reads(plan, self.as_bob).items():
            with self.subTest(read=name):
                with self.assertRaises(Exception) as caught:
                    call()
                self.assertEqual(refused[name], str(caught.exception))
                self.assertNotIn(WRITE, str(caught.exception))

    def test_a_recorded_end_refuses_nothing(self) -> None:
        self.put(self.ana_dir, "b.txt")
        plan = self.plan()
        ends = {"DONE": ("STARTED", "DONE"), "FAILED": ("STARTED", "FAILED"), "RESTORE_DONE": ("STARTED", "DONE", "RESTORE_STARTED", "RESTORE_DONE"),
                "RESTORE_FAILED": ("STARTED", "DONE", "RESTORE_STARTED", "RESTORE_FAILED")}
        for number, (label, events) in enumerate(ends.items()):
            self.start("write-" + format(number, "x") * 32, events)
        for name, call in self.reads(plan).items():
            if name != "confirm":
                with self.subTest(read=name):
                    call()
        self.assertEqual(self.repository, self.reads(plan)["judge"]())
        self.assertEqual(plan["commit"], self.confirm(plan)["commit"])


class WriteDuringReadTests(Leftovers):
    def test_a_write_started_during_a_check_a_plan_or_a_confirmation_read_changes_the_answer_and_moves_nothing(self) -> None:
        self.put(self.ana_dir, "b.txt")
        plan = self.plan()
        before, kept = self.main(), self.leftovers()
        for number, name in enumerate(("check", "plan", "confirm"), start=1):
            write_id = "write-" + format(number, "x") * 32
            started: list[str] = []

            def hook(relative: str, kind: str) -> None:
                if relative == "a.txt" and not started:
                    started.append(relative)
                    self.start(write_id, ("STARTED",))

            fi.BEFORE_OPEN = hook
            with self.subTest(read=name):
                with self.assertRaises(fi.FolderChanged) as caught:
                    self.reads(plan)[name]()
                self.assertEqual(["a.txt"], started)
                self.assertIn("A write to this folder started while it was being read", str(caught.exception))
                self.assertEqual(before, self.main())
                self.assertEqual(kept, self.leftovers())
            fi.BEFORE_OPEN = None
            with self.db.transaction() as connection:                  # (a recorded end, so the next read is not refused for this write)
                connection.execute("INSERT INTO folder_write_events(write_id,event,actor,detail_json,occurred_at) VALUES(?,?,?,?,?)", (write_id, "FAILED", "t", "{}", "2026-11-05T00:00:01Z"))


class TemporaryNameTests(Leftovers):
    TOP, NESTED = f".forgecommand-{WRITE}-3", f".forgecommand-{WRITE}-r12"

    def folder_with_temporaries(self) -> None:
        self.put(self.ana_dir, "keep.txt", b"kept\n")
        for relative in (self.TOP, f"sub/{self.NESTED}", f"sub/deeper/{self.TOP}", self.NESTED):
            self.put(self.ana_dir, relative, SECRET)

    def test_a_temporary_name_is_left_out_with_its_reason_unread_and_out_of_the_digest_and_every_commit(self) -> None:
        plain = self.plan()                       # (the folder before the temporaries: the digest the plan below must still report once they are added)
        self.folder_with_temporaries()
        opened, statted = [], []
        fi.BEFORE_OPEN = lambda relative, kind: opened.append(relative)
        real = os.stat

        def watch(target: object, *args: object, **kwargs: object) -> os.stat_result:
            statted.append(str(target))
            return real(target, *args, **kwargs)             # type: ignore[arg-type]

        with mock.patch.object(fi.os, "stat", watch):
            plan = self.plan()
        self.assertIn("keep.txt", opened)
        self.assertFalse([name for name in opened if ".forgecommand-write-" in name], opened)
        self.assertFalse([name for name in statted if name.startswith(".forgecommand-write-")], statted)
        self.assertEqual({self.TOP, f"sub/{self.NESTED}", f"sub/deeper/{self.TOP}", self.NESTED}, {item["name"] for item in plan["left_out"]})
        for item in plan["left_out"]:
            self.assertEqual(fi.TEMP_WORDS, item["reason"])
        self.assertEqual(fi.scan(str(self.ana_dir)).digest, plan["digest"])
        self.assertEqual(plain["count"] + 1, plan["count"])       # (only keep.txt is new)
        self.confirm(plan)
        self.assertNotIn(SECRET.strip(), self.everything_stored(self.managed()))
        self.assertEqual(sorted(("a.txt", "keep.txt")), sorted(fi.tree_listing(self.managed(), "main")))

    def test_a_temporary_name_is_left_out_after_a_recorded_end_too(self) -> None:
        self.start(WRITE, ("STARTED", "FAILED"))
        self.folder_with_temporaries()
        plan = self.plan()
        self.assertEqual(4, len(plan["left_out"]))

    def test_a_persons_own_near_miss_names_are_still_imported(self) -> None:
        names = (f".forgecommand-write-{'a' * 31}-1", f".forgecommand-write-{'A' * 32}-1", f".forgecommand-write-{HEX}", f".forgecommand-write-{HEX}-r", f".forgecommand-write-{'a' * 33}-1",
                 f".forgecommand-{HEX}-1", f"x.forgecommand-write-{HEX}-1")
        for relative in names:
            self.put(self.ana_dir, relative)
        plan = self.plan()
        self.assertEqual([], plan["left_out"])
        self.confirm(plan)
        self.assertTrue(set(names) <= set(fi.tree_listing(self.managed(), "main")))
