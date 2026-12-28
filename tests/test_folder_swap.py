"""FC-37.13d1c: carrying out a planned write in a person's folder (``folder_swap.carry_out``).

* Success: add, replace, delete, nested new folders and an execute-bit flip both ways; the bytes are exact; the events and audit rows; copies (folder 0700, each 0600) and sidecars match the base.
* Injection: every fsync of a file and of a folder, and every exchange, made to fail with an ordinary error (the write ends FAILED with a report) and with a crash (the newest event stays STARTED); in
  both, each file holds exactly its base or its candidate bytes, each copy that exists equals the base with its sidecar complete, and nothing is lost.
* A person's edit mid-write (in place and by replacement, through the exchange and through the fallback, for a replacement and for a deletion), a file that vanishes, a file that appears at an add path, and a
  swap back that fails: the person's version is kept, the write stops FAILED, no later file is written, and our temporary file is gone or named.
* A change between plan and copies (content, mode, an extended attribute name): FAILED with the folder untouched.
* Metadata with a real ACL and a user attribute, and a parent's default ACL, under umask 0 and 077.  The root replaced before DONE; a second write while one is open; a candidate replaced after the plan.
Everything runs in a throwaway tree on a real file system with a real database and real Git; no port, no network, no model.
"""
from __future__ import annotations

import base64
import errno
import fcntl
import hashlib
import threading
import time
import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any, Callable
from unittest import mock

from forgecommand import folder_import as fi
from forgecommand import folder_swap as fs
from forgecommand import folder_write as fw
from tests import fast_fixtures
from tests.test_folder_write_plan import EXAMPLE_ID, FOLDER, Entry, PlanWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Crash(BaseException):
    """What a killed process looks like to the code: nothing below catches it."""


def blob_of(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


class SwapWorld(PlanWorld):
    def setUp(self) -> None:
        super().setUp()
        self.bind()
        self.open_connection()
        self.copies = Path(self.root) / "folder-copies"
        self.base_content: dict[str, bytes] = {}
        self.candidate_content: dict[str, bytes] = {}

    def noop(self) -> None:
        """(a world can be made by hand: ``SwapWorld('noop')``, ``setUp()`` and, at the end, ``doCleanups()``)"""

    # ---- scenarios
    def scenario(self) -> fw.WritePlan:
        """replace a.txt; replace b.txt and clear its execute bit; delete sub/c.txt; add n/d.txt in a new folder; add an executable e.sh; set the execute bit of f.sh."""
        base = self.lay_out({"a.txt": b"alpha old\n", "b.txt": b"bravo old\n", "sub/c.txt": b"charlie\n", "keep.txt": b"keep\n", "f.sh": b"#!/bin/sh\n"}, executable=("b.txt",))
        changes: dict[str, Entry | None] = {"a.txt": ("100644", b"alpha new\n"), "b.txt": ("100644", b"bravo new\n"), "sub/c.txt": None, "n/d.txt": ("100644", b"delta\n"),
                                            "e.sh": ("100755", b"#!/bin/sh\necho e\n"), "f.sh": ("100755", b"#!/bin/sh\necho f\n")}
        return self.plan_of(base, changes)

    def three(self) -> fw.WritePlan:
        """a.txt, b.txt and c.txt are replaced and z.txt is added (in that order)."""
        base = self.lay_out({"a.txt": b"alpha old\n", "b.txt": b"bravo old\n", "c.txt": b"charlie old\n", "keep.txt": b"keep\n"})
        return self.plan_of(base, {"a.txt": ("100644", b"alpha new\n"), "b.txt": ("100644", b"bravo new\n"), "c.txt": ("100644", b"charlie new\n"), "z.txt": ("100644", b"zulu\n")})

    def plan_of(self, base: dict[str, Entry], changes: dict[str, Entry | None]) -> fw.WritePlan:
        candidate = dict(base)
        for path, entry in changes.items():
            if entry is None:
                del candidate[path]
            else:
                candidate[path] = entry
        self.base_content = {path: entry[1] for path, entry in base.items()}
        self.candidate_content = {path: entry[1] for path, entry in candidate.items()}
        self.approved(candidate)
        return self.plan()

    def carry(self, plan: fw.WritePlan) -> fs.WriteResult:
        return fs.carry_out(self.controller, plan, "ana", self.copies)

    # ---- what is in the folder and in the records
    def contents(self) -> dict[str, bytes]:
        found = {}
        for directory, _names, files in os.walk(self.folder):
            for name in files:
                item = Path(directory, name)
                found[str(item.relative_to(self.folder))] = item.read_bytes()
        return found

    def leftovers(self) -> list[str]:
        return [path for path in self.contents() if os.path.basename(path).startswith(".forgecommand-")]

    def events(self) -> list[str]:
        return [row[0] for row in self.db.query("SELECT event FROM folder_write_events ORDER BY event_id")]

    def audits(self) -> list[str]:
        return [row[0] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'FOLDER_WRITE_%' ORDER BY audit_id")]

    def copy_dirs(self) -> list[Path]:
        return sorted(item for item in self.copies.iterdir() if item.name != ".locks") if self.copies.is_dir() else []       # (the lock folder is not a write's copies)

    def check_copies(self, plan: fw.WritePlan) -> int:
        """Every copy that exists equals the base and has its complete sidecar, 0600, in a 0700 folder; returns how many there are."""
        made = 0
        for directory in self.copy_dirs():
            self.assertEqual(0o700, stat.S_IMODE(directory.stat().st_mode))
            for item in sorted(directory.iterdir()):
                if item.name.isdigit():
                    made += 1
                    entry = plan.manifest["files"][int(item.name)]
                    self.assertEqual(0o600, stat.S_IMODE(item.stat().st_mode))
                    self.assertEqual(self.base_content[entry["path"]], item.read_bytes())
                    side = json.loads(Path(directory, item.name + ".json").read_text())
                    self.assertEqual((entry["path"], entry["base_blob"], entry["mode"], entry["uid"], entry["gid"], int(item.name)), (side["path"], side["blob"], side["mode"], side["uid"], side["gid"], side["index"]))
                    self.assertEqual(sorted(entry["xattrs"]), sorted(side["xattrs"]))
                    self.assertEqual(0o600, stat.S_IMODE(Path(directory, item.name + ".json").stat().st_mode))
        return made

    def check_nothing_lost(self, plan: fw.WritePlan) -> None:
        """Each file holds exactly its base or candidate bytes (an added one may be absent, a deleted one is absent only if its base is still somewhere), and every copy that exists is complete."""
        found = self.contents()
        kept_bases = {data for path, data in found.items() if os.path.basename(path).startswith(".forgecommand-")}
        copied = self.check_copies(plan)
        for item in plan.manifest["files"]:
            path = item["path"]
            base, candidate = self.base_content.get(path), self.candidate_content.get(path)
            here = found.get(path)
            if item["action"] == "add":
                self.assertIn(here, (None, candidate), path)
            elif item["action"] == "replace":
                self.assertIn(here, (base, candidate), path)
            else:
                self.assertTrue(here == base or (here is None and (base in kept_bases or self.copy_holds(base))), path)
        self.assertGreaterEqual(copied, 0)

    def copy_holds(self, data: bytes | None) -> bool:
        return any(item.read_bytes() == data for directory in self.copy_dirs() for item in directory.iterdir() if item.name.isdigit())

    def newest_event(self) -> str:
        return str(self.db.query("SELECT event FROM folder_write_events ORDER BY event_id DESC LIMIT 1")[0][0])

    def rows(self) -> int:
        return int(self.db.query("SELECT COUNT(*) FROM folder_writes")[0][0])

    def edit_in_place(self, relative: str, data: bytes) -> None:
        with open(self.folder / relative, "r+b") as handle:
            handle.write(data)
            handle.truncate()

    def edit_by_replacing(self, relative: str, data: bytes) -> None:
        other = self.folder / (relative + ".person")
        other.write_bytes(data)
        os.replace(other, self.folder / relative)

    def assert_stopped(self, result: fs.WriteResult, *words: str) -> None:
        self.assertEqual("FAILED", result.state)
        self.assertEqual("FAILED", self.newest_event())
        for word in words:
            self.assertIn(word, result.report)


def fresh(test: Any) -> SwapWorld:
    """A second world inside a test (each injection needs the folder as it was), cleaned up with the test."""
    world = SwapWorld("noop")
    world.setUp()
    test.addCleanup(world.doCleanups)
    return world


# ====================================================================================================== 1 and 7: success, copies
class SuccessTests(SwapWorld):
    def test_every_kind_of_change_is_written_exactly_and_recorded(self) -> None:
        plan = self.scenario()
        before_sub = os.stat(self.folder / "sub").st_ino
        result = self.carry(plan)
        self.assertEqual(("DONE",), (result.state,))
        self.assertTrue(result.write_id.startswith("write-"))
        self.assertEqual(self.candidate_content, self.contents())
        self.assertEqual(before_sub, os.stat(self.folder / "sub").st_ino, "a folder is never removed or replaced")
        self.assertEqual(0o644, stat.S_IMODE(os.stat(self.folder / "b.txt").st_mode), "the execute bit goes where the candidate clears it")
        self.assertEqual(0o755, stat.S_IMODE(os.stat(self.folder / "f.sh").st_mode), "and comes where the candidate sets it")
        added = {item["path"]: int(item["new_mode"], 8) for item in plan.manifest["files"] if item["action"] == "add"}
        self.assertEqual(added["e.sh"], stat.S_IMODE(os.stat(self.folder / "e.sh").st_mode))
        self.assertEqual(stat.S_IMODE(os.stat(self.folder).st_mode) & 0o666 | (stat.S_IMODE(os.stat(self.folder).st_mode) & 0o444) >> 2, added["e.sh"])
        self.assertEqual(int(plan.manifest["files"][[item["path"] for item in plan.manifest["files"]].index("n/d.txt")]["new_mode"], 8), stat.S_IMODE(os.stat(self.folder / "n" / "d.txt").st_mode))
        self.assertEqual([], self.leftovers())
        self.assertEqual(["STARTED", "DONE"], self.events())
        self.assertEqual(["FOLDER_WRITE_STARTED", "FOLDER_WRITE_DONE"], self.audits())
        (row,) = self.db.query("SELECT write_id,repository_id,task_id,attempt_id,candidate_sha,base_sha,route,path,device,inode,actor,manifest_json,manifest_digest FROM folder_writes")
        self.assertEqual((result.write_id, FOLDER, plan.task_id, plan.attempt_id, plan.candidate_sha, plan.base_sha, "FILES", plan.path, str(plan.device), str(plan.inode), "ana", plan.manifest_json, plan.manifest_digest), tuple(row))
        done = json.loads(self.db.query("SELECT detail_json FROM folder_write_events WHERE event='DONE'")[0][0])
        self.assertEqual({"written": 6, "not reached": 0, "kept": 0}, done["counts"])
        self.assertEqual(["n"], done["folders_created"])
        self.assertIn("6 files were written", result.report)
        self.assertEqual(4, self.check_copies(plan))
        self.assertEqual(4, len([item for item in (self.copies / result.write_id).iterdir() if item.name.isdigit()]), "a, b, c and f were replaced or deleted: four copies")
        self.assertEqual({"a.txt", "b.txt", "sub/c.txt", "f.sh"}, {json.loads(Path(self.copies, result.write_id, f"{index}.json").read_text())["path"] for index in range(len(plan.manifest["files"]))
                                                           if Path(self.copies, result.write_id, f"{index}.json").exists()})

    def test_the_copy_folder_is_0700_and_a_copy_is_0600_even_from_a_world_readable_original_and_whatever_the_umask(self) -> None:
        for mask in (0, 0o077):
            with self.subTest(umask=mask):
                world = fresh(self)
                plan = world.scenario()
                old = os.umask(mask)
                try:
                    result = world.carry(plan)
                finally:
                    os.umask(old)
                self.assertEqual("DONE", result.state)
                directory = world.copies / result.write_id
                self.assertEqual(0o700, stat.S_IMODE(directory.stat().st_mode))
                self.assertEqual(0o644, stat.S_IMODE(os.stat(world.folder / "a.txt").st_mode))
                original = [item for item in plan.manifest["files"] if item["path"] == "a.txt"][0]
                self.assertEqual("0644", original["mode"])
                index = plan.manifest["files"].index(original)
                self.assertEqual(0o600, stat.S_IMODE((directory / str(index)).stat().st_mode))
                self.assertEqual(0o600, stat.S_IMODE((directory / f"{index}.json").stat().st_mode))
                self.assertEqual(0o700, stat.S_IMODE(world.copies.stat().st_mode))


    def test_a_new_dot_env_is_written_the_next_scan_leaves_it_out_and_names_it_and_a_restore_removes_it(self) -> None:
        """FC-37.13f2: the write's name rule does not refuse a file name on the import's secret list.  What holds: the file is written with its content, the next scan of the folder (the scan an
        import makes; a whole second import needs a registered folder this world does not build) names it as left out and never reads it into the work, the scan leaves it as it is, and a restore removes it."""
        base = self.lay_out({"a.txt": b"alpha\n"})
        plan = self.plan_of(base, {".env": ("100644", b"TOKEN=example\n")})
        result = self.carry(plan)
        self.assertEqual("DONE", result.state)
        self.assertEqual(b"TOKEN=example\n", (self.folder / ".env").read_bytes())
        scanned = fi.scan(str(self.folder))
        self.assertEqual([".env"], [item.name for item in scanned.left_out])
        self.assertEqual(["a.txt"], [item.path for item in scanned.files])
        self.assertEqual(b"TOKEN=example\n", (self.folder / ".env").read_bytes())
        restored = fs.restore_write(self.controller, result.write_id, "ana", self.copies)
        self.assertEqual("RESTORE_DONE", restored.state)
        self.assertFalse((self.folder / ".env").exists())
        self.assertEqual({"a.txt": b"alpha\n"}, self.contents())


# ====================================================================================================== 2: injection
class InjectionTests(SwapWorld):
    def injected(self, name: str, index: int | None, error: BaseException | None, when: str = "before") -> tuple[SwapWorld, fw.WritePlan, fs.WriteResult | None, int]:
        world = fresh(self)
        plan = world.scenario()
        calls = [0]
        real = getattr(fs, name)

        def wrapper(*args: Any) -> Any:
            number = calls[0]
            calls[0] += 1
            if number == index and when == "before":
                raise error   # type: ignore[misc]
            value = real(*args)
            if number == index and when == "after":
                raise error   # type: ignore[misc]
            return value

        outcome: fs.WriteResult | None
        with mock.patch.object(fs, name, wrapper):
            try:
                outcome = world.carry(plan)
            except Crash:
                outcome = None
        return world, plan, outcome, calls[0]

    def one(self, name: str, index: int, when: str = "before") -> None:
        world, plan, result, _ = self.injected(name, index, OSError(errno.EIO, "injected"), when)
        self.assertIsNotNone(result, (name, index))
        assert result is not None
        world.assert_stopped(result)
        self.assertTrue(result.report, (name, index))
        self.assertEqual(["STARTED", "FAILED"], world.events())
        world.check_nothing_lost(plan)
        for path in world.leftovers():
            self.assertIn(os.path.basename(path), result.report, "a temporary name left is named")
        world, plan, result, _ = self.injected(name, index, Crash(), when)
        self.assertIsNone(result, (name, index))
        self.assertEqual("STARTED", world.newest_event())
        self.assertEqual(["STARTED"], world.events())
        world.check_nothing_lost(plan)

    def test_a_failure_or_a_crash_at_any_fsync_leaves_every_file_whole_and_every_copy_complete(self) -> None:
        for name in ("_fsync_file", "_fsync_dir"):
            _, _, done, count = self.injected(name, None, None)
            assert done is not None
            self.assertEqual("DONE", done.state)
            self.assertGreaterEqual(count, 8, name)
            for index in range(count):
                with self.subTest(call=name, index=index):
                    self.one(name, index)

    def test_a_failure_or_a_crash_at_any_exchange_leaves_every_file_whole_and_nothing_lost(self) -> None:
        _, _, done, count = self.injected("_exchange", None, None)
        assert done is not None
        self.assertEqual(("DONE", 3), (done.state, count))
        for index in range(count):
            for when in ("before", "after"):
                with self.subTest(index=index, when=when):
                    self.one("_exchange", index, when)

    def test_a_failure_at_the_move_aside_link_or_unlink_leaves_nothing_lost(self) -> None:
        for name in ("_move_aside", "_link_new", "_unlink"):
            _, _, done, count = self.injected(name, None, None)
            assert done is not None
            self.assertGreaterEqual(count, 1, name)
            for index in range(count):
                for when in ("before", "after"):
                    with self.subTest(call=name, index=index, when=when):
                        self.one(name, index, when)


# ====================================================================================================== 3: a person's edit while the write is in progress
class MidWriteTests(SwapWorld):
    def exchange_with(self, action: Callable[[], None], victim: str, *, then_raise: int | None = None) -> Any:
        real = fs._exchange
        done = []

        def wrapper(directory: int, first: str, second: str) -> None:
            if second == victim and not done:
                done.append(second)
                action()
                if then_raise is not None:
                    raise OSError(then_raise, os.strerror(then_raise))
            elif then_raise is not None:
                raise OSError(then_raise, os.strerror(then_raise))
            real(directory, first, second)

        return mock.patch.object(fs, "_exchange", wrapper)

    def assert_edit_survived(self, result: fs.WriteResult, plan: fw.WritePlan, edit: bytes) -> None:
        self.assert_stopped(result)
        found = self.contents()
        self.assertEqual(edit, found["b.txt"])
        self.assertEqual(self.candidate_content["a.txt"], found["a.txt"], "the file before it was written")
        self.assertEqual(self.base_content["c.txt"], found["c.txt"], "no later file is written")
        self.assertNotIn("z.txt", found)
        self.assertEqual([], self.leftovers())
        self.assertEqual({"a.txt": "written", "b.txt": "kept", "c.txt": "not reached", "z.txt": "not reached"}, {item["path"]: item["outcome"] for item in json.loads(self.db.query("SELECT detail_json FROM folder_write_events WHERE event='FAILED'")[0][0])["files"]})
        self.assertIn("b.txt", result.report)
        self.assertIn("changed", result.report)
        self.check_copies(plan)

    def test_an_edit_in_place_before_the_exchange_survives_and_stops_the_write(self) -> None:
        plan = self.three()
        with self.exchange_with(lambda: self.edit_in_place("b.txt", b"bravo EDIT"), "b.txt"):
            result = self.carry(plan)
        self.assert_edit_survived(result, plan, b"bravo EDIT")

    def test_a_file_replaced_by_the_person_before_the_exchange_survives_and_stops_the_write(self) -> None:
        plan = self.three()
        with self.exchange_with(lambda: self.edit_by_replacing("b.txt", b"the person's own\n"), "b.txt"):
            result = self.carry(plan)
        self.assert_edit_survived(result, plan, b"the person's own\n")

    def test_the_same_edit_through_the_fallback_survives_too(self) -> None:
        plan = self.three()
        with self.exchange_with(lambda: self.edit_by_replacing("b.txt", b"fallback edit\n"), "b.txt", then_raise=errno.ENOSYS):
            result = self.carry(plan)
        self.assert_edit_survived(result, plan, b"fallback edit\n")

    def test_the_fallback_alone_writes_every_file(self) -> None:
        plan = self.three()
        with self.exchange_with(lambda: None, "nothing", then_raise=errno.EINVAL):
            result = self.carry(plan)
        self.assertEqual("DONE", result.state)
        self.assertEqual(self.candidate_content, self.contents())
        self.assertEqual([], self.leftovers())

    def test_a_file_deleted_before_the_exchange_is_not_recreated(self) -> None:
        plan = self.three()
        with self.exchange_with(lambda: os.unlink(self.folder / "b.txt"), "b.txt"):
            result = self.carry(plan)
        self.assert_stopped(result, "b.txt", "removed")
        found = self.contents()
        self.assertNotIn("b.txt", found)
        self.assertEqual(self.base_content["c.txt"], found["c.txt"])
        self.assertNotIn("z.txt", found)
        self.assertEqual([], self.leftovers())

    def test_a_file_deleted_before_the_fallback_is_not_recreated(self) -> None:
        plan = self.three()
        with self.exchange_with(lambda: os.unlink(self.folder / "b.txt"), "b.txt", then_raise=errno.ENOSYS):
            result = self.carry(plan)
        self.assert_stopped(result, "b.txt", "removed")
        self.assertNotIn("b.txt", self.contents())
        self.assertEqual([], self.leftovers())

    def test_a_file_that_appears_at_an_add_path_is_kept(self) -> None:
        plan = self.three()
        real = fs._link_new

        def wrapper(directory: int, source: str, target: str) -> None:
            if target == "z.txt":
                (self.folder / "z.txt").write_bytes(b"the person's z\n")
            real(directory, source, target)

        with mock.patch.object(fs, "_link_new", wrapper):
            result = self.carry(plan)
        self.assert_stopped(result, "z.txt", "appeared")
        found = self.contents()
        self.assertEqual(b"the person's z\n", found["z.txt"])
        self.assertEqual(self.candidate_content["c.txt"], found["c.txt"])
        self.assertEqual([], self.leftovers())

    def test_a_swap_back_that_fails_keeps_the_persons_file_under_its_temporary_name_and_names_it(self) -> None:
        plan = self.three()
        real = fs._exchange
        seen = []

        def wrapper(directory: int, first: str, second: str) -> None:
            if second == "b.txt":
                seen.append(first)
                if len(seen) == 1:
                    self.edit_in_place("b.txt", b"bravo EDIT\n")
                else:
                    raise OSError(errno.EIO, "injected")
            real(directory, first, second)

        with mock.patch.object(fs, "_exchange", wrapper):
            result = self.carry(plan)
        self.assert_stopped(result, seen[0], "kept under the name")
        found = self.contents()
        self.assertEqual(b"bravo EDIT\n", found[seen[0]], "the person's version is under the temporary name")
        self.assertEqual(self.candidate_content["b.txt"], found["b.txt"])
        self.assertEqual(self.base_content["c.txt"], found["c.txt"])

    def failed_detail(self) -> dict[str, Any]:
        return json.loads(self.db.query("SELECT detail_json FROM folder_write_events WHERE event='FAILED'")[0][0])

    def test_a_displaced_file_removed_by_something_else_is_reported_as_gone_not_as_kept(self) -> None:
        plan = self.three()
        real = fs._exchange
        seen = []

        def wrapper(directory: int, first: str, second: str) -> None:
            real(directory, first, second)
            if second == "b.txt" and not seen:
                seen.append(first)
                os.unlink(first, dir_fd=directory)

        with mock.patch.object(fs, "_exchange", wrapper):
            result = self.carry(plan)
        self.assert_stopped(result, "removed by something else", "new version is in place")
        self.assertNotIn("kept under", result.report)
        self.assertEqual([], self.failed_detail()["temporary_names_left"])
        self.assertEqual(self.candidate_content["b.txt"], self.contents()["b.txt"])
        self.assertEqual([], self.leftovers())
        self.check_copies(plan)

    def test_a_deleted_files_aside_copy_removed_by_something_else_is_reported_as_gone_not_as_kept(self) -> None:
        base = self.lay_out({"a.txt": b"alpha old\n", "gone.txt": b"gone old\n", "keep.txt": b"keep\n"})
        plan = self.plan_of(base, {"a.txt": ("100644", b"alpha new\n"), "gone.txt": None})
        real = fs._move_aside

        def wrapper(directory: int, name: str, aside: str) -> None:
            real(directory, name, aside)
            if name == "gone.txt":
                os.unlink(aside, dir_fd=directory)

        with mock.patch.object(fs, "_move_aside", wrapper):
            result = self.carry(plan)
        self.assert_stopped(result, "removed by something else")
        self.assertNotIn("kept under", result.report)
        self.assertNotIn("is kept as", result.report)
        self.assertEqual([], self.failed_detail()["temporary_names_left"])
        self.assertNotIn("gone.txt", self.contents())
        self.assertEqual([], self.leftovers())
        self.check_copies(plan)

    def test_a_deletion_of_a_file_edited_after_the_check_moves_it_back(self) -> None:
        base = self.lay_out({"a.txt": b"alpha old\n", "gone.txt": b"gone old\n", "keep.txt": b"keep\n"})
        plan = self.plan_of(base, {"a.txt": ("100644", b"alpha new\n"), "gone.txt": None})
        real = fs._move_aside

        def wrapper(directory: int, name: str, aside: str) -> None:
            if name == "gone.txt":
                self.edit_by_replacing("gone.txt", b"the person's gone\n")
            real(directory, name, aside)

        with mock.patch.object(fs, "_move_aside", wrapper):
            result = self.carry(plan)
        self.assert_stopped(result, "gone.txt", "changed")
        self.assertEqual(b"the person's gone\n", self.contents()["gone.txt"])
        self.assertEqual([], self.leftovers())

    def test_a_deletion_through_the_fallback_checks_before_removing(self) -> None:
        base = self.lay_out({"a.txt": b"alpha old\n", "gone.txt": b"gone old\n", "keep.txt": b"keep\n"})
        plan = self.plan_of(base, {"a.txt": ("100644", b"alpha new\n"), "gone.txt": None})

        def unsupported(directory: int, name: str, aside: str) -> None:
            self.edit_in_place("gone.txt", b"gone EDIT\n")
            raise OSError(errno.ENOSYS, "injected")

        with mock.patch.object(fs, "_move_aside", unsupported):
            result = self.carry(plan)
        self.assert_stopped(result, "gone.txt")
        self.assertEqual(b"gone EDIT\n", self.contents()["gone.txt"])
        plan2_world = fresh(self)
        base2 = plan2_world.lay_out({"a.txt": b"alpha old\n", "gone.txt": b"gone old\n", "keep.txt": b"keep\n"})
        plan2 = plan2_world.plan_of(base2, {"a.txt": ("100644", b"alpha new\n"), "gone.txt": None})
        with mock.patch.object(fs, "_move_aside", lambda *args: (_ for _ in ()).throw(OSError(errno.ENOSYS, "injected"))):
            done = plan2_world.carry(plan2)
        self.assertEqual("DONE", done.state)
        self.assertNotIn("gone.txt", plan2_world.contents())


# ====================================================================================================== 4: a change between plan and copies
class ChangedSincePlanTests(SwapWorld):
    def stopped_untouched(self, change: Callable[[], None]) -> fs.WriteResult:
        plan = self.scenario()
        change()
        before = self.folder_snapshot()
        result = self.carry(plan)
        self.assert_stopped(result, "Nothing in the folder was changed.")
        self.assertEqual(before, self.folder_snapshot())
        self.assertEqual([], self.leftovers())
        self.assertEqual(["STARTED", "FAILED"], self.events())
        return result

    def test_content_changed_in_place_with_the_same_size(self) -> None:
        result = self.stopped_untouched(lambda: self.edit_in_place("a.txt", b"alpha OLD\n"))
        self.assertIn("a.txt", result.report)

    def test_a_deleted_target_that_was_edited(self) -> None:
        result = self.stopped_untouched(lambda: self.edit_in_place("sub/c.txt", b"charlie!\n"))
        self.assertIn("sub/c.txt", result.report)

    def test_mode_changed(self) -> None:
        result = self.stopped_untouched(lambda: os.chmod(self.folder / "a.txt", 0o600))
        self.assertIn("a.txt", result.report)

    def test_an_extended_attribute_name_added(self) -> None:
        result = self.stopped_untouched(lambda: os.setxattr(self.folder / "a.txt", "user.note", b"x"))
        self.assertIn("a.txt", result.report)

    def test_a_file_that_became_a_link(self) -> None:
        def link() -> None:
            os.unlink(self.folder / "a.txt")
            os.symlink("keep.txt", self.folder / "a.txt")
        result = self.stopped_untouched(link)
        self.assertIn("a.txt", result.report)

    def test_a_second_name_for_the_file(self) -> None:
        self.stopped_untouched(lambda: os.link(self.folder / "a.txt", self.folder / "a-twin.txt"))

    def test_a_parent_that_gained_a_dot_git(self) -> None:
        self.stopped_untouched(lambda: (self.folder / "sub" / ".git").mkdir())


# ====================================================================================================== 5: metadata, ACLs and attributes
class MetadataTests(SwapWorld):
    @staticmethod
    def acl(path: Path) -> str:
        return subprocess.run(["getfacl", "-p", "-c", str(path)], check=True, capture_output=True, text=True).stdout

    @staticmethod
    def names(path: Path) -> list[str]:
        return sorted(os.listxattr(path))

    def test_a_replaced_file_keeps_its_mode_its_named_acl_entry_and_its_user_attribute_and_a_copy_holds_them(self) -> None:
        for mask in (0, 0o077):
            with self.subTest(umask=mask):
                world = fresh(self)
                base = world.lay_out({"a.txt": b"alpha old\n", "keep.txt": b"keep\n"})
                os.chmod(world.folder / "a.txt", 0o640)
                os.setxattr(world.folder / "a.txt", "user.note", b"kept value")
                subprocess.run(["setfacl", "-m", f"u:{EXAMPLE_ID}:r", str(world.folder / "a.txt")], check=True)
                plan = world.plan_of(base, {"a.txt": ("100644", b"alpha new\n")})
                original_acl = self.acl(world.folder / "a.txt")
                original_value = os.getxattr(world.folder / "a.txt", "system.posix_acl_access")
                old = os.umask(mask)
                try:
                    result = world.carry(plan)
                finally:
                    os.umask(old)
                self.assertEqual("DONE", result.state)
                target = world.folder / "a.txt"
                self.assertEqual(b"alpha new\n", target.read_bytes())
                self.assertEqual(0o640, stat.S_IMODE(os.stat(target).st_mode))
                self.assertEqual(b"kept value", os.getxattr(target, "user.note"))
                self.assertEqual(original_value, os.getxattr(target, "system.posix_acl_access"))
                self.assertEqual(original_acl, self.acl(target))
                self.assertIn(f"user:{EXAMPLE_ID}:r--", self.acl(target))
                (copy,) = [item for item in (world.copies / result.write_id).iterdir() if item.name.isdigit()]
                self.assertEqual(b"alpha old\n", copy.read_bytes())
                side = json.loads((world.copies / result.write_id / f"{copy.name}.json").read_text())
                self.assertEqual({"system.posix_acl_access": base64.b64encode(original_value).decode(), "user.note": base64.b64encode(b"kept value").decode()}, side["xattrs"])
                self.assertEqual(("a.txt", "0640", blob_of(b"alpha old\n")), (side["path"], side["mode"], side["blob"]))

    def replaced_mode(self, mode: int, candidate: str) -> int:
        world = fresh(self)
        base = world.lay_out({"a.txt": b"alpha old\n", "keep.txt": b"keep\n"})
        os.chmod(world.folder / "a.txt", mode)
        plan = world.plan_of(base, {"a.txt": (candidate, b"alpha new\n")})
        self.assertEqual("DONE", world.carry(plan).state)
        self.assertEqual(b"alpha new\n", (world.folder / "a.txt").read_bytes())
        return stat.S_IMODE(os.stat(world.folder / "a.txt").st_mode)

    def test_a_replaced_file_whose_execute_state_did_not_change_keeps_every_mode_bit(self) -> None:
        self.assertEqual(0o764, self.replaced_mode(0o764, "100755"))
        self.assertEqual(0o654, self.replaced_mode(0o654, "100644"))

    def test_a_replaced_file_whose_execute_state_changed_gains_or_loses_the_execute_bits(self) -> None:
        self.assertEqual(0o755, self.replaced_mode(0o644, "100755"))
        self.assertEqual(0o644, self.replaced_mode(0o755, "100644"))

    def test_an_acl_with_the_execute_bit_flipped_keeps_the_entry(self) -> None:
        base = self.lay_out({"a.txt": b"alpha old\n"})
        os.chmod(self.folder / "a.txt", 0o640)
        subprocess.run(["setfacl", "-m", f"u:{EXAMPLE_ID}:r", str(self.folder / "a.txt")], check=True)
        plan = self.plan_of(base, {"a.txt": ("100755", b"#!/bin/sh\n")})
        self.assertEqual("DONE", self.carry(plan).state)
        self.assertEqual(0o750, stat.S_IMODE(os.stat(self.folder / "a.txt").st_mode))
        self.assertIn(f"user:{EXAMPLE_ID}:r--", self.acl(self.folder / "a.txt"))

    def test_a_parents_default_acl_does_not_leak_into_a_replacement_that_had_none(self) -> None:
        base = self.lay_out({"sub/a.txt": b"alpha old\n", "keep.txt": b"keep\n"})
        self.assertEqual([], self.names(self.folder / "sub" / "a.txt"))
        subprocess.run(["setfacl", "-d", "-m", f"u:{EXAMPLE_ID}:rw", str(self.folder / "sub")], check=True)
        plan = self.plan_of(base, {"sub/a.txt": ("100644", b"alpha new\n")})
        self.assertEqual("DONE", self.carry(plan).state)
        target = self.folder / "sub" / "a.txt"
        self.assertEqual(b"alpha new\n", target.read_bytes())
        self.assertEqual([], self.names(target), "the replacement gained no ACL")
        self.assertEqual(0o644, stat.S_IMODE(os.stat(target).st_mode))
        self.assertNotIn(f"user:{EXAMPLE_ID}", self.acl(target))

    def test_a_new_file_and_a_new_folder_under_a_default_acl_get_the_planned_mode_and_keep_the_inherited_entry(self) -> None:
        for mask in (0, 0o077):
            with self.subTest(umask=mask):
                world = fresh(self)
                base = world.lay_out({"keep.txt": b"keep\n"})
                subprocess.run(["setfacl", "-d", "-m", f"u:{EXAMPLE_ID}:rwx", str(world.folder)], check=True)
                plan = world.plan_of(base, {"top.txt": ("100644", b"top\n"), "run.sh": ("100755", b"#!/bin/sh\n"), "nd/deeper/in.txt": ("100644", b"in\n")})
                old = os.umask(mask)
                try:
                    result = world.carry(plan)
                finally:
                    os.umask(old)
                self.assertEqual("DONE", result.state)
                modes = {item["path"]: int(item["new_mode"], 8) for item in plan.manifest["files"]}
                for path, mode in modes.items():
                    self.assertEqual(mode, stat.S_IMODE(os.stat(world.folder / path).st_mode), path)
                    self.assertIn(f"user:{EXAMPLE_ID}:", self.acl(world.folder / path), path)
                for item in plan.manifest["new_folders"]:
                    self.assertEqual(int(item["mode"], 8), stat.S_IMODE(os.stat(world.folder / item["path"]).st_mode), item["path"])
                    self.assertIn(f"user:{EXAMPLE_ID}:", self.acl(world.folder / item["path"]), item["path"])
                self.assertEqual([], world.leftovers())


# ====================================================================================================== 6: the root, a second write, a replaced candidate
class RefusalTests(SwapWorld):
    def test_a_root_replaced_before_done_fails_the_write(self) -> None:
        plan = self.scenario()
        calls = [0]
        real = fs._fsync_dir
        last = self.count_dir_fsyncs()

        def wrapper(descriptor: int) -> None:
            calls[0] += 1
            real(descriptor)
            if calls[0] == last:
                os.rename(self.folder, self.people / "ana.old")
                self.folder.mkdir()

        with mock.patch.object(fs, "_fsync_dir", wrapper):
            result = self.carry(plan)
        self.assert_stopped(result, "replaced")
        self.assertEqual(["STARTED", "FAILED"], self.events())
        self.assertEqual(self.candidate_content, {str(path.relative_to(self.people / "ana.old")): path.read_bytes() for path in (self.people / "ana.old").rglob("*") if path.is_file()})

    def count_dir_fsyncs(self) -> int:
        world = fresh(self)
        plan = world.scenario()
        count = [0]
        real = fs._fsync_dir

        def counting(descriptor: int) -> None:
            count[0] += 1
            real(descriptor)

        with mock.patch.object(fs, "_fsync_dir", counting):
            self.assertEqual("DONE", world.carry(plan).state)
        return count[0]

    def test_a_second_write_while_one_is_open_is_refused_and_records_nothing(self) -> None:
        plan = self.scenario()

        def crash(*args: Any) -> None:
            raise Crash()

        with mock.patch.object(fs, "_exchange", crash):
            with self.assertRaises(Crash):
                self.carry(plan)
        self.assertEqual("STARTED", self.newest_event())
        rows, events, audits = self.rows(), self.events(), self.audits()
        for attempt in (plan,):
            with self.assertRaises(fw.FolderWriteRefused) as caught:
                self.carry(attempt)
            wid = self.write_id_of_newest()
            self.assertIn(f"The write {wid} was cut short, so the folder may be partly written", str(caught.exception))
            self.assertIn(f"Put it back with a restore of {wid}: on the card of step {plan.task_id} on its review page", str(caught.exception))
            self.assertNotIn("Wait for it to finish", str(caught.exception))
            self.assertNotIn("administrator", str(caught.exception))
            self.assertIn("nothing was recorded", str(caught.exception))
        self.assertEqual((rows, events, audits), (self.rows(), self.events(), self.audits()))

    def write_id_of_newest(self) -> str:
        return str(self.db.query("SELECT write_id FROM folder_writes ORDER BY created_at DESC, write_id DESC LIMIT 1")[0][0])

    def test_a_candidate_replaced_after_the_plan_is_refused_and_records_nothing(self) -> None:
        plan = self.scenario()
        newer = self.commit({**{path: ("100644", data) for path, data in self.base_content.items()}, "a.txt": ("100644", b"something else\n")}, self.base)
        self.attempt_of(self.task, 2, self.base, newer)
        before = self.folder_snapshot()
        with self.assertRaises(fw.FolderWriteRefused) as caught:
            self.carry(plan)
        self.assertIn("approve", str(caught.exception))
        self.assertEqual(0, self.rows())
        self.assertEqual([], self.events())
        self.assertEqual([], self.audits())
        self.assertEqual(before, self.folder_snapshot())
        self.assertEqual([], self.copy_dirs())

    def test_a_route_that_is_not_files_is_refused(self) -> None:
        plan = self.scenario()
        bundle = fw.WritePlan(**{**plan.__dict__, "route": "BUNDLE"})
        with self.assertRaises(fw.FolderWriteRefused):
            self.carry(bundle)
        self.assertEqual(0, self.rows())


# ====================================================================================================== FC-37.13d2b2: the refusal's words, and whether a write is running
class StartRefusalWordsTests(SwapWorld):
    def crash_write(self, plan: fw.WritePlan) -> str:
        with mock.patch.object(getattr(fs, "_Run"), "execute", side_effect=Crash()):
            with self.assertRaises(Crash):
                self.carry(plan)
        return self.newest_write()

    def newest_write(self) -> str:
        return str(self.db.query("SELECT write_id FROM folder_writes ORDER BY created_at DESC, write_id DESC LIMIT 1")[0][0])

    def refusal(self, plan: fw.WritePlan) -> fw.FolderWriteRefused:
        with self.assertRaises(fw.FolderWriteRefused) as caught:
            self.carry(plan)
        return caught.exception

    def test_a_cut_short_write_names_itself_and_the_restore_that_lets_the_next_write_go(self) -> None:
        plan = self.scenario()
        wid = self.crash_write(plan)
        text = str(self.refusal(plan))
        self.assertIn(f"The write {wid} was cut short, so the folder may be partly written, and a new write must not go over it.", text)
        self.assertIn(f"Put it back with a restore of {wid}: on the card of step {plan.task_id} on its review page, press \"Put the folder back\". Then write again.", text)
        self.assertNotIn("folder.restore", text)
        self.assertEqual("RESTORE_DONE", fs.restore_write(self.controller, wid, "ana", self.copies).state)
        self.assertEqual("DONE", self.carry(plan).state)

    def test_a_cut_short_restore_names_itself_and_running_it_again_lets_the_next_write_go(self) -> None:
        plan = self.scenario()
        wid = self.carry(plan).write_id
        with mock.patch.object(fs._Restore, "execute", side_effect=Crash()):
            with self.assertRaises(Crash):
                fs.restore_write(self.controller, wid, "ana", self.copies)
        self.assertEqual("RESTORE_STARTED", self.newest_event())
        text = str(self.refusal(plan))
        self.assertIn(f"A restore of the write {wid} was cut short, so the folder may be partly put back, and a new write must not go over it.", text)
        self.assertIn(f"Run the restore of {wid} again: on the card of step {plan.task_id} on its review page, press \"Put the folder back\"", text)
        self.assertNotIn("folder.restore", text)
        self.assertNotIn("Wait for it to finish", text)
        self.assertEqual("RESTORE_DONE", fs.restore_write(self.controller, wid, "ana", self.copies).state)
        self.assertEqual("DONE", self.carry(plan).state)

    def test_two_cut_short_rows_name_the_newest(self) -> None:
        plan = self.scenario()
        first = self.crash_write(plan)
        columns = "repository_id,task_id,attempt_id,candidate_sha,base_sha,route,path,device,inode,actor,manifest_json,manifest_digest"
        with self.db.transaction() as connection:
            connection.execute(f"INSERT INTO folder_writes(write_id,{columns},created_at) SELECT 'write-zzzz',{columns.replace('task_id', "'task-of-another-step'")},'2999-01-01T00:00:00Z' FROM folder_writes WHERE write_id=?", (first,))
            connection.execute("INSERT INTO folder_write_events(write_id,event,actor,detail_json,occurred_at) VALUES('write-zzzz','STARTED','ana','{}','2999-01-01T00:00:00Z')")
        text = str(self.refusal(plan))
        self.assertIn("The write write-zzzz was cut short", text)
        self.assertIn("on the card of step task-of-another-step on its review page", text)
        self.assertNotIn(plan.task_id, text)
        self.assertNotIn(first, text)


class WriteRunningTests(SwapWorld):
    def lock_file(self, plan: fw.WritePlan) -> Path:
        return self.copies / ".locks" / (hashlib.sha256(plan.repository_id.encode("utf-8")).hexdigest() + ".lock")

    def test_it_is_true_when_the_lock_is_held_by_another_descriptor_and_false_once_it_is_free(self) -> None:
        plan = self.scenario()
        self.assertEqual("DONE", self.carry(plan).state)
        self.assertIs(False, fs.write_running(self.copies, plan.repository_id))
        with fs._locked(self.copies, plan.repository_id):
            self.assertIs(True, fs.write_running(self.copies, plan.repository_id))
        self.assertIs(False, fs.write_running(self.copies, plan.repository_id))
        self.assertIs(False, fs.write_running(self.copies, "local/folder-ffffffffffffffff"))

    def test_it_is_false_and_creates_nothing_when_there_is_no_lock_file(self) -> None:
        plan = self.scenario()
        self.assertFalse(self.copies.exists())
        self.assertIs(False, fs.write_running(self.copies, plan.repository_id))
        self.assertFalse(self.copies.exists())
        self.copies.mkdir(mode=0o700)
        self.assertIs(False, fs.write_running(self.copies, plan.repository_id))
        self.assertEqual([], list(self.copies.iterdir()), ".locks is not made")
        (self.copies / ".locks").mkdir(mode=0o700)
        self.assertIs(False, fs.write_running(self.copies, plan.repository_id))
        self.assertEqual([], list((self.copies / ".locks").iterdir()), "the lock file is not made")

    def test_it_is_none_when_it_cannot_be_told(self) -> None:
        plan = self.scenario()
        self.assertEqual("DONE", self.carry(plan).state)
        with mock.patch.object(fs.os, "open", side_effect=OSError(errno.EACCES, "denied")):
            self.assertIsNone(fs.write_running(self.copies, plan.repository_id))
        with mock.patch.object(fs.fcntl, "flock", side_effect=OSError(errno.EIO, "io")):
            self.assertIsNone(fs.write_running(self.copies, plan.repository_id))
        self.lock_file(plan).unlink()
        os.symlink("/etc/hostname", self.lock_file(plan))
        self.assertIsNone(fs.write_running(self.copies, plan.repository_id))      # (O_NOFOLLOW: a link is never followed)

    def test_a_held_lock_still_refuses_after_the_bounded_retry(self) -> None:
        plan = self.scenario()
        with fs._locked(self.copies, plan.repository_id):
            started = time.monotonic()
            with self.assertRaises(fw.FolderWriteRefused) as caught:
                self.carry(plan)
            self.assertLess(time.monotonic() - started, 5)
        self.assertIn("is running now", str(caught.exception))

    def test_a_lock_released_within_the_retry_lets_the_write_through(self) -> None:
        plan = self.scenario()
        with fs._locked(self.copies, plan.repository_id):
            pass
        descriptor = os.open(self.lock_file(plan), os.O_RDWR)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        timer = threading.Timer(0.05, os.close, (descriptor,))
        timer.start()
        self.addCleanup(timer.join)
        self.assertEqual("DONE", self.carry(plan).state)
