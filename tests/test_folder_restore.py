"""FC-37.13d2a: putting a write back (``folder_swap.restore_write``), with no caller yet (D-142).

* A restore after a crash at every sync, exchange, move, link and unlink of a write with new files, new folders, replacements, a deletion and a mode only change ends with every file's bytes, mode, owner
  and extended attributes equal to before, judged by an oracle here that reads the folder itself.
* A crash (and an error) at each of restore's own operations, then a repeat, reaches the same end; a repeat after ``RESTORE_DONE`` changes nothing.
* A conflict of each action is left byte for byte and named, before the restore and in the moment between its comparison and its change; a temporary name holding an edit makes its path left alone.
* A bad copy of each kind leaves its path and is named; copies are never deleted.
* Each refusal records nothing and changes nothing.  The lock tells a running write or restore from a crashed one.  New folders go deepest first and only when empty.
* The words name what was put back, removed and left, never say "restored" while something is left, hold no contents, and are capped.
Everything runs in a throwaway tree with a real database and real Git; no port, no network, no model.
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable
from unittest import mock

from forgecommand import folder_import as fi
from forgecommand import folder_swap as fs
from forgecommand import folder_write as fw
from tests import fast_fixtures
from tests.test_folder_swap import Crash, SwapWorld
from tests.test_folder_write_plan import FOLDER


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


FILES_OF_THE_WRITE = ("a.txt", "b.txt", "deep/er/x.txt", "e.sh", "f.sh", "m.sh", "n/d.txt", "sub/c.txt")


class RestoreWorld(SwapWorld):
    # ---- a write with every kind of change
    def big(self) -> fw.WritePlan:
        """replace a.txt (0640, with an attribute); replace b.txt and clear its execute bit; delete sub/c.txt; add n/d.txt and deep/er/x.txt (new folders), e.sh (executable); replace f.sh and set its
        execute bit; set the execute bit of m.sh and nothing else (a mode only change)."""
        base = self.lay_out({"a.txt": b"alpha old\n", "b.txt": b"bravo old\n", "sub/c.txt": b"charlie\n", "keep.txt": b"keep\n", "f.sh": b"#!/bin/sh\n", "m.sh": b"#!/bin/sh\necho m\n"}, executable=("b.txt",))
        os.chmod(self.folder / "a.txt", 0o640)
        os.setxattr(self.folder / "a.txt", "user.note", b"kept value")
        changes: dict[str, Any] = {"a.txt": ("100644", b"alpha new\n"), "b.txt": ("100644", b"bravo new\n"), "sub/c.txt": None, "n/d.txt": ("100644", b"delta\n"),
                                   "deep/er/x.txt": ("100644", b"x\n"), "e.sh": ("100755", b"#!/bin/sh\necho e\n"), "f.sh": ("100755", b"#!/bin/sh\necho f\n"), "m.sh": ("100755", b"#!/bin/sh\necho m\n")}
        return self.plan_of(base, changes)

    def many(self, count: int) -> fw.WritePlan:
        base = self.lay_out({f"f{number:02d}.txt": f"old {number}\n".encode() for number in range(count)})
        return self.plan_of(base, {path: ("100644", b"new " + path.encode() + b"\n") for path in base})

    # ---- the oracle: reads the folder itself, never the code under test
    def tree(self, *, times: bool = False) -> dict[str, Any]:
        seen: dict[str, Any] = {}
        for directory, names, files in os.walk(self.folder):
            for name in [*names, *files]:
                item = Path(directory, name)
                info = os.lstat(item)
                data = item.read_bytes() if stat.S_ISREG(info.st_mode) else (os.readlink(item) if stat.S_ISLNK(info.st_mode) else None)
                attributes = {key: os.getxattr(item, key, follow_symlinks=False) for key in sorted(os.listxattr(item, follow_symlinks=False))}
                seen[str(item.relative_to(self.folder))] = (stat.S_IFMT(info.st_mode), data, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, attributes, (info.st_mtime_ns, info.st_ino) if times else None)
        return seen

    def copies_tree(self) -> dict[str, Any]:
        seen: dict[str, Any] = {}
        for directory, names, files in os.walk(self.copies):
            for name in [*names, *files]:
                item = Path(directory, name)
                info = os.lstat(item)
                seen[str(item.relative_to(self.copies))] = (stat.S_IFMT(info.st_mode), item.read_bytes() if stat.S_ISREG(info.st_mode) else None, stat.S_IMODE(info.st_mode), info.st_mtime_ns)
        return seen

    def everything(self) -> tuple[Any, ...]:
        return (self.tree(times=True), self.copies_tree(), self.events(), self.audits(), self.rows())

    # ---- doing things
    def wid(self) -> str:
        return str(self.db.query("SELECT write_id FROM folder_writes ORDER BY rowid DESC LIMIT 1")[0][0])

    def restore(self, write_id: str | None = None) -> fs.RestoreResult:
        return fs.restore_write(self.controller, write_id or self.wid(), "ana", self.copies)

    def written(self) -> tuple[fw.WritePlan, str, dict[str, Any]]:
        """The big write, done; returns the plan, the write id and the folder as it was before."""
        plan = self.big()
        before = self.tree()
        result = self.carry(plan)
        self.assertEqual("DONE", result.state)
        self.assertNotEqual(before, self.tree())
        return plan, result.write_id, before

    def inject(self, call: Callable[[], Any], name: str, index: int | None, error: BaseException | None, when: str = "before") -> tuple[Any, int]:
        """Run ``call`` with the ``index``th call of ``fs.<name>`` failing (``None`` for a crash) and say how many calls were made."""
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

        outcome: Any
        with mock.patch.object(fs, name, wrapper):
            try:
                outcome = call()
            except Crash:
                outcome = None
        return outcome, calls[0]

    def before_each(self, name: str, hook: Callable[[tuple[Any, ...]], None]) -> Any:
        """Replace ``fs.<name>`` with a function that runs ``hook(args)`` and then the real one."""
        real = getattr(fs, name)

        def wrapper(*args: Any) -> Any:
            hook(args)
            return real(*args)

        return mock.patch.object(fs, name, wrapper)

    def assert_put_back(self, result: fs.RestoreResult, before: dict[str, Any]) -> None:
        self.assertEqual("RESTORE_DONE", result.state, result.report)
        self.assertEqual((), result.left, result.report)
        self.assertEqual(before, self.tree())
        self.assertEqual([], self.leftovers())

    def assert_only(self, before: dict[str, Any], kept: dict[str, Any], left: set[str]) -> None:
        """Every path is as before, except those left: they are exactly as ``kept`` has them."""
        now = self.tree()
        for path in set(before) | set(kept) | set(now):
            self.assertEqual(kept.get(path) if path in left else before.get(path), now.get(path), path)

    def edit(self, relative: str, data: bytes = b"the person's own words\n") -> None:
        self.edit_in_place(relative, data)

    def check_left(self, edits: Callable[[], None], left: set[str]) -> tuple[fs.RestoreResult, dict[str, Any]]:
        _, wid, before = self.written()
        edits()
        kept = self.tree()
        result = self.restore(wid)
        self.assertEqual("RESTORE_DONE", result.state)
        self.assert_only(before, kept, left)
        self.assertEqual([], self.leftovers())
        for path in left:
            self.assertTrue(any(path in each for each in result.left), (path, result.left))
            self.assertIn(path, result.report)
        self.assertNotIn("restored", result.report)
        return result, kept


def fresh_restore(test: Any) -> RestoreWorld:
    world = RestoreWorld("noop")
    world.setUp()
    test.addCleanup(world.doCleanups)
    return world


# ====================================================================================================== the proof: a crash at every operation of a write
class AfterACrashTests(RestoreWorld):
    def test_a_restore_after_a_crash_at_any_operation_of_a_write_puts_every_file_back_exactly(self) -> None:
        for name in ("_fsync_file", "_fsync_dir", "_exchange", "_move_aside", "_link_new", "_unlink"):
            count = self.count_write(name)
            self.assertGreaterEqual(count, 1, name)
            for index in range(count):
                for when in (("before",) if name.startswith("_fsync") else ("before", "after")):
                    with self.subTest(call=name, index=index, when=when):
                        world = fresh_restore(self)
                        plan = world.big()
                        before = world.tree()
                        outcome, _ = world.inject(lambda: world.carry(plan), name, index, Crash(), when)
                        self.assertIsNone(outcome)
                        self.assertEqual("STARTED", world.newest_event())
                        copies = world.copies_tree()
                        result = world.restore()
                        world.assert_put_back(result, before)
                        self.assertEqual(copies, {path: found for path, found in world.copies_tree().items() if path in copies}, "copies are never deleted")
                        self.assertEqual(["STARTED", "RESTORE_STARTED", "RESTORE_DONE"], world.events())
                        self.assertEqual([], fs.unfinished_writes(world.controller))

    def count_write(self, name: str) -> int:
        world = fresh_restore(self)
        plan = world.big()
        outcome, count = world.inject(lambda: world.carry(plan), name, None, None)
        self.assertEqual("DONE", outcome.state)
        return count

    def test_a_restore_after_an_error_at_any_exchange_or_unlink_of_a_write_puts_every_file_back_exactly(self) -> None:
        for name in ("_exchange", "_unlink", "_link_new", "_move_aside"):
            count = self.count_write(name)
            for index in range(count):
                for when in ("before", "after"):
                    with self.subTest(call=name, index=index, when=when):
                        world = fresh_restore(self)
                        plan = world.big()
                        before = world.tree()
                        outcome, _ = world.inject(lambda: world.carry(plan), name, index, OSError(errno.EIO, "injected"), when)
                        self.assertEqual("FAILED", outcome.state)
                        world.assert_put_back(world.restore(), before)

    def test_a_write_that_ended_is_put_back_and_the_states_are_recorded(self) -> None:
        plan, wid, before = self.written()
        result = self.restore(wid)
        self.assert_put_back(result, before)
        self.assertEqual(["STARTED", "DONE", "RESTORE_STARTED", "RESTORE_DONE"], self.events())
        self.assertEqual(["FOLDER_WRITE_STARTED", "FOLDER_WRITE_DONE", "FOLDER_WRITE_RESTORE_STARTED", "FOLDER_WRITE_RESTORE_DONE"], self.audits())
        detail = json.loads(self.db.query("SELECT detail_json FROM folder_write_events WHERE event='RESTORE_DONE'")[0][0])
        self.assertEqual({"put back": 5, "removed": 3, "already as before": 0, "left": 0, "stopped here": 0, "not reached": 0}, detail["counts"])
        self.assertEqual(["deep/er", "deep", "n"], detail["folders_removed"], "deepest first")
        self.assertEqual(self.newest_event(), "RESTORE_DONE")
        self.assertEqual(8, len(plan.manifest["files"]))

    def test_a_write_that_failed_is_put_back(self) -> None:
        plan = self.big()
        before = self.tree()
        outcome, _ = self.inject(lambda: self.carry(plan), "_exchange", 1, OSError(errno.EIO, "injected"))
        self.assertEqual("FAILED", outcome.state)
        self.assert_put_back(self.restore(), before)
        self.assertEqual(["STARTED", "FAILED", "RESTORE_STARTED", "RESTORE_DONE"], self.events())

    def test_the_fallback_where_the_exchange_and_the_move_are_not_supported_puts_every_file_back(self) -> None:
        plan, wid, before = self.written()
        refuse = OSError(errno.ENOSYS, "not supported")
        with mock.patch.object(fs, "_exchange", side_effect=refuse), mock.patch.object(fs, "_move_aside", side_effect=refuse):
            self.assert_put_back(self.restore(wid), before)


# ====================================================================================================== a crash or an error in restore itself, then a repeat
class InRestoreTests(RestoreWorld):
    def count_restore(self, name: str) -> int:
        world = fresh_restore(self)
        _, wid, _ = world.written()
        outcome, count = world.inject(lambda: world.restore(wid), name, None, None)
        self.assertEqual("RESTORE_DONE", outcome.state)
        return count

    def test_a_crash_at_each_operation_of_a_restore_then_a_repeat_reaches_the_same_end(self) -> None:
        for name in ("_fsync_file", "_fsync_dir", "_exchange", "_move_aside", "_link_new", "_unlink", "_rmdir"):
            count = self.count_restore(name)
            self.assertGreaterEqual(count, 1, name)
            for index in range(count):
                for when in (("before",) if name.startswith("_fsync") else ("before", "after")):
                    with self.subTest(call=name, index=index, when=when):
                        world = fresh_restore(self)
                        _, wid, before = world.written()
                        outcome, _ = world.inject(lambda: world.restore(wid), name, index, Crash(), when)
                        self.assertIsNone(outcome)
                        self.assertEqual("RESTORE_STARTED", world.newest_event())
                        self.assertEqual(["RESTORE_STARTED"], [unfinished.newest_event for unfinished in fs.unfinished_writes(world.controller)])
                        world.assert_put_back(world.restore(wid), before)
                        self.assertEqual(["STARTED", "DONE", "RESTORE_STARTED", "RESTORE_STARTED", "RESTORE_DONE"], world.events())

    def test_an_error_at_each_operation_of_a_restore_ends_in_restore_failed_and_a_repeat_reaches_the_same_end(self) -> None:
        for name in ("_fsync_file", "_fsync_dir", "_exchange", "_unlink", "_link_new", "_move_aside", "_rmdir"):
            count = self.count_restore(name)
            for index in range(count):
                for when in (("before",) if name.startswith("_fsync") else ("before", "after")):
                    with self.subTest(call=name, index=index, when=when):
                        world = fresh_restore(self)
                        _, wid, before = world.written()
                        outcome, _ = world.inject(lambda: world.restore(wid), name, index, OSError(errno.EIO, "injected"), when)
                        self.assertEqual("RESTORE_FAILED", outcome.state)
                        self.assertEqual("RESTORE_FAILED", world.newest_event())
                        self.assertNotIn("restored", outcome.report)
                        self.assertIn("stopped", outcome.report)
                        self.assertEqual([], fs.unfinished_writes(world.controller))
                        world.assert_put_back(world.restore(wid), before)
                        self.assertEqual(["STARTED", "DONE", "RESTORE_STARTED", "RESTORE_FAILED", "RESTORE_STARTED", "RESTORE_DONE"], world.events())

    def test_a_repeat_after_restore_done_changes_nothing(self) -> None:
        _, wid, before = self.written()
        self.assert_put_back(self.restore(wid), before)
        settled = (self.tree(times=True), self.copies_tree())
        again = self.restore(wid)
        self.assert_put_back(again, before)
        self.assertEqual(settled, (self.tree(times=True), self.copies_tree()))
        self.assertEqual("RESTORE_DONE", self.newest_event())

    def test_the_folder_is_put_back_in_every_detail(self) -> None:
        _, wid, before = self.written()
        self.assert_put_back(self.restore(wid), before)
        self.assertEqual(0o640, stat.S_IMODE(os.stat(self.folder / "a.txt").st_mode))
        self.assertEqual(b"kept value", os.getxattr(self.folder / "a.txt", "user.note"))
        self.assertEqual(0o755, stat.S_IMODE(os.stat(self.folder / "b.txt").st_mode), "the original execute bit, not the candidate's")
        self.assertEqual(0o644, stat.S_IMODE(os.stat(self.folder / "m.sh").st_mode), "a mode only change is undone")
        self.assertEqual(b"#!/bin/sh\necho m\n", (self.folder / "m.sh").read_bytes())
        self.assertFalse((self.folder / "n").exists())
        self.assertFalse((self.folder / "deep").exists())
        self.assertEqual(b"charlie\n", (self.folder / "sub" / "c.txt").read_bytes())


# ====================================================================================================== a person's edit
class ConflictTests(RestoreWorld):
    def test_a_replaced_file_edited_in_place_or_by_replacing_is_left_byte_for_byte(self) -> None:
        for how in ("in place", "by replacing"):
            with self.subTest(how=how):
                world = fresh_restore(self)
                world.check_left((lambda: world.edit("a.txt")) if how == "in place" else (lambda: world.edit_by_replacing("a.txt", b"a whole new file\n")), {"a.txt"})

    def test_an_added_file_that_was_edited_is_left_and_its_folder_is_kept(self) -> None:
        world = fresh_restore(self)
        result, _ = world.check_left(lambda: (world.edit("n/d.txt"), world.edit("e.sh")), {"n/d.txt", "e.sh", "n"})
        self.assertTrue((world.folder / "n").is_dir())
        self.assertTrue(any("n: it is not empty" in each for each in result.left), result.left)

    def test_a_deleted_file_that_the_person_made_again_with_other_words_is_left(self) -> None:
        world = fresh_restore(self)
        world.check_left(lambda: (world.folder / "sub" / "c.txt").write_bytes(b"the person wrote this\n"), {"sub/c.txt"})

    def test_a_deleted_file_made_again_with_the_old_words_is_already_as_before(self) -> None:
        _, wid, before = self.written()
        (self.folder / "sub" / "c.txt").write_bytes(b"charlie\n")
        os.chmod(self.folder / "sub" / "c.txt", 0o644)
        self.assert_put_back(self.restore(wid), before)

    def test_a_replaced_file_that_is_gone_or_a_link_is_left(self) -> None:
        for how in ("gone", "link"):
            with self.subTest(how=how):
                world = fresh_restore(self)

                def change() -> None:
                    os.unlink(world.folder / "b.txt")
                    if how == "link":
                        os.symlink("keep.txt", world.folder / "b.txt")

                world.check_left(change, {"b.txt"})

    def test_a_file_edited_between_the_comparison_and_the_exchange_is_exchanged_back(self) -> None:
        _, wid, before = self.written()
        kept: dict[str, Any] = {}

        def hook(args: tuple[Any, ...]) -> None:
            if args[2] == "a.txt":
                self.edit("a.txt")
                kept.update(self.tree())

        with self.before_each("_exchange", hook):
            result = self.restore(wid)
        self.assertEqual("RESTORE_DONE", result.state)
        self.assert_only(before, kept, {"a.txt"})
        self.assertEqual([], self.leftovers())
        self.assertIn("a.txt", result.report)
        self.assertNotIn("restored", result.report)

    def test_an_added_file_edited_between_the_comparison_and_the_move_is_moved_back(self) -> None:
        _, wid, before = self.written()
        kept: dict[str, Any] = {}

        def hook(args: tuple[Any, ...]) -> None:
            if args[1] == "e.sh":
                self.edit("e.sh")
                kept.update(self.tree())

        with self.before_each("_move_aside", hook):
            result = self.restore(wid)
        self.assertEqual("RESTORE_DONE", result.state)
        self.assert_only(before, kept, {"e.sh"})
        self.assertEqual([], self.leftovers())
        self.assertIn("e.sh", result.report)

    def test_a_file_that_appears_where_a_deleted_one_is_linked_in_is_kept(self) -> None:
        _, wid, before = self.written()
        kept: dict[str, Any] = {}

        def hook(args: tuple[Any, ...]) -> None:
            if args[2] == "c.txt":
                (self.folder / "sub" / "c.txt").write_bytes(b"made just now\n")
                kept.update(self.tree())

        with self.before_each("_link_new", hook):
            result = self.restore(wid)
        self.assertEqual("RESTORE_DONE", result.state)
        self.assert_only(before, kept, {"sub/c.txt"})
        self.assertEqual([], self.leftovers())
        self.assertIn("sub/c.txt", result.report)

    def test_the_fallbacks_also_notice_an_edit(self) -> None:
        _, wid, before = self.written()
        self.edit("a.txt")
        self.edit("e.sh")
        kept = self.tree()
        refuse = OSError(errno.ENOSYS, "not supported")
        with mock.patch.object(fs, "_exchange", side_effect=refuse), mock.patch.object(fs, "_move_aside", side_effect=refuse):
            result = self.restore(wid)
        self.assertEqual("RESTORE_DONE", result.state)
        self.assert_only(before, kept, {"a.txt", "e.sh"})

    def test_a_temporary_holding_an_edit_makes_its_path_left_even_when_the_path_reads_as_written(self) -> None:
        plan = self.big()
        before = self.tree()
        outcome, _ = self.inject(lambda: self.carry(plan), "_exchange", 0, Crash(), "after")
        self.assertIsNone(outcome)
        wid = self.wid()
        temp = f".forgecommand-{wid}-0"
        self.assertEqual(b"alpha old\n", (self.folder / temp).read_bytes())
        (self.folder / temp).write_bytes(b"the person kept their own words here\n")
        kept = self.tree()
        self.assertEqual(b"alpha new\n", (self.folder / "a.txt").read_bytes())
        result = self.restore(wid)
        self.assertEqual("RESTORE_DONE", result.state)
        self.assert_only(before, kept, {"a.txt", temp})
        self.assertTrue(any(temp in each for each in result.left), result.left)
        self.assertNotIn("restored", result.report)
        self.assertIn(temp, result.report)

    def test_a_temporary_of_the_restore_holding_an_edit_makes_its_path_left(self) -> None:
        _, wid, before = self.written()
        aside = self.folder / f".forgecommand-{wid}-r0"
        aside.write_bytes(b"someone's own file\n")
        kept = self.tree()
        result = self.restore(wid)
        self.assert_only(before, kept, {"a.txt", aside.name})
        self.assertTrue(any(aside.name in each for each in result.left), result.left)

    def test_a_leftover_temporary_of_the_restore_holding_the_old_or_the_new_version_is_removed(self) -> None:
        for content in (b"alpha old\n", b"alpha new\n"):
            with self.subTest(content=content):
                world = fresh_restore(self)
                _, wid, before = world.written()
                (world.folder / f".forgecommand-{wid}-r0").write_bytes(content)
                world.assert_put_back(world.restore(wid), before)


# ====================================================================================================== a copy that cannot be trusted
class BadCopyTests(RestoreWorld):
    def mutations(self) -> dict[str, Callable[[Path, int], None]]:
        def sidecar(change: Callable[[dict[str, Any]], None]) -> Callable[[Path, int], None]:
            def apply(folder: Path, index: int) -> None:
                path = folder / f"{index}.json"
                data = json.loads(path.read_text())
                change(data)
                path.write_text(json.dumps(data))
            return apply

        def field(key: str, value: Any) -> Callable[[Path, int], None]:
            return sidecar(lambda data: data.__setitem__(key, value))

        def drop(key: str) -> Callable[[Path, int], None]:
            return sidecar(lambda data: data.pop(key))

        def link(name: str) -> Callable[[Path, int], None]:
            def apply(folder: Path, index: int) -> None:
                target = folder / (str(index) + name)
                moved = folder / f"moved-{index}{name}"
                os.rename(target, moved)
                os.symlink(moved, target)
            return apply

        def remove(name: str) -> Callable[[Path, int], None]:
            return lambda folder, index: os.unlink(folder / (str(index) + name))

        def rewrite(name: str, change: Callable[[bytes], bytes]) -> Callable[[Path, int], None]:
            def apply(folder: Path, index: int) -> None:
                path = folder / (str(index) + name)
                data = path.read_bytes()
                os.chmod(path, 0o600)
                path.write_bytes(change(data))
            return apply

        def folder_instead(folder: Path, index: int) -> None:
            os.unlink(folder / str(index))
            os.mkdir(folder / str(index))

        return {"no copy": remove(""), "no sidecar": remove(".json"), "copy is a link": link(""), "sidecar is a link": link(".json"), "copy is a folder": folder_instead,
                "copy changed": rewrite("", lambda data: data[:-2] + b"!\n"), "copy cut short": rewrite("", lambda data: data[:-3]), "copy longer": rewrite("", lambda data: data + b"more\n"),
                "sidecar not json": rewrite(".json", lambda data: data[:10]), "sidecar empty": rewrite(".json", lambda data: b""), "sidecar not an object": rewrite(".json", lambda data: b"[1]"),
                "schema": field("schema", "folder-copy-0"), "write id": field("write_id", "write-other"), "index": field("index", 99), "index as text": field("index", "0"), "path": field("path", "other.txt"),
                "action": field("action", "add"), "owner": field("uid", 1), "group": field("gid", 1), "mode": field("mode", "0777"), "blob": field("blob", "0" * 40), "size": field("size", 1),
                "size as text": field("size", "10"), "attribute names": field("xattrs", {"user.other": "eA=="}), "attribute value": sidecar(lambda data: data["xattrs"].update({"user.note": "!!"})),
                "attribute not text": sidecar(lambda data: data["xattrs"].update({"user.note": 5})), "attributes missing": drop("xattrs"), "schema missing": drop("schema")}

    def test_each_kind_of_bad_copy_leaves_its_path_and_names_it_and_the_rest_is_put_back(self) -> None:
        for kind, mutate in self.mutations().items():
            with self.subTest(kind=kind):
                world = fresh_restore(self)
                plan, wid, before = world.written()
                folder = world.copies / wid
                targets = [index for index, item in enumerate(plan.manifest["files"]) if item["path"] in ("a.txt", "sub/c.txt")]
                self.assertEqual(2, len(targets))
                for index in targets:
                    mutate(folder, index)
                kept = world.tree()
                spoiled = world.copies_tree()
                result = world.restore(wid)
                self.assertEqual("RESTORE_DONE", result.state, result.report)
                world.assert_only(before, kept, {"a.txt", "sub/c.txt"})
                self.assertEqual(spoiled, world.copies_tree(), "a copy is never deleted or changed")
                self.assertEqual(2, len(result.left), result.left)
                self.assertTrue(all("not usable" in each for each in result.left), result.left)
                self.assertNotIn("restored", result.report)

    def test_a_bad_copy_of_one_file_does_not_stop_a_good_one(self) -> None:
        world = fresh_restore(self)
        plan, wid, before = world.written()
        index = [position for position, item in enumerate(plan.manifest["files"]) if item["path"] == "f.sh"][0]
        os.unlink(world.copies / wid / str(index))
        kept = world.tree()
        result = world.restore(wid)
        world.assert_only(before, kept, {"f.sh"})
        self.assertEqual("RESTORE_DONE", result.state)

    def test_a_copy_that_is_not_needed_is_not_judged(self) -> None:
        world = fresh_restore(self)
        plan, wid, before = world.written()
        world.assert_put_back(world.restore(wid), before)
        for index, item in enumerate(plan.manifest["files"]):
            if item["action"] in ("replace", "delete"):
                os.unlink(world.copies / wid / str(index))
        settled = world.tree()
        result = world.restore(wid)
        self.assertEqual(("RESTORE_DONE", ()), (result.state, result.left))
        self.assertEqual(settled, world.tree())


# ====================================================================================================== refusals record nothing and change nothing
class RefusalTests(RestoreWorld):
    def refused(self, write_id: str, *words: str) -> None:
        before = self.everything()
        with self.assertRaises(fw.FolderWriteRefused) as caught:
            self.restore(write_id)
        for word in words:
            self.assertIn(word, str(caught.exception))
        self.assertEqual(before, self.everything())

    def synthetic(self, **changes: str) -> str:
        """A copy of the newest write's row under another name (a later row), with some columns changed, and its STARTED event."""
        columns = "repository_id,task_id,attempt_id,candidate_sha,base_sha,route,path,device,inode,actor,manifest_json,manifest_digest,created_at"
        row = dict(zip(columns.split(","), self.db.query(f"SELECT {columns} FROM folder_writes ORDER BY rowid DESC LIMIT 1")[0]))
        row.update(changes)
        name = "write-" + "f" * 32
        with self.db.transaction() as connection:
            connection.execute(f"INSERT INTO folder_writes(write_id,{columns}) VALUES(?,{','.join('?' * 13)})", (name, *row.values()))
            connection.execute("INSERT INTO folder_write_events(write_id,event,actor,detail_json,occurred_at) VALUES(?,?,?,?,?)", (name, "STARTED", "ana", "{}", "2026-01-01T00:00:00Z"))
        return name

    def test_an_unknown_id(self) -> None:
        self.written()
        self.refused("write-nothing", "No write with that name")

    def test_a_manifest_that_does_not_match_its_digest(self) -> None:
        self.written()
        self.refused(self.synthetic(manifest_digest="0" * 64), "does not match")

    def test_a_bundle_record_that_holds_no_bundle_facts(self) -> None:
        """FC-37.13e: a BUNDLE write can be put back, but only when its record holds the bundle's facts in the shape ForgeCommand writes."""
        self.written()
        self.refused(self.synthetic(route="BUNDLE"), "facts of its bundle")

    def test_a_write_that_is_not_the_newest_for_its_repository(self) -> None:
        plan, first, _ = self.written()
        self.assertEqual("FAILED", self.carry(plan).state)
        self.refused(first, "later write")

    def later_row(self, *events: tuple[str, str]) -> str:
        """A later row for the same repository whose events follow its STARTED, the last being the newest."""
        name = self.synthetic()
        with self.db.transaction() as connection:
            for event, detail in events:
                connection.execute("INSERT INTO folder_write_events(write_id,event,actor,detail_json,occurred_at) VALUES(?,?,?,?,?)", (name, event, "ana", detail, "2026-01-01T00:00:00Z"))
        return name

    def test_a_later_write_that_is_not_put_back_in_full_refuses_in_each_state(self) -> None:
        cases = [(state, (state, "{}")) for state in ("STARTED", "DONE", "FAILED", "RESTORE_STARTED", "RESTORE_FAILED")]
        cases += [(label, ("RESTORE_DONE", detail)) for label, detail in (
            ("something left", json.dumps({"left": ["a.txt"], "left_more": 0})), ("more left", json.dumps({"left": [], "left_more": 3})),
            ("truncated", json.dumps({"report": "x", "changed": True, "copies": "c", "truncated": True})), ("not an object", "[]"), ("no field", "{}"))]
        for label, event in cases:
            with self.subTest(newest=label):
                world = RefusalTests("noop")
                world.setUp()
                self.addCleanup(world.doCleanups)
                _, first, _ = world.written()
                world.later_row(*([] if event[0] == "STARTED" else [event]))
                world.refused(first, "later write", "Put the later write back first")

    def second_plan(self) -> fw.WritePlan:
        """A second write planned after the first is DONE: it changes a.txt (which the first changed) and keep.txt (which it did not)."""
        entries = {path: ("100755" if os.access(self.folder / path, os.X_OK) else "100644", (self.folder / path).read_bytes()) for path in self.contents()}
        self.base = self.commit(entries)
        self.approved({**entries, "a.txt": ("100644", b"alpha newer\n"), "keep.txt": ("100644", b"keep newer\n")})
        return self.plan()

    def second_write(self) -> tuple[str, dict[str, Any]]:
        """A real second write, done; returns its id and the folder before it."""
        plan = self.second_plan()
        before = self.tree()
        result = self.carry(plan)
        self.assertEqual("DONE", result.state, result.report)
        self.assertNotEqual(before, self.tree())
        return result.write_id, before

    def test_the_older_write_is_put_back_once_the_later_one_was_put_back_in_full(self) -> None:
        _, first, before_first = self.written()
        second, before_second = self.second_write()
        self.refused(first, "later write")
        self.assert_put_back(self.restore(second), before_second)
        self.assert_put_back(self.restore(first), before_first)

    def test_a_later_write_that_failed_having_changed_nothing_is_put_back_and_then_the_older_goes_through(self) -> None:
        _, first, before_first = self.written()
        plan = self.second_plan()
        before_second = self.tree()
        outcome, _ = self.inject(lambda: self.carry(plan), "_exchange", 0, OSError(errno.EIO, "injected"))
        self.assertEqual("FAILED", outcome.state)
        self.assertEqual(before_second, self.tree())
        self.refused(first, "later write")
        self.assert_put_back(self.restore(outcome.write_id), before_second)
        self.assert_put_back(self.restore(first), before_first)

    def test_a_folder_with_two_attributes_set_in_unsorted_order_keeps_both(self) -> None:
        base = self.lay_out({"a.txt": b"alpha old\n"})
        os.setxattr(self.folder / "a.txt", "user.zeta", b"z value")
        os.setxattr(self.folder / "a.txt", "user.alpha", b"a value")
        plan = self.plan_of(base, {"a.txt": ("100644", b"alpha new\n")})
        before = self.tree()
        self.assertEqual(["user.alpha", "user.zeta"], sorted(before["a.txt"][5]))
        result = self.carry(plan)
        self.assertEqual("DONE", result.state, result.report)
        self.assert_put_back(self.restore(result.write_id), before)

    def test_a_folder_that_is_gone(self) -> None:
        _, wid, _ = self.written()
        os.rename(self.folder, self.folder.parent / "gone")
        self.refused(wid, "gone")

    def test_a_folder_that_was_replaced(self) -> None:
        _, wid, _ = self.written()
        os.rename(self.folder, self.folder.parent / "gone")
        os.mkdir(self.folder)
        self.refused(wid, "not the one")

    def test_a_folder_holding_a_dot_git(self) -> None:
        _, wid, _ = self.written()
        os.mkdir(self.folder / ".git")
        self.refused(wid, ".git")

    def test_a_dot_git_file_also_counts(self) -> None:
        _, wid, _ = self.written()
        (self.folder / ".git").write_text("gitdir: elsewhere\n")
        self.refused(wid, ".git")


# ====================================================================================================== the lock
class LockTests(RestoreWorld):
    def lock_path(self) -> Path:
        return self.copies / ".locks" / (hashlib.sha256(FOLDER.encode("utf-8")).hexdigest() + ".lock")

    def hold(self) -> Callable[[], None]:
        """Hold the lock from here; returns the function that lets it go."""
        descriptor = os.open(self.lock_path(), os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def release() -> None:
            with contextlib.suppress(OSError):
                os.close(descriptor)

        self.addCleanup(release)
        return release

    def test_a_held_lock_refuses_a_write_and_a_restore_and_changes_nothing(self) -> None:
        plan, wid, before = self.written()
        release = self.hold()
        settled = self.everything()
        with self.assertRaises(fw.FolderWriteRefused) as caught:
            self.carry(plan)
        self.assertIn("running now", str(caught.exception))
        with self.assertRaises(fw.FolderWriteRefused):
            self.restore(wid)
        self.assertEqual(settled, self.everything())
        release()
        self.assert_put_back(self.restore(wid), before)

    def test_a_lock_error_that_is_not_a_held_lock_refuses_with_words_that_are_true(self) -> None:
        plan, wid, _ = self.written()
        settled = self.everything()
        real = fcntl.flock

        def broken(descriptor: int, operation: int) -> None:
            raise OSError(errno.ENOLCK, os.strerror(errno.ENOLCK))

        with mock.patch.object(fs.fcntl, "flock", broken):
            for call in (lambda: self.carry(plan), lambda: self.restore(wid)):
                with self.assertRaises(fw.FolderWriteRefused) as caught:
                    call()
                self.assertNotIn("running now", str(caught.exception))
                self.assertIn("lock could not be taken", str(caught.exception))
                self.assertIn("administrator", str(caught.exception))
        self.assertIs(real, fcntl.flock)
        self.assertEqual(settled, self.everything())

    def test_the_lock_is_a_file_of_the_copies_folder_that_only_its_owner_can_use(self) -> None:
        self.written()
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.copies / ".locks").st_mode))
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.lock_path()).st_mode))

    def test_a_holder_that_was_killed_does_not_hold_it(self) -> None:
        plan, wid, before = self.written()
        code = ("import fcntl, os, sys\nfd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600)\nfcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\nprint('held', flush=True)\nsys.stdin.read()\n")
        process = subprocess.Popen([sys.executable, "-I", "-c", code, str(self.lock_path())], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert process.stdout is not None and process.stdin is not None
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.stdin.close)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        self.assertEqual("held", process.stdout.readline().strip())
        with self.assertRaises(fw.FolderWriteRefused):
            self.restore(wid)
        process.kill()
        process.wait()
        self.assert_put_back(self.restore(wid), before)

    def test_a_running_write_holds_it_and_a_running_restore_holds_it(self) -> None:
        plan = self.big()
        seen: list[str] = []

        def during(args: tuple[Any, ...]) -> None:
            for attempt in (lambda: self.restore(self.write_now()), lambda: self.carry(plan)):
                try:
                    attempt()
                except fw.FolderWriteRefused as refusal:
                    seen.append(str(refusal))

        with self.before_each("_exchange", during):
            result = self.carry(plan)
        self.assertEqual("DONE", result.state)
        self.assertEqual(4 * 2, len(seen), "every exchange of the write met a held lock, for a restore and for a write")
        self.assertTrue(all("running now" in each for each in seen), seen)
        seen.clear()
        with self.before_each("_exchange", during):
            self.assertEqual("RESTORE_DONE", self.restore(result.write_id).state)
        self.assertEqual(4 * 2, len(seen))
        self.assertTrue(all("running now" in each for each in seen), seen)

    def write_now(self) -> str:
        return self.wid()


# ====================================================================================================== new folders
class FolderTests(RestoreWorld):
    def test_new_folders_go_deepest_first_and_a_folder_that_is_not_empty_is_kept_and_named(self) -> None:
        _, wid, before = self.written()
        (self.folder / "deep" / "er" / "mine.txt").write_text("the person's\n")
        kept = self.tree()
        result = self.restore(wid)
        self.assertEqual("RESTORE_DONE", result.state)
        self.assert_only(before, kept, {"deep", "deep/er", "deep/er/mine.txt"})
        self.assertFalse((self.folder / "deep" / "er" / "x.txt").exists())
        self.assertFalse((self.folder / "n").exists())
        self.assertTrue(any(each.startswith("deep/er: it is not empty") for each in result.left), result.left)
        self.assertTrue(any(each.startswith("deep: it is not empty") for each in result.left), result.left)
        self.assertNotIn("restored", result.report)

    def test_a_new_folder_that_became_a_link_is_not_followed_or_removed(self) -> None:
        _, wid, before = self.written()
        away = self.folder.parent / "away"
        os.rename(self.folder / "n", away)
        os.symlink(away, self.folder / "n")
        kept = self.tree()
        result = self.restore(wid)
        self.assert_only(before, kept, {"n", "n/d.txt"})
        self.assertEqual(b"delta\n", (away / "d.txt").read_bytes())
        self.assertTrue(any(each.startswith("n:") for each in result.left), result.left)
        self.assertNotIn("restored", result.report)

    def test_a_dot_git_on_the_way_leaves_that_path(self) -> None:
        _, wid, before = self.written()
        os.mkdir(self.folder / "sub" / ".git")
        kept = self.tree()
        result = self.restore(wid)
        self.assert_only(before, kept, {"sub/c.txt", "sub/.git"})
        self.assertTrue(any(each.startswith("sub/c.txt:") and ".git" in each for each in result.left), result.left)

    def test_a_link_on_the_way_leaves_that_path_and_is_not_followed(self) -> None:
        _, wid, before = self.written()
        away = self.folder.parent / "away"
        os.rename(self.folder / "sub", away)
        os.symlink(away, self.folder / "sub")
        kept = self.tree()
        result = self.restore(wid)
        self.assert_only(before, kept, {"sub", "sub/c.txt"})
        self.assertFalse((away / "c.txt").exists())
        self.assertTrue(any(each.startswith("sub/c.txt:") for each in result.left), result.left)


# ====================================================================================================== what blocks the next write
class BlockingTests(RestoreWorld):
    def test_a_restore_that_ended_lets_the_next_write_through_and_one_cut_short_blocks_it(self) -> None:
        plan = self.big()
        outcome, _ = self.inject(lambda: self.carry(plan), "_exchange", 1, Crash())
        self.assertIsNone(outcome)
        with self.assertRaises(fw.FolderWriteRefused):
            self.carry(plan)
        wid = self.wid()
        outcome, _ = self.inject(lambda: self.restore(wid), "_exchange", 0, Crash())
        self.assertIsNone(outcome)
        self.assertEqual("RESTORE_STARTED", self.newest_event())
        with self.assertRaises(fw.FolderWriteRefused) as caught:
            self.carry(plan)
        self.assertIn(wid, str(caught.exception))
        self.assertEqual([wid], [each.write_id for each in fs.unfinished_writes(self.controller)])
        self.assertIn("may be partly written", fs.report_write(self.controller, wid, self.copies).text)
        self.assertEqual("RESTORE_DONE", self.restore(wid).state)
        self.assertEqual([], fs.unfinished_writes(self.controller))
        with self.assertRaises(fw.FolderWriteRefused):
            fs.report_write(self.controller, wid, self.copies)
        self.assertEqual("DONE", self.carry(plan).state)

    def test_a_restore_that_failed_does_not_block(self) -> None:
        plan, wid, _ = self.written()
        outcome, _ = self.inject(lambda: self.restore(wid), "_exchange", 0, OSError(errno.EIO, "injected"))
        self.assertEqual("RESTORE_FAILED", outcome.state)
        self.assertEqual([], fs.unfinished_writes(self.controller))
        self.assertEqual("RESTORE_DONE", self.restore(wid).state)
        self.assertEqual("DONE", self.carry(plan).state)


# ====================================================================================================== the words
class WordsTests(RestoreWorld):
    def test_one_file_is_said_in_the_singular_and_the_counts_follow_the_number(self) -> None:      # FC-37.13f3c
        from pathlib import Path
        run = fs._Restore("w", Path("/nowhere"), "r", "/p", 1, 1, {"files": [], "new_folders": []})
        run.outcome = {"a.txt": "put back", "b.txt": "removed", "c.txt": "already as before"}
        text, _ = run.success()
        self.assertIn("1 file put back, 1 added file removed, 1 already as before", text)
        run.outcome = {"a.txt": "put back", "b.txt": "put back", "c.txt": "removed", "d.txt": "removed"}
        text, _ = run.success()
        self.assertIn("2 files put back, 2 added files removed, 0 already as before", text)
        run.left = ["x.txt: changed"]
        text, _ = run.success()
        self.assertIn("2 files were put back, 2 added files were removed and 0 were already as before", text)
        run.outcome = {"a.txt": "put back", "c.txt": "removed", "d.txt": "already as before", "e.txt": "left"}
        run.left = ["e.txt: changed"]
        text, _ = run.success()
        self.assertIn("1 file was put back, 1 added file was removed and 1 was already as before", text)

    def test_a_complete_restore_says_what_was_put_back_removed_and_kept_and_holds_no_contents(self) -> None:
        plan, wid, before = self.written()
        result = self.restore(wid)
        self.assert_put_back(result, before)
        text = result.report
        self.assertIn("restored", text)
        self.assertIn("5 files put back", text)
        self.assertIn("3 added files removed", text)
        for path in ("a.txt", "sub/c.txt", "e.sh", "n/d.txt"):
            self.assertIn(path, text)
        self.assertIn("New folders removed", text)
        self.assertIn(str(self.copies / wid), text)
        long = [secret for secret in (*(data.decode().strip() for data in (*self.base_content.values(), *self.candidate_content.values())), plan.manifest_digest,
                                      *(item["base_blob"] for item in plan.manifest["files"] if item["base_blob"])) if len(secret) > 6]
        self.assertGreaterEqual(len(long), 5)
        for secret in long:
            self.assertNotIn(secret, text)

    def test_a_restore_with_something_left_never_says_restored_and_says_what_and_why(self) -> None:
        _, wid, before = self.written()
        self.edit("a.txt")
        result = self.restore(wid)
        text = result.report
        self.assertNotIn("restored", text)
        self.assertIn("left exactly as they are", text)
        self.assertIn("a.txt", text)
        self.assertIn("not as the write left it", text)
        self.assertIn("run the restore again", text)
        self.assertIn("Put back from their saved copies", text)
        self.assertNotIn("the person's own words", text)

    def test_many_left_are_listed_in_part_and_counted_and_the_record_holds_them(self) -> None:
        world = fresh_restore(self)
        plan = world.many(25)
        wid = world.carry(plan).write_id
        for path in plan.manifest["files"]:
            world.edit(path["path"])
        result = world.restore(wid)
        self.assertEqual(25, len(result.left))
        self.assertIn("and 5 more", result.report)
        self.assertLessEqual(len(result.report), fs.TEXT_LIMIT)
        detail = json.loads(world.db.query("SELECT detail_json FROM folder_write_events WHERE event='RESTORE_DONE'")[0][0])
        self.assertEqual(25, len(detail["left"]))
        self.assertEqual(25, detail["counts"]["left"])

    def test_a_restore_that_stops_says_where_and_never_says_restored(self) -> None:
        _, wid, _ = self.written()
        outcome, _ = self.inject(lambda: self.restore(wid), "_exchange", 0, OSError(errno.EIO, "injected"))
        self.assertEqual("RESTORE_FAILED", outcome.state)
        text = outcome.report
        self.assertNotIn("restored", text)
        self.assertIn("The restore stopped while putting back", text)
        self.assertIn("the file system reported", text)
        self.assertIn("The file it stopped at", text)
        self.assertIn("can be run again", text)
        detail = json.loads(self.db.query("SELECT detail_json FROM folder_write_events WHERE event='RESTORE_FAILED'")[0][0])
        self.assertEqual(1, detail["counts"]["stopped here"])

    def test_the_words_hold_only_paths_and_states(self) -> None:
        _, wid, _ = self.written()
        self.edit("a.txt", b"SECRET words that must not be quoted\n")
        result = self.restore(wid)
        self.assertNotIn("SECRET", result.report)
        self.assertNotIn("SECRET", " ".join(result.left))


# ====================================================================================================== FC-37.13d2b2: a report names no person
class NoPersonInReportsTests(RestoreWorld):
    ASKER = re.compile(r"\bthe person\b|\byou\b|\byour\b", re.IGNORECASE)

    def test_no_text_a_write_or_a_restore_stores_says_the_person_or_you(self) -> None:
        texts: list[str] = []
        done = fresh_restore(self)
        plan, wid, _ = done.written()
        done.edit("a.txt")
        left = done.restore(wid)
        self.assertTrue(left.left)
        texts += [left.report, *left.left]
        failed = fresh_restore(self)
        with mock.patch.object(fs, "_fsync_file", side_effect=OSError(5, "disk")):
            texts.append(failed.carry(failed.big()).report)
        failed.restore()
        edited = fresh_restore(self)
        plan3 = edited.three()
        real = fs._exchange

        def wrapper(directory: int, first: str, second: str) -> None:
            if second == "b.txt":
                edited.edit_by_replacing("b.txt", b"someone else wrote this\n")
            real(directory, first, second)

        with mock.patch.object(fs, "_exchange", wrapper):
            result = edited.carry(plan3)
        self.assertEqual("FAILED", result.state)
        texts.append(result.report)
        restore_failed = fresh_restore(self)
        restore_failed.written()
        with mock.patch.object(fs, "_fsync_file", side_effect=OSError(5, "disk")):
            outcome = restore_failed.restore()
        self.assertEqual("RESTORE_FAILED", outcome.state)
        texts.append(outcome.report)
        cut = fresh_restore(self)
        with mock.patch.object(getattr(fs, "_Run"), "execute", side_effect=Crash()):
            with self.assertRaises(Crash):
                cut.carry(cut.big())
        texts.append(fs.report_write(cut.controller, cut.wid(), cut.copies).text)
        for world in (done, failed, edited, restore_failed, cut):
            texts += [str(row[0]) for row in world.db.query("SELECT detail_json FROM folder_write_events")]
        self.assertGreater(len(texts), 8)
        for text in texts:
            self.assertIsNone(self.ASKER.search(text), text[:300])


# ====================================================================================================== the names a write leaves
class TemporaryNameTests(RestoreWorld):
    def left_names(self) -> list[str]:
        return sorted(name for _directory, names, files in os.walk(self.folder) for name in [*names, *files] if name.startswith(".forgecommand-"))

    def test_the_temporary_names_real_runs_leave_all_match_the_name_an_import_leaves_out(self) -> None:
        """FC-37.13d2b3: a write cut short leaves ``.forgecommand-<write id>-<index>``, a restore cut short ``-r<index>``; the import's one name shape holds both."""
        plan = self.big()
        outcome, _ = self.inject(lambda: self.carry(plan), "_exchange", 1, Crash())
        self.assertIsNone(outcome)
        made = self.left_names()
        outcome, _ = self.inject(lambda: self.restore(self.wid()), "_exchange", 0, Crash(), "after")
        self.assertIsNone(outcome)
        names = self.left_names()
        self.assertTrue(any(re.search(r"-r[0-9]+$", name) for name in names), names)
        self.assertTrue(any(re.search(r"-[0-9]+$", name) and not re.search(r"-r[0-9]+$", name) for name in made), made)
        for name in [*made, *names]:
            self.assertIsNotNone(fi.TEMP_NAME.fullmatch(name), name)
