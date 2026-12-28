"""FC-37.13d1c2: the crash report, a read only comparison of a cut short write with the folder (``folder_swap.report_write``).

* A crash at every sync, exchange, move aside, link and unlink (before and after it): the report matches the folder, by an oracle here that reads the files itself.
* Reading changes nothing: no byte, mtime or name in the folder or the copies, and no event or audit row.
* Each state for each action; a link at the path and on the way; a FIFO; an unreadable file; a temporary holding someone's own content; a sidecar alone; a replaced and a gone folder; a ``.git`` on the way.
* Refusals: an unknown id, a write that is ``DONE`` or ``FAILED``, a manifest that does not match its digest.  ``unfinished_writes`` and ``_start``'s refusal share one condition.
* The text says "may be partly written", holds no contents or digests, and is capped with the rest counted.
Everything runs in a throwaway tree with a real database and real Git; no port, no network, no model.
"""
from __future__ import annotations

import errno
import os
import stat
from pathlib import Path
from typing import Any
from unittest import mock

from forgecommand import folder_swap as fs
from forgecommand import folder_write as fw
from tests import fast_fixtures
from tests.test_folder_swap import Crash, SwapWorld, blob_of


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ReportWorld(SwapWorld):
    # ---- the oracle: reads the folder itself, never the code under test
    def look(self, relative: str) -> tuple[str, str]:
        """("absent", ""), ("blob", id), ("odd", "") for a leaf that is not a plain file, or ("broken", "") when a folder on the way is a link or a file."""
        current = Path(self.folder)
        *parents, last = relative.split("/")
        for part in parents:
            current = current / part
            if not os.path.lexists(current):
                return "absent", ""
            if current.is_symlink() or not current.is_dir():
                return "broken", ""
        leaf = current / last
        if not os.path.lexists(leaf):
            return "absent", ""
        if leaf.is_symlink() or not stat.S_ISREG(os.lstat(leaf).st_mode):
            return "odd", ""
        return "blob", blob_of(leaf.read_bytes())

    def owner_execute(self, relative: str) -> bool:
        return bool(os.lstat(Path(self.folder) / relative).st_mode & stat.S_IXUSR)

    def expect_file(self, item: dict[str, Any]) -> str:
        kind, value = self.look(item["path"])
        action = item["action"]
        if kind == "absent":
            return {"add": "base", "delete": "written"}.get(action, "different")
        if kind == "blob" and value == item["candidate_blob"] == item["base_blob"]:
            return "written" if self.owner_execute(item["path"]) == item["executable"] else "base"
        if kind == "blob" and value == item["candidate_blob"]:
            return "written"
        if kind == "blob" and value == item["base_blob"]:
            return "base"
        return "different"

    def expect_temp(self, write_id: str, index: int, item: dict[str, Any]) -> str:
        parent, _, _ = item["path"].rpartition("/")
        kind, value = self.look((parent + "/" if parent else "") + f".forgecommand-{write_id}-{index}")
        if kind == "absent":
            return "absent"
        if kind == "broken":
            return "unreadable"
        if kind == "blob" and value == item["candidate_blob"] == item["base_blob"]:
            return "new" if self.owner_execute((parent + "/" if parent else "") + f".forgecommand-{write_id}-{index}") == item["executable"] else "old"
        if kind == "blob" and value == item["base_blob"]:
            return "old"
        if kind == "blob" and value == item["candidate_blob"]:
            return "new"
        return "other"

    def expect_folder(self, relative: str) -> str:
        target = Path(self.folder) / relative
        if not os.path.lexists(target):
            return "absent"
        return "folder" if target.is_dir() and not target.is_symlink() else "other"

    def expect_copy(self, write_id: str, index: int) -> tuple[bool, bool]:
        folder = self.copies / write_id
        return tuple(os.path.lexists(folder / name) and stat.S_ISREG(os.lstat(folder / name).st_mode) for name in (str(index), f"{index}.json"))  # type: ignore[return-value]

    def check_matches(self, plan: fw.WritePlan, report: fs.WriteReport) -> None:
        manifest = plan.manifest
        self.assertTrue(report.folder_same)
        self.assertEqual(len(manifest["new_folders"]), len(report.new_folders))
        self.assertEqual(len(manifest["files"]), len(report.temporaries))
        self.assertEqual([item["path"] for item in manifest["files"]], [item.path for item in report.files])
        for index, item in enumerate(manifest["files"]):
            self.assertEqual(self.expect_file(item), report.files[index].state, item["path"])
            self.assertEqual(self.expect_temp(report.write_id, index, item), report.temporaries[index].state, item["path"])
        for found, item in zip(report.new_folders, manifest["new_folders"]):
            self.assertEqual(self.expect_folder(item["path"]), found.state, item["path"])
        wanted = [index for index, item in enumerate(manifest["files"]) if item["action"] in ("replace", "delete")]
        self.assertEqual(wanted, [item.index for item in report.copies])
        for item in report.copies:
            copy, side = self.expect_copy(report.write_id, item.index)
            self.assertEqual((copy, side, copy and side), (item.copy, item.sidecar, item.complete), item.path)

    # ---- nothing changes
    def snapshot(self) -> dict[str, Any]:
        seen: dict[str, Any] = {}
        for top in (Path(self.folder), self.copies):
            if not top.exists():
                continue
            for directory, names, files in os.walk(top):
                for name in [*names, *files]:
                    item = Path(directory, name)
                    info = os.lstat(item)
                    data = item.read_bytes() if stat.S_ISREG(info.st_mode) else None
                    seen[str(item)] = (stat.S_IFMT(info.st_mode), info.st_mtime_ns, data, stat.S_IMODE(info.st_mode))
                seen[directory] = (os.lstat(directory).st_mtime_ns, sorted([*names, *files]))
        seen["rows"] = (len(self.db.query("SELECT 1 FROM folder_write_events")), len(self.db.query("SELECT 1 FROM audit_events")), len(self.db.query("SELECT 1 FROM folder_writes")))
        return seen

    def report_of(self, write_id: str) -> fs.WriteReport:
        before = self.snapshot()
        report = fs.report_write(self.controller, write_id, self.copies)
        self.assertEqual(before, self.snapshot())
        return report

    # ---- a write cut short
    def cut(self, plan: fw.WritePlan) -> str:
        """A write recorded as ``STARTED`` with nothing done (the file work crashes at once)."""
        with mock.patch.object(getattr(fs, "_Run"), "execute", side_effect=Crash()):
            with self.assertRaises(Crash):
                self.carry(plan)
        return self.write_id()

    def write_id(self) -> str:
        return str(self.db.query("SELECT write_id FROM folder_writes ORDER BY created_at DESC, write_id DESC LIMIT 1")[0][0])


def fresh_report(test: Any) -> ReportWorld:
    world = ReportWorld("noop")
    world.setUp()
    test.addCleanup(world.doCleanups)
    return world


def crashed(test: Any, name: str, index: int | None, when: str = "before") -> tuple[ReportWorld, fw.WritePlan, int]:
    world = ReportWorld("noop")
    world.setUp()
    test.addCleanup(world.doCleanups)
    plan = world.scenario()
    calls = [0]
    real = getattr(fs, name)

    def wrapper(*args: Any) -> Any:
        number = calls[0]
        calls[0] += 1
        if number == index and when == "before":
            raise Crash()
        value = real(*args)
        if number == index and when == "after":
            raise Crash()
        return value

    with mock.patch.object(fs, name, wrapper):
        try:
            world.carry(plan)
        except Crash:
            pass
    return world, plan, calls[0]


class CrashSweepTests(SwapWorld):
    def test_a_crash_at_any_call_gives_a_report_that_matches_the_folder_and_changes_nothing(self) -> None:
        seen_files: set[str] = set()
        seen_temps: set[str] = set()
        for name in ("_fsync_file", "_fsync_dir", "_exchange", "_move_aside", "_link_new", "_unlink"):
            _, _, count = crashed(self, name, None)
            self.assertGreaterEqual(count, 1, name)
            for index in range(count):
                for when in ("before", "after"):
                    with self.subTest(call=name, index=index, when=when):
                        world, plan, _ = crashed(self, name, index, when)
                        self.assertEqual("STARTED", world.newest_event())
                        report = world.report_of(world.write_id())
                        world.check_matches(plan, report)
                        self.assertIn("may be partly written", report.text)
                        seen_files.update(item.state for item in report.files)
                        seen_temps.update(item.state for item in report.temporaries)
        self.assertLessEqual({"base", "written"}, seen_files)
        self.assertLessEqual({"old", "new"}, seen_temps)


class StateTests(ReportWorld):
    def setUp(self) -> None:
        super().setUp()
        self.written = self.scenario()
        self.wid = self.cut(self.written)

    def states(self) -> dict[str, str]:
        report = self.report_of(self.wid)
        self.check_matches(self.written, report)
        return {item.path: item.state for item in report.files}

    def test_an_untouched_folder_is_all_base(self) -> None:
        self.assertEqual({"a.txt": "base", "b.txt": "base", "e.sh": "base", "f.sh": "base", "n/d.txt": "base", "sub/c.txt": "base"}, self.states())

    def test_each_state_for_each_action(self) -> None:
        folder = Path(self.folder)
        (folder / "a.txt").write_bytes(self.candidate_content["a.txt"])            # replace, written
        (folder / "b.txt").write_bytes(b"the person's own\n")                      # replace, different
        (folder / "f.sh").unlink()                                                  # replace, gone
        (folder / "e.sh").write_bytes(self.candidate_content["e.sh"])               # add, written
        (folder / "n").mkdir()
        (folder / "n" / "d.txt").write_bytes(b"something else\n")                  # add, different
        (folder / "sub" / "c.txt").unlink()                                         # delete, written
        self.assertEqual({"a.txt": "written", "b.txt": "different", "e.sh": "written", "f.sh": "different", "n/d.txt": "different", "sub/c.txt": "written"}, self.states())
        (folder / "sub" / "c.txt").write_bytes(b"edited\n")                         # delete, different
        (folder / "e.sh").unlink()                                                  # add, absent
        self.assertEqual({"a.txt": "written", "b.txt": "different", "e.sh": "base", "f.sh": "different", "n/d.txt": "different", "sub/c.txt": "different"}, self.states())

    def test_a_link_at_the_path_and_a_link_or_file_on_the_way_are_different(self) -> None:
        folder = Path(self.folder)
        (folder / "a.txt").unlink()
        (folder / "a.txt").symlink_to("keep.txt")
        (folder / "other").mkdir()
        (folder / "other" / "c.txt").write_bytes(self.base_content["sub/c.txt"])
        (folder / "sub" / "c.txt").unlink()
        (folder / "sub").rmdir()
        (folder / "sub").symlink_to("other")
        (folder / "n").write_bytes(b"a file where a folder goes\n")
        states = self.states()
        self.assertEqual(("different", "different", "different"), (states["a.txt"], states["sub/c.txt"], states["n/d.txt"]))
        report = self.report_of(self.wid)
        self.assertEqual(["other"], [item.state for item in report.new_folders])

    def test_a_fifo_is_not_opened(self) -> None:
        folder = Path(self.folder)
        (folder / "a.txt").unlink()
        os.mkfifo(folder / "a.txt")
        self.assertEqual("different", self.states()["a.txt"])

    def test_an_unreadable_file_is_unreadable_not_guessed(self) -> None:
        real = os.open

        def deny(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if path == "a.txt" and kwargs.get("dir_fd") is not None:
                raise PermissionError(errno.EACCES, "Permission denied")
            return real(path, flags, *args, **kwargs)

        with mock.patch.object(fs.os, "open", deny):
            report = fs.report_write(self.controller, self.wid, self.copies)
        self.assertEqual(("unreadable", "base"), (report.files[0].state, report.files[1].state))
        self.assertTrue(report.files[0].reason)

    def test_a_temporary_is_classified_by_content_and_never_ours_by_name(self) -> None:
        folder = Path(self.folder)
        names = [f".forgecommand-{self.wid}-{index}" for index in range(6)]
        (folder / names[0]).write_bytes(self.base_content["a.txt"])
        (folder / names[1]).write_bytes(self.candidate_content["b.txt"])
        (folder / names[2]).write_bytes(b"the person's own notes\n")
        (folder / "sub" / names[5]).write_bytes(b"also theirs\n")
        os.symlink("keep.txt", folder / names[3])
        report = self.report_of(self.wid)
        self.check_matches(self.written, report)
        self.assertEqual(["old", "new", "other", "other", "absent", "other"], [item.state for item in report.temporaries])
        self.assertIn("someone's own", report.text)

    def test_a_temporary_behind_a_broken_path_is_unreadable_not_found(self) -> None:
        folder = Path(self.folder)
        other = folder / "elsewhere"
        other.mkdir()
        (other / f".forgecommand-{self.wid}-5").write_bytes(b"not looked at\n")
        (folder / "sub" / "c.txt").unlink()
        (folder / "sub").rmdir()
        (folder / "sub").symlink_to("elsewhere")                                   # a link on the way
        report = self.report_of(self.wid)
        self.check_matches(self.written, report)
        self.assertEqual("unreadable", report.temporaries[5].state)
        self.assertTrue(report.temporaries[5].reason)
        self.assertNotIn("Temporary names found", report.text)
        (folder / "sub").unlink()
        (folder / "sub").write_bytes(b"a file on the way\n")                       # a file on the way
        report = self.report_of(self.wid)
        self.check_matches(self.written, report)
        self.assertEqual("unreadable", report.temporaries[5].state)
        (folder / "sub").unlink()                                                   # a missing parent
        report = self.report_of(self.wid)
        self.check_matches(self.written, report)
        self.assertEqual("absent", report.temporaries[5].state)
        (folder / "sub").mkdir()
        os.symlink("keep.txt", folder / "sub" / f".forgecommand-{self.wid}-5")    # a link at the temporary's own name
        report = self.report_of(self.wid)
        self.check_matches(self.written, report)
        self.assertEqual("other", report.temporaries[5].state)

    def test_a_sidecar_alone_is_not_a_copy(self) -> None:
        directory = self.copies / self.wid
        directory.mkdir(parents=True)
        (directory / "0.json").write_text("{}")
        (directory / "1").write_bytes(b"x")
        (directory / "1.json").write_text("{}")
        (directory / "3").symlink_to("1")
        (directory / "3.json").write_text("{}")
        report = self.report_of(self.wid)
        self.check_matches(self.written, report)
        by_index = {item.index: (item.copy, item.sidecar, item.complete) for item in report.copies}
        self.assertEqual({0: (False, True, False), 1: (True, True, True), 3: (False, True, False), 5: (False, False, False)}, by_index)

    def test_a_replaced_or_gone_folder_compares_nothing(self) -> None:
        folder = Path(self.folder)
        moved = folder.with_name("moved-away")
        os.rename(folder, moved)
        report = self.report_of(self.wid)                                           # gone
        self.assertFalse(report.folder_same)
        self.assertEqual({"unreadable"}, {item.state for item in report.files})
        self.assertEqual((), report.temporaries)
        folder.mkdir()
        for path, data in self.base_content.items():                                # another folder, looks like the base
            (folder / path).parent.mkdir(parents=True, exist_ok=True)
            (folder / path).write_bytes(data)
        report = self.report_of(self.wid)
        self.assertFalse(report.folder_same)
        self.assertEqual({"unreadable"}, {item.state for item in report.files})
        self.assertEqual({"unreadable"}, {item.state for item in report.new_folders})
        self.assertEqual((), report.temporaries)
        self.assertNotIn("Temporary", report.text)
        self.assertIn("gone or is not the one", report.text)

    def test_a_git_on_the_way_does_not_stop_the_read(self) -> None:
        folder = Path(self.folder)
        (folder / ".git").mkdir()
        (folder / "sub" / ".git").mkdir()
        (folder / "a.txt").write_bytes(self.candidate_content["a.txt"])
        states = self.states()
        self.assertEqual(("written", "base"), (states["a.txt"], states["sub/c.txt"]))

    def test_the_text_is_plain_and_holds_no_contents_or_digests(self) -> None:
        (Path(self.folder) / "a.txt").write_bytes(self.candidate_content["a.txt"])
        report = self.report_of(self.wid)
        self.assertIn("may be partly written", report.text)
        self.assertIn("a.txt", report.text)
        blobs = {item[key] for item in self.written.manifest["files"] for key in ("base_blob", "candidate_blob") if item[key]}
        for secret in (*blobs, self.written.manifest_digest, *(data.decode() for data in (*self.base_content.values(), *self.candidate_content.values()))):
            self.assertNotIn(secret.strip(), report.text)
        for word in ("DONE", "succeeded"):
            self.assertNotIn(word, report.text.replace("Copies of the old versions", ""))


class ModeOnlyTests(ReportWorld):
    def mode_only(self, old: str, new: str) -> tuple[fw.WritePlan, str]:
        base = self.lay_out({"m.sh": b"#!/bin/sh\n", "keep.txt": b"keep\n"}, executable=("m.sh",) if old == "100755" else ())
        plan = self.plan_of(base, {"m.sh": (new, b"#!/bin/sh\n")})
        item = plan.manifest["files"][0]
        self.assertEqual((item["base_blob"], True if new == "100755" else False), (item["candidate_blob"], item["executable"]))
        return plan, self.cut(plan)

    def check_both_sides(self, old: str, new: str, old_mode: int, new_mode: int) -> None:
        plan, wid = self.mode_only(old, new)
        path, temp = Path(self.folder) / "m.sh", Path(self.folder) / f".forgecommand-{wid}-0"
        report = self.report_of(wid)
        self.check_matches(plan, report)
        self.assertEqual(("base", "absent"), (report.files[0].state, report.temporaries[0].state))
        os.chmod(path, new_mode)
        temp.write_bytes(b"#!/bin/sh\n")
        os.chmod(temp, old_mode)
        report = self.report_of(wid)
        self.check_matches(plan, report)
        self.assertEqual(("written", "old"), (report.files[0].state, report.temporaries[0].state))
        os.chmod(temp, new_mode)
        os.chmod(path, old_mode)
        report = self.report_of(wid)
        self.check_matches(plan, report)
        self.assertEqual(("base", "new"), (report.files[0].state, report.temporaries[0].state))

    def test_gaining_the_execute_bit(self) -> None:
        self.check_both_sides("100644", "100755", 0o644, 0o755)

    def test_losing_the_execute_bit(self) -> None:
        self.check_both_sides("100755", "100644", 0o755, 0o644)


class RefusalAndListTests(ReportWorld):
    def test_a_non_ascii_manifest_refuses_plainly(self) -> None:
        plan = self.scenario()
        wid = self.cut(plan)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO folder_writes SELECT 'write-uni', repository_id, task_id, attempt_id, candidate_sha, base_sha, route, path, device, inode, actor, ?, ?, created_at "
                               "FROM folder_writes WHERE write_id=?", ('{"files": [], "new_folders": [], "note": "caf\u00e9"}', "0" * 64, wid))
            connection.execute("INSERT INTO folder_write_events(write_id,event,actor,detail_json,occurred_at) VALUES('write-uni','STARTED','ana','{}','2026-01-01T00:00:00Z')")
        with self.assertRaises(fw.FolderWriteRefused):
            fs.report_write(self.controller, "write-uni", self.copies)

    def test_an_unknown_id_refuses(self) -> None:
        with self.assertRaises(fw.FolderWriteRefused):
            fs.report_write(self.controller, "write-nope", self.copies)

    def test_a_done_write_and_a_failed_write_refuse(self) -> None:
        done = fresh_report(self)
        plan = done.scenario()
        self.assertEqual("DONE", done.carry(plan).state)
        with self.assertRaises(fw.FolderWriteRefused):
            fs.report_write(done.controller, done.write_id(), done.copies)
        failed = fresh_report(self)
        plan = failed.scenario()
        with mock.patch.object(fs, "_fsync_file", side_effect=OSError(errno.EIO, "injected")):
            self.assertEqual("FAILED", failed.carry(plan).state)
        with self.assertRaises(fw.FolderWriteRefused):
            fs.report_write(failed.controller, failed.write_id(), failed.copies)

    def test_a_manifest_that_does_not_match_its_digest_refuses(self) -> None:
        plan = self.scenario()
        wid = self.cut(plan)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO folder_writes SELECT 'write-bad', repository_id, task_id, attempt_id, candidate_sha, base_sha, route, path, device, inode, actor, manifest_json, ?, created_at "
                               "FROM folder_writes WHERE write_id=?", ("0" * 64, wid))
            connection.execute("INSERT INTO folder_write_events(write_id,event,actor,detail_json,occurred_at) VALUES('write-bad','STARTED','ana','{}','2026-01-01T00:00:00Z')")
        with self.assertRaises(fw.FolderWriteRefused):
            fs.report_write(self.controller, "write-bad", self.copies)

    def test_unfinished_writes_lists_a_crashed_write_not_a_finished_one_and_start_still_refuses(self) -> None:
        plan = self.scenario()
        self.assertEqual([], fs.unfinished_writes(self.controller))
        wid = self.cut(plan)
        listed = fs.unfinished_writes(self.controller)
        self.assertEqual([(wid, plan.repository_id, "STARTED")], [(item.write_id, item.repository_id, item.newest_event) for item in listed])
        self.assertEqual(listed, fs.unfinished_writes(self.controller, plan.repository_id))
        self.assertEqual([], fs.unfinished_writes(self.controller, "local/folder-ffffffffffffffff"))
        with self.assertRaises(fw.FolderWriteRefused):
            self.carry(plan)
        done = fresh_report(self)
        self.assertEqual("DONE", done.carry(done.scenario()).state)
        self.assertEqual([], fs.unfinished_writes(done.controller))

    def test_unfinished_writes_is_capped_and_oldest_first(self) -> None:
        plan = self.scenario()
        wid = self.cut(plan)
        with mock.patch.object(fs, "FILES_SHOWN", 1):
            self.assertEqual([wid], [item.write_id for item in fs.unfinished_writes(self.controller)])


class TextCapTests(ReportWorld):
    def manifest(self, count: int) -> dict[str, Any]:
        files = [{"path": f"d/f{index}.txt", "action": "add", "base_blob": None, "candidate_blob": "a" * 40} for index in range(count)]
        return {"files": files, "new_folders": [{"path": "d", "mode": "0775"}]}

    def test_structured_fields_are_complete_and_the_text_is_capped_with_the_rest_counted(self) -> None:
        manifest = self.manifest(fs.FILES_SHOWN + 25)
        report = fs.compare_write("write-x", "local/folder-0123456789abcdef", str(self.root / "no-such-folder"), 1, 2, manifest, self.copies)
        self.assertEqual(fs.FILES_SHOWN + 25, len(report.files))
        self.assertIn("and 25 more files", report.text)
        self.assertNotIn(f"f{fs.FILES_SHOWN + 5}.txt", report.text)
        with mock.patch.object(fs, "TEXT_LIMIT", 400):
            small = fs.compare_write("write-x", "local/folder-0123456789abcdef", str(self.root / "no-such-folder"), 1, 2, manifest, self.copies)
        self.assertLess(len(small.text), 400 + 100)
        self.assertIn("not shown", small.text)

    def test_names_are_escaped(self) -> None:
        manifest = {"files": [{"path": "bad\nname.txt", "action": "add", "base_blob": None, "candidate_blob": "a" * 40}], "new_folders": []}
        report = fs.compare_write("write-x", "local/folder-0123456789abcdef", str(self.root / "no-such-folder"), 1, 2, manifest, self.copies)
        self.assertIn("bad\\x0aname.txt", report.text)
        self.assertNotIn("bad\nname", report.text)


# ====================================================================================================== FC-37.13d2b2: running, cut short, or not told
class RunningWordsTests(ReportWorld):
    def test_a_write_is_running_cut_short_or_not_told(self) -> None:
        plan = self.scenario()
        wid = self.cut(plan)
        with fs._locked(self.copies, plan.repository_id):
            held = self.report_of(wid)
        free = self.report_of(wid)
        with mock.patch.object(fs, "write_running", return_value=None):
            unknown = self.report_of(wid)
        self.assertEqual((True, False, None), (held.running, free.running, unknown.running))
        self.assertIn("A write to ", held.text)
        self.assertIn("is running now, so it may be partly written and what follows is one moment of it.", held.text)
        self.assertIn("A write to ", free.text)
        self.assertIn("was cut short, so it may be partly written.", free.text)
        self.assertIn("has not finished, and whether it is still running could not be told, so it may be partly written.", unknown.text)
        for report in (held, free, unknown):
            self.assertIn("nothing below is a finished result", report.text)
            self.assertNotIn("restore", report.text.split("\n")[0])

    def test_a_restore_is_told_apart_from_a_write_by_the_newest_event(self) -> None:
        plan = self.scenario()
        wid = self.carry(plan).write_id
        with mock.patch.object(fs._Restore, "execute", side_effect=Crash()):
            with self.assertRaises(Crash):
                fs.restore_write(self.controller, wid, "ana", self.copies)
        with fs._locked(self.copies, plan.repository_id):
            held = self.report_of(wid)
        free = self.report_of(wid)
        with mock.patch.object(fs, "write_running", return_value=None):
            unknown = self.report_of(wid)
        self.assertIn("A restore of a write to ", held.text)
        self.assertIn("is running now, so it may be partly written", held.text)
        self.assertIn("A restore of a write to ", free.text)
        self.assertIn("was cut short, so it may be partly written.", free.text)
        self.assertIn("A restore of a write to ", unknown.text)
        self.assertIn("could not be told", unknown.text)
        self.assertNotIn("A write to ", free.text)

    def test_the_comparison_alone_does_not_say_whether_it_runs(self) -> None:
        plan = self.scenario()
        self.cut(plan)
        report = fs.compare_write("write-x", plan.repository_id, str(self.folder), 1, 2, plan.manifest, self.copies)
        self.assertIsNone(report.running)
