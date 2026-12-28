"""FC-37.13d1b: the read-only plan of writing an approved result into a person's folder (``folder_write.plan_write``).

* Success: a result that adds, replaces and deletes files, makes a new nested folder and sets an executable bit gives an exact manifest and its digest; an ACL and a user attribute are kept in it.
* Refusals, each in plain words that say nothing was written: no current approval (an attempt replaced after approval included), no binding, a project that is not a folder, a root that changed (before and
  at the end of the plan), a root holding a .git, a candidate holding a link, a submodule, a .git, .GIT, git~1 or .ssh path, a parent holding a .git today, a file that became a folder, an empty
  difference, too many files or bytes, a file that differs (every one named, the list capped), a link swapped in for a file or a parent, a path already present, restrictive modes, another owner, a group that
  cannot be set, a setuid bit, a second name, an attribute that cannot be restored, a manifest over the limit.
* Every refusal and the success write nothing: the folder (names, modes, times, bytes), the database (no change on the connection, no ``folder_writes`` row) and the managed repository (its references).
Everything runs in a throwaway tree on a real file system with a real database and real Git; no port, no network, no model.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from forgecommand import folder_import as fi
from forgecommand import folder_write as fw
from forgecommand import writable_folders as wf
from tests import fast_fixtures
from tests.test_folder_write_records import ApprovalWorld

FOLDER = "local/folder-0123456789abcdef"
GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
NOW = "2026-11-04T12:00:00Z"
UNBOUND = "local/folder-ffffffffffffffff"
EXAMPLE_ID = "12345"           # (a user id that is no one's here, for an ACL entry)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def git(repo: Path, *args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=GIT_ENV, input=data, timeout=60).stdout


Entry = tuple[str, bytes]       # (mode, content); a link's content is its target and a submodule's is the commit id


class PlanWorld(ApprovalWorld):
    EXTRA_REPOSITORIES = (FOLDER, UNBOUND)
    FOLDER_NAME = "ana"

    def setUp(self) -> None:
        super().setUp()
        self.people = Path(self.temp.name) / "people"
        self.folder = self.people / self.FOLDER_NAME
        self.folder.mkdir(parents=True)
        self.checkout = Path(self.db.query("SELECT local_checkout FROM repositories WHERE repository_id=?", (FOLDER,))[0][0])
        self.folders = (wf.WritableFolder(str(self.folder), None),)
        self.viewer = SimpleNamespace(is_local=True)
        self.commits = 0
        self.task = "F1"
        self.base: str = ""
        self.addCleanup(self.make_writable)

    def make_writable(self) -> None:
        for directory, names, files in os.walk(self.people):
            for name in names + files:
                item = Path(directory, name)
                if not item.is_symlink():
                    item.chmod(item.stat().st_mode | 0o700)

    # ---- the managed repository: commits built straight from a list of entries, so any path can be tested
    def commit(self, entries: dict[str, Entry], parent: str | None = None) -> str:
        self.commits += 1
        ref = f"refs/heads/fixture-{self.commits}"
        script = bytearray(b"commit " + ref.encode() + b"\ncommitter T <t@example.invalid> 1700000000 +0000\ndata 1\nm\n")
        if parent:
            script += b"from " + parent.encode() + b"\n"
        script += b"deleteall\n"
        for path, (mode, content) in sorted(entries.items()):
            if mode == "160000":
                script += f"M 160000 {content.decode()} {path}\n".encode()
            else:
                script += f"M {mode} inline {path}\ndata {len(content)}\n".encode() + content + b"\n"
        git(self.checkout, "fast-import", "--quiet", data=bytes(script))
        return git(self.checkout, "rev-parse", ref).decode().strip()

    def lay_out(self, files: dict[str, bytes], executable: tuple[str, ...] = ()) -> dict[str, Entry]:
        """The folder holds these files, and the managed repository's base commit holds the same."""
        for path, content in files.items():
            target = self.folder / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            target.chmod(0o755 if path in executable else 0o644)
        entries = {path: ("100755" if path in executable else "100644", content) for path, content in files.items()}
        self.base = self.commit(entries)
        return entries

    def bind(self, repository_id: str = FOLDER, *, inode_shift: int = 0) -> None:
        details = os.stat(self.folder)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO folder_bindings(repository_id,path,device,inode,account,created_at) VALUES(?,?,?,?,?,?)",
                               (repository_id, str(self.folder), str(details.st_dev), str(details.st_ino + inode_shift), None, NOW))

    def approved(self, candidate_entries: dict[str, Entry], *, repository: str = FOLDER) -> str:
        """A new task of the project whose newest attempt has this candidate, brought to its decision and approved; later calls in a test make later tasks (F2, F3...) and the plan is of the newest."""
        candidate = self.commit(candidate_entries, self.base)
        self.task = f"F{len(self.db.query('SELECT 1 FROM tasks WHERE task_id LIKE ?', ('F%',))) + 1}"
        self.controller.add_task(task_id=self.task, repository_id=repository, objective="change the folder", risk_class="LOW")
        self.attempt_of(self.task, 1, self.base, candidate, repository)
        self.to_decision(self.task)
        self.approve(self.task)
        return candidate

    def attempt_of(self, task_id: str, number: int, base: str, candidate: str, repository: str = FOLDER) -> str:
        attempt_id = f"attempt-{task_id}-{number}"
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_packet_json,result_commit_sha,verification_json,"
                "controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (attempt_id, task_id, number, f"dispatch-{attempt_id}", base, "/nowhere", "{}", "{}", candidate, "{}", "v", "p", "1", "VERIFIED"))
            connection.execute("UPDATE tasks SET current_attempt=? WHERE task_id=?", (number, task_id))
            connection.execute("INSERT INTO branches(repository_id,branch_name,task_id,attempt_id,base_sha,head_sha,state) VALUES(?,?,?,?,?,?,?)",
                               (repository, f"agent/{task_id}/{number}", task_id, attempt_id, base, candidate, "CANDIDATE"))
        return attempt_id

    # ---- what must not change
    def folder_snapshot(self) -> dict[str, Any]:
        found: dict[str, Any] = {}
        for directory, names, files in os.walk(self.people):
            for name in names + files:
                item = Path(directory, name)
                details = item.lstat()
                content = os.readlink(item) if stat.S_ISLNK(details.st_mode) else self.bytes_of(item) if stat.S_ISREG(details.st_mode) else None
                found[str(item.relative_to(self.people))] = (details.st_mode, details.st_mtime_ns, details.st_size, details.st_ino, details.st_uid, details.st_gid, content, tuple(sorted(os.listxattr(item, follow_symlinks=False))))
        return found

    @staticmethod
    def bytes_of(item: Path) -> bytes | None:
        try:
            return item.read_bytes()
        except PermissionError:             # (a file the test made unreadable: its size, mode, inode and time are in the snapshot)
            return None

    def refs(self) -> bytes:
        return git(self.checkout, "for-each-ref")

    def plan(self, connection: Any = None) -> fw.WritePlan:
        return fw.plan_write(connection or self.connection, self.task, self.folders, self.viewer)

    def open_connection(self) -> None:
        self.connection = sqlite3.connect(self.state_dir / "controller.sqlite3")
        self.addCleanup(self.connection.close)

    def writes_nothing(self, action: Any) -> Any:
        """Run ``action`` and prove the folder, the connection, the rows and the references are the same afterwards; returns what it returned or raised."""
        self.open_connection()
        before = (self.folder_snapshot(), self.connection.total_changes, self.refs(), self.db.query("SELECT COUNT(*) FROM folder_writes")[0][0])
        try:
            result = action()
        except fw.FolderWriteRefused as refused:
            result = refused
        self.assertEqual(before, (self.folder_snapshot(), self.connection.total_changes, self.refs(), self.db.query("SELECT COUNT(*) FROM folder_writes")[0][0]))
        self.assertEqual([], self.db.query("SELECT * FROM folder_writes"))
        return result

    def refused(self, *words: str, names: tuple[str, ...] = ()) -> fw.FolderWriteRefused:
        result = self.writes_nothing(self.plan)
        self.assertIsInstance(result, fw.FolderWriteRefused)
        text = str(result)
        self.assertIn("Nothing was written to the folder and nothing was recorded.", text)
        for word in words:
            self.assertIn(word, text)
        for name in names:
            self.assertIn(name, text)
        return result

    def simple(self) -> dict[str, Entry]:
        return self.lay_out({"keep.txt": b"keep\n", "change.txt": b"old\n", "sub/gone.txt": b"gone\n", "tool.sh": b"#!/bin/sh\n"}, executable=("tool.sh",))


class SuccessTests(PlanWorld):
    def test_add_replace_delete_new_nested_folder_and_executable_bit_give_the_exact_manifest(self) -> None:
        base = self.simple()
        os.chmod(self.folder / "sub", 0o750)
        os.chmod(self.folder / "change.txt", 0o640)
        os.setxattr(self.folder / "change.txt", "user.note", b"kept")
        subprocess.run(["setfacl", "-m", f"u:{EXAMPLE_ID}:r", str(self.folder / "change.txt")], check=True)
        stat_change = os.stat(self.folder / "change.txt")
        candidate_entries = {**base, "change.txt": ("100644", b"new\n"), "new/deep/run.sh": ("100755", b"#!/bin/sh\necho\n"), "new/deep/note.txt": ("100644", b"note\n"), "top.txt": ("100644", b"top\n")}
        del candidate_entries["sub/gone.txt"]
        candidate = self.approved(candidate_entries)
        self.open_connection()
        plan = self.writes_nothing(self.plan)
        self.assertIsInstance(plan, fw.WritePlan)
        blob = lambda data: hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()      # noqa: E731
        folder_stat, sub_stat = os.stat(self.folder), os.stat(self.folder / "sub")
        self.assertEqual({
            "schema": "folder-write-1", "task": "F1", "attempt": "attempt-F1-1", "candidate": candidate, "base": self.base, "route": "FILES",
            "path": str(self.folder), "device": folder_stat.st_dev, "inode": folder_stat.st_ino,
            "new_folders": [{"path": "new", "mode": f"{stat.S_IMODE(folder_stat.st_mode):04o}"}, {"path": "new/deep", "mode": f"{stat.S_IMODE(folder_stat.st_mode):04o}"}],
            "files": [
                {"path": "change.txt", "action": "replace", "base_blob": blob(b"old\n"), "candidate_blob": blob(b"new\n"), "candidate_size": 4, "executable": False,
                 "uid": stat_change.st_uid, "gid": stat_change.st_gid, "mode": f"{stat.S_IMODE(stat_change.st_mode):04o}", "xattrs": ["system.posix_acl_access", "user.note"], "new_mode": None},
                {"path": "new/deep/note.txt", "action": "add", "base_blob": None, "candidate_blob": blob(b"note\n"), "candidate_size": 5, "executable": False,
                 "uid": None, "gid": None, "mode": None, "xattrs": None, "new_mode": f"{stat.S_IMODE(folder_stat.st_mode) & 0o666:04o}"},
                {"path": "new/deep/run.sh", "action": "add", "base_blob": None, "candidate_blob": blob(b"#!/bin/sh\necho\n"), "candidate_size": 15, "executable": True,
                 "uid": None, "gid": None, "mode": None, "xattrs": None, "new_mode": f"{(stat.S_IMODE(folder_stat.st_mode) & 0o666) | ((stat.S_IMODE(folder_stat.st_mode) & 0o444) >> 2):04o}"},
                {"path": "sub/gone.txt", "action": "delete", "base_blob": blob(b"gone\n"), "candidate_blob": None, "candidate_size": None, "executable": None,
                 "uid": stat_change.st_uid, "gid": stat_change.st_gid, "mode": f"{stat.S_IMODE(os.stat(self.folder / 'sub' / 'gone.txt').st_mode):04o}", "xattrs": [], "new_mode": None},
                {"path": "top.txt", "action": "add", "base_blob": None, "candidate_blob": blob(b"top\n"), "candidate_size": 4, "executable": False,
                 "uid": None, "gid": None, "mode": None, "xattrs": None, "new_mode": f"{stat.S_IMODE(folder_stat.st_mode) & 0o666:04o}"},
            ]}, plan.manifest)
        self.assertEqual(0o750, stat.S_IMODE(sub_stat.st_mode))
        self.assertEqual(json.dumps(plan.manifest, sort_keys=True, separators=(",", ":")), plan.manifest_json)
        self.assertEqual(hashlib.sha256(plan.manifest_json.encode()).hexdigest(), plan.manifest_digest)
        self.assertEqual((FOLDER, "F1", "attempt-F1-1", candidate, self.base, "FILES", str(self.folder), folder_stat.st_dev, folder_stat.st_ino),
                         (plan.repository_id, plan.task_id, plan.attempt_id, plan.candidate_sha, plan.base_sha, plan.route, plan.path, plan.device, plan.inode))

    def test_the_manifest_fits_the_record_and_the_controller_itself_can_be_given(self) -> None:
        base = self.simple()
        self.approved({**base, "change.txt": ("100644", b"new\n")})
        plan = self.writes_nothing(lambda: fw.plan_write(self.controller, "F1", self.folders, self.viewer))
        self.assertEqual(["change.txt"], [item["path"] for item in plan.manifest["files"]])
        with self.db.transaction() as connection:           # (the record accepts exactly this)
            connection.execute("INSERT INTO folder_writes(write_id,repository_id,task_id,attempt_id,candidate_sha,base_sha,route,path,device,inode,actor,manifest_json,manifest_digest,created_at) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ("w-1", FOLDER, plan.task_id, plan.attempt_id, plan.candidate_sha, plan.base_sha, plan.route, plan.path, str(plan.device),
                                                                          str(plan.inode), "ana", plan.manifest_json, plan.manifest_digest, NOW))

    def setUp(self) -> None:
        super().setUp()
        self.bind()


class RefusalWorld(PlanWorld):
    def setUp(self) -> None:
        super().setUp()
        self.bind()
        self.base_entries = self.simple()

    def approve_change(self, changes: dict[str, Entry | None]) -> str:
        entries = dict(self.base_entries)
        for path, entry in changes.items():
            if entry is None:
                del entries[path]
            else:
                entries[path] = entry
        return self.approved(entries)


class RuleOneTests(RefusalWorld):
    def test_no_approval_asks_to_approve_again(self) -> None:
        candidate = self.commit({**self.base_entries, "change.txt": ("100644", b"new\n")}, self.base)
        self.controller.add_task(task_id="F1", repository_id=FOLDER, objective="x", risk_class="LOW")
        self.attempt_of("F1", 1, self.base, candidate)
        self.to_decision("F1")
        self.refused("approve", "Review")

    def test_an_attempt_replaced_after_approval_asks_to_approve_again(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n")})
        newer = self.commit({**self.base_entries, "change.txt": ("100644", b"other\n")}, self.base)
        self.attempt_of(self.task, 2, self.base, newer)
        self.refused("approve")

    def test_a_project_that_is_not_a_folder_and_a_folder_with_no_binding_are_refused(self) -> None:
        self.approved({**self.base_entries, "change.txt": ("100644", b"new\n")}, repository="example/forgecommand")
        self.refused("not a person's own folder")
        self.approved({**self.base_entries, "change.txt": ("100644", b"new\n")}, repository=UNBOUND)
        self.refused("never connected to a folder")

    def test_a_person_who_may_no_longer_use_the_folder_is_refused_by_rule_two(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n")})
        self.folders = ()
        self.refused("cannot receive work in this folder")


class RootTests(RefusalWorld):
    def test_a_root_replaced_by_another_folder_is_refused_and_so_is_a_changed_binding(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n")})
        os.rename(self.folder, self.people / "moved")
        shutil.copytree(self.people / "moved", self.folder)
        self.refused("replaced by another folder", "administrator")

    def test_a_root_that_changes_during_the_plan_is_refused_at_the_end(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n")})
        original = fw._walk_changes

        def swap(root: int, changes: dict) -> Any:
            found = original(root, changes)
            os.rename(self.folder, self.people / "moved")
            shutil.copytree(self.people / "moved", self.folder)
            return found

        with mock.patch.object(fw, "_walk_changes", swap):
            self.open_connection()
            with self.assertRaisesRegex(fw.FolderWriteRefused, "changed while it was being looked at"):
                self.plan()

    def test_a_root_holding_a_git_directory_is_the_bundle_route_and_one_holding_a_git_file_is_refused(self) -> None:
        """FC-37.13e: ``.git`` a directory plans BUNDLE (``test_folder_bundle`` carries it out); a file or a link is refused, whatever it holds."""
        self.approve_change({"change.txt": ("100644", b"new\n")})
        (self.folder / ".git").mkdir()
        self.open_connection()
        plan = self.writes_nothing(self.plan)
        self.assertEqual(("BUNDLE", [], []), (plan.route, plan.manifest["files"], plan.manifest["new_folders"]))
        os.rmdir(self.folder / ".git")
        (self.folder / ".git").write_text("gitdir: /elsewhere\n")
        self.refused(".git file")
        (self.folder / ".git").unlink()
        (self.folder / ".git").symlink_to("/nowhere")
        self.refused("cannot receive work in this folder")


class CandidateTests(RefusalWorld):
    def test_each_thing_that_is_never_written_is_refused_and_named(self) -> None:
        cases = {"a link": ("120000", b"/etc/passwd"), "a submodule": ("160000", b"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")}
        for label, entry in cases.items():
            with self.subTest(label):
                self.approve_change({"odd": entry})
                self.refused("never written", "odd", label.split()[-1])
        for path in (".git/x", ".GIT/y", "git~1/z", ".ssh/x", "sub/.git/hooks/h", "a/.aws/credentials", "x/.gnupg/y"):
            with self.subTest(path):
                self.approve_change({path: ("100644", b"x\n")})
                self.refused("never written", path)

    def test_a_path_that_nests_too_deep_is_refused(self) -> None:
        deep = "/".join(["d"] * (fi.MAX_DEPTH + 2)) + "/f.txt"
        self.approve_change({deep: ("100644", b"x\n")})
        self.refused("never written", "nests folders more than")

    def test_a_file_that_becomes_a_folder_and_a_folder_that_becomes_a_file_are_refused(self) -> None:
        self.approve_change({"change.txt": None, "change.txt/inner": ("100644", b"x\n")})
        self.refused("file into a folder", "change.txt/inner")
        entries = {path: entry for path, entry in self.base_entries.items() if path != "sub/gone.txt"}
        entries["sub"] = ("100644", b"now a file\n")
        self.approved(entries)
        self.refused("file into a folder", "sub")

    def test_an_empty_difference_has_nothing_to_write(self) -> None:
        self.approved(dict(self.base_entries))
        self.refused("nothing to write")

    def test_too_many_files_and_too_many_bytes_are_refused(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n"), "extra": ("100644", b"more\n")})
        with mock.patch.object(fi, "MAX_FILES", 1):
            self.refused("more than 1 files")
        with mock.patch.object(fi, "MAX_BYTES", 5):
            self.refused("MiB")


class FolderStateTests(RefusalWorld):
    def test_every_file_that_differs_is_named_and_the_list_is_capped(self) -> None:
        names = {f"many/f{index:02d}.txt": ("100644", b"old\n") for index in range(25)}
        self.base_entries = self.lay_out({**{path: entry[1] for path, entry in self.base_entries.items()}, **{path: entry[1] for path, entry in names.items()}})
        self.approved({**self.base_entries, **{path: ("100644", b"new\n") for path in names}, "change.txt": ("100644", b"new\n")})
        (self.folder / "change.txt").write_bytes(b"edited by hand\n")
        for index in range(25):
            (self.folder / f"many/f{index:02d}.txt").write_bytes(b"edited\n")
        refused = self.refused("not as it was", "change.txt", "and 6 more")
        self.assertEqual(fw.NAMES_SHOWN, len(refused.files))
        self.assertTrue(all("it has changed since the folder was imported" in name for name in refused.files))

    def test_a_missing_file_a_file_that_became_a_folder_and_a_pipe_are_named(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n"), "keep.txt": ("100644", b"new\n"), "tool.sh": ("100755", b"new\n")})
        (self.folder / "change.txt").unlink()
        (self.folder / "keep.txt").unlink()
        os.mkfifo(self.folder / "keep.txt")
        (self.folder / "tool.sh").unlink()
        (self.folder / "tool.sh").mkdir()
        self.refused("change.txt (the file is gone", "keep.txt (it is not a plain file", "tool.sh (it is not a plain file")

    def test_a_link_swapped_in_for_a_file_and_for_a_parent_is_never_followed(self) -> None:
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        (outside / "gone.txt").write_bytes(b"gone\n")
        (outside / "secret.txt").write_bytes(b"secret\n")
        self.approve_change({"change.txt": ("100644", b"new\n"), "sub/gone.txt": None})
        (self.folder / "change.txt").unlink()
        os.symlink(outside / "secret.txt", self.folder / "change.txt")
        shutil.rmtree(self.folder / "sub")
        os.symlink(outside, self.folder / "sub")
        self.refused("change.txt (it is now a link", "sub/gone.txt (sub is now a link")
        self.assertEqual(b"gone\n", (outside / "gone.txt").read_bytes())

    def test_a_path_already_present_is_refused_whatever_it_is(self) -> None:
        self.approve_change({".env": ("100644", b"A=1\n"), "link": ("100644", b"x\n"), "sub/fresh/txt": ("100644", b"x\n")})
        (self.folder / ".env").write_bytes(b"SECRET=1\n")                  # (a file the import left out)
        os.symlink("/nowhere", self.folder / "link")                    # (a link, even a dangling one)
        (self.folder / "sub" / "fresh").mkdir()
        (self.folder / "sub" / "fresh" / "txt").mkdir()
        self.refused(".env (something is already there", "link (something is already there")

    def test_a_parent_holding_a_git_today_is_refused(self) -> None:
        self.approve_change({"sub/new.txt": ("100644", b"x\n"), "sub/gone.txt": None})
        (self.folder / "sub" / ".git").mkdir()
        self.refused("sub/gone.txt (sub holds a .git today", "sub/new.txt (sub holds a .git today")


class MetadataTests(RefusalWorld):
    def test_restrictive_modes_are_refused(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n"), "sub/gone.txt": None})
        os.chmod(self.folder / "change.txt", 0)
        os.chmod(self.folder / "sub", 0o500)
        self.refused("change.txt (ForgeCommand may not read it", "sub/gone.txt (ForgeCommand may not write in sub")

    def test_files_to_replace_or_delete_that_together_pass_the_byte_limit_are_refused_once(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n"), "sub/gone.txt": None})      # (old\n is 4 bytes and gone\n is 5: each under 8, together over)
        with mock.patch.object(fi, "MAX_BYTES", 8):
            result = self.refused("add up to more than 0 MiB", "ask for a smaller piece of work")
        self.assertEqual(1, str(result).count("add up to more than"))

    def test_a_new_folder_in_a_read_only_folder_is_refused(self) -> None:
        self.approve_change({"new/txt": ("100644", b"x\n")})
        os.chmod(self.folder, 0o500)
        self.refused("new/txt", "nearest existing folder")

    def test_another_owner_is_refused(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n")})
        with mock.patch("os.geteuid", return_value=os.geteuid() + 1):
            self.refused("change.txt (it belongs to another user")

    def test_a_group_that_cannot_be_set_is_refused(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n")})
        with mock.patch("os.getegid", return_value=os.getegid() + 1), mock.patch("os.getgroups", return_value=[]):
            self.refused("change.txt (its group is one ForgeCommand cannot set")

    def test_setuid_setgid_and_sticky_bits_are_refused(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n"), "keep.txt": ("100644", b"new\n"), "tool.sh": ("100755", b"new\n")})
        os.chmod(self.folder / "change.txt", 0o4644)
        os.chmod(self.folder / "keep.txt", 0o2644)
        os.chmod(self.folder / "tool.sh", 0o1755)
        self.refused("change.txt (it has a setuid", "keep.txt (it has a setuid", "tool.sh (it has a setuid")

    def test_a_file_with_two_names_is_refused(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n")})
        os.link(self.folder / "change.txt", self.folder / "second-name.txt")
        self.refused("change.txt (it has more than one name")

    def test_an_attribute_that_could_not_be_restored_is_refused_and_a_label_is_kept_only_when_it_matches_the_folders(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n")})
        with mock.patch("os.listxattr", side_effect=lambda target, *a, **k: ["user.ok", "security.capability"] if not isinstance(target, Path) else []):
            self.refused("change.txt (it has an extended attribute (security.capability)")
        with mock.patch("os.listxattr", side_effect=lambda target, *a, **k: ["security.selinux"] if not isinstance(target, Path) else []), \
                mock.patch("os.getxattr", side_effect=[b"label-a", b"label-b"]):
            self.refused("security.selinux")
        self.open_connection()
        with mock.patch("os.listxattr", side_effect=lambda target, *a, **k: ["security.selinux"] if not isinstance(target, Path) else []), \
                mock.patch("os.getxattr", return_value=b"label-a"):
            plan = self.writes_nothing(self.plan)
        self.assertEqual(["security.selinux"], plan.manifest["files"][0]["xattrs"])


class LimitTests(RefusalWorld):
    def test_a_manifest_over_the_limit_is_refused_before_it_is_returned(self) -> None:
        self.approve_change({"change.txt": ("100644", b"new\n")})
        with mock.patch.object(fw, "MANIFEST_LIMIT", 100):
            self.refused("larger than the 0 MiB")

    def test_the_limit_is_the_one_of_the_record(self) -> None:
        self.assertEqual(16 * 1024 * 1024, fw.MANIFEST_LIMIT)
