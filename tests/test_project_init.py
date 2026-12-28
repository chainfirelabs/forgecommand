"""PX-1h-3a-i: ForgeCommand sets up Git in a folder that has none (``project_init``).

* Plan: counts, left-out names, secret-looking candidates, the size cap, the single-file limit, the file limit, a ``.git`` of any kind refused, a digest that binds the files.
* Perform: the commit is the person's, ``git status`` is clean, ``info/exclude`` names what was left out, nothing outside ``.git`` changes, the permissions are a person's own.
* Races and failure: the folder changed after the plan, a ``.git`` planted before the move, the temporary folder substituted before the move, rollback that stops at a link or another device.
* Limits: two setups at once, the free-space floor and the reservation, the cap counting twice.
Everything runs in throwaway folders with real Git; no port, no network, no model.
"""
from __future__ import annotations

import contextlib
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import folder_import as fi
from forgecommand import project_init as pi

GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
WHEN = "2026-11-20T10:30:00Z"
WHEN_EPOCH = 1_795_170_600
PERSON = {"author_name": "Ada Example", "author_email": "ada@example.test"}
GIB = 1024 ** 3


def git(folder: Path, *args: str) -> str:
    done = subprocess.run(["git", "-C", str(folder), *args], capture_output=True, env=GIT_ENV, check=False)
    assert done.returncode == 0, done.stderr.decode()
    return done.stdout.decode()


def snapshot(folder: Path) -> dict[str, object]:
    """Everything in the folder except ``.git``: names, kinds, modes, contents, link targets."""
    seen: dict[str, object] = {}
    for current, folders, names in os.walk(folder):
        if current == str(folder) and ".git" in folders:
            folders.remove(".git")
        for name in [*folders, *names]:
            path = Path(current) / name
            relative = str(path.relative_to(folder))
            details = path.lstat()
            if stat.S_ISLNK(details.st_mode):
                seen[relative] = ("link", os.readlink(path))
            elif stat.S_ISDIR(details.st_mode):
                seen[relative] = ("dir", stat.S_IMODE(details.st_mode))
            elif stat.S_ISREG(details.st_mode):
                seen[relative] = ("file", stat.S_IMODE(details.st_mode), path.read_bytes())
            else:
                seen[relative] = ("special", stat.S_IFMT(details.st_mode))
    return seen


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="pi-test-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.folder = self.root / "project"
        self.folder.mkdir()
        self.outside = self.root / "outside"
        self.outside.mkdir()
        (self.outside / "keep.txt").write_text("outside\n")
        free = mock.patch.object(pi, "_free_space", return_value=(500 * GIB, 1000 * GIB))      # (the floor is tested on its own; here the disk is roomy)
        free.start()
        self.addCleanup(free.stop)
        self.addCleanup(self.assert_idle)
        pi.HOOK = None
        self.addCleanup(setattr, pi, "HOOK", None)

    def assert_idle(self) -> None:
        self.assertEqual(pi._ACTIVE, 0)
        self.assertEqual(pi._READING, 0)
        self.assertEqual(pi._RESERVED, {})

    @contextlib.contextmanager
    def held(self, folder: Path | None = None):
        descriptor = os.open(folder or self.folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield descriptor
        finally:
            os.close(descriptor)

    def fill(self, folder: Path | None = None) -> None:
        folder = folder or self.folder
        (folder / "README.md").write_text("hello\n")
        (folder / "src").mkdir(exist_ok=True)
        (folder / "src" / "main.py").write_text("print('hi')\n")
        script = folder / "run.sh"
        script.write_text("#!/bin/sh\necho run\n")
        script.chmod(0o755)
        (folder / "crlf.txt").write_bytes(b"one\r\ntwo\r\n")

    def temps(self, folder: Path | None = None) -> list[str]:
        return [name for name in os.listdir(folder or self.folder) if name.startswith(pi.TEMP_PREFIX)]

    def do_plan(self, cap_mib: int = 50, folder: Path | None = None) -> pi.InitPlan:
        with self.held(folder) as fd:
            return pi.plan(fd, cap_mib=cap_mib)

    def do_perform(self, plan: pi.InitPlan, folder: Path | None = None, **extra):
        with self.held(folder) as fd:
            return pi.perform(fd, plan, when=WHEN, **PERSON, **extra)


class PlanTests(Base):
    def test_counts_left_out_and_secret_candidates(self) -> None:
        self.fill()
        (self.folder / ".env").write_text("TOKEN=x\n")
        (self.folder / "deploy.pem").write_text("key\n")
        (self.folder / ".ssh").mkdir()
        (self.folder / ".ssh" / "id").write_text("k")
        (self.folder / "link").symlink_to("README.md")
        os.mkfifo(self.folder / "pipe")
        (self.folder / "nested" / ".git").mkdir(parents=True)
        (self.folder / "nested" / "a.txt").write_text("a")
        (self.folder / (pi.TEMP_PREFIX + "0" * 32)).mkdir()
        (self.folder / (pi.TEMP_PREFIX + "0" * 32) / "junk").write_text("x")
        before = snapshot(self.folder)
        plan = self.do_plan()
        self.assertEqual(snapshot(self.folder), before)                    # (planning writes nothing)
        self.assertEqual([item.path for item in plan.files], ["README.md", "crlf.txt", "run.sh", "src/main.py"])
        self.assertEqual(plan.count, 4)
        self.assertEqual(plan.bytes, sum(item.size for item in plan.files))
        left = {item.name: item.reason for item in plan.left_out}
        self.assertIn("a symbolic link", left["link"])
        self.assertIn("special file", left["pipe"])
        self.assertIn(".git", left["nested/"])
        self.assertIn(".ssh", left[".ssh"])
        self.assertIn("temporary folder", left[pi.TEMP_PREFIX + "0" * 32])
        self.assertEqual({item.name for item in plan.secret_candidates}, {".env", "deploy.pem"})
        self.assertNotIn(".env", left)                                     # (a candidate is not "left out": the person decides)
        self.assertTrue(all("holds secrets" in item.reason for item in plan.secret_candidates))
        self.assertEqual(plan.content_bytes, plan.bytes + len("TOKEN=x\n") + len("key\n"))
        self.assertEqual(self.do_plan().digest, plan.digest)               # (the same folder, the same digest)

    def test_digest_binds_files_and_secret_files(self) -> None:
        self.fill()
        (self.folder / ".env").write_text("A=1\n")
        first = self.do_plan().digest
        (self.folder / ".env").write_text("A=2\n")
        second = self.do_plan().digest
        (self.folder / "README.md").write_text("changed\n")
        third = self.do_plan().digest
        self.assertEqual(len({first, second, third}), 3)

    def test_a_git_entry_of_any_kind_is_refused(self) -> None:
        self.fill()
        for make in (lambda p: p.mkdir(), lambda p: p.write_text("gitdir: elsewhere\n"), lambda p: p.symlink_to("README.md")):
            target = self.folder / ".git"
            make(target)
            with self.assertRaises(pi.GitAppeared) as caught:
                self.do_plan()
            self.assertIn("already has a .git", str(caught.exception))
            self.assertNotIn(str(self.root), str(caught.exception))
            if target.is_dir() and not target.is_symlink():
                target.rmdir()
            else:
                target.unlink()

    def test_over_the_cap_is_refused_in_words(self) -> None:
        (self.folder / "big.bin").write_bytes(b"x" * (2 * 1024 * 1024))
        with self.assertRaises(pi.ProjectInitError) as caught:
            self.do_plan(cap_mib=1)
        words = str(caught.exception)
        self.assertIn("more than 1 MiB", words)
        self.assertIn("Nothing in the folder was changed", words)
        self.assertNotIn(str(self.root), words)
        self.assertEqual(self.do_plan(cap_mib=3).count, 1)

    def test_a_large_single_file_is_left_out_not_refused(self) -> None:
        self.fill()
        (self.folder / "huge.bin").write_bytes(b"x" * 100)
        with mock.patch.object(pi, "MAX_FILE_BYTES", 50):
            plan = self.do_plan()
        left = {item.name: item.reason for item in plan.left_out}
        self.assertIn("over 50 bytes", left["huge.bin"])
        self.assertNotIn("huge.bin", [item.path for item in plan.files])
        with mock.patch.object(pi, "MAX_FILE_BYTES", 100 * 1024 * 1024):
            self.assertIn("huge.bin", [item.path for item in self.do_plan().files])
        self.assertEqual(pi.MAX_FILE_BYTES, 100 * 1024 * 1024)

    def test_too_many_files_is_refused_in_words(self) -> None:
        for number in range(5):
            (self.folder / f"f{number}.txt").write_text("x")
        with mock.patch.object(pi, "MAX_FILES", 3), self.assertRaises(pi.ProjectInitError) as caught:
            self.do_plan()
        self.assertIn("more than 3 files", str(caught.exception))
        self.assertEqual(pi.MAX_FILES, 20_000)

    def test_secret_files_count_toward_the_limits(self) -> None:
        (self.folder / "a.txt").write_text("x")
        (self.folder / ".env").write_text("x")
        with mock.patch.object(pi, "MAX_FILES", 1), self.assertRaises(pi.ProjectInitError):
            self.do_plan()

    def test_folder_import_walker_defaults_are_unchanged(self) -> None:
        self.fill()
        (self.folder / ".env").write_text("A=1\n")
        scanned = fi.scan(str(self.folder))
        self.assertEqual([item.path for item in scanned.files], ["README.md", "crlf.txt", "run.sh", "src/main.py"])
        self.assertIn(".env", [item.name for item in scanned.left_out])
        self.assertTrue(any("holds secrets" in item.reason for item in scanned.left_out))


class PerformTests(Base):
    def test_happy_path(self) -> None:
        self.fill()
        (self.folder / "sub dir").mkdir()
        (self.folder / "sub dir" / "ünï cödé.txt").write_text("u\n")
        (self.folder / "link").symlink_to("README.md")
        (self.folder / "weird *[x]").symlink_to("README.md")
        (self.folder / "tab\tname ").symlink_to("README.md")
        (self.folder / "nl\nname").symlink_to("README.md")
        os.mkfifo(self.folder / "pipe")
        (self.folder / "nested" / ".git").mkdir(parents=True)
        (self.folder / "nested" / "a.txt").write_text("a")
        plan = self.do_plan()
        before = snapshot(self.folder)
        events: list[tuple[str, tuple[int, int]]] = []
        identity = self.do_perform(plan, on_created=lambda *ident: events.append(("created", ident)), on_moved=lambda *ident: events.append(("moved", ident)))
        self.assertEqual(snapshot(self.folder), before)                    # (nothing outside .git changed)
        self.assertEqual(self.temps(), [])
        self.assertEqual([name for name, _ in events], ["created", "moved"])
        self.assertEqual(events[0][1], events[1][1])
        self.assertEqual(events[1][1], identity)
        details = (self.folder / ".git").lstat()
        self.assertEqual(identity, (details.st_dev, details.st_ino))
        # (permissions are checked first: a later git command run by the test may rewrite the index under the test's own umask)
        for current, folders, names in os.walk(self.folder / ".git"):
            for entry in folders:
                self.assertEqual(stat.S_IMODE((Path(current) / entry).stat().st_mode), 0o755, entry)
            for entry in names:
                self.assertEqual(stat.S_IMODE((Path(current) / entry).stat().st_mode), 0o644, entry)
        self.assertEqual(stat.S_IMODE((self.folder / ".git").stat().st_mode), 0o755)
        self.assertEqual(git(self.folder, "status", "--porcelain"), "")    # (the index matches the tree, and what was left out is excluded)
        self.assertEqual(git(self.folder, "log", "--format=%an|%ae|%cn|%ce|%at|%ct|%s", "main").strip(),
                         f"Ada Example|ada@example.test|Ada Example|ada@example.test|{WHEN_EPOCH}|{WHEN_EPOCH}|First commit")
        self.assertEqual(git(self.folder, "rev-list", "--count", "main").strip(), "1")
        self.assertEqual(git(self.folder, "symbolic-ref", "HEAD").strip(), "refs/heads/main")
        listing = git(self.folder, "-c", "core.quotePath=false", "ls-tree", "-r", "main").splitlines()
        self.assertEqual(sorted(line.split("\t")[1] for line in listing), ["README.md", "crlf.txt", "run.sh", "src/main.py", "sub dir/ünï cödé.txt"])
        modes = {line.split("\t")[1]: line.split()[0] for line in listing}
        self.assertEqual(modes["run.sh"], "100755")
        self.assertEqual(modes["README.md"], "100644")
        self.assertEqual(git(self.folder, "cat-file", "blob", "main:crlf.txt").encode(), b"one\r\ntwo\r\n")
        exclude = (self.folder / ".git" / "info" / "exclude").read_bytes().decode("utf-8", errors="replace")
        for name in ("/link", "/pipe", "/nested/", "/weird \\*\\[x]", "/nl?name", "/tab\tname\\ "):
            self.assertIn("\n" + name + "\n", exclude)
        config = (self.folder / ".git" / "config").read_text()
        for line in ("bare = false", "autocrlf = false"):
            self.assertIn(line, config)
        self.assertNotIn("filter", config)
        self.assertEqual(os.listdir(self.folder / ".git" / "refs" / "heads"), ["main"])
        self.assertFalse((self.folder / ".git" / "hooks").exists())
        self.assertEqual((self.outside / "keep.txt").read_text(), "outside\n")
        git(self.folder, "fsck", "--strict")

    def test_secret_files_are_left_out_unless_chosen(self) -> None:
        self.fill()
        (self.folder / ".env").write_text("TOKEN=x\n")
        (self.folder / "deploy.pem").write_text("key\n")
        plan = self.do_plan()
        self.do_perform(plan, include_secret=frozenset({"deploy.pem"}))
        self.assertEqual(git(self.folder, "ls-files").split(), ["README.md", "crlf.txt", "deploy.pem", "run.sh", "src/main.py"])
        exclude = (self.folder / ".git" / "info" / "exclude").read_text()
        self.assertIn("\n/.env\n", exclude)
        self.assertNotIn("/deploy.pem", exclude)
        self.assertEqual(git(self.folder, "status", "--porcelain"), "")
        self.assertTrue((self.folder / ".env").exists())

    def test_no_secret_chosen_by_default(self) -> None:
        self.fill()
        (self.folder / ".env").write_text("TOKEN=x\n")
        self.do_perform(self.do_plan())
        self.assertNotIn(".env", git(self.folder, "ls-files"))
        self.assertEqual(git(self.folder, "status", "--porcelain"), "")

    def test_an_include_that_is_not_a_candidate_is_refused(self) -> None:
        self.fill()
        (self.folder / ".env").write_text("TOKEN=x\n")
        plan = self.do_plan()
        before = snapshot(self.folder)
        for name in ("README.md", "nothing.txt", ".ssh"):
            with self.assertRaises(pi.ProjectInitError) as caught:
                self.do_perform(plan, include_secret=frozenset({name}))
            self.assertIn("was not in the list of secret-looking files", str(caught.exception))
        self.assertEqual(snapshot(self.folder), before)
        self.assertFalse((self.folder / ".git").exists())

    def test_the_folder_changed_after_the_plan(self) -> None:
        self.fill()
        plan = self.do_plan()
        for change in (lambda: (self.folder / "README.md").write_text("changed\n"), lambda: (self.folder / "new.txt").write_text("new\n"), lambda: (self.folder / "run.sh").unlink()):
            change()
            before = snapshot(self.folder)
            with self.assertRaises(fi.FolderChanged) as caught:
                self.do_perform(plan)
            self.assertIn("the folder changed since the plan", str(caught.exception).lower())
            self.assertEqual(snapshot(self.folder), before)
            self.assertFalse((self.folder / ".git").exists())
            self.assertEqual(self.temps(), [])
            self.fill()
            (self.folder / "new.txt").unlink(missing_ok=True)
            plan = self.do_plan()

    def test_a_secret_file_that_changed_after_the_plan(self) -> None:
        (self.folder / "a.txt").write_text("a")
        (self.folder / ".env").write_text("A=1\n")
        plan = self.do_plan()
        (self.folder / ".env").write_text("A=2\n")
        with self.assertRaises(fi.FolderChanged):
            self.do_perform(plan, include_secret=frozenset({".env"}))
        self.assertFalse((self.folder / ".git").exists())

    def test_a_file_that_changes_while_it_is_stored_stops_the_setup(self) -> None:
        self.fill()
        plan = self.do_plan()
        real = fi.open_file

        def swapped(root: int, relative: str, size: int) -> int:
            if relative == "README.md":
                (self.folder / "README.md").write_text("HELLO\n")             # (same size, different bytes, after the walk)
            return real(root, relative, size)

        before = snapshot(self.folder)
        with mock.patch.object(fi, "open_file", swapped), self.assertRaises(fi.FolderChanged):
            self.do_perform(plan)
        (self.folder / "README.md").write_text("hello\n")
        self.assertEqual(snapshot(self.folder), before)
        self.assertFalse((self.folder / ".git").exists())
        self.assertEqual(self.temps(), [])

    def test_a_git_planted_before_the_move_is_left_alone(self) -> None:
        self.fill()
        plan = self.do_plan()
        before = snapshot(self.folder)

        def plant(stage: str) -> None:
            if stage == "before-rename":
                (self.folder / ".git").mkdir()
                (self.folder / ".git" / "theirs").write_text("mine\n")

        pi.HOOK = plant
        with self.assertRaises(pi.GitAppeared) as caught:
            self.do_perform(plan)
        words = str(caught.exception)
        self.assertIn("A .git appeared while ForgeCommand was setting it up", words)
        self.assertIn("removed the working folder it had made", words)
        self.assertNotIn(str(self.root), words)
        self.assertEqual(os.listdir(self.folder / ".git"), ["theirs"])
        self.assertEqual((self.folder / ".git" / "theirs").read_text(), "mine\n")
        self.assertEqual(self.temps(), [])
        self.assertEqual({k: v for k, v in snapshot(self.folder).items() if not k.startswith(".git")}, {k: v for k, v in before.items() if not k.startswith(".git")})

    def test_a_git_file_or_link_planted_before_the_move_is_left_alone(self) -> None:
        self.fill()
        plan = self.do_plan()
        pi.HOOK = lambda stage: (self.folder / ".git").symlink_to(self.outside) if stage == "before-rename" else None
        with self.assertRaises(pi.GitAppeared):
            self.do_perform(plan)
        self.assertTrue((self.folder / ".git").is_symlink())
        self.assertEqual(os.listdir(self.outside), ["keep.txt"])
        self.assertEqual(self.temps(), [])

    def substitute(self, stage_name: str) -> None:
        """At ``stage_name`` move the temporary folder aside and put another folder (holding ``theirs.txt``) under its name."""

        def swap(stage: str) -> None:
            if stage == stage_name:
                name = self.temps()[0]
                os.rename(self.folder / name, self.root / "ours-moved-away")
                (self.folder / name).mkdir()
                (self.folder / name / "theirs.txt").write_text("not ours\n")

        pi.HOOK = swap

    def test_the_temporary_folder_substituted_before_the_check(self) -> None:
        self.fill()
        plan = self.do_plan()
        self.substitute("before-check")
        with self.assertRaises(pi.FolderReplaced) as caught:
            self.do_perform(plan)
        words = str(caught.exception)
        self.assertIn("is not the one it holds now", words)
        self.assertIn("left alone", words)
        self.assertNotIn(str(self.root), words)
        (name,) = self.temps()
        self.assertEqual(os.listdir(self.folder / name), ["theirs.txt"])      # (the substitute is untouched)
        self.assertEqual((self.folder / name / "theirs.txt").read_text(), "not ours\n")
        self.assertFalse((self.folder / ".git").exists())

    def test_the_temporary_folder_substituted_between_the_check_and_the_move(self) -> None:
        self.fill()
        plan = self.do_plan()
        self.substitute("before-rename")
        with self.assertRaises(pi.FolderReplaced) as caught:
            self.do_perform(plan)
        self.assertIn("the .git there now is not the one it made", str(caught.exception))
        self.assertIn("left alone", str(caught.exception))
        self.assertEqual(os.listdir(self.folder / ".git"), ["theirs.txt"])    # (the substitute went in by the move and was not removed)
        self.assertEqual((self.folder / ".git" / "theirs.txt").read_text(), "not ours\n")
        self.assertEqual(self.temps(), [])

    def test_a_failure_removes_only_what_was_made(self) -> None:
        self.fill()
        plan = self.do_plan()
        before = snapshot(self.folder)
        seen: list[str] = []

        def stop(stage: str) -> None:
            seen.append(stage)
            if stage == "built":
                raise pi.ProjectInitError("stopped for the test.")

        pi.HOOK = stop
        with self.assertRaises(pi.ProjectInitError) as caught:
            self.do_perform(plan)
        self.assertIn("removed the working folder it had made", str(caught.exception))
        self.assertEqual(seen, ["created", "built"])
        self.assertEqual(snapshot(self.folder), before)
        self.assertEqual(os.listdir(self.folder).count(".git"), 0)
        self.assertEqual(self.temps(), [])

    def test_a_callback_failure_after_the_move_removes_the_git_it_made(self) -> None:
        self.fill()
        plan = self.do_plan()
        before = snapshot(self.folder)

        def refuse(*_identity: int) -> None:
            raise RuntimeError("the record could not be written")

        with self.assertRaises(RuntimeError):
            self.do_perform(plan, on_moved=refuse)
        self.assertFalse((self.folder / ".git").exists())
        self.assertEqual(snapshot(self.folder), before)

    def test_a_callback_failure_after_the_move_leaves_a_substituted_git_alone(self) -> None:
        self.fill()
        plan = self.do_plan()

        def swap_then_fail(*_identity: int) -> None:
            os.rename(self.folder / ".git", self.root / "ours-moved-away")
            (self.folder / ".git").mkdir()
            (self.folder / ".git" / "theirs").write_text("x")
            raise RuntimeError("stop")

        with self.assertRaises(RuntimeError):
            self.do_perform(plan, on_moved=swap_then_fail)
        self.assertEqual(os.listdir(self.folder / ".git"), ["theirs"])

    def test_rollback_stops_at_a_planted_link(self) -> None:
        self.fill()
        plan = self.do_plan()

        def plant_and_stop(stage: str) -> None:
            if stage == "built":
                name = self.temps()[0]
                os.symlink(self.outside, self.folder / name / "objects" / "evil")
                raise pi.ProjectInitError("stopped for the test.")

        pi.HOOK = plant_and_stop
        with self.assertRaises(pi.ProjectInitError) as caught:
            self.do_perform(plan)
        words = str(caught.exception)
        self.assertIn("stopped removing what it made", words)
        self.assertIn("objects/evil", words)
        self.assertIn("a link or a special file", words)
        self.assertNotIn(str(self.root), words)
        (name,) = self.temps()
        self.assertTrue((self.folder / name / "objects" / "evil").is_symlink())      # (left where it is)
        self.assertEqual(os.listdir(self.outside), ["keep.txt"])                    # (the link was never followed)
        self.assertEqual((self.outside / "keep.txt").read_text(), "outside\n")

    def test_rollback_stops_at_another_file_system(self) -> None:
        self.fill()
        plan = self.do_plan()
        real = pi._stat_at

        def other_device(name: str, directory: int) -> os.stat_result:
            found = real(name, directory)
            if name == "refs":
                fields = list(found)
                fields[2] += 1
                return os.stat_result(fields)
            return found

        def stop(stage: str) -> None:
            if stage == "built":
                patcher.start()
                self.addCleanup(patcher.stop)
                raise pi.ProjectInitError("stopped for the test.")

        patcher = mock.patch.object(pi, "_stat_at", other_device)
        pi.HOOK = stop
        with self.assertRaises(pi.ProjectInitError) as caught:
            self.do_perform(plan)
        self.assertIn("it is on another file system", str(caught.exception))
        patcher.stop()
        (name,) = self.temps()
        self.assertTrue((self.folder / name / "refs").is_dir())

    def test_a_working_folder_the_folder_cannot_hold_is_reported(self) -> None:
        self.fill()
        plan = self.do_plan()
        os.chmod(self.folder, 0o500)
        self.addCleanup(os.chmod, self.folder, 0o700)
        if os.access(self.folder, os.W_OK):
            self.skipTest("this account can write to a read-only folder")
        with self.assertRaises(pi.ProjectInitError) as caught:
            self.do_perform(plan)
        self.assertIn("could not create its working folder", str(caught.exception))

    def test_a_person_that_cannot_be_a_commit_author_is_refused_before_anything_is_written(self) -> None:
        self.fill()
        plan = self.do_plan()
        for name, email in (("", "a@b.test"), ("Ada <x>", "a@b.test"), ("Ada", ""), ("Ada", "a\n@b.test"), ("A" * 300, "a@b.test")):
            with self.assertRaises(pi.ProjectInitError), self.held() as fd:
                pi.perform(fd, plan, when=WHEN, author_name=name, author_email=email)
        with self.assertRaises(pi.ProjectInitError), self.held() as fd:
            pi.perform(fd, plan, when="not a time", **PERSON)
        self.assertEqual(os.listdir(self.folder).count(".git"), 0)
        self.assertEqual(self.temps(), [])

    def test_an_empty_folder_gets_an_empty_first_commit(self) -> None:
        plan = self.do_plan()
        self.assertEqual(plan.count, 0)
        self.do_perform(plan)
        self.assertEqual(git(self.folder, "ls-tree", "-r", "main"), "")
        self.assertEqual(git(self.folder, "status", "--porcelain"), "")

    def test_the_skeleton_is_written_by_descriptor_and_the_repository_works(self) -> None:
        self.fill()
        self.do_perform(self.do_plan())
        self.assertEqual(git(self.folder, "rev-parse", "--git-dir").strip(), ".git")
        self.assertEqual(git(self.folder, "log", "-1", "--format=%an").strip(), "Ada Example")
        self.assertEqual(git(self.folder, "status", "--porcelain"), "")
        self.assertEqual(git(self.folder, "rev-parse", "--show-object-format").strip(), "sha1")
        self.assertEqual((self.folder / ".git" / "HEAD").read_text(), "ref: refs/heads/main\n")
        self.assertFalse((self.folder / ".git" / "description").exists())

    def test_git_runs_only_against_the_held_descriptor(self) -> None:
        self.fill()
        plan = self.do_plan()
        calls: list[dict[str, object]] = []
        real = subprocess.run
        real_popen = subprocess.Popen

        def watch_run(command, **kwargs):
            calls.append({"command": list(command), "cwd": kwargs.get("cwd"), "pass_fds": kwargs.get("pass_fds")})
            return real(command, **kwargs)

        def watch_popen(command, *args, **kwargs):
            calls.append({"command": list(command), "cwd": kwargs.get("cwd"), "pass_fds": kwargs.get("pass_fds")})
            return real_popen(command, *args, **kwargs)

        with mock.patch.object(subprocess, "run", watch_run), mock.patch.object(subprocess, "Popen", watch_popen):
            self.do_perform(plan)
        self.assertGreaterEqual(len(calls), 4)
        for call in calls:
            command = call["command"]
            self.assertTrue(any(str(part).startswith("--git-dir=/proc/self/fd/") for part in command))
            self.assertNotIn("-C", command)
            self.assertNotIn("init", command)
            self.assertEqual(call["cwd"], "/")
            self.assertTrue(call["pass_fds"])
            self.assertFalse(any(str(self.folder) in str(part) for part in command))


class ReadLimitTests(Base):
    """PX-1h r6 3b: plan reads take one of MAX_READS_AT_ONCE slots, separate from the setup slots."""

    def hold_reads(self, count: int):
        """Start ``count`` plans (threads named reader-N) that block inside ``_scan`` until released.  Returns (release, threads, entered)."""
        release = threading.Event()
        entered = [threading.Event() for _ in range(count)]
        real = pi._scan
        names: list[str] = []

        def blocking(folder_fd, cap_mib):
            name = threading.current_thread().name
            if name.startswith("reader-"):
                entered[int(name[7:])].set()
                self.assertTrue(release.wait(10))
            names.append(name)
            return real(folder_fd, cap_mib)

        patcher = mock.patch.object(pi, "_scan", blocking)
        patcher.start()
        self.addCleanup(patcher.stop)
        threads = [threading.Thread(target=self.do_plan, name=f"reader-{number}") for number in range(count)]
        for thread in threads:
            thread.start()
        for event in entered:
            self.assertTrue(event.wait(10))

        def finish() -> None:
            release.set()
            for thread in threads:
                thread.join(10)
                self.assertFalse(thread.is_alive())

        self.addCleanup(finish)
        return release, finish

    def test_a_third_read_is_refused_and_the_slots_come_back(self) -> None:
        (self.folder / "a.txt").write_text("a")
        _release, finish = self.hold_reads(pi.MAX_READS_AT_ONCE)
        with self.assertRaises(pi.Busy) as caught:
            self.do_plan()
        message = str(caught.exception)
        self.assertIn("already reading 2 folders", message)
        self.assertIn("did not read this one", message)
        self.assertIn("Nothing was changed", message)
        self.assertIn("Try again in a minute", message)
        self.assertEqual(pi._READING, 2)
        finish()
        self.assertEqual(pi._READING, 0)
        self.assertEqual(self.do_plan().count, 1)

    def test_the_slot_is_released_when_the_scan_fails(self) -> None:
        (self.folder / ".git").mkdir()
        for _ in range(3):
            with self.assertRaises(pi.GitAppeared):
                self.do_plan()
            self.assertEqual(pi._READING, 0)
        big = self.root / "big"
        big.mkdir()
        (big / "a.bin").write_bytes(b"x" * (2 * pi.MIB))
        for _ in range(3):
            with self.assertRaises(pi.ProjectInitError):
                self.do_plan(cap_mib=1, folder=big)
            self.assertEqual(pi._READING, 0)

    def test_full_reads_do_not_refuse_a_setup(self) -> None:
        (self.folder / "a.txt").write_text("a")
        plan = self.do_plan()
        self.hold_reads(pi.MAX_READS_AT_ONCE)
        self.do_perform(plan)
        self.assertTrue((self.folder / ".git").is_dir())

    def test_full_setups_do_not_refuse_a_read(self) -> None:
        folders = []
        for number in range(2):
            folder = self.root / f"p{number}"
            folder.mkdir()
            (folder / "a.txt").write_text("a")
            folders.append(folder)
        plans = [self.do_plan(folder=folder) for folder in folders]
        seen: list[int] = []

        def read_inside(stage: str) -> None:
            if stage == "created" and len(seen) == 1:
                seen.append(pi._ACTIVE)
                self.assertEqual(self.do_plan(folder=self.root / "extra").count, 1)

        extra = self.root / "extra"
        extra.mkdir()
        (extra / "b.txt").write_text("b")

        def both(stage: str) -> None:
            if stage == "created":
                if not seen:
                    seen.append(0)
                    self.do_perform(plans[1], folder=folders[1])      # (its own "created" stage runs read_inside while two setups are active)
                else:
                    read_inside(stage)

        pi.HOOK = both
        self.do_perform(plans[0], folder=folders[0])
        self.assertEqual(seen, [0, 2])


class LimitTests(Base):
    def test_a_third_setup_at_once_is_refused(self) -> None:
        folders = []
        for number in range(3):
            folder = self.root / f"p{number}"
            folder.mkdir()
            (folder / "a.txt").write_text("a")
            folders.append(folder)
        plans = [self.do_plan(folder=folder) for folder in folders]
        refused: list[Exception] = []
        order: list[str] = []

        def nest(stage: str) -> None:
            if stage != "created":
                return
            depth = len(order)
            order.append("start")
            if depth < 2:
                pi.HOOK = nest
                try:
                    self.do_perform(plans[depth + 1], folder=folders[depth + 1])
                except pi.Busy as exc:
                    refused.append(exc)
                    raise

        pi.HOOK = nest
        with self.assertRaises(pi.Busy):
            self.do_perform(plans[0], folder=folders[0])
        # perform 0 runs, 1 runs inside it, 2 is refused inside 1 (which then fails and is rolled back), and the Busy error reaches 0 through the hook chain.
        self.assertEqual(len(refused), 2)
        self.assertIn("2 folders", str(refused[0]))
        for folder in folders:
            self.assertFalse((folder / ".git").exists())
            self.assertEqual(self.temps(folder), [])
        self.assertFalse(any((folder / ".git").exists() for folder in folders))

    def test_two_at_once_are_allowed_and_the_slot_is_released(self) -> None:
        folders = []
        for number in range(2):
            folder = self.root / f"p{number}"
            folder.mkdir()
            (folder / "a.txt").write_text("a")
            folders.append(folder)
        plans = [self.do_plan(folder=folder) for folder in folders]
        inner: list[tuple[int, int]] = []

        def nest(stage: str) -> None:
            if stage == "created" and not inner:
                inner.append((0, 0))
                inner[0] = self.do_perform(plans[1], folder=folders[1])

        pi.HOOK = nest
        self.do_perform(plans[0], folder=folders[0])
        for folder in folders:
            self.assertEqual(git(folder, "status", "--porcelain"), "")
        self.assertEqual(pi._ACTIVE, 0)
        pi.HOOK = None
        third = self.root / "p3"
        third.mkdir()
        (third / "b.txt").write_text("b")
        self.do_perform(self.do_plan(folder=third), folder=third)      # (the slots are free again)

    def test_the_free_space_floor_and_the_reservation(self) -> None:
        (self.folder / "a.bin").write_bytes(b"x" * 1000)
        plan = self.do_plan()
        total = 100 * GIB
        floor = max(total // 10, 5 * GIB)
        self.assertEqual(floor, 10 * GIB)
        reserve = 2 * plan.content_bytes
        with mock.patch.object(pi, "_free_space", return_value=(floor + reserve - 1, total)):
            before = snapshot(self.folder)
            with self.assertRaises(pi.Busy) as caught:
                self.do_perform(plan)
            self.assertIn("not enough free room", str(caught.exception))
            self.assertIn("5 GiB", str(caught.exception))
            self.assertEqual(snapshot(self.folder), before)
            self.assertFalse((self.folder / ".git").exists())
        with mock.patch.object(pi, "_free_space", return_value=(floor + reserve, total)):
            self.do_perform(plan)
        self.assertTrue((self.folder / ".git").is_dir())

    def test_the_floor_is_five_gib_on_a_small_file_system(self) -> None:
        (self.folder / "a.txt").write_text("a")
        plan = self.do_plan()
        with mock.patch.object(pi, "_free_space", return_value=(5 * GIB - 1, 20 * GIB)), self.assertRaises(pi.Busy):
            self.do_perform(plan)
        with mock.patch.object(pi, "_free_space", return_value=(5 * GIB + 2, 20 * GIB)):
            self.do_perform(plan)

    def test_what_a_running_setup_reserved_counts_against_the_next(self) -> None:
        for name in ("p0", "p1"):
            (self.root / name).mkdir()
            (self.root / name / "a.bin").write_bytes(b"x" * 1000)
        plans = [self.do_plan(folder=self.root / name) for name in ("p0", "p1")]
        reserve = 2 * plans[0].content_bytes
        total = 100 * GIB
        outcome: list[str] = []

        def nest(stage: str) -> None:
            if stage == "created" and not outcome:
                outcome.append("running")
                with self.assertRaises(pi.Busy):                           # (room for one reservation but not two)
                    self.do_perform(plans[1], folder=self.root / "p1")

        with mock.patch.object(pi, "_free_space", return_value=(10 * GIB + reserve, total)):
            pi.HOOK = nest
            self.do_perform(plans[0], folder=self.root / "p0")
        self.assertEqual(outcome, ["running"])
        self.assertFalse((self.root / "p1" / ".git").exists())

    def test_the_git_data_counts_against_the_cap_too(self) -> None:
        self.fill()
        plan = self.do_plan(cap_mib=1)
        before = snapshot(self.folder)
        with mock.patch.object(pi, "_finish_tree", return_value=(10, 3 * 1024 * 1024)), self.assertRaises(pi.ProjectInitError) as caught:
            self.do_perform(plan)
        self.assertIn("more than the 1 MiB size limit", str(caught.exception))
        self.assertEqual(snapshot(self.folder), before)
        self.assertFalse((self.folder / ".git").exists())
        self.assertEqual(self.temps(), [])


if __name__ == "__main__":
    unittest.main()
