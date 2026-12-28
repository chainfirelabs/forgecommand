"""FC-37.13e (D-146): a person's folder with Git receives an approved result as a bundle plus commands they run (``folder_bundle``).

* The plan: a root whose ``.git`` is a directory is BUNDLE (no file of the working tree is compared or opened, a person's own edit does not matter); a ``.git`` file or link, a link in the candidate, a path with a control
  character and a task name Git refuses as a branch name are refused, and nothing is recorded.
* The write: the bundle is put in ``.git/forgecommand`` by descriptor, the manifest holds its facts, the records are ``STARTED`` and ``DONE``, and the printed commands, run through ``bash`` in the person's repository (a path
  with a space and quotes included), bring the candidate in.  A step built on one that was never fetched carries its commits.  The fetch never overwrites a branch of theirs.
* Refusals record nothing and leave no scratch: histories with nothing in common, a candidate they already hold, a bundle over the cap, a head that is not the candidate, a ``.git`` that borrows objects, a branch name in the way.
* Every install step made to fail with an ordinary error (FAILED, plain words) and with a crash (STARTED): the write is readable (``report_write``), restorable, and can then be made again.
* The restore removes the file this write made only when it is as recorded, leaves a different file and names it, does not mind a ``.git`` that is gone, keeps the later-write rule and the identity check, and never touches HEAD,
  refs, the index or a working file; a fetch already run is not undone.
* Words: an unfinished hand-over is never "partly written" (the write's refusal, the import's refusal, the failure).  An import copy never holds ``.git/forgecommand`` and never opens it.
* The proof: through a whole write and restore, with hooks and configuration planted that would write a marker if any Git ran them in the person's folder, no Git argument, ``cwd`` or environment names the folder, no marker
  appears, and the working tree, ``HEAD``, refs, index, configuration and hooks are byte for byte (and time for time) as they were.
Everything runs in a throwaway tree on a real file system with a real database and real Git; no port, no network, no model.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any
from unittest import mock

from forgecommand import folder_bundle as fb
from forgecommand import folder_import as fi
from forgecommand import folder_swap as fs
from forgecommand import folder_write as fw
from tests import fast_fixtures
from tests.test_folder_swap import Crash, SwapWorld
from tests.test_folder_write_intents import IntentFolderWorld
from tests.test_folder_write_plan import FOLDER, GIT_ENV, Entry, git

PERSON = {**GIT_ENV, "GIT_AUTHOR_NAME": "Ana", "GIT_AUTHOR_EMAIL": "ana@example.test", "GIT_COMMITTER_NAME": "Ana", "GIT_COMMITTER_EMAIL": "ana@example.test"}
HOOKS = ("pre-commit", "post-merge", "post-checkout", "pre-merge-commit", "reference-transaction", "fsmonitor-watchman", "post-index-change", "pre-auto-gc", "post-rewrite")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class GitFolders:
    """A person's folder that is a Git repository holding the base commit, and the scratch place the controller works in (patched, so nothing leaves the throwaway tree)."""
    folder: Path
    checkout: Path
    base: str
    temp: Any

    def setUp(self) -> None:
        super().setUp()                              # type: ignore[misc]
        self.workspace = Path(self.temp.name) / "workspace"
        patcher = mock.patch.object(type(self.controller.settings), "workspace_directory", lambda settings: self.workspace)      # type: ignore[attr-defined]
        patcher.start()
        self.addCleanup(patcher.stop)                # type: ignore[attr-defined]

    def git_folder(self, files: dict[str, bytes], executable: tuple[str, ...] = ()) -> dict[str, Entry]:
        base = self.lay_out(files, executable)       # type: ignore[attr-defined]
        found = git(self.checkout, "for-each-ref", "--points-at", self.base, "--format=%(refname)").decode().split()
        git(self.folder, "init", "-q", "-b", "main")
        git(self.folder, "fetch", "-q", "--update-head-ok", str(self.checkout), f"{found[0]}:refs/heads/main")
        git(self.folder, "reset", "-q")
        return base

    def simple_changes(self, base: dict[str, Entry]) -> fw.WritePlan:
        return self.plan_of(base, {"a.txt": ("100644", b"alpha new\n"), "n/d.txt": ("100644", b"delta\n"), "sub/c.txt": None})      # type: ignore[attr-defined]

    def bundle_world(self) -> fw.WritePlan:
        base = self.git_folder({"a.txt": b"alpha old\n", "keep.txt": b"keep\n", "sub/c.txt": b"charlie\n"})
        return self.simple_changes(base)

    def hand(self, plan: fw.WritePlan) -> fb.BundleResult:
        return fb.carry_out(self.controller, plan, "ana", self.copies, self.workspace)     # type: ignore[attr-defined]

    def bundle_dir(self) -> Path:
        return self.folder / ".git" / fb.DIRECTORY

    def bundle_names(self) -> list[str]:
        directory = self.bundle_dir()
        return sorted(item.name for item in directory.iterdir()) if directory.is_dir() else []

    def person_state(self) -> dict[str, Any]:
        """Every file of the person's folder, ``.git`` included but not ``.git/forgecommand``: bytes, mode and times."""
        found: dict[str, Any] = {}
        for directory, names, files in os.walk(self.folder):
            if Path(directory) == self.bundle_dir():
                names[:] = []
                continue
            for name in files:
                item = Path(directory, name)
                details = item.lstat()
                found[str(item.relative_to(self.folder))] = (details.st_mode, details.st_mtime_ns, details.st_size, item.read_bytes() if stat.S_ISREG(details.st_mode) else os.readlink(item))
        return found

    def new_task(self, name: str, entries: dict[str, Entry]) -> str:
        """A step called ``name`` whose newest attempt has this candidate, approved."""
        candidate = self.commit(entries, self.base)      # type: ignore[attr-defined]
        self.task = name                                  # type: ignore[attr-defined]
        self.controller.add_task(task_id=name, repository_id=FOLDER, objective="change the folder", risk_class="LOW")      # type: ignore[attr-defined]
        self.attempt_of(name, 1, self.base, candidate)    # type: ignore[attr-defined]
        self.to_decision(name)                            # type: ignore[attr-defined]
        self.approve(name)                                # type: ignore[attr-defined]
        return candidate

    def run_commands(self, commands: Any, *, check: bool = True) -> "subprocess.CompletedProcess[str]":
        done = subprocess.run(["bash", "-c", " && ".join(commands)], capture_output=True, text=True, env=PERSON, cwd="/", timeout=120)
        if check:
            self.assertEqual(0, done.returncode, done.stderr)      # type: ignore[attr-defined]
        return done

    def working(self) -> dict[str, bytes]:
        """The files of the working tree (not ``.git``)."""
        return {str(item.relative_to(self.folder)): item.read_bytes() for item in sorted(self.folder.rglob("*")) if item.is_file() and ".git" not in item.relative_to(self.folder).parts}

    def head(self) -> str:
        return git(self.folder, "rev-parse", "HEAD").decode().strip()

    def recorded(self) -> tuple[int, list[str], list[str]]:
        return int(self.db.query("SELECT COUNT(*) FROM folder_writes")[0][0]), self.events(), self.audits()      # type: ignore[attr-defined]

    def scratch_left(self) -> list[str]:
        return sorted(item.name for item in self.workspace.iterdir()) if self.workspace.is_dir() else []


class BundleWorld(GitFolders, SwapWorld):
    pass


def fresh(test: Any) -> BundleWorld:
    world = BundleWorld("noop")
    world.setUp()
    test.addCleanup(world.doCleanups)
    return world


# ====================================================================================================== the plan
class PlanTests(BundleWorld):
    def test_a_git_directory_is_the_bundle_route_and_no_file_of_the_working_tree_is_compared_or_opened(self) -> None:
        base = self.git_folder({"a.txt": b"alpha old\n", "keep.txt": b"keep\n", "sub/c.txt": b"charlie\n"})
        self.simple_changes(base)
        (self.folder / "a.txt").write_text("the person's own edit, not committed\n")          # (the route compares nothing of the working tree)
        (self.folder / "untracked.txt").write_text("untracked\n")
        before = self.person_state()
        with mock.patch.object(fw, "_walk_changes", side_effect=AssertionError("a working file was compared")):
            plan = self.writes_nothing(self.plan)
        self.assertIsInstance(plan, fw.WritePlan)
        self.assertEqual(("BUNDLE", [], []), (plan.route, plan.manifest["files"], plan.manifest["new_folders"]))
        self.assertEqual(("folder-write-1", "BUNDLE", "F1"), (plan.manifest["schema"], plan.manifest["route"], plan.manifest["task"]))
        self.assertNotIn("bundle", plan.manifest)
        self.assertEqual(before, self.person_state())
        self.assertEqual(hashlib.sha256(plan.manifest_json.encode()).hexdigest(), plan.manifest_digest)

    def test_the_candidate_refusals_still_apply(self) -> None:
        base = self.git_folder({"a.txt": b"alpha old\n"})
        entries = dict(base)
        entries["odd"] = ("120000", b"/etc/passwd")
        self.approved(entries)
        refused = self.writes_nothing(self.plan)
        self.assertIsInstance(refused, fw.FolderWriteRefused)
        self.assertIn("never written", str(refused))
        self.assertEqual([], self.scratch_left())

    def test_a_task_name_git_refuses_as_a_branch_name_is_refused_before_anything(self) -> None:
        base = self.git_folder({"a.txt": b"alpha old\n"})
        for name in ("F1..x", "F1.lock", "F1.", "F 1", "F1~x"):
            with self.subTest(name):
                self.new_task(name, {**base, "a.txt": ("100644", b"new\n")})
                refused = self.writes_nothing(self.plan)
                self.assertIsInstance(refused, fw.FolderWriteRefused)
                self.assertIn("cannot be used as the name of a Git branch", str(refused))
                self.assertIn("Nothing was written to the folder and nothing was recorded.", str(refused))


class ControlCharacterTests(BundleWorld):
    FOLDER_NAME = "ana\tb"

    def test_a_path_with_a_control_character_is_refused(self) -> None:
        base = self.git_folder({"a.txt": b"alpha old\n"})
        self.approved({**base, "a.txt": ("100644", b"new\n")})
        refused = self.writes_nothing(self.plan)
        self.assertIsInstance(refused, fw.FolderWriteRefused)
        self.assertIn("control character", str(refused))


# ====================================================================================================== the write
class WriteTests(BundleWorld):
    def test_the_bundle_is_handed_over_recorded_and_the_printed_commands_reach_the_candidate(self) -> None:
        plan = self.bundle_world()
        before, refs = self.person_state(), self.refs()
        result = self.hand(plan)
        self.assertEqual("DONE", result.state, result.report)
        self.assertIsInstance(result, fb.BundleResult)
        self.assertEqual(before, self.person_state(), "nothing of the person's working tree, refs, index or configuration moved")
        self.assertEqual(refs, self.refs(), "no reference was made in the managed repository")
        self.assertEqual([f"{result.write_id}.bundle"], self.bundle_names())
        file = self.bundle_dir() / f"{result.write_id}.bundle"
        mode = stat.S_IMODE((self.folder / ".git").stat().st_mode)
        self.assertEqual((mode & 0o777, mode & 0o666), (stat.S_IMODE(self.bundle_dir().stat().st_mode), stat.S_IMODE(file.stat().st_mode)), "the modes come from .git's own")
        row = self.db.query("SELECT route, manifest_json, manifest_digest, candidate_sha FROM folder_writes WHERE write_id=?", (result.write_id,))[0]
        manifest = json.loads(row[1])
        self.assertEqual(hashlib.sha256(row[1].encode()).hexdigest(), row[2])
        self.assertEqual(("BUNDLE", [], []), (row[0], manifest["files"], manifest["new_folders"]))
        facts = manifest["bundle"]
        self.assertEqual({"file", "size", "sha256", "prerequisites", "branch", "commands"}, set(facts))
        self.assertEqual((f"{result.write_id}.bundle", file.stat().st_size, hashlib.sha256(file.read_bytes()).hexdigest(), 1, "forgecommand/F1"),
                         (facts["file"], facts["size"], facts["sha256"], facts["prerequisites"], facts["branch"]))
        self.assertEqual(fb.commands(str(self.folder), result.write_id, "F1"), facts["commands"])
        self.assertEqual((tuple(facts["commands"]), "forgecommand/F1"), (result.commands, result.branch))
        self.assertEqual(["STARTED", "DONE"], self.events())
        self.assertEqual(["FOLDER_WRITE_STARTED", "FOLDER_WRITE_DONE"], self.audits())
        for words in ("No branch, checkout, index or working file", "your own terminal", "your own Git settings", "has not run them", "handed over, not merged", result.commands[1]):
            self.assertIn(words, result.report)
        self.assertEqual([], self.scratch_left(), "the controller's scratch was removed")
        git(self.folder, "bundle", "verify", str(file))
        self.run_commands(result.commands)
        self.assertEqual(plan.candidate_sha, self.head())
        self.assertEqual(self.candidate_content["a.txt"], (self.folder / "a.txt").read_bytes())
        self.assertEqual(b"", git(self.folder, "status", "--porcelain"))

    def test_the_commands_are_one_function_with_every_argument_quoted(self) -> None:
        wid = "write-" + "a" * 32
        self.assertEqual(["cd -- /p/ana", f"git fetch .git/forgecommand/{wid}.bundle refs/heads/forgecommand/T1:refs/heads/forgecommand/T1", "git merge forgecommand/T1"], fb.commands("/p/ana", wid, "T1"))
        quoted = fb.commands("/p/my folder's \"x\" $HOME `y`", wid, "T.1")
        self.assertEqual("cd -- '/p/my folder'\"'\"'s \"x\" $HOME `y`'", quoted[0])
        self.assertNotIn("+", quoted[1].split()[3])

    def test_a_step_built_on_one_that_was_never_fetched_carries_its_commits(self) -> None:
        base = self.git_folder({"a.txt": b"alpha old\n", "keep.txt": b"keep\n"})
        first = self.plan_of(base, {"a.txt": ("100644", b"alpha one\n")})
        one = self.hand(first)
        self.assertEqual("DONE", one.state)
        self.base = first.candidate_sha                     # (the next step starts from the first step's result, which the person has not fetched)
        second_entries = {**base, "a.txt": ("100644", b"alpha one\n"), "b.txt": ("100644", b"bravo\n")}
        self.new_task("F2", second_entries)
        second = self.plan()
        two = self.hand(second)
        self.assertEqual("DONE", two.state, two.report)
        self.run_commands(two.commands)
        self.assertEqual(second.candidate_sha, self.head())
        self.assertEqual(first.candidate_sha, git(self.folder, "rev-parse", "HEAD~1").decode().strip(), "the first step's commit came with the second's bundle")
        self.assertEqual(b"bravo\n", (self.folder / "b.txt").read_bytes())

    def test_the_fetch_never_overwrites_a_branch_of_theirs(self) -> None:
        plan = self.bundle_world()
        result = self.hand(plan)
        (self.folder / "own.txt").write_text("own\n")
        git(self.folder, "add", "own.txt")
        subprocess.run(["git", "-C", str(self.folder), "commit", "-q", "-m", "own"], check=True, env=PERSON, capture_output=True, timeout=60)
        git(self.folder, "branch", "forgecommand/F1")                       # (their own branch of that name, ahead of the base)
        mine = git(self.folder, "rev-parse", "forgecommand/F1").decode().strip()
        git(self.folder, "reset", "-q", "--hard", "HEAD~1")
        done = self.run_commands(result.commands, check=False)
        self.assertNotEqual(0, done.returncode)
        self.assertEqual(mine, git(self.folder, "rev-parse", "forgecommand/F1").decode().strip(), "their branch is as it was")
        self.assertIn("rejected", done.stderr)


class QuotedPathTests(BundleWorld):
    FOLDER_NAME = "my folder's \"x\" y"

    def test_commands_for_a_path_with_a_space_and_quotes_reach_the_candidate(self) -> None:
        plan = self.bundle_world()
        result = self.hand(plan)
        self.assertEqual("DONE", result.state, result.report)
        self.run_commands(result.commands)
        self.assertEqual(plan.candidate_sha, self.head())


# ====================================================================================================== refusals record nothing
class RefusalTests(BundleWorld):
    def refuse(self, plan: fw.WritePlan, *words: str) -> str:
        before, refs, state = self.recorded(), self.refs(), self.person_state()
        with self.assertRaises(fw.FolderWriteRefused) as caught:
            self.hand(plan)
        text = str(caught.exception)
        for word in words:
            self.assertIn(word, text)
        self.assertIn("Nothing was written to the folder and nothing was recorded.", text)
        self.assertEqual(before, self.recorded())
        self.assertEqual(refs, self.refs())
        self.assertEqual(state, self.person_state())
        self.assertEqual([], self.bundle_names())
        self.assertEqual([], self.scratch_left())
        return text

    def test_histories_with_nothing_in_common_are_refused(self) -> None:
        base = self.lay_out({"a.txt": b"alpha old\n"})
        git(self.folder, "init", "-q", "-b", "main")
        git(self.folder, "add", "-A")
        subprocess.run(["git", "-C", str(self.folder), "commit", "-q", "-m", "their own first commit"], check=True, env=PERSON, capture_output=True, timeout=60)
        plan = self.plan_of(base, {"a.txt": ("100644", b"new\n")})
        self.refuse(plan, "nothing in common", "Import the folder again")

    def test_a_result_their_repository_already_holds_is_refused(self) -> None:
        plan = self.bundle_world()
        found = git(self.checkout, "for-each-ref", "--points-at", plan.candidate_sha, "--format=%(refname)").decode().split()
        git(self.folder, "fetch", "-q", str(self.checkout), f"{found[0]}:refs/heads/elsewhere")
        self.refuse(plan, "already holds the approved result")

    def test_a_branch_of_theirs_that_is_checked_out_is_refused_plainly(self) -> None:
        plan = self.bundle_world()
        git(self.folder, "checkout", "-q", "-b", fw.BRANCH_PREFIX + plan.task_id)
        self.refuse(plan, "is checked out", "Switch the folder's repository to another branch")

    def test_a_shared_repository_keeps_its_group_on_the_folder_and_the_file(self) -> None:
        plan = self.bundle_world()
        gid = os.getgroups()[-1]                     # a group the user really has (the only one, when there is only one)
        git_dir = self.folder / ".git"
        os.chown(git_dir, -1, gid)
        os.chmod(git_dir, 0o2770)
        self.assertEqual(0o2770, stat.S_IMODE(os.stat(git_dir).st_mode))
        result = self.hand(plan)
        made = git_dir / fb.DIRECTORY
        self.assertEqual(stat.S_ISGID, os.stat(made).st_mode & stat.S_ISGID)
        self.assertEqual(gid, os.stat(made).st_gid)
        self.assertEqual(gid, os.stat(made / f"{result.write_id}.bundle").st_gid)

    def test_a_bundle_over_the_cap_is_refused(self) -> None:
        plan = self.bundle_world()
        with mock.patch.object(fb, "MAX_BUNDLE_BYTES", 10):
            self.refuse(plan, "larger than")

    def test_a_head_that_is_not_the_candidate_is_refused(self) -> None:
        plan = self.bundle_world()
        with mock.patch.object(fb, "_header", return_value=(1, [("0" * 40, "refs/heads/forgecommand/F1")])):
            self.refuse(plan, "head is not the approved result")

    def test_a_git_that_borrows_objects_is_refused_in_the_words_of_a_write(self) -> None:
        plan = self.bundle_world()
        (self.folder / ".git" / "objects" / "info").mkdir(exist_ok=True)
        (self.folder / ".git" / "objects" / "info" / "alternates").write_text("/elsewhere/objects\n")
        text = self.refuse(plan, "cannot receive a result safely", "alternates")
        self.assertNotIn("imported", text)

    def test_a_branch_of_theirs_that_gets_in_the_way_of_the_name_is_refused(self) -> None:
        plan = self.bundle_world()
        git(self.folder, "branch", "forgecommand")
        self.refuse(plan, "cannot be made in the folder's repository")

    def test_a_folder_replaced_after_the_plan_is_refused(self) -> None:
        plan = self.bundle_world()
        os.rename(self.folder, self.folder.parent / "moved")
        shutil.copytree(self.folder.parent / "moved", self.folder, symlinks=True)
        self.refuse(plan, "not the folder that was planned")

    def test_a_plan_of_another_route_or_with_a_changed_manifest_is_not_carried_here(self) -> None:
        plan = self.bundle_world()
        with self.assertRaises(fw.FolderWriteRefused):
            self.hand(fw.WritePlan(**{**plan.__dict__, "route": "FILES"}))
        with self.assertRaises(fw.FolderWriteRefused):
            self.hand(fw.WritePlan(**{**plan.__dict__, "manifest_digest": "0" * 64}))
        with self.assertRaises(fw.FolderWriteRefused):
            fs.carry_out(self.controller, plan, "ana", self.copies)           # (the file by file path still takes FILES only)
        self.assertEqual((0, [], []), self.recorded())


# ====================================================================================================== failures and crashes
class FailureTests(BundleWorld):
    STEPS = (("_fsync_file", 0), ("_fsync_dir", 0), ("_fsync_dir", 1), ("_fsync_dir", 2), ("_link_new", 0), ("_unlink", 0))

    @staticmethod
    def inject(name: str, index: int, error: BaseException) -> Any:
        calls = [0]
        real = getattr(fs, name)

        def wrapper(*args: Any) -> Any:
            number = calls[0]
            calls[0] += 1
            if number == index:
                raise error
            return real(*args)

        return mock.patch.object(fs, name, wrapper)

    def check_restorable(self, world: BundleWorld, plan: fw.WritePlan, write_id: str) -> None:
        done = fs.restore_write(world.controller, write_id, "ana", world.copies)
        self.assertEqual(("RESTORE_DONE", ()), (done.state, done.left), done.report)
        self.assertEqual([], world.bundle_names())
        again = world.hand(plan)
        self.assertEqual("DONE", again.state, again.report)

    def test_every_step_made_to_fail_ends_failed_in_plain_words_and_is_restorable(self) -> None:
        for name, index in self.STEPS:
            with self.subTest(step=f"{name} {index}"):
                world = fresh(self)
                plan = world.bundle_world()
                before = world.person_state()
                with self.inject(name, index, OSError(errno.EIO, "Input/output error")):
                    result = world.hand(plan)
                self.assertEqual("FAILED", result.state)
                self.assertEqual(["STARTED", "FAILED"], world.events())
                for words in ("The hand-over of the result", "stopped while", "Input/output error", "No branch, checkout, index or working file", "did not undo anything"):
                    self.assertIn(words, result.report)
                self.assertNotIn("partly written", result.report)
                self.assertEqual(before, world.person_state())
                self.assertFalse([item for item in world.bundle_names() if item.endswith(".tmp")], "our own temporary name is removed on an ordinary failure")
                self.check_restorable(world, plan, str(world.db.query("SELECT write_id FROM folder_writes ORDER BY rowid LIMIT 1")[0][0]))

    def test_a_crash_at_every_step_leaves_started_that_is_readable_and_restorable(self) -> None:
        for name, index in self.STEPS:
            with self.subTest(step=f"{name} {index}"):
                world = fresh(self)
                plan = world.bundle_world()
                before = world.person_state()
                with self.inject(name, index, Crash()), self.assertRaises(Crash):
                    world.hand(plan)
                self.assertEqual(["STARTED"], world.events())
                write_id = str(world.db.query("SELECT write_id FROM folder_writes")[0][0])
                self.assertEqual(before, world.person_state())
                report = fs.report_write(world.controller, write_id, world.copies)
                for words in ("was cut short", "only partly in place", "No working file, branch, HEAD or index"):
                    self.assertIn(words, report.text)
                self.assertNotIn("partly written", report.text)
                with self.assertRaises(fw.FolderWriteRefused) as refused:
                    world.hand(plan)
                self.assertIn("hand-over", str(refused.exception))
                self.assertNotIn("partly written", str(refused.exception))
                self.check_restorable(world, plan, write_id)

    def test_a_partly_copied_temporary_name_is_removed_by_the_restore(self) -> None:
        plan = self.bundle_world()
        with self.inject("_fsync_file", 0, Crash()), self.assertRaises(Crash):
            self.hand(plan)
        write_id = str(self.db.query("SELECT write_id FROM folder_writes")[0][0])
        temp = self.bundle_dir() / f"{write_id}.bundle.tmp"
        data = temp.read_bytes()
        temp.write_bytes(data[: len(data) // 2])
        done = fs.restore_write(self.controller, write_id, "ana", self.copies)
        self.assertEqual(("RESTORE_DONE", ()), (done.state, done.left), done.report)
        self.assertEqual([], self.bundle_names())

    def test_a_link_where_the_folder_should_be_stops_the_write_and_nothing_is_put_through_it(self) -> None:
        plan = self.bundle_world()
        elsewhere = Path(self.temp.name) / "elsewhere"
        elsewhere.mkdir()
        (self.folder / ".git" / fb.DIRECTORY).symlink_to(elsewhere)
        result = self.hand(plan)
        self.assertEqual("FAILED", result.state)
        self.assertIn("a link or a file", result.report)
        self.assertEqual([], list(elsewhere.iterdir()))
        done = fs.restore_write(self.controller, result.write_id, "ana", self.copies)
        self.assertEqual("RESTORE_DONE", done.state)
        self.assertEqual(2, len(done.left), "a link is left, and both names are given")
        self.assertIn("a link or a file", done.left[0])
        self.assertTrue((self.folder / ".git" / fb.DIRECTORY).is_symlink())

    def test_a_bundle_changed_in_the_working_area_is_not_installed(self) -> None:
        plan = self.bundle_world()
        real = fb._Install.put_in

        def tamper(install: Any, folder: int, mode: int, details: Any) -> None:
            with install.source.open("ab") as handle:
                handle.write(b"x")
            real(install, folder, mode, details)

        with mock.patch.object(fb._Install, "put_in", tamper):
            result = self.hand(plan)
        self.assertEqual("FAILED", result.state)
        self.assertIn("is not the one that was made", result.report)
        self.assertEqual([], self.bundle_names())


# ====================================================================================================== the restore and the report
class RestoreTests(BundleWorld):
    def test_a_restore_removes_the_bundle_and_touches_nothing_else_and_a_repeat_changes_nothing(self) -> None:
        plan = self.bundle_world()
        result = self.hand(plan)
        before = self.person_state()
        done = fs.restore_write(self.controller, result.write_id, "ana", self.copies)
        self.assertEqual(("RESTORE_DONE", ()), (done.state, done.left), done.report)
        self.assertEqual([], self.bundle_names())
        self.assertEqual(before, self.person_state())
        self.assertIn("not undone", done.report)
        self.assertIn("1 file removed, 0 already not there", done.report)      # FC-37.13f3c: the temporary name was never there and is not counted
        self.assertEqual(["STARTED", "DONE", "RESTORE_STARTED", "RESTORE_DONE"], self.events())
        again = fs.restore_write(self.controller, result.write_id, "ana", self.copies)
        self.assertEqual(("RESTORE_DONE", ()), (again.state, again.left))
        self.assertIn("0 files removed, 1 already not there", again.report)
        self.assertEqual(before, self.person_state())

    def test_a_fetch_and_merge_already_run_are_not_undone(self) -> None:
        plan = self.bundle_world()
        result = self.hand(plan)
        self.run_commands(result.commands)
        before = self.person_state()
        done = fs.restore_write(self.controller, result.write_id, "ana", self.copies)
        self.assertEqual("RESTORE_DONE", done.state)
        self.assertEqual([], self.bundle_names())
        self.assertEqual(plan.candidate_sha, self.head())
        self.assertEqual(plan.candidate_sha, git(self.folder, "rev-parse", "forgecommand/F1").decode().strip())
        self.assertEqual(before, self.person_state())
        self.assertIn("is not undone", done.report)

    def test_a_file_that_is_not_the_one_this_write_made_is_left_and_named(self) -> None:
        plan = self.bundle_world()
        result = self.hand(plan)
        file = self.bundle_dir() / f"{result.write_id}.bundle"
        file.write_bytes(b"somebody else's file")
        done = fs.restore_write(self.controller, result.write_id, "ana", self.copies)
        self.assertEqual("RESTORE_DONE", done.state)
        self.assertEqual(1, len(done.left))
        self.assertIn(f"{result.write_id}.bundle", done.left[0])
        self.assertEqual(b"somebody else's file", file.read_bytes())
        self.assertIn("left exactly as they are", done.report)
        latest = json.loads(self.db.query("SELECT detail_json FROM folder_write_events ORDER BY event_id DESC LIMIT 1")[0][0])
        self.assertEqual(1, len(latest["left"]))

    def test_a_git_that_is_gone_or_a_folder_never_made_needs_nothing_removed(self) -> None:
        plan = self.bundle_world()
        result = self.hand(plan)
        shutil.rmtree(self.bundle_dir())
        self.assertEqual("RESTORE_DONE", fs.restore_write(self.controller, result.write_id, "ana", self.copies).state)
        shutil.rmtree(self.folder / ".git")
        done = fs.restore_write(self.controller, result.write_id, "ana", self.copies)
        self.assertEqual(("RESTORE_DONE", ()), (done.state, done.left), done.report)

    def test_the_later_write_rule_and_the_identity_check_stand(self) -> None:
        base = self.git_folder({"a.txt": b"alpha old\n"})
        first = self.hand(self.plan_of(base, {"a.txt": ("100644", b"one\n")}))
        self.base = self.recorded_candidate(first.write_id)
        self.new_task("F2", {"a.txt": ("100644", b"two\n")})
        second = self.hand(self.plan())
        self.assertEqual(("DONE", "DONE"), (first.state, second.state))
        with self.assertRaises(fw.FolderWriteRefused) as caught:
            fs.restore_write(self.controller, first.write_id, "ana", self.copies)
        self.assertIn("later write", str(caught.exception))
        self.assertEqual(2, len(self.bundle_names()))
        os.rename(self.folder, self.folder.parent / "moved")
        shutil.copytree(self.folder.parent / "moved", self.folder, symlinks=True)
        with self.assertRaises(fw.FolderWriteRefused) as caught:
            fs.restore_write(self.controller, second.write_id, "ana", self.copies)
        self.assertIn("not the one that was written", str(caught.exception))
        shutil.rmtree(self.folder)
        os.rename(self.folder.parent / "moved", self.folder)
        self.assertEqual("RESTORE_DONE", fs.restore_write(self.controller, second.write_id, "ana", self.copies).state)
        self.assertEqual("RESTORE_DONE", fs.restore_write(self.controller, first.write_id, "ana", self.copies).state)
        self.assertEqual([], self.bundle_names())

    def recorded_candidate(self, write_id: str) -> str:
        return str(self.db.query("SELECT candidate_sha FROM folder_writes WHERE write_id=?", (write_id,))[0][0])

    def test_a_restore_cut_short_leaves_restore_started_and_is_said_in_the_words_of_a_hand_over(self) -> None:
        plan = self.bundle_world()
        result = self.hand(plan)
        with mock.patch.object(fs, "_unlink", side_effect=Crash()), self.assertRaises(Crash):
            fs.restore_write(self.controller, result.write_id, "ana", self.copies)
        self.assertEqual("RESTORE_STARTED", self.events()[-1])
        with self.assertRaises(fw.FolderWriteRefused) as refused:
            self.hand(plan)
        for words in ("A restore of the hand-over", "may be only partly removed", "Nothing in the working files"):
            self.assertIn(words, str(refused.exception))
        self.assertNotIn("partly put back", str(refused.exception))
        with self.assertRaises(fi.FolderImportError) as unfinished:
            fi._refuse_unfinished(self.controller, FOLDER)
        self.assertIn("restore of the hand-over", str(unfinished.exception))
        self.assertNotIn("partly put back", str(unfinished.exception))
        self.assertEqual("RESTORE_DONE", fs.restore_write(self.controller, result.write_id, "ana", self.copies).state)


class ReportTests(BundleWorld):
    def test_a_cut_short_hand_over_says_present_absent_or_different_and_that_no_working_file_changed(self) -> None:
        plan = self.bundle_world()
        with mock.patch.object(fs, "_link_new", side_effect=Crash()), self.assertRaises(Crash):
            self.hand(plan)
        write_id = str(self.db.query("SELECT write_id FROM folder_writes")[0][0])
        before, events = self.person_state(), self.events()
        absent = fs.report_write(self.controller, write_id, self.copies)
        self.assertIn("is not there", absent.text)
        self.assertIn(f"The temporary name .git/forgecommand/{write_id}.bundle.tmp: new", absent.text)
        self.assertEqual(("base", "add"), (absent.files[0].state, absent.files[0].action))
        self.assertTrue(absent.folder_same)
        self.assertIn("was cut short, so the bundle file may be only partly in place", absent.text)
        os.link(self.bundle_dir() / f"{write_id}.bundle.tmp", self.bundle_dir() / f"{write_id}.bundle")
        present = fs.report_write(self.controller, write_id, self.copies)
        self.assertIn("is there and is the file this write made", present.text)
        self.assertEqual("written", present.files[0].state)
        (self.bundle_dir() / f"{write_id}.bundle.tmp").unlink()
        (self.bundle_dir() / f"{write_id}.bundle").unlink()
        (self.bundle_dir() / f"{write_id}.bundle").write_bytes(b"another file")
        different = fs.report_write(self.controller, write_id, self.copies)
        self.assertIn("is there and is not the file this write made", different.text)
        self.assertEqual("different", different.files[0].state)
        for report in (absent, present, different):
            self.assertIn("No working file, branch, HEAD or index of the repository was changed by this write, and no Git command was run in the folder.", report.text)
            self.assertNotIn("partly written", report.text)
        self.assertEqual(before, self.person_state())
        self.assertEqual(events, self.events())

    def test_a_folder_that_is_gone_compares_nothing(self) -> None:
        plan = self.bundle_world()
        with mock.patch.object(fs, "_link_new", side_effect=Crash()), self.assertRaises(Crash):
            self.hand(plan)
        write_id = str(self.db.query("SELECT write_id FROM folder_writes")[0][0])
        os.rename(self.folder, self.folder.parent / "moved")
        report = fs.report_write(self.controller, write_id, self.copies)
        self.assertFalse(report.folder_same)
        self.assertEqual("unreadable", report.files[0].state)
        self.assertIn("nothing was compared", report.text)


# ====================================================================================================== an import after a bundle
class ImportTests(BundleWorld):
    def test_an_import_copy_never_holds_or_opens_what_was_handed_over(self) -> None:
        plan = self.bundle_world()
        result = self.hand(plan)
        opened: list[str] = []
        real = os.open

        def spy(path: Any, *args: Any, **kwargs: Any) -> int:
            opened.append(str(path))
            return real(path, *args, **kwargs)

        scratch = Path(self.temp.name) / "import-scratch"
        scratch.mkdir()
        root = fi.dg.open_directory(str(self.folder))
        try:
            with mock.patch.object(os, "open", spy):
                theirs = fi._copy_git(root, scratch, str(self.folder), os.fstat(root).st_dev)
        finally:
            os.close(root)
        self.assertEqual(["HEAD", "config", "objects", "refs"], sorted(item.name for item in theirs.iterdir()))
        self.assertFalse([item for item in theirs.rglob("*") if fb.DIRECTORY in item.name or item.name.endswith(".bundle")])
        self.assertFalse([name for name in opened if fb.DIRECTORY in name or result.write_id in name or name.endswith(".bundle")], "nothing of .git/forgecommand was opened")


# ====================================================================================================== the proof
class ProofTests(BundleWorld):
    def plant(self) -> Path:
        """Hooks and configuration in the person's repository that would write a marker if any Git ran them there."""
        marker = Path(self.temp.name) / "outside" / "markers.log"
        marker.parent.mkdir(exist_ok=True)
        script = marker.parent / "mark.sh"
        script.write_text(f"#!/bin/sh\necho \"$0 $*\" >> {marker}\nexit 1\n")
        script.chmod(0o755)
        included = marker.parent / "evil.cfg"
        included.write_text(f"[core]\n\tfsmonitor = {script} included\n")
        hooks = self.folder / ".git" / "hooks"
        for name in HOOKS:
            (hooks / name).write_text(f"#!/bin/sh\n{script} hook-{name}\n")
            (hooks / name).chmod(0o755)
        with (self.folder / ".git" / "config").open("a") as config:
            config.write(f"[core]\n\tsshCommand = {script} ssh\n\tfsmonitor = {script} fsmonitor\n\thooksPath = {hooks}\n\tpager = {script} pager\n\teditor = {script} editor\n"
                         f"[url \"https://example.test/\"]\n\tinsteadOf = {self.folder}/\n[include]\n\tpath = {included}\n"
                         f"[filter \"x\"]\n\tclean = {script} clean\n\tsmudge = {script} smudge\n\tprocess = {script} process\n[uploadpack]\n\tpackObjectsHook = {script} packobjects\n"
                         f"[diff]\n\texternal = {script} diff\n[merge \"z\"]\n\tdriver = {script} merge\n[alias]\n\tbundle = !{script} alias\n[transfer]\n\tfsckObjects = false\n")
        (self.folder / ".git" / "info").mkdir(exist_ok=True)
        (self.folder / ".git" / "info" / "attributes").write_text("* filter=x diff=y merge=z\n")
        return marker

    def test_no_git_runs_in_the_persons_folder_and_nothing_of_theirs_moves_through_a_write_and_a_restore(self) -> None:
        plan = self.bundle_world()
        marker = self.plant()
        control = Path(self.temp.name) / "control"
        shutil.copytree(self.folder, control, symlinks=True)
        for command in (("status",), ("fetch", "origin"), ("bundle", "create", str(control / "x.bundle"), "main")):          # (they may fail: the planted commands are what matters)
            subprocess.run(["git", "-C", str(control), *command], capture_output=True, env=PERSON, timeout=60)
        self.assertTrue(marker.exists(), "control: the planted commands do run when Git is run in the person's repository")
        marker.unlink()
        calls: list[tuple[list[str], str | None, dict[str, str]]] = []
        real_run, real_popen = subprocess.run, subprocess.Popen

        def record(command: Any, kwargs: dict[str, Any]) -> None:
            calls.append(([str(item) for item in command], str(kwargs["cwd"]) if kwargs.get("cwd") else None, {str(k): str(v) for k, v in (kwargs.get("env") or {}).items()}))

        def run(command: Any, *args: Any, **kwargs: Any) -> Any:
            record(command, kwargs)
            return real_run(command, *args, **kwargs)

        def popen(command: Any, *args: Any, **kwargs: Any) -> Any:
            record(command, kwargs)
            return real_popen(command, *args, **kwargs)

        before = self.person_state()
        with mock.patch.object(subprocess, "run", run), mock.patch.object(subprocess, "Popen", popen):
            planned = self.plan()
            result = self.hand(planned)
            self.assertEqual("DONE", result.state, result.report)
            self.assertEqual([f"{result.write_id}.bundle"], self.bundle_names())
            restored = fs.restore_write(self.controller, result.write_id, "ana", self.copies)
            self.assertEqual("RESTORE_DONE", restored.state)
        person = str(self.folder)
        self.assertFalse(marker.exists(), marker.read_text() if marker.exists() else "")
        self.assertEqual(before, self.person_state(), "the working tree, HEAD, refs, index, configuration and hooks are byte for byte and time for time as they were")
        self.assertTrue(any("bundle" in command and "create" in command for command, _, _ in calls), "the spy saw the bundle made")
        self.assertTrue(any("check-ref-format" in command for command, _, _ in calls))
        for command, cwd, env in calls:
            self.assertEqual("git", command[0])
            self.assertFalse(any(person in item for item in command), command)
            self.assertFalse(cwd is not None and person in cwd, cwd)
            self.assertFalse(any(person in value for value in env.values()), env)
            self.assertTrue(command[command.index("-C") + 1].startswith((str(self.workspace), str(self.checkout))), command)
        self.assertEqual(plan.candidate_sha, planned.candidate_sha)


# ====================================================================================================== the intents
class IntentTests(GitFolders, IntentFolderWorld):
    def test_folder_write_hands_the_bundle_over_and_folder_restore_takes_it_out(self) -> None:
        base = self.git_folder({"a.txt": b"alpha old\n", "b.txt": b"bravo\n"})
        target = self.plan_of(base, {"a.txt": ("100644", b"alpha new\n"), "c.txt": ("100644", b"charlie\n")}).task_id
        result = self.done(self.write(target))
        self.assertEqual({"write_id", "status", "text", "text_cut", "left", "left_more", "commands", "branch"}, set(result))
        self.assertEqual(("DONE", "forgecommand/" + target, 3), (result["status"], result["branch"], len(result["commands"])))
        self.assertEqual(fb.commands(str(self.folder), result["write_id"], target), result["commands"])
        self.assertIn("No branch, checkout, index or working file", result["text"])
        self.assertEqual(self.working(), {"a.txt": b"alpha old\n", "b.txt": b"bravo\n"})
        self.run_commands(result["commands"])
        self.assertEqual(self.candidate_content, self.working())
        restored = self.done(self.restore(target, result["write_id"]))
        self.assertEqual(("RESTORE_DONE", []), (restored["status"], restored["left"]))
        self.assertEqual([], self.bundle_names())

    def test_a_hand_over_that_stops_is_an_outcome_that_is_not_success_and_says_so(self) -> None:
        base = self.git_folder({"a.txt": b"alpha old\n"})
        target = self.plan_of(base, {"a.txt": ("100644", b"new\n")}).task_id
        with mock.patch.object(fs, "_link_new", side_effect=OSError(errno.EIO, "Input/output error")):
            outcome = self.write(target)
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        message = outcome["error"]["message"]
        self.assertIn("The hand-over write-", message)
        self.assertIn("No working file was changed", message)
        self.assertNotIn("partly written", message)
