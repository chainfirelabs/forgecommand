"""FC-37.13e2 (D-147): the administrator's way forward when a person's folder with Git is on a commit that does not descend from the managed ``main`` (``folder_history``).

* The move: a rewritten history (an amend, a reset) and Git started after a first import without it each move the managed copy's ``main`` to the folder's ``HEAD``, files and index with it, under the old ``main`` kept in
  ``refs/forgecommand/before-history/``; the old commits survive ``git gc --prune=now``; the person's folder is byte for byte as it was and no Git names it as repository, working directory or argument, with hooks and
  configuration planted that would write a marker if any ran; a later normal request imports from the new ``main``, and a commit that descends from it moves it on.
* Refusals, each saying what failed and that nothing moved, each leaving ``main``, the audit log and the folder as they were: no Git, ``HEAD`` already ``main``, ``HEAD`` descending from it, a different ``--commit``, an
  open step, an edited managed copy, a lock held, a folder never imported, another person's viewer, a bad reason.  The ``TaskState`` enumeration pins which states count as open.
* Concurrency and crashes: a later import refuses while the lock is held (and when a move holds it between its own steps); a crash after the kept ref, after the working tree and after ``update-ref`` is finished by the
  same command, with ``git gc --prune=now`` before the repeat, writing one ``MOVED``; a partly updated tree with an untracked file in the way finishes.
* A result built on dropped history is refused at ``plan_write`` and under the lock in ``folder_bundle.carry_out`` (an amended tip that shares a parent included); a dependent step on no moved history still writes.
* No route or intent reaches the command; the documented example parses.
Everything runs in a throwaway tree with a real database and real Git; no port, no network, no model.
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any, Callable
from unittest import mock

from forgecommand import cli
from forgecommand import folder_history as fh
from forgecommand import folder_import as fi
from forgecommand import folder_swap as fs
from forgecommand import folder_write as fw
from forgecommand import states
from forgecommand import writable_folders as wf
from tests import fast_fixtures
from tests.test_folder_bundle import BundleWorld
from tests.test_folder_import import CREATED, GIT_ENV, IDENT, LATER, GitFolder, HostileRepositoryTests, git
from tests.test_folder_write_plan import FOLDER, Entry

ROOT = Path(__file__).resolve().parent.parent


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Crash(BaseException):
    """(a process that died: not an ``Exception``, so nothing in the code under test handles it)"""


class HistoryWorld(GitFolder):
    """A person's folder imported once, then moved away from the managed ``main`` in the ways a person can."""

    def setUp(self) -> None:
        super().setUp()
        self.copies = Path(self.controller.settings.runtime_dir) / "folder-copies"
        self.path = str(self.ana_dir)

    # ---- the folder and the managed copy
    def imported(self) -> str:
        """The folder is on ``first`` then ``second``, both imported; returns the managed ``main`` (``second``)."""
        self.repo()
        self.confirm(self.plan())
        self.put(self.ana_dir, "a.txt", b"two\n")
        git(self.ana_dir, "add", "-A")
        self.commit(None, "second")
        self.confirm(self.plan(created_at=LATER))
        return self.main()

    def main(self) -> str:
        return git(self.managed(), "rev-parse", "refs/heads/main").decode().strip()

    def amend(self) -> str:
        """The folder's tip is rewritten: same parent, different content and a new file."""
        self.put(self.ana_dir, "a.txt", b"two amended\n")
        self.put(self.ana_dir, "new/added.txt", b"added\n")
        git(self.ana_dir, "add", "-A")
        git(self.ana_dir, *IDENT, "commit", "-q", "--amend", "-m", "amended")
        return self.head()

    def reset_and_redo(self, back: int = 1) -> str:
        first = git(self.ana_dir, "rev-parse", f"HEAD~{back}").decode().strip()
        git(self.ana_dir, "reset", "-q", "--hard", first)
        self.put(self.ana_dir, "other.txt", b"other\n")
        git(self.ana_dir, "add", "-A")
        return self.commit(None, "redone")

    def accept(self, commit: str | None = None, reason: str = "the history was rewritten", viewer: Any = None) -> dict[str, Any]:
        return fh.accept(self.controller, self.path, self.folders, viewer or self.workstation, commit=commit or self.head(), reason=reason, actor="admin")

    def facts(self) -> dict[str, Any]:
        return fh.history(self.controller, self.path, self.folders, self.workstation)

    def audits(self, event: str) -> list[dict[str, Any]]:
        return [json.loads(row[0]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type=? ORDER BY audit_id", (event,))]

    def checked_out(self, commit: str) -> None:
        """The managed copy's files, index and ``main`` are exactly ``commit``'s."""
        managed = self.managed()
        self.assertEqual(commit, self.main())
        self.assertEqual(fi.tree_listing(managed, commit), fi.tree_listing(managed, "HEAD"))
        self.assertEqual(b"", git(managed, "status", "--porcelain"))
        for name in git(managed, "ls-tree", "-r", "--name-only", commit).decode().split():
            self.assertEqual(git(managed, "cat-file", "blob", f"{commit}:{name}"), (managed / name).read_bytes(), name)
        self.assertEqual(sorted(git(managed, "ls-tree", "-r", "--name-only", commit).decode().split()), sorted(git(managed, "ls-files").decode().split()))

    def unmoved(self, before: str, snapshot: dict) -> None:
        """A refusal moved nothing: the same ``main``, no ``STARTED`` row, no kept ref, the folder byte for byte, and nothing left in the scratch folders."""
        self.assertEqual(before, self.main())
        self.assertEqual([], self.audits(fh.STARTED))
        self.assertEqual("", git(self.managed(), "for-each-ref", fi.KEPT_PREFIX).decode())
        self.assertEqual(snapshot, self.snapshot())
        self.assertEqual([fi.folder_name(self.path)], self.leftovers())
        self.assertEqual([], sorted(item.name for item in self.scratch.iterdir()))

    def refuses(self, pattern: str, **arguments: Any) -> None:
        before, snapshot = self.main(), self.snapshot()
        with self.assertRaisesRegex(fi.FolderImportError, pattern) as caught:
            self.accept(**arguments)
        self.assertIn("Nothing was moved", str(caught.exception))
        self.unmoved(before, snapshot)

    def collect(self, state: str, name: str = "S1") -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) "
                               "VALUES(?,?,?,?,100,'LOW','none','[]','[]',?,?)", (name, fi.folder_repository_id(self.path), state, "change the folder", CREATED, CREATED))

    def inject(self, needle: tuple[str, ...], *, after: bool = False, then: Callable[[], None] | None = None, crash: bool = True) -> Any:
        """Make the first (only the first) matching Git call in the managed copy die (before it runs, or just after), after running ``then`` first."""
        real = fi._run
        managed = self.managed()
        fired: list[bool] = []

        def run(repo: Path, *args: str, **kwargs: Any) -> bytes:
            hit = not fired and Path(repo) == managed and len(args) >= len(needle) and all(arg.startswith(part) for arg, part in zip(args, needle))
            if hit:
                fired.append(True)
            if hit and not after:
                if then is not None:
                    then()
                raise Crash(needle)
            done = real(repo, *args, **kwargs)
            if hit and after:
                if then is not None:
                    then()
                if crash:
                    raise Crash(needle)
            return done

        return mock.patch.object(fi, "_run", run)

    def collect_garbage(self) -> None:
        subprocess.run(["git", "-C", str(self.managed()), "gc", "-q", "--prune=now"], check=True, capture_output=True, env=GIT_ENV, timeout=120)


# ====================================================================================================== the move
class MoveTests(HistoryWorld):
    def test_an_amended_tip_is_refused_by_an_import_then_accepted_and_moves_the_copy_and_nothing_of_the_folder(self) -> None:
        old = self.imported()
        new = self.amend()
        with self.assertRaisesRegex(fi.FolderImportError, r"does not contain what was imported.*forgecommand folder history " + re.escape(self.path)):
            self.plan(created_at=LATER)
        before = self.snapshot()
        facts = self.facts()
        self.assertEqual(("DIVERGED", old, new), (facts["relation"], facts["main"], facts["head"]))
        self.assertEqual(before, self.snapshot())
        self.assertEqual(old, self.main(), "looking moved nothing")
        done = self.accept()
        self.assertEqual(("MOVED", old, new, fi.KEPT_PREFIX + old, False), (done["status"], done["from"], done["to"], done["kept_ref"], done["finished_again"]))
        self.checked_out(new)
        self.assertEqual(old, git(self.managed(), "rev-parse", fi.KEPT_PREFIX + old).decode().strip())
        self.assertEqual(before, self.snapshot(), "the person's folder is byte for byte as it was")
        self.assertEqual("", git(self.managed(), "for-each-ref", "refs/forgecommand/history-incoming/").decode(), "the incoming ref is dropped")
        started, moved = self.audits(fh.STARTED), self.audits(fh.MOVED)
        self.assertEqual([(old, new, "admin", "the history was rewritten")], [(row["from"], row["to"], row["actor"], row["reason"]) for row in started])
        self.assertEqual([(old, new, False)], [(row["from"], row["to"], row["resumed"]) for row in moved])
        self.assertEqual(fi.folder_repository_id(self.path), moved[0]["repository_id"])
        self.assertEqual(self.db.query("SELECT audit_id FROM audit_events WHERE event_type=?", (fh.STARTED,))[0][0], moved[0]["started"])
        self.accept_again_says_nothing_to_accept()
        self.assert_clean(imported=True)

    def accept_again_says_nothing_to_accept(self) -> None:
        """A repeat of a finished move says there is nothing to accept and writes nothing more."""
        before = (len(self.audits(fh.STARTED)), len(self.audits(fh.MOVED)))
        with self.assertRaisesRegex(fi.FolderImportError, r"already on the managed copy's main.*Nothing was moved"):
            self.accept()
        self.assertEqual(before, (len(self.audits(fh.STARTED)), len(self.audits(fh.MOVED))))

    def test_a_reset_and_new_commit_moves_too_and_the_old_commits_survive_garbage_collection(self) -> None:
        old = self.imported()
        older = git(self.managed(), "rev-parse", old + "~1").decode().strip()
        new = self.reset_and_redo()
        self.accept()
        self.checked_out(new)
        self.collect_garbage()
        for commit in (old, older):
            git(self.managed(), "cat-file", "-e", commit + "^{commit}")
        self.assertEqual([old], git(self.managed(), "for-each-ref", "--format=%(objectname)", fi.KEPT_PREFIX).decode().split())
        git(self.managed(), "merge-base", "--is-ancestor", old, fi.KEPT_PREFIX + old)

    def test_git_started_after_a_first_import_without_it_moves_to_the_new_history_and_a_later_request_imports_from_it(self) -> None:
        self.put(self.ana_dir, "a.txt", b"plain\n")
        first = self.confirm(self.plan())
        old = first["commit"]
        git(self.ana_dir, "init", "-q", "-b", "main")
        git(self.ana_dir, "add", "-A")
        new = self.commit(None, "git started")
        with self.assertRaises(fi.FolderImportError):
            self.plan(created_at=LATER)
        self.assertEqual("DIVERGED", self.facts()["relation"])
        self.accept()
        self.checked_out(new)
        self.assertTrue(self.plan(created_at=LATER)["unchanged"], "the folder is now what the managed copy holds")
        self.put(self.ana_dir, "b.txt", b"next\n")
        git(self.ana_dir, "add", "-A")
        child = self.commit(None, "next")
        self.confirm(self.plan(created_at=LATER))
        self.assertEqual(child, self.main())
        self.assertEqual(new, git(self.managed(), "rev-parse", "main~1").decode().strip(), "a descending commit moves it on from the accepted one")
        self.assertEqual(old, git(self.managed(), "rev-parse", fi.KEPT_PREFIX + old).decode().strip())

    def test_a_later_normal_request_after_an_amend_imports_from_the_new_main(self) -> None:
        self.imported()
        new = self.amend()
        self.accept()
        self.put(self.ana_dir, "c.txt", b"three\n")
        git(self.ana_dir, "add", "-A")
        child = self.commit(None, "three")
        self.confirm(self.plan(created_at=LATER))
        self.assertEqual((child, new), (self.main(), git(self.managed(), "rev-parse", "main~1").decode().strip()))
        self.assertEqual(3, len(self.audits("FOLDER_IMPORTED")), "first, second and the one after the move")

    def test_two_moves_keep_both_old_histories(self) -> None:
        old = self.imported()
        middle = self.amend()
        self.accept()
        self.put(self.ana_dir, "z.txt", b"z\n")
        git(self.ana_dir, "add", "-A")
        git(self.ana_dir, *IDENT, "commit", "-q", "--amend", "-m", "amended again")
        latest = self.head()
        self.accept(latest, "rewritten once more")
        self.checked_out(latest)
        self.assertEqual(sorted([old, middle]), sorted(git(self.managed(), "for-each-ref", "--format=%(objectname)", fi.KEPT_PREFIX).decode().split()))
        self.assertEqual(2, len(self.audits(fh.MOVED)))

    def test_no_git_names_the_persons_folder_and_hooks_and_configuration_planted_in_it_never_run(self) -> None:
        self.imported()
        self.amend()
        marker = HostileRepositoryTests.plant(self)      # type: ignore[arg-type]
        before = self.snapshot()
        calls: list[tuple[list[str], str | None]] = []
        real_run, real_popen = subprocess.run, subprocess.Popen

        def run(command: Any, *args: Any, **kwargs: Any) -> Any:
            calls.append(([str(item) for item in command], str(kwargs.get("cwd")) if kwargs.get("cwd") else None))
            return real_run(command, *args, **kwargs)

        def popen(command: Any, *args: Any, **kwargs: Any) -> Any:
            calls.append(([str(item) for item in command], str(kwargs.get("cwd")) if kwargs.get("cwd") else None))
            return real_popen(command, *args, **kwargs)

        commit = self.head()
        with mock.patch.object(subprocess, "run", run), mock.patch.object(subprocess, "Popen", popen):
            self.facts()
            self.accept(commit)
        self.assertFalse(marker.exists(), "no planted command ran")
        self.assertEqual(before, self.snapshot())
        self.assertGreater(len(calls), 20, "the spy saw Git run")
        self.assertTrue(any("update-ref" in command and fi.KEPT_PREFIX in " ".join(command) for command, _ in calls))
        for command, cwd in calls:
            self.assertEqual("git", command[0])
            self.assertFalse(any(self.path in item for item in command), command)
            self.assertFalse(cwd is not None and self.path in cwd, cwd)


# ====================================================================================================== refusals
class RefusalTests(HistoryWorld):
    def test_a_folder_without_git(self) -> None:
        self.put(self.ana_dir, "a.txt", b"plain\n")
        self.confirm(self.plan())
        self.assertEqual("NO_GIT", self.facts()["relation"])
        self.refuses(r"no Git repository.*no history to accept", commit="a" * 40)

    def test_head_already_the_managed_main(self) -> None:
        self.imported()
        self.assertEqual("SAME", self.facts()["relation"])
        self.refuses(r"already on the managed copy's main")

    def test_a_head_that_builds_on_the_managed_main_is_for_a_normal_request(self) -> None:
        self.imported()
        self.put(self.ana_dir, "c.txt", b"three\n")
        git(self.ana_dir, "add", "-A")
        self.commit(None, "three")
        self.assertEqual("DESCENDS", self.facts()["relation"])
        self.refuses(r"builds on the managed copy's main.*not needed.*A normal request imports it")

    def test_a_commit_that_is_not_the_head_and_one_that_is_not_a_full_id(self) -> None:
        self.imported()
        new = self.amend()
        self.refuses(r"--commit " + "b" * 40 + r" is not the commit .* is on now \(" + new + r"\).*folder history", commit="b" * 40)
        self.refuses(r"--commit must be the full 40-character commit id", commit=new[:12])
        self.refuses(r"--commit must be the full 40-character commit id", commit="not-a-commit-id")

    def test_a_reason_is_needed_and_is_one_line(self) -> None:
        self.imported()
        self.amend()
        for reason in ("", "   ", "two\nlines", "x" * (fh.MAX_REASON + 1)):
            with self.subTest(reason[:12]):
                self.refuses(r"A reason of 1 to 500 characters", reason=reason)

    def test_an_open_step_refuses_naming_up_to_eight(self) -> None:
        self.imported()
        self.amend()
        for index in range(10):
            self.collect("RUNNING", f"T{index:02d}")
        self.collect("CANCELED", "DONE1")
        self.refuses(r"10 steps of this folder are still open: T00 \(RUNNING\); T01 \(RUNNING\).*T07 \(RUNNING\); and 2 more.*Cancel those steps, or write the approved ones")
        listed = self.facts()
        self.assertEqual(8, len(listed["open_steps"]))
        self.assertEqual(2, listed["open_steps_more"])
        self.assertIn("10 open steps would refuse that now", listed["summary"])

    def test_every_task_state_is_counted_open_unless_it_is_terminal(self) -> None:
        self.imported()
        names = [item.value for item in states.TaskState]
        for index, name in enumerate(names):
            self.collect(name, f"S{index:02d}")
        found = dict(fh.open_steps(self.controller, fi.folder_repository_id(self.path)))
        terminal = {item.value for item in states.TERMINAL_STATES}
        self.assertEqual(len(names), len(found) + len(terminal), "every state was judged, and a state that is added counts as open")
        self.assertEqual(sorted(names), sorted([*found.values(), *terminal]))
        self.assertFalse(terminal & set(found.values()))
        self.assertEqual({"HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED"}, {"HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED"} & set(found.values()), "a review state with no write is open")

    def test_an_edited_managed_copy_is_refused_before_anything_is_recorded(self) -> None:
        self.imported()
        self.amend()
        (self.managed() / "a.txt").write_bytes(b"edited by hand\n")
        before, snapshot = self.main(), self.snapshot()
        with self.assertRaisesRegex(fi.FolderImportError, r"has files that were edited.*Nothing was moved"):
            self.accept()
        self.assertEqual((before, snapshot, [], b"edited by hand\n"), (self.main(), self.snapshot(), self.audits(fh.STARTED), (self.managed() / "a.txt").read_bytes()))

    def test_a_folder_never_imported_another_persons_viewer_and_a_listing_that_lost_the_folder(self) -> None:
        self.repo()
        with self.assertRaisesRegex(fi.FolderImportError, r"has not been imported.*Nothing was moved"):
            self.accept(commit=self.head())
        self.confirm(self.plan())
        self.amend()
        with self.assertRaises(wf.WritableFolderError):
            self.accept(viewer=self.as_bob)
        with self.assertRaises(wf.WritableFolderError):
            fh.accept(self.controller, self.path, (), self.workstation, commit=self.head(), reason="why", actor="admin")
        self.assertEqual([], self.audits(fh.STARTED))

    def test_the_lock_held_refuses_and_a_later_import_refuses_while_it_is_held(self) -> None:
        old = self.imported()
        self.put(self.ana_dir, "c.txt", b"three\n")
        git(self.ana_dir, "add", "-A")
        self.commit(None, "three")
        plan = self.plan(created_at=LATER)
        with fs._locked(self.copies, fi.folder_repository_id(self.path)):
            with self.assertRaisesRegex(fi.FolderImportError, r"running now.*so nothing was imported.*Nothing in the folder was touched.*try again"):
                self.confirm(plan)
            with self.assertRaisesRegex(fi.FolderImportError, r"running now.*so nothing was moved"):
                self.accept(commit=self.head())
        self.assertEqual(old, self.main(), "nothing moved")
        self.assertEqual([], self.audits(fh.STARTED))
        self.confirm(plan)      # (free again: the same plan imports)
        self.assertEqual(self.head(), self.main())

    def test_an_import_cannot_interleave_with_a_move_between_its_own_steps(self) -> None:
        self.imported()
        self.put(self.ana_dir, "c.txt", b"three\n")
        git(self.ana_dir, "add", "-A")
        self.commit(None, "three")
        plan = self.plan(created_at=LATER)
        new = self.reset_and_redo(2)      # (a plan made before the move: the folder is then on other history, and the plan refuses)
        seen: list[str] = []

        def try_import() -> None:
            try:
                self.confirm(plan)
            except fi.FolderImportError as exc:
                seen.append(str(exc))

        with self.inject(("read-tree",), then=try_import, after=False), self.assertRaises(Crash):
            self.accept()
        self.assertEqual(1, len(seen))
        self.assertRegex(seen[0], r"running now.*so nothing was imported")
        self.collect_garbage()
        self.accept()
        self.checked_out(new)
        with self.assertRaises(fi.FolderChanged):
            self.confirm(plan)      # (and a plan made before the move refuses as the managed copy moved)


# ====================================================================================================== crashes
class CrashTests(HistoryWorld):
    def crash_then_repeat(self, needle: tuple[str, ...], *, after: bool, expect_main: str) -> tuple[str, str]:
        old = self.imported()
        new = self.amend()
        with self.inject(needle, after=after), self.assertRaises(Crash):
            self.accept()
        self.assertEqual(1, len(self.audits(fh.STARTED)))
        self.assertEqual([], self.audits(fh.MOVED))
        self.assertEqual(old if expect_main == "old" else new, self.main())
        self.collect_garbage()
        git(self.managed(), "cat-file", "-e", old + "^{commit}")
        cut = self.facts()
        self.assertEqual((old, new), (cut["cut_short"]["from"], cut["cut_short"]["to"]), "the history command shows the trace")
        again = self.accept()
        self.assertEqual("MOVED", again["status"])
        self.checked_out(new)
        self.assertEqual(1, len(self.audits(fh.STARTED)), "the repeat finishes the same move")
        self.assertEqual(1, len(self.audits(fh.MOVED)))
        self.assertEqual(old, git(self.managed(), "rev-parse", fi.KEPT_PREFIX + old).decode().strip())
        self.assertEqual("", git(self.managed(), "for-each-ref", "refs/forgecommand/history-incoming/").decode())
        self.assertEqual(None, self.facts()["cut_short"])
        return old, new

    def test_a_crash_before_the_kept_ref_is_finished_by_a_repeat(self) -> None:
        self.crash_then_repeat(("update-ref", fi.KEPT_PREFIX), after=False, expect_main="old")

    def test_a_crash_after_the_kept_ref_is_finished_by_a_repeat(self) -> None:
        self.crash_then_repeat(("update-ref", fi.KEPT_PREFIX), after=True, expect_main="old")

    def test_a_crash_after_the_working_tree_and_index_but_before_main_is_finished_by_a_repeat(self) -> None:
        self.crash_then_repeat(("read-tree",), after=True, expect_main="old")

    def test_a_crash_after_update_ref_and_before_moved_writes_one_moved_on_repeat_and_a_second_repeat_says_already_there(self) -> None:
        old, new = self.crash_then_repeat(("update-ref", "refs/heads/main"), after=True, expect_main="new")
        row = self.audits(fh.MOVED)[0]
        self.assertEqual((old, new, True), (row["from"], row["to"], row["resumed"]))
        with self.assertRaisesRegex(fi.FolderImportError, r"already on the managed copy's main"):
            self.accept()
        self.assertEqual(1, len(self.audits(fh.MOVED)))

    def test_a_partial_tree_with_an_untracked_file_in_the_way_finishes_on_repeat(self) -> None:
        old = self.imported()
        new = self.amend()
        with self.inject(("read-tree",), after=False), self.assertRaises(Crash):
            self.accept()
        managed = self.managed()      # (what a cut-short ``read-tree`` leaves: some files already the new commit's, the index still the old one, and a new file the index does not know)
        (managed / "a.txt").write_bytes(b"two amended\n")
        (managed / "new").mkdir()
        (managed / "new" / "added.txt").write_bytes(b"adde")
        self.assertEqual(old, self.main())
        self.collect_garbage()
        self.accept()
        self.checked_out(new)
        self.assertEqual(b"added\n", (managed / "new" / "added.txt").read_bytes())
        self.assertEqual(1, len(self.audits(fh.MOVED)))

    def test_a_repeat_for_a_different_commit_is_a_new_move_that_closes_the_old_trace(self) -> None:
        old = self.imported()
        self.amend()
        with self.inject(("read-tree",), after=False), self.assertRaises(Crash):
            self.accept()
        newer = self.reset_and_redo()
        self.accept(newer, "changed my mind")
        self.checked_out(newer)
        self.assertEqual(2, len(self.audits(fh.STARTED)))
        self.assertEqual([(old, newer)], [(row["from"], row["to"]) for row in self.audits(fh.MOVED)])
        self.assertEqual(None, self.facts()["cut_short"], "the move from the same main closed both traces")

    def test_a_move_whose_main_was_changed_under_it_fails_the_compare_and_swap_and_puts_the_files_back(self) -> None:
        old = self.imported()
        self.amend()
        stray = git(self.managed(), *IDENT, "commit-tree", "-m", "stray", old + "^{tree}", "-p", old).decode().strip()

        def move_main() -> None:
            git(self.managed(), "update-ref", "refs/heads/main", stray, old)

        with self.inject(("read-tree",), after=True, then=move_main, crash=False), self.assertRaisesRegex(fi.FolderImportError, r"stopped part way.*Run the same command again"):
            self.accept()
        self.assertEqual(stray, self.main(), "the compare and swap refused: main is what the other act made it")
        self.assertEqual(b"two\n", (self.managed() / "a.txt").read_bytes(), "the files were put back")


# ====================================================================================================== a result on dropped history
class DroppedHistoryTests(BundleWorld):
    def moved_world(self) -> dict[str, str]:
        """The folder is on ``R``, an amended copy of the old tip ``B1`` (they share the parent ``P``); the managed copy kept ``B1`` and its ``main`` is ``R``.  Returns the commits."""
        self.git_folder({"a.txt": b"p\n", "keep.txt": b"keep\n"})
        parent = self.base
        old = self.commit({"a.txt": ("100644", b"old tip\n"), "keep.txt": ("100644", b"keep\n")}, parent)
        new = self.commit({"a.txt": ("100644", b"new tip\n"), "keep.txt": ("100644", b"keep\n")}, parent)
        git(self.checkout, "update-ref", "refs/heads/main", new)
        found = git(self.checkout, "for-each-ref", "--points-at", new, "--format=%(refname)").decode().split()
        git(self.folder, "fetch", "-q", "--update-head-ok", str(self.checkout), f"{found[0]}:refs/heads/main")
        git(self.folder, "reset", "-q")
        return {"parent": parent, "old": old, "new": new}

    def keep(self, old: str) -> None:
        git(self.checkout, "update-ref", fi.KEPT_PREFIX + old, old)

    def task_on(self, name: str, base: str, entries: dict[str, Entry]) -> str:
        candidate = self.commit(entries, base)
        self.task = name
        self.controller.add_task(task_id=name, repository_id=FOLDER, objective="change the folder", risk_class="LOW")
        self.attempt_of(name, 1, base, candidate)
        self.to_decision(name)
        self.approve(name)
        return candidate

    def plan_of_task(self, name: str) -> fw.WritePlan:
        return fw.plan_write(self.controller, name, self.folders, self.viewer)

    def test_before_the_move_a_result_on_the_old_tip_would_hand_over_with_the_shared_parent_as_prerequisite(self) -> None:
        commits = self.moved_world()
        self.task_on("X1", commits["old"], {"a.txt": ("100644", b"old tip, more\n"), "keep.txt": ("100644", b"keep\n")})
        plan = self.plan_of_task("X1")
        self.assertEqual("BUNDLE", plan.route)
        self.assertEqual("DONE", self.hand(plan).state, "the control: without a kept ref nothing refuses it, which is the hole")

    def test_a_result_on_the_old_tip_is_refused_at_plan_write_naming_the_step_and_records_nothing(self) -> None:
        commits = self.moved_world()
        self.keep(commits["old"])
        self.task_on("X1", commits["old"], {"a.txt": ("100644", b"old tip, more\n"), "keep.txt": ("100644", b"keep\n")})
        before = self.recorded()
        with self.assertRaisesRegex(fw.FolderWriteRefused, r"The step X1 was built on history that the folder's history left behind.*" + commits["old"][:12] + r".*Nothing was written to the folder and nothing was recorded.*describe the work again"):
            self.plan_of_task("X1")
        self.assertEqual(before, self.recorded())

    def test_a_plan_made_before_the_move_is_refused_again_under_the_lock_in_carry_out(self) -> None:
        commits = self.moved_world()
        self.task_on("X1", commits["old"], {"a.txt": ("100644", b"old tip, more\n"), "keep.txt": ("100644", b"keep\n")})
        plan = self.plan_of_task("X1")
        self.keep(commits["old"])      # (the move happens between the plan and the hand-over)
        before = self.recorded()
        with self.assertRaisesRegex(fw.FolderWriteRefused, r"The step X1 was built on history that the folder's history left behind"):
            self.hand(plan)
        self.assertEqual(before, self.recorded())
        self.assertEqual([], self.scratch_left())
        self.assertEqual([], self.bundle_names())

    def test_a_result_on_the_new_history_and_a_dependent_step_on_no_moved_history_still_write(self) -> None:
        commits = self.moved_world()
        self.keep(commits["old"])
        first = self.task_on("A1", commits["new"], {"a.txt": ("100644", b"new tip, then A\n"), "keep.txt": ("100644", b"keep\n")})
        self.assertEqual("DONE", self.hand(self.plan_of_task("A1")).state)
        self.task_on("B1", first, {"a.txt": ("100644", b"new tip, then B\n"), "keep.txt": ("100644", b"keep\n")})      # (a dependent step: its base is another step's result, not the managed main)
        self.assertNotEqual(first, self.main_of_checkout())
        given = self.hand(self.plan_of_task("B1"))
        self.assertEqual("DONE", given.state, given.report)

    def main_of_checkout(self) -> str:
        return git(self.checkout, "rev-parse", "refs/heads/main").decode().strip()

    def test_open_steps_count_an_approved_step_until_it_is_written_and_hand_overs_are_listed(self) -> None:
        commits = self.moved_world()
        self.task_on("A1", commits["new"], {"a.txt": ("100644", b"new tip, then A\n"), "keep.txt": ("100644", b"keep\n")})
        self.assertEqual([("A1", "HUMAN_APPROVAL_REQUIRED")], fh.open_steps(self.controller, FOLDER))
        self.assertEqual([], fh.handovers(self.controller, FOLDER))
        given = self.hand(self.plan_of_task("A1"))
        self.assertEqual("DONE", given.state)
        self.assertEqual([], fh.open_steps(self.controller, FOLDER), "approved and written: closed")
        self.assertEqual([(given.write_id, "A1")], fh.handovers(self.controller, FOLDER))


# ====================================================================================================== the door
class CutShortStuckTests(HistoryWorld):
    """A move cut short, then the folder came to rest on ``main`` or on a commit that builds on it: the command finishes the move (a normal import refuses the half-moved copy as edited)."""

    def cut_short(self) -> str:
        old = self.imported()
        self.amend()
        with self.inject(("read-tree",), after=False), self.assertRaises(Crash):
            self.accept()
        (self.managed() / "a.txt").write_bytes(b"two amended\n")      # (a partly updated working tree)
        return old

    def test_a_folder_that_moved_on_to_a_descendant_of_main_finishes_the_cut_short_move(self) -> None:
        old = self.cut_short()
        git(self.ana_dir, "reset", "-q", "--hard", old)
        self.put(self.ana_dir, "c.txt", b"three\n")
        git(self.ana_dir, "add", "-A")
        head = self.commit(None, "three")
        facts = self.facts()
        self.assertEqual("DESCENDS", facts["relation"])
        self.assertIn(f"forgecommand folder accept-history {self.path} --commit {head}", facts["summary"])
        self.assertIn("cut short", facts["summary"])
        self.assertNotIn("a normal request imports it, and there is nothing to accept", facts["summary"])
        self.collect_garbage()
        self.assertEqual("MOVED", self.accept()["status"])
        self.checked_out(head)
        self.assertEqual(None, self.facts()["cut_short"])
        self.put(self.ana_dir, "d.txt", b"four\n")
        git(self.ana_dir, "add", "-A")
        self.commit(None, "four")
        self.confirm(self.plan(created_at="2026-07-03T00:00:00Z"))      # (a normal later import now succeeds)
        self.assertEqual(self.head(), self.main())

    def test_a_folder_that_came_back_to_main_finishes_the_cut_short_move(self) -> None:
        old = self.cut_short()
        git(self.ana_dir, "reset", "-q", "--hard", old)
        facts = self.facts()
        self.assertEqual(("SAME", True), (facts["relation"], facts["cut_here"]))
        self.assertIn("cut short", facts["summary"])
        self.collect_garbage()
        done = self.accept()
        self.assertEqual(("MOVED", old, old), (done["status"], done["from"], done["to"]))
        self.checked_out(old)
        self.assertEqual(None, self.facts()["cut_short"])
        self.assertEqual(old, self.main())

    def test_without_a_cut_short_move_both_still_refuse(self) -> None:
        self.imported()
        self.assertEqual(False, self.facts()["cut_here"])
        self.refuses(r"already on the managed copy's main")
        self.put(self.ana_dir, "c.txt", b"three\n")
        git(self.ana_dir, "add", "-A")
        self.commit(None, "three")
        self.refuses(r"A normal request imports it")


class PlainOutputTests(HistoryWorld):
    def test_plain_output_shows_the_whole_summary_the_full_ids_and_what_stays(self) -> None:
        self.imported()
        head = self.amend()
        facts = json.loads(json.dumps(self.facts(), default=str))
        out = io.StringIO()
        with mock.patch.dict("os.environ", {"FORGECOMMAND_OUTPUT": "plain"}), contextlib.redirect_stdout(out), \
                mock.patch("forgecommand.cli._readable_database"), mock.patch.object(fh, "history", return_value=facts), \
                mock.patch("forgecommand.cli._runtime_components", return_value=(None, mock.MagicMock(), None)), mock.patch("forgecommand.intents.local_principal"), \
                mock.patch("forgecommand.request_authority.Viewer"), mock.patch("forgecommand.config.Settings.from_root", return_value=mock.MagicMock(database="/nonexistent/x.db")):
            code = cli.main(["--root", str(self.controller.settings.runtime_dir), "folder", "history", self.path])
        self.assertEqual(0, code, out.getvalue())
        text = out.getvalue()
        for words in (head, facts["main"], "folder accept-history", "A clean start", "Nothing is sent anywhere", "--commit " + head):
            self.assertIn(words, text)


class DoorTests(HistoryWorld):
    def test_no_route_intent_or_page_reaches_the_command(self) -> None:
        reach = re.compile(r"import folder_history|from \.folder_history|forgecommand\.folder_history|accept-history|accept_history|folder\.history")
        found = sorted(str(item.relative_to(ROOT)) for item in (ROOT / "src" / "forgecommand").rglob("*")
                       if item.is_file() and item.suffix in {".py", ".js", ".html", ".json", ".css"} and reach.search(item.read_text(errors="replace")))
        self.assertEqual(["src/forgecommand/cli.py", "src/forgecommand/folder_history.py", "src/forgecommand/render.py"], found)      # (render.py only words the two results)
        from forgecommand import intents
        self.assertFalse([name for name in vars(intents) if "history" in name.lower() and "folder" in name.lower()])

    def test_the_two_verbs_parse_and_the_documented_example_is_the_command(self) -> None:
        parser = cli.build_parser()
        shown = parser.parse_args(["folder", "history", "/srv/example/ana"])
        self.assertEqual(("folder", "history", "/srv/example/ana"), (shown.command, shown.folder_command, shown.path))
        moved = parser.parse_args(["folder", "accept-history", "/srv/example/ana", "--commit", "a" * 40, "--reason", "rewritten", "--yes"])
        self.assertEqual(("accept-history", "a" * 40, "rewritten", True), (moved.folder_command, moved.commit, moved.reason, moved.yes))
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                parser.parse_args(["folder", "accept-history", "/srv/example/ana"])      # (the commit and the reason are required)
        text = (ROOT / "docs" / "operations" / "README.md").read_text()
        lines = [line.strip() for line in text.splitlines() if line.strip().startswith("forgecommand folder ")]
        self.assertEqual(2, len(lines), lines)
        for line in lines:
            args = parser.parse_args(shlex.split(line)[1:])
            self.assertEqual("folder", args.command)

    def test_the_words_of_the_history_say_what_stays(self) -> None:
        self.imported()
        self.amend()
        summary = self.facts()["summary"]
        for words in ("The old commits stay in the managed copy on this machine", "no command here purges them", "rotate anything the rewrite removed", "linked worktrees", "a new listed path",
                      "Nothing is sent anywhere", "no cloud grant changes", "brings the old commits back", "forgecommand folder accept-history " + self.path + " --commit " + self.head()):
            self.assertIn(words, summary)
        self.assertEqual([fh.STAYS_WORDS], fh.plan_lines(self.facts(), self.head(), "why")[-1:])
        self.assertTrue(fh.SCRATCH_LABEL.startswith(".folder-import-"), "the import's sweep at start removes what a crash left")
