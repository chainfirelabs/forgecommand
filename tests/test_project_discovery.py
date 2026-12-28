"""FC-M2P2-PX1h-2b-i: reading an existing checkout's Git metadata without Git and without the controller opening the person's files (contract F3, F7, F3r2-F3r5).

Real temporary folders; the reading happens in a real child process.  The blocked-child tests make the child sleep through the module's test seam; the stuck-child tests make the reaper
believe a killed child was not reaped (the one thing a test cannot produce for real: a child stuck in the kernel).
"""
from __future__ import annotations

import builtins
import hashlib
import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import model_change as mc
from forgecommand import project_discovery as pd
from forgecommand.checkout_layout import SCHEME_CODE

SHA_A, SHA_B = "a" * 40, "b" * 40
BLOCK = "import time\ntime.sleep(60)\n"


def write(path: Path, data: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode() if isinstance(data, str) else data)


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="pd-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "root"
        self.root.mkdir()
        self.root_text = str(self.root)
        self.addCleanup(self.settle)

    def settle(self) -> None:
        pd._CHILD_PRELUDE = ""
        deadline = time.monotonic() + 10
        while pd.active_children() and time.monotonic() < deadline:
            time.sleep(0.05)

    def repo(self, name: str = "proj", *, head: str = "ref: refs/heads/main\n", config: str = '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://example.test/team/app.git\n',
             main: str | None = SHA_A, parent: Path | None = None) -> Path:
        folder = (parent or self.root) / name
        git = folder / ".git"
        (git / "objects").mkdir(parents=True)
        (git / "refs" / "heads").mkdir(parents=True)
        write(git / "HEAD", head)
        write(git / "config", config)
        if main is not None:
            write(git / "refs" / "heads" / "main", main + "\n")
        return folder

    def refused(self, parts: list[str], code: str | None = None, root: str | None = None, deadline: float = pd.DEADLINE_SECONDS) -> str:
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            pd.discover(root or self.root_text, parts, deadline=deadline)
        if code is not None:
            self.assertEqual(code, caught.exception.code, str(caught.exception))
        return str(caught.exception)


class ReadsTests(World):
    def test_a_plain_clone_is_read_by_loose_refs(self) -> None:
        config = ('[core]\n\tbare = false\n[remote "origin"]\n\turl = https://example.test/team/app.git\n\tpushurl = ssh://git@example.test/team/app.git\n'
                  '[remote "backup"]\n\turl = git@example.test:team/app.git\n')
        folder = self.repo(config=config)
        git = folder / ".git"
        write(git / "refs" / "remotes" / "origin" / "HEAD", "ref: refs/remotes/origin/trunk\n")
        write(git / "refs" / "remotes" / "origin" / "trunk", SHA_B + "\n")
        found = pd.discover(self.root_text, ["proj"])
        self.assertTrue(found.has_git)
        self.assertEqual("main", found.head_branch)
        self.assertEqual(SHA_A, found.head_sha)
        self.assertEqual("trunk", found.origin_default_branch)
        self.assertEqual({"origin": ["https://example.test/team/app.git", "ssh://git@example.test/team/app.git"], "backup": ["git@example.test:team/app.git"]}, found.remotes)
        self.assertEqual(hashlib.sha256(config.encode()).hexdigest(), found.config_sha256)
        for name, path in (("root", self.root), ("folder", folder), ("git_dir", git)):
            stat = path.stat()
            self.assertEqual((stat.st_dev, stat.st_ino), getattr(found, name))
        binding = found.binding()
        self.assertEqual(list(found.folder), binding["checkout_dev_ino"])
        self.assertEqual(found.config_sha256, binding["git_config_sha256"])
        self.assertEqual(["backup", "origin"], list(binding["remotes"]))  # type: ignore[call-overload]

    def test_packed_refs_are_streamed_for_head_and_the_origin_default(self) -> None:
        folder = self.repo(main=None)
        git = folder / ".git"
        write(git / "packed-refs", f"# pack-refs with: peeled fully-peeled sorted \n{SHA_B} refs/heads/dev\n{SHA_A} refs/heads/main\n^{SHA_B}\n{SHA_B} refs/remotes/origin/main\n")
        write(git / "refs" / "remotes" / "origin" / "HEAD", "ref: refs/remotes/origin/main\n")
        found = pd.discover(self.root_text, ["proj"])
        self.assertEqual(("main", SHA_A, "main"), (found.head_branch, found.head_sha, found.origin_default_branch))

    def test_an_unborn_branch_and_a_detached_head(self) -> None:
        self.repo("unborn", main=None)
        found = pd.discover(self.root_text, ["unborn"])
        self.assertEqual(("main", None), (found.head_branch, found.head_sha))
        self.repo("detached", head=SHA_B + "\n")
        found = pd.discover(self.root_text, ["detached"])
        self.assertEqual((None, SHA_B), (found.head_branch, found.head_sha))

    def test_a_folder_with_no_git_reads_nothing_else(self) -> None:
        (self.root / "plain").mkdir()
        write(self.root / "plain" / "notes.txt", "x")
        found = pd.discover(self.root_text, ["plain"])
        self.assertFalse(found.has_git)
        self.assertIsNone(found.git_dir)
        self.assertIsNone(found.config_sha256)
        self.assertEqual({}, found.remotes)
        self.assertIsNone(found.binding()["git_dir_dev_ino"])
        self.assertEqual(self.root.stat().st_ino, found.root[1])

    def test_nested_folders_are_walked_one_name_at_a_time(self) -> None:
        self.repo("deep", parent=self.root / "a" / "b")
        found = pd.discover(self.root_text, ["a", "b", "deep"])
        self.assertEqual("main", found.head_branch)

    def test_the_controller_process_opens_nothing_below_the_location(self) -> None:
        self.repo()
        seen: list[str] = []
        real_open, real_os_open, real_stat, real_lstat, real_listdir, real_scandir = builtins.open, os.open, os.stat, os.lstat, os.listdir, os.scandir

        def watch(real):  # type: ignore[no-untyped-def]
            def inner(path, *args, **kwargs):  # type: ignore[no-untyped-def]
                if isinstance(path, (str, bytes, os.PathLike)) and self.root_text in os.fsdecode(path):
                    seen.append(os.fsdecode(path))
                return real(path, *args, **kwargs)
            return inner
        with (mock.patch.object(builtins, "open", watch(real_open)), mock.patch.object(os, "open", watch(real_os_open)), mock.patch.object(os, "stat", watch(real_stat)),
              mock.patch.object(os, "lstat", watch(real_lstat)), mock.patch.object(os, "listdir", watch(real_listdir)), mock.patch.object(os, "scandir", watch(real_scandir))):
            found = pd.discover(self.root_text, ["proj"])
        self.assertTrue(found.has_git)
        self.assertEqual([], seen)


class LayoutTests(World):
    def test_a_link_at_any_component_is_refused(self) -> None:
        self.repo("real")
        (self.root / "link").symlink_to(self.root / "real")
        self.refused(["link"], pd.CODE)
        (self.root / "a").mkdir()
        (self.root / "a" / "inner").symlink_to(self.root / "real")
        self.refused(["a", "inner"], pd.CODE)
        (self.root / "viaparent").symlink_to(self.root / "a")
        self.refused(["viaparent", "x"], pd.CODE)

    def test_the_location_itself_must_not_be_a_link(self) -> None:
        self.repo("real")
        alias = self.tmp / "alias"
        alias.symlink_to(self.root)
        self.refused(["real"], pd.CODE, str(alias))
        self.refused(["real"], pd.CODE, str(self.tmp / "absent"))

    def test_a_missing_folder_is_refused_in_words(self) -> None:
        text = self.refused(["nothing"], pd.CODE)
        self.assertIn("'nothing'", text)
        self.assertIn("does not exist", text)

    def test_a_link_or_a_file_at_dot_git_is_refused(self) -> None:
        self.repo("real")
        folder = self.root / "linked"
        folder.mkdir()
        (folder / ".git").symlink_to(self.root / "real" / ".git")
        self.refused(["linked"], pd.CODE)
        gitfile = self.root / "worktree"
        gitfile.mkdir()
        write(gitfile / ".git", "gitdir: /elsewhere\n")
        self.refused(["worktree"], pd.CODE)

    def test_names_that_are_not_plain_are_refused_before_anything_is_opened(self) -> None:
        self.repo()
        for parts in (["proj", ".."], [".."], ["."], [""], ["/"], ["a/b"], ["proj\0"], ["x" * 256]):
            with self.subTest(parts=parts):
                self.refused(parts, pd.CODE)
        with self.assertRaises(mc.ModelChangeRefusal):
            pd.discover("relative/root", ["proj"])
        with self.assertRaises(mc.ModelChangeRefusal):
            pd.discover(self.root_text, ["a"] * 33)

    def test_shared_metadata_is_refused(self) -> None:
        for name, make in (("commondir", lambda git: write(git / "commondir", "../other\n")),
                           ("alternates", lambda git: write(git / "objects" / "info" / "alternates", "/elsewhere/objects\n")),
                           ("worktreecfg", lambda git: write(git / "config.worktree", "[core]\n"))):
            with self.subTest(name=name):
                folder = self.repo(name)
                make(folder / ".git")
                self.assertIn("exists, so this checkout", self.refused([name], pd.CODE))

    def test_a_link_in_place_of_objects_is_refused(self) -> None:
        folder = self.repo("odd")
        shutil.rmtree(folder / ".git" / "objects")
        (folder / ".git" / "objects").symlink_to(self.tmp)
        self.refused(["odd"], pd.CODE)

    def test_refused_configuration_keys(self) -> None:
        for name, config in (("fsmonitor", "[core]\n\tfsmonitor = /tmp/evil-program\n"), ("include", "[include]\n\tpath = /tmp/evil-file\n"), ("credential", "[credential]\n\thelper = store\n"),
                             ("ssh", "[core]\n\tsshCommand = /tmp/evil-ssh\n"), ("filter", '[filter "x"]\n\tclean = /tmp/evil-clean\n')):
            with self.subTest(name=name):
                self.repo(name, config=config)
                text = self.refused([name], pd.CODE)
                self.assertNotIn("/tmp/evil", text)

    def test_an_unreadable_configuration_is_refused(self) -> None:
        self.repo("garbage", config="this is not a config\n")
        self.refused(["garbage"], pd.CODE)
        self.repo("bytes", config="")
        write(self.root / "bytes" / ".git" / "config", b"\xff\xfe[core]\n")
        self.refused(["bytes"], pd.CODE)

    def test_insteadof_rewrites_are_refused_and_not_echoed(self) -> None:
        token = "ghp_SECRETTOKEN123"
        for name, config in (("instead", f'[url "https://{token}@example.test/"]\n\tinsteadOf = https://example.test/\n'),
                             ("pushinstead", f'[url "https://deploy:{token}@example.test/"]\n\tpushInsteadOf = https://example.test/\n[remote "origin"]\n\turl = https://example.test/a.git\n'),
                             ("plain", '[url "https://example.test/mirror/"]\n\tinsteadOf = https://example.test/\n')):
            with self.subTest(name=name):
                self.repo(name, config=config)
                text = self.refused([name], pd.CODE)
                self.assertIn("rewrites remote addresses", text)
                self.assertNotIn(token, text)
                self.assertNotIn("mirror", text)

    def test_credentials_in_remotes_are_refused_and_hidden(self) -> None:
        for name, url in (("userinfo", "https://alice:hunter2secret@example.test/a.git"), ("tokenonly", "https://hunter2secret@example.test/a.git"),
                          ("pct", "https://alice%40corp:hunter2secret@example.test/a.git"), ("pct2", "https://%68unter2secret@example.test/a.git"),
                          ("sshpw", "ssh://git:hunter2secret@example.test/a.git")):
            with self.subTest(name=name):
                self.repo(name, config=f'[remote "origin"]\n\turl = {url}\n')
                text = self.refused([name], SCHEME_CODE)
                self.assertNotIn("hunter2secret", text)
                self.assertNotIn("alice", text)
        for name, url in (("local", "/srv/private/a.git"), ("ext", "ext::sh -c true"), ("filescheme", "file:///srv/a.git")):
            with self.subTest(name=name):
                self.repo(name, config=f'[remote "origin"]\n\turl = {url}\n')
                self.refused([name], SCHEME_CODE)
        self.repo("scp", config='[remote "origin"]\n\turl = git@example.test:team/app.git\n\tpushurl = ssh://deploy@example.test/team/app.git\n')
        self.assertEqual(["git@example.test:team/app.git", "ssh://deploy@example.test/team/app.git"], pd.discover(self.root_text, ["scp"]).remotes["origin"])


class RefLimitTests(World):
    def test_head_and_loose_refs_are_bounded(self) -> None:
        self.repo("bighead", head="ref: refs/heads/" + "m" * 5000 + "\n")
        self.refused(["bighead"], pd.CODE)
        folder = self.repo("bigref")
        write(folder / ".git" / "refs" / "heads" / "main", SHA_A + "\n" + "x" * 5000)
        self.refused(["bigref"], pd.CODE)

    def test_a_configuration_over_one_mebibyte_is_refused(self) -> None:
        self.repo("bigcfg", config="[core]\n\tname = " + "x" * (1024 * 1024) + "\n")
        self.refused(["bigcfg"], pd.CODE)

    def test_packed_refs_over_eight_mebibytes_are_refused(self) -> None:
        folder = self.repo(main=None)
        line = "#" * 3999 + "\n"                        # 4000 bytes: about 2,100 lines, so the size limit (not the line count) is the one that applies
        data = line * (8 * 1024 * 1024 // len(line)) + "#" * 8 * 1024
        write(folder / ".git" / "packed-refs", data)
        self.assertGreater((folder / ".git" / "packed-refs").stat().st_size, 8 * 1024 * 1024)
        self.refused(["proj"], pd.CODE)
        write(folder / ".git" / "packed-refs", "#" * 5000)    # one line longer than any ref line
        self.refused(["proj"], pd.CODE)

    def test_packed_refs_over_a_hundred_thousand_lines_are_refused_and_a_match_stops_the_read(self) -> None:
        folder = self.repo(main=None)
        write(folder / ".git" / "packed-refs", "#\n" * 100_001)
        self.refused(["proj"], pd.CODE)
        write(folder / ".git" / "packed-refs", f"{SHA_A} refs/heads/main\n" + "#\n" * 500_000)
        self.assertEqual(SHA_A, pd.discover(self.root_text, ["proj"]).head_sha)

    def test_a_symbolic_chain_of_five_passes_and_six_is_refused(self) -> None:
        folder = self.repo("five", head="ref: refs/heads/c1\n", main=None)
        heads = folder / ".git" / "refs" / "heads"
        for number in range(1, 5):
            write(heads / f"c{number}", f"ref: refs/heads/c{number + 1}\n")
        write(heads / "c5", SHA_B + "\n")
        found = pd.discover(self.root_text, ["five"])
        self.assertEqual(("c1", SHA_B), (found.head_branch, found.head_sha))
        folder = self.repo("six", head="ref: refs/heads/c1\n", main=None)
        heads = folder / ".git" / "refs" / "heads"
        for number in range(1, 6):
            write(heads / f"c{number}", f"ref: refs/heads/c{number + 1}\n")
        write(heads / "c6", SHA_B + "\n")
        self.assertIn("more than five", self.refused(["six"], pd.CODE))

    def test_a_ref_name_of_seventeen_components_is_refused(self) -> None:
        name16 = "/".join(["refs", "heads"] + [f"d{n}" for n in range(14)])
        name17 = "/".join(["refs", "heads"] + [f"d{n}" for n in range(15)])
        self.assertEqual((16, 17), (len(name16.split("/")), len(name17.split("/"))))
        folder = self.repo("sixteen", head=f"ref: {name16}\n", main=None)
        write(folder / ".git" / name16, SHA_A + "\n")
        self.assertEqual(SHA_A, pd.discover(self.root_text, ["sixteen"]).head_sha)
        folder = self.repo("seventeen", head=f"ref: {name17}\n", main=None)
        write(folder / ".git" / name17, SHA_A + "\n")
        self.refused(["seventeen"], pd.CODE)
        long_name = "refs/heads/" + "n" * 245                       # 256 bytes
        self.repo("longname", head=f"ref: {long_name}\n", main=None)
        self.refused(["longname"], pd.CODE)

    def test_two_hundred_thousand_loose_refs_cost_nothing_because_refs_are_never_listed(self) -> None:
        folder = self.repo()
        bulk = folder / ".git" / "refs" / "heads" / "bulk"
        bulk.mkdir()
        for number in range(200_000):
            os.close(os.open(bulk / f"b{number}", os.O_WRONLY | os.O_CREAT, 0o600))
        started = time.monotonic()
        found = pd.discover(self.root_text, ["proj"])
        self.assertLess(time.monotonic() - started, 3.0)
        self.assertEqual(SHA_A, found.head_sha)


class RefNameTests(World):
    def test_names_that_leave_the_git_folder_or_break_the_rules_are_refused(self) -> None:
        outside = self.tmp / "outside"
        write(outside, SHA_B + "\n")
        for label, head in (("up", "ref: ../../outside\n"), ("absolute", "ref: /etc/passwd\n"), ("middle", "ref: refs/heads/../../x\n"), ("empty", "ref: refs/heads//x\n"),
                            ("space", "ref: refs/heads/a b\n"), ("lock", "ref: refs/heads/a.lock\n"), ("dot", "ref: refs/heads/.hidden\n"), ("dash", "ref: -refs/heads/x\n"),
                            ("at", "ref: refs/heads/a@{1}\n"), ("tilde", "ref: refs/heads/a~1\n"), ("trailing", "ref: refs/heads/a/\n"), ("notrefs", "ref: heads/main\n"),
                            ("self", "ref: HEAD\n"), ("junk", "not a ref at all\n"), ("trailingdot", "ref: refs/heads/a.\n"), ("control", "ref: refs/heads/a\x01b\n")):
            with self.subTest(label=label):
                self.repo(label, head=head)
                self.refused([label], pd.CODE)

    def test_a_branch_outside_refs_heads_is_refused_for_head(self) -> None:
        self.repo("odd", head="ref: refs/tags/v1\n")
        self.refused(["odd"], pd.CODE)
        folder = self.repo("odd2")
        write(folder / ".git" / "refs" / "remotes" / "origin" / "HEAD", "ref: refs/heads/main\n")
        self.refused(["odd2"], pd.CODE)

    def test_a_link_at_refs_heads_is_refused_and_its_target_is_not_read(self) -> None:
        folder = self.repo("lnk", main=None)
        target = self.tmp / "elsewhere"
        write(target / "main", SHA_B + "\n")
        shutil.rmtree(folder / ".git" / "refs" / "heads")
        (folder / ".git" / "refs" / "heads").symlink_to(target)
        self.refused(["lnk"], pd.CODE)
        self.assertEqual(SHA_B + "\n", (target / "main").read_text())

    def test_a_link_as_the_loose_ref_file_is_refused(self) -> None:
        folder = self.repo("lnkfile", main=None)
        outside = self.tmp / "outside-ref"
        write(outside, SHA_B + "\n")
        (folder / ".git" / "refs" / "heads" / "main").symlink_to(outside)
        self.refused(["lnkfile"], pd.CODE)


class BlockingObjectTests(World):
    def test_a_fifo_for_head_a_loose_ref_or_the_configuration_is_refused_within_the_deadline(self) -> None:
        folder = self.repo("fifohead")
        (folder / ".git" / "HEAD").unlink()
        os.mkfifo(folder / ".git" / "HEAD")
        folder = self.repo("fiforef", main=None)
        os.mkfifo(folder / ".git" / "refs" / "heads" / "main")
        folder = self.repo("fifocfg")
        (folder / ".git" / "config").unlink()
        os.mkfifo(folder / ".git" / "config")
        folder = self.repo("fifopacked", main=None)
        os.mkfifo(folder / ".git" / "packed-refs")
        for name in ("fifohead", "fiforef", "fifocfg", "fifopacked"):
            with self.subTest(name=name):
                started = time.monotonic()
                self.refused([name], pd.CODE)
                self.assertLess(time.monotonic() - started, pd.DEADLINE_SECONDS)

    def test_twenty_blocked_children_are_each_refused_within_the_deadline_and_none_is_left(self) -> None:
        self.repo()
        pd._CHILD_PRELUDE = BLOCK
        for number in range(20):
            started = time.monotonic()
            self.refused(["proj"], pd.TIMEOUT_CODE, deadline=0.3)
            self.assertLess(time.monotonic() - started, 0.3 + 1.0, f"call {number}")
            end = time.monotonic() + 10       # F3r17b: a killed child still holds its location, so the next call waits until it is reaped
            while pd.active_slots() and time.monotonic() < end:
                time.sleep(0.02)
        self.settle()
        self.assertEqual(0, pd.active_children())
        self.assertEqual([], pd.stuck_locations())

    def test_a_third_concurrent_child_is_refused_in_words(self) -> None:
        self.repo()
        roots = [self.root_text]
        for name in ("second-root", "third-root"):      # F3r15b: admission is per location, so the two active children are at two locations and the refused third is at a third one
            extra = self.tmp / name
            extra.mkdir()
            self.repo("proj", parent=extra)
            roots.append(str(extra))
        pd._CHILD_PRELUDE = BLOCK
        results: list[str] = []

        def run(root: str) -> None:
            try:
                pd.discover(root, ["proj"], deadline=2.0)
            except mc.ModelChangeRefusal as exc:
                results.append(exc.code)
        threads = [threading.Thread(target=run, args=(root,)) for root in roots[:2]]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + 5
        while pd.active_children() < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(2, pd.active_children())
        text = self.refused(["proj"], pd.BUSY_CODE, root=roots[2])
        self.assertIn("two at a time", text)
        for thread in threads:
            thread.join(10)
        self.assertEqual([pd.TIMEOUT_CODE, pd.TIMEOUT_CODE], results)
        self.settle()
        self.assertEqual(0, pd.active_children())
        pd._CHILD_PRELUDE = ""
        self.assertTrue(pd.discover(self.root_text, ["proj"]).has_git)


class StuckChildTests(World):
    def setUp(self) -> None:
        super().setUp()
        self.hold = threading.Event()
        real = pd._real_wait

        def fake(process, timeout):  # type: ignore[no-untyped-def]
            if not self.hold.is_set() and BLOCK in process.args[4]:        # only the blocked (killed) children are "stuck"
                time.sleep(min(timeout, 0.02))
                return False
            return real(process, timeout)
        for name, value in (("_wait", fake), ("REAP_GRACE_SECONDS", 0.05), ("REAP_POLL_SECONDS", 0.02)):
            patcher = mock.patch.object(pd, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(self.hold.set)

    def until(self, predicate) -> None:  # type: ignore[no-untyped-def]
        end = time.monotonic() + 10
        while not predicate() and time.monotonic() < end:
            time.sleep(0.02)
        self.assertTrue(predicate())

    def test_a_child_that_cannot_be_reaped_marks_its_location_and_keeps_its_slot_until_it_is_reaped(self) -> None:
        self.repo()
        other = self.tmp / "other-root"
        other.mkdir()
        self.repo("proj", parent=other)
        pd._CHILD_PRELUDE = BLOCK
        started = time.monotonic()
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            pd.discover(self.root_text, ["proj"], deadline=0.3)
        self.assertEqual(pd.TIMEOUT_CODE, caught.exception.code)
        self.assertLess(time.monotonic() - started, 1.5, "the request returns at the deadline, not when the child is reaped")
        pd._CHILD_PRELUDE = ""
        self.until(lambda: pd.stuck_locations() == [self.root_text])
        self.assertEqual(1, pd.active_children(), "a stuck child keeps its slot")
        self.assertEqual(1, len(pd.notices()))
        self.assertIn(self.root_text, pd.notices()[0])
        text = self.refused(["proj"], pd.NOT_ANSWERING_CODE)
        self.assertIn(f"the folder location {self.root_text} is not answering".lower(), text.lower())
        self.assertIn("ask an administrator", text)
        self.assertTrue(pd.discover(str(other), ["proj"]).has_git, "another location still works while one child is stuck")
        self.assertEqual(1, pd.active_children())
        self.hold.set()
        self.until(lambda: pd.active_children() == 0)
        self.assertEqual([], pd.stuck_locations())
        self.assertEqual([], pd.notices())
        self.assertTrue(pd.discover(self.root_text, ["proj"]).has_git)

    def test_two_stuck_children_of_two_locations_clear_one_at_a_time(self) -> None:
        """F3r15b: one location holds one child at a time, so two stuck children come from two locations; each clears by itself, one at a time, and its location's mark goes with it."""
        self.repo()
        other = self.tmp / "other-root"
        other.mkdir()
        self.repo("proj", parent=other)
        pd._CHILD_PRELUDE = BLOCK
        roots = [self.root_text, str(other)]

        def run(root: str) -> None:
            with self.assertRaises(mc.ModelChangeRefusal):
                pd.discover(root, ["proj"], deadline=0.3)
        threads = [threading.Thread(target=run, args=(root,)) for root in roots]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.until(lambda: pd.stuck_children() == 2)
        self.assertEqual(sorted(roots), pd.stuck_locations())
        self.assertEqual(2, pd.active_children())
        self.assertEqual(0, pd.active_slots(), "stuck children have left the active pool")
        self.hold.set()
        self.until(lambda: pd.stuck_locations() == [] and pd.active_children() == 0)


if __name__ == "__main__":
    unittest.main()
