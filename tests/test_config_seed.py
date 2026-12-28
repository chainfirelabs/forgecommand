"""ECO-D-113 point 6 (FC-TLS-BIND W2): the atomic configuration seeding bootstrap, forgecommand.config_seed.

Copy only when absent, never overwrite (a name injected between the check and the publication included), a symlinked config directory refused, two
concurrent seeders, crash and retry for a file and a directory, the descriptors that are flushed, a missing or unreadable seed failing closed, and the
Kubernetes agent-program rewrite applied only to a freshly seeded controller.json.
"""
from __future__ import annotations

import contextlib
import fcntl
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / "src"))

from forgecommand import config_seed  # noqa: E402
from forgecommand.config_seed import TEMP_NAME, TEMP_PREFIX, seed_config  # noqa: E402

CONTROLLER = '{\n  "omp_executable": "/usr/local/bin/omp",\n  "schema_upgrade": "explicit"\n}\n'


def child_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("FORGECOMMAND_")}
    env["PYTHONPATH"] = os.pathsep.join([str(SOURCE / "src"), *filter(None, [os.environ.get("PYTHONPATH")])])
    return env


class Scratch(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = Path(tempfile.mkdtemp(prefix="fc-config-seed-"))
        self.addCleanup(shutil.rmtree, self.scratch, True)
        self.root, self.seed = self.scratch / "root", self.scratch / "seed"
        self.root.mkdir()
        self.seed.mkdir()
        (self.seed / "controller.json").write_text(CONTROLLER)
        (self.seed / "policies.json").write_text('{"policies": []}\n')
        profiles = self.seed / "deployment-profiles"
        profiles.mkdir()
        (profiles / "beta-2.0-local.json").write_text('{"profile": "beta"}\n')
        (profiles / "nested").mkdir()
        (profiles / "nested" / "deep.json").write_text('{"deep": true}\n')
        self.config = self.root / "config"

    def assert_fully_seeded(self) -> None:
        self.assertEqual(CONTROLLER, (self.config / "controller.json").read_text())
        self.assertEqual('{"policies": []}\n', (self.config / "policies.json").read_text())
        self.assertEqual('{"profile": "beta"}\n', (self.config / "deployment-profiles" / "beta-2.0-local.json").read_text())
        self.assertEqual('{"deep": true}\n', (self.config / "deployment-profiles" / "nested" / "deep.json").read_text())
        self.assert_no_leftovers()

    def assert_no_leftovers(self) -> None:
        self.assertEqual([], [name for name in os.listdir(self.config) if name.startswith(TEMP_PREFIX)])

    def leftovers(self) -> list[str]:
        return [name for name in os.listdir(self.config) if name.startswith(TEMP_PREFIX)]


class CopyOnlyWhenAbsent(Scratch):
    def test_a_fresh_root_is_seeded_fully_and_a_second_run_changes_nothing(self) -> None:
        self.assertEqual(["controller.json", "deployment-profiles", "policies.json"], seed_config(self.root, self.seed))
        self.assert_fully_seeded()
        self.assertEqual(0o700, stat.S_IMODE(self.config.stat().st_mode) & 0o700)
        self.assertEqual([], seed_config(self.root, self.seed))
        self.assert_fully_seeded()

    def test_operator_edits_and_existing_names_of_any_kind_are_never_overwritten(self) -> None:
        self.config.mkdir()
        (self.config / "controller.json").write_text("operator edit\n")
        (self.config / "deployment-profiles").mkdir()                       # an existing (even empty) directory is kept as it is, not merged into
        elsewhere = self.scratch / "elsewhere.json"
        elsewhere.write_text("not mine\n")
        (self.config / "policies.json").symlink_to(elsewhere)               # an existing symlink name is kept and never followed
        self.assertEqual([], seed_config(self.root, self.seed))
        self.assertEqual("operator edit\n", (self.config / "controller.json").read_text())
        self.assertEqual([], list((self.config / "deployment-profiles").iterdir()))
        self.assertTrue((self.config / "policies.json").is_symlink())
        self.assertEqual("not mine\n", elsewhere.read_text())
        self.assert_no_leftovers()

    def test_only_the_absent_items_are_added(self) -> None:
        self.config.mkdir()
        (self.config / "policies.json").write_text("mine\n")
        self.assertEqual(["controller.json", "deployment-profiles"], seed_config(self.root, self.seed))
        self.assertEqual("mine\n", (self.config / "policies.json").read_text())


class NoReplacePublication(Scratch):
    """A name that appears after the absence check and before the publication wins; the seed copy is discarded and nothing is overwritten."""

    def inject_before_publish(self, injected: dict[str, object]) -> list[str]:
        real = config_seed.Seeder.publish

        def publish(seeder, temp, name, *, is_directory):
            make = injected.get(name)
            if make is not None:
                make(self.config / name)
            return real(seeder, temp, name, is_directory=is_directory)
        with patch.object(config_seed.Seeder, "publish", publish):
            return seed_config(self.root, self.seed)

    def test_a_file_and_a_directory_injected_before_publication_are_not_overwritten(self) -> None:
        def operator_dir(path: Path) -> None:
            path.mkdir()                                                     # an EMPTY directory: a plain rename(2) would silently replace it
        published = self.inject_before_publish({"controller.json": lambda path: path.write_text("raced in\n"), "deployment-profiles": operator_dir})
        self.assertEqual(["policies.json"], published)
        self.assertEqual("raced in\n", (self.config / "controller.json").read_text())
        self.assertEqual([], list((self.config / "deployment-profiles").iterdir()))
        self.assert_no_leftovers()

    def test_a_symlink_injected_before_publication_is_not_replaced_or_followed(self) -> None:
        target = self.scratch / "target"
        published = self.inject_before_publish({"controller.json": lambda path: path.symlink_to(target)})
        self.assertNotIn("controller.json", published)
        self.assertTrue((self.config / "controller.json").is_symlink())
        self.assertFalse(target.exists())

    def test_the_directory_primitive_refuses_an_existing_empty_directory(self) -> None:
        self.config.mkdir()
        (self.config / "a").mkdir()
        (self.config / "a" / "f").write_text("x")
        (self.config / "b").mkdir()
        descriptor = os.open(self.config, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        with self.assertRaises(FileExistsError):
            config_seed.rename_noreplace(descriptor, "a", "b")
        self.assertTrue((self.config / "a" / "f").exists())
        self.assertEqual([], list((self.config / "b").iterdir()))


class SymlinkedConfigRefused(Scratch):
    def run_main(self) -> tuple[int, str]:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = config_seed.main(["--root", str(self.root), "--seed", str(self.seed)], environ={})
        return code, err.getvalue()

    def test_a_symlinked_config_directory_is_refused_and_its_target_untouched(self) -> None:
        target = self.scratch / "attacker-chosen"
        target.mkdir()
        self.config.symlink_to(target)
        code, err = self.run_main()
        self.assertEqual(78, code)
        self.assertIn("is a symbolic link", err)
        self.assertTrue(self.config.is_symlink())
        self.assertEqual([], list(target.iterdir()))

    def test_a_dangling_symlink_is_refused_and_nothing_is_created_at_its_target(self) -> None:
        target = self.scratch / "not-there"
        self.config.symlink_to(target)
        code, err = self.run_main()
        self.assertEqual(78, code)
        self.assertIn("is a symbolic link", err)
        self.assertFalse(target.exists())

    def test_a_config_that_is_a_file_is_refused_untouched(self) -> None:
        self.config.write_text("a file\n")
        code, err = self.run_main()
        self.assertEqual(78, code)
        self.assertIn("is not a directory", err)
        self.assertEqual("a file\n", self.config.read_text())

    def test_a_swap_to_a_symlink_between_lstat_and_open_is_refused(self) -> None:
        target = self.scratch / "attacker-chosen"
        target.mkdir()
        self.config.mkdir()
        real_lstat = os.lstat

        def lstat_then_swap(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            if path == "config" and kwargs.get("dir_fd") is not None and self.config.is_dir() and not self.config.is_symlink():
                self.config.rmdir()
                self.config.symlink_to(target)
            return info
        with patch("forgecommand.config_seed.os.lstat", lstat_then_swap):
            code, err = self.run_main()
        self.assertEqual(78, code)
        self.assertIn("changed into something other than a directory", err)
        self.assertEqual([], list(target.iterdir()))


class ConcurrentSeeders(Scratch):
    DRIVER = ("import json, os, sys, time\n"
              "from forgecommand.config_seed import seed_config\n"
              "go = sys.argv[3]\n"
              "while not os.path.exists(go): time.sleep(0.001)\n"
              "print(json.dumps(seed_config(sys.argv[1], sys.argv[2])))\n")

    def test_two_concurrent_seeders_both_succeed_with_one_result(self) -> None:
        for name in (f"file-{index:03d}.json" for index in range(60)):           # a wider window for the two to interleave
            (self.seed / name).write_text(json.dumps({"name": name}) + "\n")
        for attempt in range(5):
            with self.subTest(attempt=attempt):
                shutil.rmtree(self.root)
                self.root.mkdir()
                go = self.scratch / f"go-{attempt}"
                processes = [subprocess.Popen([sys.executable, "-P", "-c", self.DRIVER, str(self.root), str(self.seed), str(go)], env=child_env(),
                                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(2)]
                time.sleep(0.3)
                go.write_text("")
                outputs = [process.communicate(timeout=60) for process in processes]
                for process, (_out, err) in zip(processes, outputs):
                    self.assertEqual(0, process.returncode, err)
                published = [json.loads(out) for out, _err in outputs]
                self.assertEqual(sorted(os.listdir(self.seed)), sorted(published[0] + published[1]), "every item published exactly once")
                self.assertEqual(set(), set(published[0]) & set(published[1]))
                self.assert_fully_seeded()
                for name in (f"file-{index:03d}.json" for index in range(60)):
                    self.assertEqual(json.dumps({"name": name}) + "\n", (self.config / name).read_text())

    def test_two_threads_racing_on_one_root_both_succeed(self) -> None:
        import threading
        from concurrent.futures import ThreadPoolExecutor
        barrier = threading.Barrier(2)

        def run() -> list[str]:
            barrier.wait()
            return seed_config(self.root, self.seed)
        with ThreadPoolExecutor(2) as pool:
            futures = [pool.submit(run) for _ in range(2)]
            results = [future.result(60) for future in futures]           # an exception in either thread fails the test here
        self.assertEqual(["controller.json", "deployment-profiles", "policies.json"], sorted(results[0] + results[1]))
        self.assert_fully_seeded()

    def test_a_seeder_waits_for_the_lock_and_never_touches_a_live_seeders_temporary_item(self) -> None:
        self.config.mkdir()
        live_temp = self.config / f"{TEMP_PREFIX}99999-{'a' * 32}"      # the exact generated grammar (a near-match would never be removed at all)
        live_temp.write_text("a live seeder's half-written item\n")
        descriptor = os.open(self.config, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(descriptor, fcntl.LOCK_EX)                             # the live seeder holds the lock
        process = subprocess.Popen([sys.executable, "-P", "-m", "forgecommand.config_seed", "--root", str(self.root), "--seed", str(self.seed)],
                                   env=child_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(1.0)
            self.assertIsNone(process.poll(), "the second seeder must wait for the lock")
            self.assertTrue(live_temp.exists(), "a live seeder's temporary item is never removed")
            self.assertFalse((self.config / "controller.json").exists())
        finally:
            os.close(descriptor)                                            # the live seeder ends (without cleaning up: it crashed)
        _out, err = process.communicate(timeout=60)
        self.assertEqual(0, process.returncode, err)
        self.assertFalse(live_temp.exists(), "under the lock, a dead seeder's leftover is cleaned up")
        self.assert_fully_seeded()


class CrashAndRetry(Scratch):
    """A real crash (os._exit, no cleanup) mid-way leaves a temporary item and no final name; the next run removes the leftover and seeds fully."""

    CRASH = ("import os, sys\n"
             "from forgecommand import config_seed\n"
             "where = sys.argv[3]\n"
             "if where == 'file-before-publish':\n"
             "    config_seed.Seeder.publish = lambda *a, **k: os._exit(9)\n"
             "else:\n"
             "    real = config_seed._write_file\n"
             "    calls = []\n"
             "    def write(source, name, directory, **kw):\n"
             "        calls.append(name)\n"
             "        if len(calls) == 2: os._exit(9)\n"
             "        return real(source, name, directory, **kw)\n"
             "    config_seed._write_file = write\n"
             "config_seed.seed_config(sys.argv[1], sys.argv[2])\n")

    def crash(self, where: str) -> None:
        done = subprocess.run([sys.executable, "-P", "-c", self.CRASH, str(self.root), str(self.seed), where], env=child_env(), capture_output=True, text=True, timeout=60)
        self.assertEqual(9, done.returncode, done.stderr)

    def test_a_crash_before_a_file_is_published_is_cleaned_up_and_retried(self) -> None:
        self.crash("file-before-publish")
        leftovers = self.leftovers()
        self.assertEqual(1, len(leftovers))
        self.assertEqual(CONTROLLER, (self.config / leftovers[0]).read_text(), "the temporary file was complete, just not published")
        self.assertFalse((self.config / "controller.json").exists())
        self.assertEqual(["controller.json", "deployment-profiles", "policies.json"], seed_config(self.root, self.seed))
        self.assert_fully_seeded()

    def test_a_crash_while_a_directory_is_being_built_is_cleaned_up_and_retried(self) -> None:
        (self.seed / "controller.json").unlink()
        (self.seed / "policies.json").unlink()                              # only the directory: the second file write is inside it
        self.crash("inside-directory")
        leftovers = self.leftovers()
        self.assertEqual(1, len(leftovers))
        self.assertTrue((self.config / leftovers[0]).is_dir())
        self.assertFalse((self.config / "deployment-profiles").exists(), "a half-built directory is never published")
        self.assertEqual(["deployment-profiles"], seed_config(self.root, self.seed))
        self.assertEqual('{"profile": "beta"}\n', (self.config / "deployment-profiles" / "beta-2.0-local.json").read_text())
        self.assertEqual('{"deep": true}\n', (self.config / "deployment-profiles" / "nested" / "deep.json").read_text())
        self.assert_no_leftovers()

    def test_an_error_inside_a_run_removes_its_own_temporary_item(self) -> None:
        with patch.object(config_seed.Seeder, "publish", side_effect=OSError(5, "I/O error")), self.assertRaises(OSError):
            seed_config(self.root, self.seed)
        self.assert_no_leftovers()


class FlushedDescriptors(Scratch):
    """S4: the temporary file (and each file and directory of a temporary directory) is flushed before publication, the config directory after it.  The record maps
    each fsync'd descriptor to what it is, so removing any of those fsync calls fails this test (mutation-checked, see the W2 result)."""

    def record(self) -> list[tuple[str, str]]:
        events: list[tuple[str, str]] = []
        real_fsync, real_publish = os.fsync, config_seed.Seeder.publish

        def fsync(descriptor: int) -> None:
            events.append(("fsync", os.readlink(f"/proc/self/fd/{descriptor}")))
            real_fsync(descriptor)

        def publish(seeder, temp, name, *, is_directory):
            events.append(("publish", f"{name}<-{temp}"))
            return real_publish(seeder, temp, name, is_directory=is_directory)
        with patch("forgecommand.config_seed.os.fsync", fsync), patch.object(config_seed.Seeder, "publish", publish):
            seed_config(self.root, self.seed)
        return events

    def test_each_temporary_item_and_the_config_directory_are_flushed_around_publication(self) -> None:
        events = self.record()
        config = str(self.config.resolve())
        publications = [index for index, (kind, _) in enumerate(events) if kind == "publish"]
        self.assertEqual(3, len(publications))
        previous = 0
        for index in publications:
            name, temp = events[index][1].split("<-")
            temp_path = f"{config}/{temp}"
            before = [what for kind, what in events[previous:index] if kind == "fsync"]
            self.assertIn(temp_path, before, f"{name}: the temporary item itself is flushed before it is published")
            if name == "deployment-profiles":
                self.assertIn(f"{temp_path}/beta-2.0-local.json", before)
                self.assertIn(f"{temp_path}/nested/deep.json", before)
                self.assertIn(f"{temp_path}/nested", before)
            following = events[index + 1] if index + 1 < len(events) else None
            self.assertEqual(("fsync", config), following, f"{name}: the config directory is flushed right after the publication")
            previous = index + 1

    def test_creating_the_config_directory_flushes_the_root(self) -> None:
        events = self.record()
        self.assertIn(("fsync", str(self.root.resolve())), events)


class ExactTemporaryGrammar(Scratch):
    """ECO-D-115 S4: cleanup removes only names of EXACTLY the generated form ``.seed-tmp-<pid>-<32 lowercase hex>``; every near-match survives, as a file, a
    directory or a symlink, and a link is never followed."""

    HEX = "0123456789abcdef" * 2
    NEAR = (".seed-tmp-notes", ".seed-tmp-", ".seed-tmp-12", ".seed-tmp-12-", f".seed-tmp-0-{HEX}", f".seed-tmp-012-{HEX}", f".seed-tmp-12-{HEX[:31]}",
            f".seed-tmp-12-{HEX}0", f".seed-tmp-12-{HEX.upper()}", f".seed-tmp-12-{HEX}.bak", f".seed-tmp-12_{HEX}", f".seed-tmp-x1-{HEX}",
            ".seed-tmp-12-01234567-89ab-cdef-0123-456789abcdef", f"x.seed-tmp-12-{HEX}", f".seed-tmp-12-{HEX}\n", f".seed-tmp-12345678901-{HEX}", f".seed-tmp-12-{HEX[:-1]}g")

    def test_the_generator_produces_the_grammar(self) -> None:
        for _ in range(50):
            self.assertIsNotNone(TEMP_NAME.fullmatch(config_seed.new_temp_name()))

    def test_near_matches_survive_as_files_directories_and_symlinks(self) -> None:
        self.config.mkdir()
        target = self.scratch / "outside"
        target.write_text("outside\n")
        made = []
        for index, name in enumerate(self.NEAR):
            path = self.config / name
            kind = ("file", "dir", "link")[index % 3]
            if kind == "file":
                path.write_text("an operator's file\n")
            elif kind == "dir":
                path.mkdir()
                (path / "inside.txt").write_text("keep\n")
            else:
                path.symlink_to(target)
            made.append((name, kind))
            self.assertIsNone(TEMP_NAME.fullmatch(name), name)
        # Each kind for every name too: the grammar decides, not the kind.
        for name in (".seed-tmp-notes", f".seed-tmp-0-{self.HEX}"):
            for kind, suffix in (("dir", "-d"), ("link", "-l")):
                path = self.config / (name + suffix)
                path.mkdir() if kind == "dir" else path.symlink_to(target)
                made.append((name + suffix, kind))
        seed_config(self.root, self.seed)
        for name, kind in made:
            path = self.config / name
            with self.subTest(name=name, kind=kind):
                self.assertTrue(path.is_symlink() if kind == "link" else path.exists(), f"{name!r} ({kind}) must survive")
                if kind == "dir" and (path / "inside.txt").exists():
                    self.assertEqual("keep\n", (path / "inside.txt").read_text())
        self.assertEqual("outside\n", target.read_text())
        self.assertEqual(CONTROLLER, (self.config / "controller.json").read_text())

    def test_exact_leftovers_are_removed_a_link_itself_never_its_target(self) -> None:
        self.config.mkdir()
        target_dir = self.scratch / "target-dir"
        target_dir.mkdir()
        (target_dir / "precious").write_text("precious\n")
        names = [f".seed-tmp-{pid}-{self.HEX}" for pid in (1, 42, 4294967)]
        (self.config / names[0]).write_text("half\n")
        (self.config / names[1]).mkdir()
        (self.config / names[1] / "half.json").write_text("{}\n")
        (self.config / names[2]).symlink_to(target_dir)
        seed_config(self.root, self.seed)
        for name in names:
            self.assertFalse(os.path.lexists(self.config / name), name)
        self.assertEqual("precious\n", (target_dir / "precious").read_text())
        self.assert_fully_seeded()


class UnsupportedStorageRefused(Scratch):
    """ECO-D-115 item 2: without reliable cross-process locking or no-replace publication the seeding refuses (exit 78), names the filesystem when statfs identifies
    it and otherwise the missing primitive, says the state volume must use local or block storage, prints one stderr line on EVERY attempt, and changes nothing."""

    def attempt(self) -> tuple[int, str]:
        error = io.StringIO()
        with contextlib.redirect_stderr(error):
            code = config_seed.main(["--root", str(self.root), "--seed", str(self.seed)], environ={})
        return code, error.getvalue()

    def assert_refused(self, *words: str) -> None:
        outputs = [self.attempt() for _ in range(2)]        # a pod retry prints the same line again
        for code, text in outputs:
            self.assertEqual(config_seed.EXIT_CONFIG, code)
            self.assertEqual(1, len(text.strip().splitlines()), text)
            for word in ("unsupported storage", "controller state volume", "must use local or block storage", "Nothing was changed", *words):
                self.assertIn(word, text)
        self.assertFalse((self.config / "controller.json").exists(), "nothing is published")
        if self.config.exists():
            self.assertEqual([], self.leftovers())

    def test_nfs_and_smb_are_named_and_nothing_is_created(self) -> None:
        for magic, name in ((0x6969, "NFS"), (0xFF534D42, "CIFS"), (0xFE534D42, "SMB2"), (0x517B, "SMB")):
            with self.subTest(name=name), patch.object(config_seed, "filesystem_magic", return_value=magic):
                self.assert_refused(f"is on {name}, a network filesystem")
                self.assertFalse(self.config.exists(), "refused before the config directory is created")

    def test_an_unrecognized_filesystem_is_refused_although_its_primitives_work(self) -> None:
        """R2 S2: an allowlist, not a denylist.  The real flock and renameat2 work here; only the magic is unknown, and it is refused by its hex value."""
        with patch.object(config_seed, "filesystem_magic", return_value=0x12345678):
            self.assert_refused("is on an unrecognized filesystem (statfs type 0x12345678), which is not a qualified local or block filesystem", "ext4, XFS, Btrfs")
            self.assertFalse(self.config.exists(), "refused before the config directory is created")

    def test_other_named_filesystems_and_an_unreadable_statfs_are_refused(self) -> None:
        for magic, words in ((0x01021994, "is on tmpfs, which is not a qualified"), (0x794C7630, "is on overlayfs, which is not a qualified"),
                             (0x00C36400, "is on CephFS, a network filesystem"), (None, "cannot be identified (statfs failed)")):
            with self.subTest(magic=magic), patch.object(config_seed, "filesystem_magic", return_value=magic):
                self.assert_refused(words)
                self.assertFalse(self.config.exists())

    def test_missing_locking_is_named(self) -> None:
        import errno
        for code in (errno.ENOLCK, errno.EOPNOTSUPP, errno.ENOSYS):
            with self.subTest(code=code), patch.object(config_seed.fcntl, "flock", side_effect=OSError(code, os.strerror(code))):
                self.assert_refused("does not support reliable cross-process locking (flock")

    def test_missing_renameat2_is_named(self) -> None:
        with patch.object(config_seed, "_renameat2_noreplace", return_value=None):
            self.assert_refused("does not support atomic no-replace publication", "no renameat2")

    def test_an_unsupported_rename_noreplace_is_named(self) -> None:
        import errno
        for code in (errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP):
            with self.subTest(code=code), patch.object(config_seed, "_renameat2_noreplace", return_value=code):
                self.assert_refused("does not support atomic no-replace publication", "RENAME_NOREPLACE")

    def test_a_rename_that_replaces_is_refused(self) -> None:
        with patch.object(config_seed, "_renameat2_noreplace", return_value=0):
            self.assert_refused("replaced an existing name")

    def test_the_real_filesystem_here_passes_the_probes(self) -> None:
        descriptor = os.open(self.root, os.O_RDONLY)
        self.addCleanup(os.close, descriptor)
        self.assertIn(config_seed.filesystem_magic(descriptor), config_seed.QUALIFIED_FILESYSTEMS)
        self.assertEqual(0, self.attempt()[0])
        self.assert_fully_seeded()

    def test_the_process_writes_the_line_to_stderr_with_exit_78(self) -> None:
        driver = ("import sys\nfrom unittest.mock import patch\nfrom forgecommand import config_seed\n"
                  "with patch.object(config_seed, 'filesystem_magic', return_value=0x6969):\n"
                  "    sys.exit(config_seed.main(sys.argv[1:]))\n")
        done = subprocess.run([sys.executable, "-P", "-c", driver, "--root", str(self.root), "--seed", str(self.seed)], env=child_env(), capture_output=True,
                              text=True, timeout=60, check=False)
        self.assertEqual((78, ""), (done.returncode, done.stdout))
        self.assertIn("is on NFS", done.stderr)
        self.assertIn("must use local or block storage", done.stderr)


class SeedMissingOrUnreadable(Scratch):
    def run_main(self) -> tuple[int, str]:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = config_seed.main(["--root", str(self.root), "--seed", str(self.seed)], environ={})
        return code, err.getvalue()

    def test_a_missing_seed_fails_closed(self) -> None:
        shutil.rmtree(self.seed)
        code, err = self.run_main()
        self.assertEqual(78, code)
        self.assertIn(f"the image's seed configuration {self.seed} is missing or cannot be read", err)
        self.assertFalse(self.config.exists())

    def test_a_seed_that_is_a_file_fails_closed(self) -> None:
        shutil.rmtree(self.seed)
        self.seed.write_text("x")
        code, err = self.run_main()
        self.assertEqual(78, code)
        self.assertIn("is not a directory", err)

    def test_a_seed_whose_listing_fails_fails_closed(self) -> None:
        real_listdir = os.listdir

        def listdir(path=None):
            if isinstance(path, (str, os.PathLike)) and Path(path) == self.seed:
                raise PermissionError(13, "Permission denied", str(path))
            return real_listdir(path)
        with patch("forgecommand.config_seed.os.listdir", listdir):
            code, err = self.run_main()
        self.assertEqual(78, code)
        self.assertIn("cannot be read (Permission denied)", err)
        self.assertFalse((self.config / "controller.json").exists())

    def test_an_unreadable_seed_directory_fails_closed(self) -> None:
        os.chmod(self.seed, 0)
        self.addCleanup(os.chmod, self.seed, 0o755)
        code, err = self.run_main()
        if os.geteuid() == 0:                                              # root reads a 0000 directory; the listing failure itself is covered above
            self.assertEqual(0, code, err)
        else:
            self.assertEqual(78, code)
            self.assertIn("cannot be read", err)

    def test_the_module_exits_78_as_a_process(self) -> None:
        shutil.rmtree(self.seed)
        done = subprocess.run([sys.executable, "-P", "-m", "forgecommand.config_seed", "--root", str(self.root), "--seed", str(self.seed)], env=child_env(),
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(78, done.returncode)
        self.assertIn("forgecommand: cannot seed the configuration", done.stderr)


class KubernetesAgentProgram(Scratch):
    def test_a_fresh_controller_json_is_pointed_at_the_pod_agent_program(self) -> None:
        seed_config(self.root, self.seed, kubernetes=True)
        body = json.loads((self.config / "controller.json").read_text())
        self.assertEqual(str(self.root / "agent-program" / "agent"), body["omp_executable"])
        self.assertEqual("explicit", body["schema_upgrade"])

    def test_a_path_with_json_and_sed_special_characters_is_written_literally(self) -> None:
        odd = self.scratch / 'a&b|c\\d"e'
        odd.mkdir()
        seed_config(odd, self.seed, kubernetes=True)
        self.assertEqual(str(odd / "agent-program" / "agent"), json.loads((odd / "config" / "controller.json").read_text())["omp_executable"])

    def test_an_existing_controller_json_with_the_image_default_is_never_rewritten(self) -> None:
        self.config.mkdir()
        (self.config / "controller.json").write_text(CONTROLLER)
        seed_config(self.root, self.seed, kubernetes=True)
        self.assertEqual(CONTROLLER, (self.config / "controller.json").read_text())

    def test_only_controller_json_and_only_the_image_default_are_rewritten(self) -> None:
        (self.seed / "policies.json").write_text(CONTROLLER)
        (self.seed / "controller.json").write_text(CONTROLLER.replace("/usr/local/bin/omp", "/opt/other"))
        seed_config(self.root, self.seed, kubernetes=True)
        self.assertEqual(CONTROLLER, (self.config / "policies.json").read_text())
        self.assertEqual("/opt/other", json.loads((self.config / "controller.json").read_text())["omp_executable"])

    def test_the_signal_is_exactly_1(self) -> None:
        for value in ("true", "", "0", " 1"):
            with self.subTest(value=value):
                shutil.rmtree(self.root)
                self.root.mkdir()
                self.assertEqual(0, config_seed.main(["--root", str(self.root), "--seed", str(self.seed)], environ={"FORGECOMMAND_KUBERNETES": value}))
                self.assertEqual(CONTROLLER, (self.config / "controller.json").read_text())
        shutil.rmtree(self.root)
        self.root.mkdir()
        self.assertEqual(0, config_seed.main(["--root", str(self.root), "--seed", str(self.seed)], environ={"FORGECOMMAND_KUBERNETES": "1"}))
        self.assertNotEqual(CONTROLLER, (self.config / "controller.json").read_text())


if __name__ == "__main__":
    unittest.main()
