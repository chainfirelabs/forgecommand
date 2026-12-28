"""``repo import-bundle`` (FC-41.4a2): real git in temporary folders; no network, no live controller, no registry writer."""
from __future__ import annotations

import hashlib
import io
import json
import os
import shlex
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import bundle_import, repo_register
from forgecommand.controller_lock import acquire_controller_lock
from tests.test_repo_add_confirm import BASE_CONFIG, World  # noqa: F401  (BASE_CONFIG keeps the import explicit)

ORIGIN = "https://gitlab.example.test/example/imported.git"
ENV = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}


class Stdin:
    def __init__(self, data: bytes) -> None:
        self.buffer = io.BytesIO(data)


def git(path: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(path), "-c", "user.name=t", "-c", "user.email=t@example.test", *args], check=True, capture_output=True, env=ENV).stdout.decode().strip()


class Boom(Exception):
    pass


class ImportWorld(World):
    def setUp(self) -> None:
        super().setUp()
        self.workspace = Path(self.directory.name) / "workspace"
        body = {**BASE_CONFIG, "workspace_root": str(self.workspace)}
        (self.root / "config" / "controller.json").write_text(json.dumps(body))
        self.source = self.checkouts / "source"
        self.source.mkdir()
        git(self.source, "init", "-q", "-b", "main")
        (self.source / "a.txt").write_text("hello\n")
        git(self.source, "add", "a.txt")
        git(self.source, "commit", "-q", "-m", "one")
        self.commit = git(self.source, "rev-parse", "HEAD")

    def bundle(self, source: Path | None = None) -> bytes:
        target = Path(self.directory.name) / f"b{len(os.listdir(self.directory.name))}.bundle"
        git(source or self.source, "bundle", "create", "-q", str(target), "--all")
        return target.read_bytes()

    def do_import(self, data: bytes, *, sha: str | None = None, commit: str | None = None, origin: str = ORIGIN, extra: tuple[str, ...] = ()) -> tuple[int, dict]:
        argv = ("repo", "import-bundle", "--plan", "--expected-commit", commit or self.commit, f"--origin={origin}", "--sha256", sha or hashlib.sha256(data).hexdigest(),
                "--visibility", "private", *extra)
        with patch.object(sys, "stdin", Stdin(data)):
            return self.run_cli(*argv)

    def registry_state(self) -> bytes | None:
        return self.registry.read_bytes() if self.registry.exists() else None

    def staging(self) -> list[str]:
        folder = self.workspace / bundle_import.STAGING_NAME
        return sorted(os.listdir(folder)) if folder.exists() else []

    def assert_untouched(self, before: bytes | None) -> None:
        self.assertEqual(self.registry_state(), before)
        self.assertEqual(self.staging(), [])


class Happy(ImportWorld):
    def test_import_then_confirm_registers_exactly_one_entry(self) -> None:
        status, out = self.do_import(self.bundle())
        self.assertEqual(status, 4, out)
        final = self.workspace / "imported"
        self.assertEqual(out["checkout"], str(final))
        self.assertEqual(git(final, "rev-parse", "HEAD"), self.commit)
        self.assertEqual(git(final, "remote", "get-url", "origin"), ORIGIN)
        self.assertEqual(git(final, "status", "--porcelain"), "")
        self.assertIsNone(self.registry_state())
        self.assertEqual(self.staging(), [])
        status, done = self.run_cli("repo", "add", str(final), "--visibility", "private", "--confirm", out["digest"])
        self.assertEqual(status, 0, done)
        self.assertEqual(len(json.loads(self.registry.read_text())["repositories"]), 1)

    def test_repeat_is_idempotent_and_replans(self) -> None:
        data = self.bundle()
        first = self.do_import(data)[1]
        second_status, second = self.do_import(data)
        self.assertEqual(second_status, 4, second)
        self.assertEqual(first["digest"], second["digest"])

    def test_named_folder(self) -> None:
        status, out = self.do_import(self.bundle(), extra=("--name", "other"))
        self.assertEqual((status, out["checkout"]), (4, str(self.workspace / "other")))

    def test_old_staging_from_a_killed_run_is_removed(self) -> None:
        leftover = self.workspace / bundle_import.STAGING_NAME / "dead"
        leftover.mkdir(parents=True)
        leftover.parent.chmod(0o700)      # (as a killed run left it: the import makes it private)
        (leftover / "bundle").write_bytes(b"x")
        self.assertEqual(self.do_import(self.bundle())[0], 4)
        self.assertEqual(self.staging(), [])


class SpacedPaths(ImportWorld):
    """EXEC-07: the confirm command pastes back to the same root and checkout when a path holds a space."""

    def setUp(self) -> None:
        super().setUp()
        spaced = Path(self.directory.name) / "my root"
        self.root.rename(spaced)
        self.root, self.registry = spaced, spaced / "config" / "repositories.json"
        self.workspace = Path(self.directory.name) / "work space"
        body = json.loads((self.root / "config" / "controller.json").read_text())
        (self.root / "config" / "controller.json").write_text(json.dumps({**body, "workspace_root": str(self.workspace)}))

    def test_confirm_command_is_shell_quoted(self) -> None:
        status, out = self.do_import(self.bundle())
        self.assertEqual(status, 4, out)
        words = shlex.split(out["confirm_command"])
        self.assertEqual(["forgecommand", "--root", str(self.root), "repo", "add", str(self.workspace / "imported")], words[:6])
        self.assertEqual(["--confirm", out["digest"]], words[-2:])
        self.assertIn(out["confirm_command"], out["next"][0])
        status, done = self.run_cli(*words[3:], "--visibility", "private")
        self.assertEqual(status, 0, done)

    def test_repo_add_suggestions_are_shell_quoted(self) -> None:
        offer = repo_register.no_git_refusal("/tmp/a folder/x", root="/srv/my root")
        self.assertIn(shlex.join(["forgecommand", "--root", "/srv/my root", "repo", "add", "/tmp/a folder/x", "--init", "--plan", "--visibility", "private"]), str(offer))
        plain = self.checkouts / "local only"
        plain.mkdir()
        git(plain, "init", "-q", "-b", "main")
        (plain / "a.txt").write_text("a\n")
        git(plain, "add", "a.txt")
        git(plain, "commit", "-q", "-m", "one")
        proposal = repo_register.plain_proposal(str(plain), str(self.root))
        self.assertIn(shlex.join(["forgecommand", "--root", str(self.root), "repo", "add", str(plain.resolve()), "--plan", "--visibility", "private"]), proposal["next"][1])


class LinkedStaging(ImportWorld):
    """EXEC-08: a staging folder that is a link, or not private, is refused and what it points at is left alone."""

    def test_a_linked_staging_folder_is_refused_and_its_target_untouched(self) -> None:
        victim = Path(self.directory.name) / "victim"
        (victim / "keep" / "sub").mkdir(parents=True)
        (victim / "keep" / "sub" / "f").write_text("precious\n")
        self.workspace.mkdir(parents=True)
        (self.workspace / bundle_import.STAGING_NAME).symlink_to(victim)
        status, out = self.do_import(self.bundle())
        self.assertNotEqual(status, 4, out)
        self.assertIn("IMPORT_STAGING", json.dumps(out))
        self.assertEqual("precious\n", (victim / "keep" / "sub" / "f").read_text())
        self.assertEqual(["keep"], sorted(os.listdir(victim)))

    def test_a_staging_folder_others_can_open_is_refused(self) -> None:
        staging = self.workspace / bundle_import.STAGING_NAME
        (staging / "old").mkdir(parents=True)
        staging.chmod(0o755)
        status, out = self.do_import(self.bundle())
        self.assertNotEqual(status, 4, out)
        self.assertIn("IMPORT_STAGING", json.dumps(out))
        self.assertTrue((staging / "old").exists())


class Faults(ImportWorld):
    def test_interrupt_after_each_phase(self) -> None:
        data = self.bundle()
        for phase, final_exists in (("stream", False), ("verify", False), ("clone", False), ("origin", False), ("rename", True), ("plan", True)):
            with self.subTest(phase=phase):
                before = self.registry_state()
                def boom(name: str, wanted: str = phase) -> None:
                    if name == wanted:
                        raise Boom(name)
                with patch.object(bundle_import, "_checkpoint", boom), patch.dict(os.environ, {"FORGECOMMAND_DEBUG": "1"}), self.assertRaises(Boom):      # (the CLI's last-line handler re-raises only in debug)
                    self.do_import(data)
                self.assert_untouched(before)
                final = self.workspace / "imported"
                self.assertEqual(final.exists(), final_exists)
                if final_exists:
                    self.assertEqual(git(final, "rev-parse", "HEAD"), self.commit)
                    self.assertEqual(git(final, "status", "--porcelain"), "")
                    self.assertEqual(self.do_import(data)[0], 4)      # resume: complete checkout re-plans
                    import shutil
                    shutil.rmtree(final)

    def refused(self, data: bytes, code: str, **kwargs: object) -> None:
        before = self.registry_state()
        status, out = self.do_import(data, **kwargs)
        self.assertEqual(status, 1, out)
        self.assertIn(code, json.dumps(out))
        self.assert_untouched(before)
        self.assertFalse((self.workspace / "imported").exists())

    def test_sha_mismatch(self) -> None:
        self.refused(self.bundle(), "BUNDLE_SHA256", sha="0" * 64)

    def test_wrong_commit(self) -> None:
        self.refused(self.bundle(), "BUNDLE_COMMIT", commit="1" * 40)

    def test_not_a_bundle(self) -> None:
        self.refused(b"not a bundle", "BUNDLE_INVALID")

    def test_empty_input(self) -> None:
        self.refused(b"", "BUNDLE_EMPTY")

    def test_credentialed_origins(self) -> None:
        data = self.bundle()
        for url in ("https://user:tok@git.example.test/a/b.git", "https://tok@git.example.test/a/b.git", "https://git.example.test/a/b.git?x=1",
                    "https://git.example.test/a/b.git#f", "ssh://u:p@git.example.test/a/b.git", "http://git.example.test/a/b.git", "-oProxy=x", "file:///tmp/x"):
            with self.subTest(url=url):
                self.refused(data, "ORIGIN_URL", origin=url)

    def test_allowed_origins(self) -> None:
        for url in ("https://git.example.test/a/b.git", "ssh://git@git.example.test:2222/a/b.git", "git@git.example.test:a/b.git"):
            self.assertEqual(bundle_import.sanitised_origin(url), url)

    def test_submodule(self) -> None:
        sub = self.checkouts / "withsub"
        sub.mkdir()
        git(sub, "init", "-q", "-b", "main")
        (sub / ".gitmodules").write_text('[submodule "m"]\n\tpath = m\n\turl = https://git.example.test/x/m.git\n')
        git(sub, "add", ".gitmodules")
        git(sub, "update-index", "--add", "--cacheinfo", f"160000,{self.commit},m")
        git(sub, "commit", "-q", "-m", "sub")
        self.commit = git(sub, "rev-parse", "HEAD")
        self.refused(self.bundle(sub), "BUNDLE_SUBMODULES")

    def test_lfs(self) -> None:
        lfs = self.checkouts / "withlfs"
        lfs.mkdir()
        git(lfs, "init", "-q", "-b", "main")
        (lfs / ".gitattributes").write_text("*.bin filter=lfs diff=lfs merge=lfs -text\n")
        git(lfs, "add", ".gitattributes")
        git(lfs, "commit", "-q", "-m", "lfs")
        self.commit = git(lfs, "rev-parse", "HEAD")
        self.refused(self.bundle(lfs), "BUNDLE_LFS")

    def test_lock_held(self) -> None:
        before = self.registry_state()
        with _held(self):
            status, out = self.do_import(self.bundle())
        self.assertEqual(status, 1)
        self.assertIn("CONTROLLER_RUNNING", json.dumps(out))
        self.assertEqual(self.registry_state(), before)
        self.assertFalse((self.workspace / "imported").exists())

    def test_oversized_input(self) -> None:
        self.refused(self.bundle(), "BUNDLE_TOO_LARGE", extra=("--max-bytes", "100"))

    def test_from_file_is_an_alternative_to_standard_input(self) -> None:
        data = self.bundle()
        file = Path(self.directory.name) / "given.bundle"
        file.write_bytes(data)
        with patch.object(sys, "stdin", Stdin(b"must not be read")):
            status, out = self.run_cli("repo", "import-bundle", "--plan", "--from", str(file), "--expected-commit", self.commit, f"--origin={ORIGIN}",
                                       "--sha256", hashlib.sha256(data).hexdigest(), "--visibility", "private")
        self.assertEqual(status, 4, out)
        self.assertEqual(git(self.workspace / "imported", "rev-parse", "HEAD"), self.commit)

    def test_from_file_refuses_a_link_a_missing_file_and_an_oversized_file(self) -> None:
        data = self.bundle()
        file = Path(self.directory.name) / "given.bundle"
        file.write_bytes(data)
        link = Path(self.directory.name) / "link.bundle"
        link.symlink_to(file)
        sha = hashlib.sha256(data).hexdigest()
        for given, code, extra in ((link, "BUNDLE_FILE", ()), (Path(self.directory.name) / "absent", "BUNDLE_FILE", ()), (file, "BUNDLE_TOO_LARGE", ("--max-bytes", "100"))):
            status, out = self.run_cli("repo", "import-bundle", "--plan", "--from", str(given), "--expected-commit", self.commit, f"--origin={ORIGIN}", "--sha256", sha, "--visibility", "private", *extra)
            self.assertEqual(status, 1, out)
            self.assertIn(code, json.dumps(out))
        self.assertFalse((self.workspace / "imported").exists())

    def test_existing_different_path(self) -> None:
        data = self.bundle()
        final = self.workspace / "imported"
        final.mkdir(parents=True)
        (final / "mine.txt").write_text("keep")
        before = self.registry_state()
        status, out = self.do_import(data)
        self.assertEqual(status, 1)
        self.assertIn("IMPORT_PATH_EXISTS", json.dumps(out))
        self.assertEqual((final / "mine.txt").read_text(), "keep")
        self.assert_untouched(before)

    def test_existing_dirty_copy_is_refused(self) -> None:
        data = self.bundle()
        self.assertEqual(self.do_import(data)[0], 4)
        final = self.workspace / "imported"
        (final / "a.txt").write_text("changed\n")
        status, out = self.do_import(data)
        self.assertEqual(status, 1)
        self.assertIn("IMPORT_PATH_EXISTS", json.dumps(out))
        self.assertEqual((final / "a.txt").read_text(), "changed\n")


def _held(world: ImportWorld):
    from forgecommand.config import Settings
    return acquire_controller_lock(Path(Settings.from_root(world.root).database).parent, purpose="serve")


class HardenedGit(unittest.TestCase):
    def test_git_runs_with_no_lazy_fetch_and_the_ext_transport_off(self) -> None:
        seen: list[tuple[list[str], dict[str, str]]] = []

        def fake(command, **kwargs):  # noqa: ANN001, ANN202
            seen.append((list(command), dict(kwargs["env"])))
            return subprocess.CompletedProcess(command, 0, b"", b"")
        with patch.object(bundle_import.subprocess, "run", fake):
            bundle_import._git(None, "status")
        command, env = seen[0]
        self.assertEqual("1", env["GIT_NO_LAZY_FETCH"])
        self.assertIn("protocol.ext.allow=never", command)
        self.assertEqual("-c", command[command.index("protocol.ext.allow=never") - 1])


if __name__ == "__main__":
    unittest.main()
