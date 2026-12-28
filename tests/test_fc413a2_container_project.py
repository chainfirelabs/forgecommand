"""FC-41.3a2a: the Compose project in every printed host command, the container-aware resume block, and the setup-state folder rules (r1-S4, a1 leftover, r1-S8).

Pure functions and a scratch directory only: no Docker, no network, no port."""
from __future__ import annotations

import io
import os
import stat
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import workstation_setup as ws

PLAIN = "docker compose"
PROJECT = "FORGECOMMAND_COMPOSE_PROJECT"


class ProjectRule(unittest.TestCase):
    def test_unset_and_default_are_plain(self) -> None:
        self.assertEqual(ws.host_compose_command({}), PLAIN)
        self.assertEqual(ws.host_compose_command({PROJECT: "forgecommand"}), PLAIN)
        self.assertEqual(ws.host_compose_command({PROJECT: ""}), PLAIN)

    def test_another_name_is_never_printed_because_the_env_file_holds_it(self) -> None:
        # FC-COMPOSE-ENV: a -p would be redundant with COMPOSE_PROJECT_NAME in .env, so the command stays plain for every name.
        self.assertEqual(ws.host_compose_command({PROJECT: "fc413proof"}), PLAIN)
        self.assertNotIn(" -p ", ws.host_compose_command({PROJECT: "a_b-1"}))

    def test_an_invalid_name_is_ignored(self) -> None:
        for bad in ("Upper", "-lead", "_lead", "has space", "semi;colon", "x$(y)", "dot.name"):
            with self.subTest(bad=bad):
                self.assertEqual(ws.host_compose_command({PROJECT: bad}), PLAIN)

    def test_resume_command_uses_the_same_prefix(self) -> None:
        self.assertEqual(ws.host_resume_command({PROJECT: "fc413proof"}),
                         ws.host_compose_command({PROJECT: "fc413proof"}) + " exec forgecommand forgecommand setup wizard --resume")


class NoPrintedFileFlag(unittest.TestCase):
    def test_no_printed_container_command_names_a_compose_file(self) -> None:
        """FC-COMPOSE-ENV: Compose with any -f ignores the repository-root .env that settings.sh writes, so the product never prints that form."""
        root = Path(ws.__file__).resolve().parent
        found = [str(path.relative_to(root)) for path in root.rglob("*.py") if "docs_shipped" not in path.parts and " -f deploy/compose/" in path.read_text(encoding="utf-8")]
        self.assertEqual(found, [])


class ResumeBlock(unittest.TestCase):
    def session(self, env: dict[str, str]) -> sw.Session:
        return sw.Session(steps=(), look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(), state_root=Path("/nonexistent/state"), runner=sw.CommandRunner(env),
                          answers=None, interactive=False)

    def test_container_mode_shows_the_host_command(self) -> None:
        session = self.session({"FORGECOMMAND_CONTAINER": "1", PROJECT: "fc413proof", "PATH": "/usr/bin"})
        self.assertEqual(session.resume_command(), f"{ws.host_compose_command({PROJECT: 'fc413proof'})} exec forgecommand forgecommand setup wizard --resume")
        self.assertTrue(session.start_command().endswith("setup wizard"))

    def test_off_mode_shows_the_ordinary_command(self) -> None:
        for env in ({"PATH": "/nonexistent"}, {"PATH": "/nonexistent", "FORGECOMMAND_CONTAINER": "true", PROJECT: "fc413proof"}):
            with self.subTest(env=env):
                self.assertEqual(self.session(env).resume_command(), "forgecommand setup wizard --resume")


class StateFolder(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def record(self) -> sw.ResumeRecord:
        return sw.ResumeRecord(reached_step=0, digests={})

    def test_a_wide_folder_owned_by_the_user_is_fixed(self) -> None:
        root = self.base / "state"
        root.mkdir()
        os.chmod(root, 0o777)
        sw.write_record(root, self.record())
        self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((root / sw.RECORD_NAME).stat().st_mode), 0o600)

    def test_a_new_folder_is_0700(self) -> None:
        root = self.base / "new" / "state"
        sw.write_record(root, self.record())
        self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)

    def test_a_symlink_is_refused(self) -> None:
        target = self.base / "elsewhere"
        target.mkdir()
        link = self.base / "state"
        link.symlink_to(target)
        with self.assertRaises(sw.WizardError) as caught:
            sw.write_record(link, self.record())
        self.assertIn("symbolic link", str(caught.exception))
        self.assertIn(str(link), str(caught.exception))
        self.assertEqual(list(target.iterdir()), [])

    def test_a_wide_folder_owned_by_someone_else_is_refused(self) -> None:
        root = self.base / "state"
        root.mkdir()
        os.chmod(root, 0o777)
        real_uid = os.getuid
        os.getuid = lambda: real_uid() + 1  # type: ignore[assignment]
        self.addCleanup(setattr, os, "getuid", real_uid)
        with self.assertRaises(sw.WizardError) as caught:
            sw.write_record(root, self.record())
        self.assertIn(str(root), str(caught.exception))
        self.assertIn("chmod 700", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
