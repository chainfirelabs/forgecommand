"""FC-49c (contract D5): ``setup reset`` and the wizard's remove choices delete the program's release folders that can be proven, and name what they keep.

Every test runs in a scratch HOME with an injected fake service manager; nothing touches a live controller, a port, or a network.
"""
from __future__ import annotations

import os
import shutil
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import setup_existing, setup_reset
from tests.test_setup_existing import World
from tests.test_setup_reset import FakeRunner


def _release(base: Path, name: str, marker: str = "marker\n") -> Path:
    folder = base / name
    (folder / "venv/bin").mkdir(parents=True)
    (folder / "venv/bin/python").write_text("")
    (folder / "INSTALLED").write_text(marker)
    (folder / "extra.bin").write_text("not inventoried")
    return folder


class ResetReleaseTests(World):
    """Reuses the menu tests' scratch machine (release-one and release-two both hold an INSTALLED record; the launcher names release-one)."""

    def setUp(self) -> None:
        super().setUp()
        self.old_version = _release(self.roots["releases"], "forgecommand-0.2.0")
        self.old_digest = _release(self.roots["releases"], "forgecommand-0.3.0-08f19c58cf60")
        self.install()
        self.all_releases = [self.release_one, self.release_two, self.old_version, self.old_digest]

    def entry(self, plan: dict, path: Path) -> dict:
        return next(item for item in plan["entries"] if item["path"] == str(path))

    def plan(self, **kwargs: object) -> dict:
        return setup_reset.build_plan(self.env, runner=kwargs.pop("runner", FakeRunner()), **kwargs)    # type: ignore[arg-type]

    def test_every_release_folder_is_listed_and_bound_into_the_digest(self) -> None:
        plan = self.plan()
        for folder in self.all_releases:
            item = self.entry(plan, folder)
            info = os.lstat(folder)
            self.assertEqual("REMOVE", item["action"], folder)
            self.assertEqual((info.st_dev, info.st_ino), (item["device"], item["inode"]))
            self.assertEqual(setup_reset.look_path(folder / "INSTALLED")[1], item["sha256"])
        self.assertIn("the one the launcher names", self.entry(plan, self.release_one)["what"])
        self.assertNotIn("the one the launcher names", self.entry(plan, self.old_version)["what"])
        (self.old_version / "INSTALLED").write_text("another marker\n")
        self.assertNotEqual(plan["digest"], self.plan()["digest"])                     # the marker is bound
        text = plan["data_kept"]
        self.assertIn("product-owned", text)
        self.assertIn("not inventoried", text)

    def test_apply_removes_every_listed_release_and_keeps_and_names_the_data(self) -> None:
        plan = self.plan()
        data = self.roots["controller"]
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertEqual([], result["problems"])
        for folder in self.all_releases:
            self.assertFalse(os.path.lexists(folder), folder)
            self.assertIn(str(folder), result["removed"])
        self.assertTrue(self.roots["releases"].is_dir())
        self.assertEqual("the data", (data / "database.sqlite").read_text())
        self.assertTrue((self.state / "setup").is_dir())
        kept = [item["path"] for item in result["kept_data"]]
        self.assertEqual([str(data), str(self.state / "setup")], kept)
        for path in kept:
            self.assertIn(path, plan["data_kept"])                                         # the plan names them too
        self.assertIn("next install will find", plan["data_kept"])

    def test_a_hidden_folder_and_a_failed_install_are_listed_too(self) -> None:
        hidden = self.roots["releases"] / ".forgecommand-0.3.0.old"
        hidden.mkdir()
        (hidden / "INSTALLED").write_text("marker\n")
        failed = self.roots["releases"] / "forgecommand-0.4.0.failed"
        failed.mkdir()
        plan = self.plan()
        for folder in (hidden, failed):
            self.assertEqual("KEEP", self.entry(plan, folder)["action"], folder)
            self.assertTrue(self.entry(plan, folder)["reason"])

    def test_a_folder_that_is_not_provably_an_install_folder_is_kept_with_its_reason(self) -> None:
        plain = self.roots["releases"] / "scratch-notes"
        plain.mkdir()
        (plain / "mine.txt").write_text("mine")
        target = self.base / "elsewhere"
        target.mkdir()
        (target / "keep.txt").write_text("x")
        (self.roots["releases"] / "linked").symlink_to(target)
        plan = self.plan()
        self.assertEqual("KEEP", self.entry(plan, plain)["action"])
        self.assertIn("INSTALLED", self.entry(plan, plain)["reason"])
        link = self.entry(plan, self.roots["releases"] / "linked")
        self.assertEqual("KEEP", link["action"])
        self.assertIn("not a real folder", link["reason"])
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertEqual([], result["problems"])
        self.assertEqual("mine", (plain / "mine.txt").read_text())
        self.assertEqual("x", (target / "keep.txt").read_text())
        self.assertTrue(any(item["path"] == str(plain) and "INSTALLED" in item["reason"] for item in result["kept"]))

    def test_a_folder_swapped_after_the_plan_is_refused_and_kept(self) -> None:
        plan = self.plan()
        aside = self.base / "aside"
        os.rename(self.old_version, aside)
        _release(self.roots["releases"], self.old_version.name)                         # same name, same marker text, different folder
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertTrue(self.old_version.is_dir() and aside.is_dir())
        self.assertNotIn(str(self.old_version), result["removed"])
        self.assertTrue(any(str(self.old_version) in p and "replaced by a different folder" in p for p in result["problems"]))
        self.assertFalse(os.path.lexists(self.old_digest))                              # the others were still removed

    def test_an_edited_marker_is_refused_and_kept(self) -> None:
        plan = self.plan()
        (self.old_digest / "INSTALLED").write_text("edited\n")
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertTrue((self.old_digest / "extra.bin").exists())
        self.assertTrue(any(str(self.old_digest) in p and "INSTALLED record changed" in p for p in result["problems"]))
        self.assertFalse(os.path.lexists(self.old_version))

    def test_a_release_folder_swapped_for_a_link_after_the_plan_is_refused(self) -> None:
        plan = self.plan()
        victim = self.base / "victim"
        victim.mkdir()
        (victim / "precious.txt").write_text("precious")
        aside = self.base / "aside"
        os.rename(self.old_version, aside)
        self.old_version.symlink_to(victim)
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertEqual("precious", (victim / "precious.txt").read_text())
        self.assertTrue(self.old_version.is_symlink() and aside.is_dir())
        self.assertTrue(any(str(self.old_version) in p and "link" in p for p in result["problems"]))

    def test_a_release_root_replaced_by_a_link_leaves_the_target_untouched(self) -> None:
        plan = self.plan()
        base = self.roots["releases"]
        moved = self.base / "moved-area"
        os.rename(base, moved)
        base.symlink_to(moved)
        before = {p: p.read_bytes() for p in moved.rglob("*") if p.is_file()}
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertEqual(before, {p: p.read_bytes() for p in moved.rglob("*") if p.is_file()})
        for folder in self.all_releases:
            self.assertNotIn(str(folder), result["removed"])
            self.assertTrue((moved / folder.name).is_dir())
        for folder in self.all_releases:                                                # each one is refused, whichever check sees the link first
            self.assertTrue(any(str(folder) in p and "was kept" in p for p in result["problems"]), folder)

    def test_when_the_service_is_not_proven_stopped_every_release_is_kept(self) -> None:
        plan = self.plan()
        result = setup_reset.apply(self.env, plan, FakeRunner(code=1))
        for folder in self.all_releases:
            self.assertTrue(folder.is_dir(), folder)
            self.assertNotIn(str(folder), result["removed"])
        self.assertTrue(any("not proven stopped" in p and str(self.old_version) in p for p in result["problems"]))
        self.assertTrue(self.roots["launcher"].exists())

    def test_a_launcher_that_is_not_removed_keeps_every_release(self) -> None:
        self.roots["launcher"].write_text(self.roots["launcher"].read_text() + "# mine\n")        # changed since setup: reset keeps it
        plan = self.plan()
        self.assertEqual("KEEP", self.entry(plan, self.roots["launcher"])["action"])
        for folder in self.all_releases:
            self.assertEqual("KEEP", self.entry(plan, folder)["action"], folder)
        result = setup_reset.apply(self.env, plan, FakeRunner())
        for folder in self.all_releases:
            self.assertTrue(folder.is_dir(), folder)
            self.assertNotIn(str(folder), result["removed"])

    def test_a_folder_that_cannot_be_fully_deleted_is_reported_and_not_claimed(self) -> None:
        plan = self.plan()
        real = shutil.rmtree

        def failing(path: object, *args: object, **kwargs: object) -> None:
            if Path(str(path)) == self.old_version:
                raise PermissionError("denied")
            real(path, *args, **kwargs)     # type: ignore[arg-type]
        with mock.patch.object(setup_reset.shutil, "rmtree", failing):
            result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertNotIn(str(self.old_version), result["removed"])
        self.assertTrue(any(str(self.old_version) in p and "could not be fully removed" in p for p in result["problems"]))
        self.assertTrue(self.old_version.is_dir())


class MenuRemoveDataTests(World):
    def setUp(self) -> None:
        super().setUp()
        self.install()

    def test_the_menu_names_the_three_remove_choices(self) -> None:
        session, _prompts, out = self.session(["x"])
        self.offer(session)
        text = out.getvalue()
        self.assertIn("R  Reset", text)
        self.assertIn("S  Start over", text)
        self.assertIn("D  Delete", text)
        self.assertIn("C  Continue", text)
        self.assertIn("X  Exit", text)

    def test_remove_the_program_removes_the_releases_and_shows_what_is_kept(self) -> None:
        session, prompts, out = self.session(["r", "yes"])
        self.assertEqual(0, self.offer(session))
        self.assertEqual(2, len(prompts))
        for folder in (self.release_one, self.release_two):
            self.assertFalse(os.path.lexists(folder))
        text = out.getvalue()
        self.assertIn(f"kept: {self.roots['controller']}", text)
        self.assertIn(f"kept: {self.state / 'setup'}", text)
        self.assertNotIn("rm -rf", text)

    def test_the_delete_data_flag_prints_the_command_after_its_own_yes_and_deletes_nothing_of_the_data(self) -> None:
        data = self.roots["controller"]
        session, prompts, out = self.session(["r", "yes", "yes"])
        self.assertEqual(0, self.offer(session, delete_data=True))      # the wizard's --delete-data flag: the S choice, then the command after its own yes
        self.assertEqual(3, len(prompts))
        self.assertTrue(prompts[2].startswith("Type yes to be shown the command that deletes it"))
        self.assertIn(f"rm -rf --one-file-system -- {data}", out.getvalue())
        self.assertEqual("the data", (data / "database.sqlite").read_text())
        self.assertTrue((self.state / "setup").is_dir())

    def test_the_delete_data_flag_declined_prints_no_command(self) -> None:
        session, prompts, out = self.session(["r", "yes", "no"])
        self.assertEqual(0, self.offer(session, delete_data=True))
        self.assertEqual(3, len(prompts))
        self.assertNotIn("rm -rf", out.getvalue())
        self.assertTrue((self.roots["controller"] / "database.sqlite").exists())

    def test_the_menu_still_offers_repair_upgrade_and_exit(self) -> None:
        found = setup_existing.detect(self.env, state_root=self.state, python=self.python_one)
        self.assertEqual(["repair", "delete", "remove", "start_over", "exit"], [key for _l, key, _t in found.options()])
        found = setup_existing.detect(self.env, state_root=self.state, python=self.python_two)
        self.assertEqual(["delete", "remove", "start_over", "upgrade", "exit"], [key for _l, key, _t in found.options()])


if __name__ == "__main__":
    unittest.main()
