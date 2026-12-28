"""FC-49c2 (contract D12(a)): "Remove and start over" sets the controller data folder aside; "Remove and delete your data" needs the typed word ``delete``.

Every test runs in a scratch HOME with an injected service manager.  Nothing touches a live controller, a port or a network.
"""
from __future__ import annotations

import datetime
import os
import shutil
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import file_names
from forgecommand import setup_existing, setup_reset
from forgecommand import setup_wizard as sw
from tests.test_setup_existing import World
from tests.test_setup_reset import FakeRunner

STAMP = datetime.datetime(2026, 11, 10, 20, 35, 41)


class StartOverWorld(World):
    def setUp(self) -> None:
        super().setUp()
        self.install()
        self.data = self.roots["controller"]
        self.aside = self.data.with_name(file_names.set_aside_word(self.data.name) + "_2026-11-10_20-35-41")
        patcher = mock.patch.object(setup_reset, "_now", lambda: STAMP)
        patcher.start()
        self.addCleanup(patcher.stop)

    def asides(self) -> list[Path]:
        return sorted(self.data.parent.glob(file_names.set_aside_word(self.data.name) + "_*"))

    def swap_for_a_copy(self) -> None:
        """The folder the plan named is replaced by a different folder (new inode) with the same content."""
        moved = self.base / "moved-away"
        self.data.rename(moved)
        shutil.copytree(moved, self.data, symlinks=True)


class PlanBindingTests(StartOverWorld):
    def test_the_plan_binds_the_mode_and_the_folders_identity_and_not_the_clock(self) -> None:
        keep = setup_reset.build_plan(self.env, False, FakeRunner(), "keep")
        aside = setup_reset.build_plan(self.env, False, FakeRunner(), "set_aside")
        delete = setup_reset.build_plan(self.env, False, FakeRunner(), "delete")
        self.assertEqual(3, len({keep["digest"], aside["digest"], delete["digest"]}))
        entry = next(item for item in aside["entries"] if item["path"] == str(self.data))
        info = os.lstat(self.data)
        self.assertEqual(("SET_ASIDE", info.st_dev, info.st_ino), (entry["action"], entry["device"], entry["inode"]))
        with mock.patch.object(setup_reset, "_now", lambda: STAMP + datetime.timedelta(days=3)):
            self.assertEqual(aside["digest"], setup_reset.build_plan(self.env, False, FakeRunner(), "set_aside")["digest"])
        self.swap_for_a_copy()
        self.assertNotEqual(aside["digest"], setup_reset.build_plan(self.env, False, FakeRunner(), "set_aside")["digest"])

    def test_the_command_line_flag_and_the_keep_mode_plan_are_unchanged(self) -> None:
        keep = setup_reset.build_plan(self.env, False, FakeRunner())
        self.assertEqual("KEEP", next(item for item in keep["entries"] if item["path"] == str(self.data))["action"])
        self.assertEqual(setup_reset.build_plan(self.env, False, FakeRunner(), "keep")["digest"], keep["digest"])
        flagged = setup_reset.build_plan(self.env, True, FakeRunner())
        self.assertTrue(any(item.get("delete_data") and item["action"] == "KEEP" and item["folder"] == "controller" for item in flagged["entries"]))
        with self.assertRaises(ValueError):
            setup_reset.build_plan(self.env, False, FakeRunner(), "shred")


class SetAsideTests(StartOverWorld):
    def test_start_over_renames_the_folder_and_the_next_install_finds_no_old_values(self) -> None:
        runner = FakeRunner()
        session, prompts, out = self.session(["s", "yes"], runner=runner)
        self.assertEqual(0, self.offer(session, runner=runner))
        text = out.getvalue()
        self.assertTrue(prompts[1].startswith("Type yes to remove exactly the items marked REMOVE above and then set your data folder and setup evidence aside"))
        self.assertEqual([self.aside], self.asides())
        self.assertFalse(os.path.lexists(self.data))
        self.assertEqual("the data", (self.aside / "database.sqlite").read_text())          # renamed whole, not copied or emptied
        self.assertIn(f"set aside: your data folder {self.data} is now {self.aside}", text)
        self.assertIn(f"To delete it later (this cannot be undone), run: rm -rf --one-file-system -- {self.aside}", text)
        self.assertNotIn(f"kept: {self.data} ", text)
        evidence = self.state.with_name(file_names.set_aside_word(self.state.name) + "_2026-11-10_20-35-41")     # FC-49r4: the evidence is renamed beside itself too, never deleted
        self.assertIn(f"set aside: your setup evidence folder {self.state} is now {evidence}", text)
        self.assertNotIn(f"kept: {self.state / 'setup'}", text)
        self.assertTrue((evidence / "setup").is_dir() and not self.state.exists())
        found = setup_existing.detect(self.env, python=self.python_one)
        self.assertEqual(("missing", ""), (found.controller_root, "" if not found.previous_install else "previous"))
        self.assertFalse(self.roots["controller"].exists())                                 # nothing for the next install to reuse
        self.assertTrue(self.aside.is_dir())                                                # and the printed command was never run

    def test_a_folder_swapped_after_the_plan_was_shown_is_refused_and_nothing_is_renamed(self) -> None:
        runner = FakeRunner()
        session, _p, out = self.session(["s", lambda: (self.swap_for_a_copy(), "yes")[1], "x"], runner=runner)
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session, runner=runner))
        self.assertIn("changed after the plan was shown", out.getvalue())
        self.assertEqual([], self.asides())
        self.assertTrue((self.data / "database.sqlite").exists())
        self.assertTrue(self.roots["launcher"].exists())                                    # the digest check ran before anything was removed

    def test_apply_refuses_a_folder_swapped_after_the_plan_even_without_a_second_plan(self) -> None:
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env, False, runner, "set_aside")
        self.swap_for_a_copy()
        result = setup_reset.apply(self.env, plan, runner)
        self.assertEqual([], self.asides())
        self.assertFalse(result["data"]["done"])
        self.assertTrue(any("replaced by a different folder" in problem and "Nothing in it was touched" in problem for problem in result["problems"]), result["problems"])
        self.assertIn(str(self.data), [item["path"] for item in result["kept_data"]])
        self.assertTrue((self.data / "database.sqlite").exists())

    def test_apply_refuses_when_the_folder_became_a_link(self) -> None:
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env, False, runner, "set_aside")
        real = self.base / "real-data"
        self.data.rename(real)
        self.data.symlink_to(real)
        result = setup_reset.apply(self.env, plan, runner)
        self.assertEqual([], self.asides())
        self.assertTrue(self.data.is_symlink() and (real / "database.sqlite").exists())
        self.assertTrue(any("link" in problem for problem in result["problems"]), result["problems"])

    def test_a_link_folder_is_refused_up_front_and_nothing_at_all_is_changed(self) -> None:
        real = self.base / "real-data"
        self.data.rename(real)
        self.data.symlink_to(real)
        before = self.tree()
        runner = FakeRunner()
        session, _p, out = self.session(["s", "x"], runner=runner)
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session, runner=runner))
        self.assertIn("cannot be set aside", out.getvalue())
        self.assertIn("symbolic link", out.getvalue())
        self.assertEqual([], self.asides())
        self.assertEqual(before, self.tree())
        self.assertTrue(self.roots["launcher"].exists() and self.roots["unit"].exists())

    def test_a_data_folder_that_holds_the_state_root_is_refused(self) -> None:
        # the unsafe-folder checks are the shared `_delete_unsafe` ones; one more of them, through the menu
        with mock.patch.object(setup_reset, "delete_unsafe", return_value="the controller root is, or holds, the setup state root; kept"):
            session, _p, out = self.session(["s", "x"])
            self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
        self.assertIn("the controller root is, or holds, the setup state root", out.getvalue())
        self.assertEqual([], self.asides())
        self.assertTrue(self.data.is_dir())

    def test_a_service_that_is_not_proven_stopped_keeps_the_data_untouched(self) -> None:
        runner = FakeRunner(code=1)
        session, _p, out = self.session(["s", "yes"], runner=runner)
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session, runner=runner))
        self.assertEqual([], self.asides())
        self.assertEqual("the data", (self.data / "database.sqlite").read_text())
        self.assertIsNotNone(session.resume)
        self.assertIn("were not removed", out.getvalue())

    def test_a_service_that_systemd_still_reports_running_keeps_the_data(self) -> None:
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env, False, runner, "set_aside")
        def believed_stopped(env, unit, run, roots, service, problems, removed):
            self.roots["unit"].unlink()
            removed.append(unit["path"])
            return True

        with mock.patch.object(setup_reset, "_stop_service", believed_stopped):        # reset believed the stop worked, but systemd still says active
            result = setup_reset.apply(self.env, plan, runner)
        self.assertEqual([], self.asides())
        self.assertTrue(any("systemd says the service is 'active'" in problem for problem in result["problems"]), result["problems"])
        self.assertTrue((self.data / "database.sqlite").exists())

    def test_an_existing_target_is_never_replaced_the_aside_takes_the_next_number(self) -> None:
        self.aside.mkdir()
        (self.aside / "other").write_text("someone else's")
        runner = FakeRunner()
        session, _p, out = self.session(["s", "yes"], runner=runner)
        self.offer(session, runner=runner)
        second = self.aside.with_name(self.aside.name + "_2")      # FC-NOFILE N1: _2, never an overwrite
        self.assertEqual("the data", (second / "database.sqlite").read_text())
        self.assertEqual("someone else's", (self.aside / "other").read_text())
        self.assertFalse(os.path.lexists(self.data))

    def test_the_menu_names_the_three_removal_choices(self) -> None:
        session, _p, out = self.session(["x"])
        self.offer(session)
        text = out.getvalue()
        for label in ("Reset: remove the program, keep your data", "Start over: remove the program, set your data aside", "Delete: remove the program and delete your data"):
            self.assertIn(label, text)
        self.assertEqual(["D", "R", "S"], [letter for letter, key, _l in setup_existing.Existing(launcher="present").options() if key in ("remove", "start_over", "delete")])

    def test_the_answers_file_never_removes(self) -> None:
        before = self.tree()
        for choice in ("start_over", "delete", "remove"):
            session, _p, _o = self.session([], answers=sw.Answers(confirmations={}, inputs={}, existing_install=choice))    # type: ignore[arg-type]
            self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
            self.assertEqual(before, self.tree())

    def test_keep_data_still_keeps_the_folder(self) -> None:
        runner = FakeRunner()
        session, _p, out = self.session(["r", "yes"], runner=runner)
        self.assertEqual(0, self.offer(session, runner=runner))
        self.assertEqual([], self.asides())
        self.assertTrue((self.data / "database.sqlite").exists())
        self.assertIn(f"kept: {self.data}", out.getvalue())


class DeleteTests(StartOverWorld):
    def test_only_the_exact_word_delete_deletes_the_data(self) -> None:
        before = self.tree()
        for reply in ("yes", "DELETE ", "Delete", " delete", "delete now", "", "y", "d"):
            session, prompts, out = self.session(["d", reply, "x"])
            self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session), reply)
            self.assertTrue(prompts[1].startswith("Type the word delete"), prompts)
            self.assertIn("nothing was removed and your data was not touched", out.getvalue(), reply)
            self.assertEqual(before, self.tree(), reply)
            self.assertEqual([], self.asides())

    def test_delete_removes_the_data_folder_after_the_program_and_never_sets_it_aside(self) -> None:
        runner = FakeRunner()
        session, _p, out = self.session(["d", "delete"], runner=runner)
        self.assertEqual(0, self.offer(session, runner=runner))
        text = out.getvalue()
        self.assertFalse(os.path.lexists(self.data))
        self.assertEqual([], self.asides())
        self.assertIn(f"deleted: your data folder {self.data}", text)
        self.assertNotIn(f"kept: {self.data} ", text)
        self.assertFalse(os.path.lexists(self.roots["launcher"]) or os.path.lexists(self.release_one))
        self.assertTrue((self.state / "setup").exists())                                    # the evidence is never deleted
        self.assertEqual(sw.EXIT_COMPLETE, 0)

    def test_a_folder_swapped_for_a_link_is_never_deleted_through_the_link(self) -> None:
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env, False, runner, "delete")
        real = self.base / "elsewhere"
        real.mkdir()
        (real / "precious").write_text("mine")
        self.data.rename(self.base / "moved-away")
        self.data.symlink_to(real)
        result = setup_reset.apply(self.env, plan, runner)
        self.assertFalse(result["data"]["done"])
        self.assertEqual("mine", (real / "precious").read_text())
        self.assertTrue(self.data.is_symlink())

    def test_a_swap_between_the_last_check_and_the_delete_cannot_follow_a_link(self) -> None:
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env, False, runner, "delete")
        real = self.base / "elsewhere"
        real.mkdir()
        (real / "precious").write_text("mine")

        def swap(_path: Path) -> None:
            self.data.rename(self.base / "moved-away")
            self.data.symlink_to(real)

        with mock.patch.object(setup_reset, "_before_data_change", swap):
            setup_reset.apply(self.env, plan, runner)
        self.assertEqual("mine", (real / "precious").read_text())       # rmtree refuses a link root

    # --- R1: delete never crosses a mounted file system

    @staticmethod
    def _foreign(sub: Path):
        real = os.lstat

        def look(path, *args, **kw):
            info = real(path, *args, **kw)
            if str(path) == str(sub):
                return os.stat_result((info.st_mode, info.st_ino, info.st_dev + 1, *tuple(info)[3:]))
            return info
        return look

    def test_delete_is_refused_at_plan_time_when_a_file_system_is_mounted_inside(self) -> None:
        sub = self.data / "repos" / "mounted"
        sub.mkdir(parents=True)
        (sub / "precious").write_text("mine")
        with mock.patch.object(setup_reset, "_stat_at_path", self._foreign(sub)):
            plan = setup_reset.build_plan(self.env, False, FakeRunner(), "delete")
        entry = next(item for item in plan["entries"] if item["path"] == str(self.data))
        self.assertEqual("KEEP", entry["action"])
        self.assertIn(str(sub), entry["reason"])

    def test_delete_is_refused_at_apply_time_and_deletes_nothing(self) -> None:
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env, False, runner, "delete")
        sub = self.data / "repos" / "mounted"
        sub.mkdir(parents=True)
        (sub / "precious").write_text("mine")
        before = sorted(str(item) for item in self.data.rglob("*"))
        # The mount appears after the last recheck (at the hook), so only the check just before rmtree can see it.
        real_rmtree = shutil.rmtree

        def guarded(path, *args, **kw):
            self.assertNotEqual(str(self.data), str(path), "rmtree must not run on the data folder")
            real_rmtree(path, *args, **kw)

        with mock.patch.object(setup_reset, "_stat_at_path", self._foreign(sub)), mock.patch.object(setup_reset, "delete_unsafe", lambda *_a: ""), \
             mock.patch.object(shutil, "rmtree", guarded):
            result = setup_reset.apply(self.env, plan, runner)
        self.assertFalse(result["data"]["done"])
        self.assertEqual("mine", (sub / "precious").read_text())
        self.assertTrue(any(f"another mounted file system at {sub}" in problem for problem in result["problems"]), result["problems"])
        self.assertTrue(self.data.is_dir())
        self.assertEqual(before, sorted(str(item) for item in self.data.rglob("*")))

    def test_the_hand_command_check_runs_when_the_unit_file_is_still_there(self) -> None:
        session, _prompts, out = self.session(["r", "yes", "yes"])
        real = setup_reset.delete_unsafe
        real_look = setup_reset.look_path
        state = {"armed": False}

        def unsafe(*args):
            result = real(*args)
            state["armed"] = True
            return result

        def look(path):
            if state["armed"] and Path(path) == self.roots["unit"]:
                return ("present", None)
            return real_look(path)

        with mock.patch.object(setup_reset, "delete_unsafe", unsafe), mock.patch.object(setup_reset, "look_path", look):
            self.offer(session, delete_data=True)
        self.assertIn("the background service unit file is still there", out.getvalue())
        self.assertNotIn("rm -rf --one-file-system", out.getvalue())


if __name__ == "__main__":
    unittest.main()
