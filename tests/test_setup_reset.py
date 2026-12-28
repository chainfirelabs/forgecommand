from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import cli, release_manifest, setup_reset, setup_wizard
from forgecommand import workstation_setup as ws
from forgecommand.errors import ConductorError

_OMP = {"omp_executable": "/opt/omp/bin/omp", "omp_configuration_root": "/opt/omp/config"}
RELEASE = "rel-one"


class FakeRunner:
    """A scripted service manager: each command (``show``, ``stop``, ``disable``, ``is-active``, ``daemon-reload``) has its own answer.
    ``code`` is the exit code of stop, disable and daemon-reload; a successful stop makes the unit inactive.  ``answers`` maps a command to ``(code, text)``
    (or a function of the argument list); ``fragment`` and ``unit_file_state`` change what ``show`` says."""

    def __init__(self, code: int = 0, *, answers=None, fragment: str | None = None, active: str = "active", unit_file_state: str = "enabled",
                 drop_ins: str = "") -> None:
        self.code, self.answers, self.fragment, self.active, self.unit_file_state = code, dict(answers or {}), fragment, active, unit_file_state
        self.drop_ins = drop_ins
        self.calls: list[list[str]] = []

    def __call__(self, argv, env):
        args = list(argv)[1:]
        self.calls.append(args)
        name = args[1]
        scripted = self.answers.get(name)
        if scripted is not None:
            return scripted(args) if callable(scripted) else scripted
        if name == "show":
            fragment = self.fragment if self.fragment is not None else str(setup_reset.setup_roots(env)["unit"])
            return 0, f"FragmentPath={fragment}\nActiveState={self.active}\nUnitFileState={self.unit_file_state}\nDropInPaths={self.drop_ins}\n"
        if name == "is-active":
            return (0, "active\n") if self.active == "active" else (3, "inactive\n")
        if name == "stop" and not self.code:
            self.active = "inactive"
        return (self.code, "boom" if self.code else "")


def show_args() -> list[str]:
    return ["--user", "show", ws.UNIT_NAME, "-p", "FragmentPath", "-p", "ActiveState", "-p", "UnitFileState", "-p", "DropInPaths"]


class SetupResetTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        home = self.base / "home dir"
        self.bin = self.base / "bin"
        self.bin.mkdir()
        (self.bin / "systemctl").write_text("#!/bin/sh\nexit 0\n")
        (self.bin / "systemctl").chmod(0o755)
        (self.bin / "git").write_text("#!/bin/sh\n")      # setup resolves git on the PATH it is given (FC-47b2); the bin directory is that PATH
        (self.bin / "git").chmod(0o755)
        patched = mock.patch.object(setup_reset, "run_systemctl", FakeRunner())    # what a plan made without a runner sees: a healthy, active unit
        patched.start()
        self.addCleanup(patched.stop)
        self.env = {"HOME": str(home), "XDG_STATE_HOME": str(home / "state"), "XDG_CONFIG_HOME": str(home / "cfg"),
                    "XDG_DATA_HOME": str(home / "data"), "PATH": str(self.bin)}
        home.mkdir()
        self.roots = setup_reset.setup_roots(self.env)
        self.release = self.roots["releases"] / RELEASE
        (self.release / "venv/bin").mkdir(parents=True)
        (self.release / "venv/bin/python").write_text("")
        (self.release / "INSTALLED").write_text("marker\n")
        release_manifest.write_manifest(str(self.release))
        self.other_release = self.roots["releases"] / "release-two"
        self.other_release.mkdir()
        self.state = self.roots["state"]
        self.root_dir = self.roots["controller"]

    # --- a real setup apply, so the apply record is the product's own
    def _setup(self) -> dict:
        interpreter = str(self.release / "venv/bin/python")
        inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.state, repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.roots["unit"], env=self.env)
        planned = ws.plan(inspection, mode="CLEAN")
        with mock.patch.object(sys, "executable", interpreter):
            planned = ws.plan(inspection, mode="CLEAN")
            done = ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        setup_wizard.write_record(self.state, setup_wizard.ResumeRecord(reached_step="install"))     # the wizard's own write: the record and its digest note
        self._inspection = inspection
        return done

    apply_setup = _setup        # the same real setup apply under a public name, so another test module can borrow it

    def _record_files(self) -> list[Path]:
        return sorted((self.state / "setup" / "applies").glob("*.json"))

    def _confirm(self, runner: FakeRunner, digest: str | None = None) -> dict:
        plan = setup_reset.build_plan(self.env)
        if digest and digest != plan["digest"]:
            raise AssertionError("digest")
        return setup_reset.apply(self.env, plan, runner)

    def _action(self, plan: dict, path: Path) -> dict:
        return next(e for e in plan["entries"] if e["path"] == str(path))

    def test_happy_path_removes_only_the_small_files_and_names_the_folders_without_deleting_them(self) -> None:
        self._setup()
        evidence = {p: p.read_bytes() for p in (self.state / "setup").rglob("*") if p.is_file()}
        everything_else = {p: p.read_bytes() for p in self.base.rglob("*") if p.is_file() and p not in self._small_files() and self.release not in p.parents}
        plan = setup_reset.build_plan(self.env)
        for path in self._small_files():
            self.assertEqual("REMOVE", self._action(plan, path)["action"], path)
            self.assertEqual(setup_reset.look_path(path)[1], self._action(plan, path)["sha256"], path)       # each removal carries its digest
        self.assertEqual("REMOVE", self._action(plan, self.release)["action"])                          # FC-49c: the release folder is removed with the plan
        self.assertEqual("KEEP", self._action(plan, self.root_dir)["action"])                           # the data folder never is
        self.assertEqual(plan["digest"], setup_reset.build_plan(self.env)["digest"])
        runner = FakeRunner()
        result = setup_reset.apply(self.env, plan, runner)
        self.assertEqual([], result["problems"])
        self.assertEqual([show_args(), ["--user", "stop", ws.UNIT_NAME], ["--user", "disable", ws.UNIT_NAME], ["--user", "is-active", ws.UNIT_NAME], ["--user", "daemon-reload"]], runner.calls)
        self.assertEqual(["stop", "disable", "is-active"], [item["step"] for item in result["service"]])
        for path in self._small_files():
            self.assertFalse(os.path.lexists(path), path)
        self.assertEqual(sorted(str(p) for p in [*self._small_files(), self.release]), sorted(result["removed"]))
        self.assertFalse(os.path.lexists(self.release))
        self.assertTrue(self.other_release.is_dir() and self.root_dir.is_dir())     # the folder with no INSTALLED record and the data folder stay
        self.assertEqual(everything_else, {p: p.read_bytes() for p in self.base.rglob("*") if p.is_file() and p not in self._small_files() and p in everything_else})
        now = {p: p.read_bytes() for p in (self.state / "setup").rglob("*") if p.is_file()}
        self.assertEqual(evidence, {p: now[p] for p in evidence})            # no evidence file is edited or deleted ...
        self.assertEqual(1, len(set(now) - set(evidence)))                   # ... reset only adds the one journal event that lets the same plan apply again

    def _small_files(self) -> list[Path]:
        return [self.roots["unit"], self.roots["launcher"], self.state / "wizard.json", self.state / "wizard.json.sha256"]

    def test_a_fresh_setup_writes_the_launcher_and_unit_again_after_reset(self) -> None:
        self._setup()
        setup_reset.apply(self.env, setup_reset.build_plan(self.env), FakeRunner())
        inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.state, repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.roots["unit"], env=self.env)
        # The configuration (data) is still there, so a fresh CLEAN is refused by design; the launcher and unit are re-written by a service-only REPAIR.
        planned = ws.plan(inspection, mode="REPAIR", scope="SERVICE")
        done = ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        self.assertEqual("APPLIED", done["status"])
        self.assertTrue(self.roots["launcher"].is_file())
        self.assertTrue(self.roots["unit"].is_file())

    def test_a_tampered_apply_record_authorises_nothing(self) -> None:
        self._setup()
        for path in self._record_files():
            body = json.loads(path.read_text())
            body["payload"]["actor"] = "forged"      # payload digest no longer matches
            path.write_text(json.dumps(body))
        plan = setup_reset.build_plan(self.env)
        for target in (self.roots["launcher"], self.roots["unit"]):
            self.assertEqual("KEEP", self._action(plan, target)["action"])
            self.assertIn("not written by setup", self._action(plan, target)["reason"])
        self.assertEqual("KEEP", self._action(plan, self.roots["releases"])["action"])

    def test_a_record_that_lists_another_path_or_dotdot_does_not_make_it_removable(self) -> None:
        self._setup()
        victim = self.base / "home dir" / "precious.txt"
        victim.write_text("mine")
        for path in self._record_files():
            body = json.loads(path.read_text())
            digest = hashlib.sha256(b"mine").hexdigest()
            body["payload"]["artifacts"] = [{"path": str(victim), "backup": "x", "previous_sha256": None, "applied_sha256": digest},
                                            {"path": str(self.roots["unit"].parent / ".." / ".." / "precious.txt"), "backup": "x", "previous_sha256": None, "applied_sha256": digest}]
            body["payload_sha256"] = ws.payload_sha256(body["payload"])
            path.write_text(json.dumps(body))
        with self.assertRaises(ConductorError) as caught:       # R-S8: a record naming a path outside the default places is refused, not obeyed and not skipped
            setup_reset.build_plan(self.env)
        self.assertIn(str(victim), str(caught.exception))
        self.assertEqual("mine", victim.read_text())
        self.assertTrue(self.roots["launcher"].exists() and self.release.exists())

    def test_a_symlinked_launcher_or_unit_is_kept(self) -> None:
        self._setup()
        real_launcher, real_unit = self.base / "real-launcher", self.base / "real-unit"
        for link, real in ((self.roots["launcher"], real_launcher), (self.roots["unit"], real_unit)):
            real.write_bytes(link.read_bytes())
            link.unlink()
            link.symlink_to(real)
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env)
        for target in (self.roots["launcher"], self.roots["unit"]):
            self.assertEqual("KEEP", self._action(plan, target)["action"])
            self.assertIn("symbolic link", self._action(plan, target)["reason"])
        setup_reset.apply(self.env, plan, runner)
        self.assertTrue(real_launcher.exists() and real_unit.exists() and self.roots["unit"].is_symlink())
        self.assertEqual([], runner.calls)          # a unit that is kept is never stopped
        self.assertTrue(self.release.exists())      # the launcher is kept, so the folder it names is too

    def test_a_file_changed_since_setup_is_kept_and_its_unit_not_stopped(self) -> None:
        self._setup()
        with self.roots["unit"].open("a") as handle:
            handle.write("# mine\n")
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env)
        self.assertEqual("changed since setup, kept", self._action(plan, self.roots["unit"])["reason"])
        setup_reset.apply(self.env, plan, runner)
        self.assertTrue(self.roots["unit"].exists())
        self.assertEqual([], runner.calls)
        self.assertTrue(self.roots["launcher"].exists())     # the changed unit still runs the launcher, so the launcher and the release stay with it
        self.assertTrue(self.release.exists())
        self.assertEqual("KEEP", self._action(plan, self.roots["launcher"])["action"])
        self.assertEqual("KEEP", self._action(plan, self.roots["releases"])["action"])

    def test_a_unit_with_no_apply_record_keeps_the_launcher_and_the_release(self) -> None:
        self._setup()
        for record in self._record_files():
            record.unlink()
        self.roots["unit"].write_text("[Unit]\n")
        plan = setup_reset.build_plan(self.env)
        self.assertEqual("KEEP", self._action(plan, self.roots["unit"])["action"])
        self.assertEqual("KEEP", self._action(plan, self.roots["releases"])["action"])

    def test_apply_refuses_the_launcher_and_release_while_the_unit_file_stays(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env)
        self._action(plan, self.roots["unit"])["action"] = "KEEP"       # a plan that removes the launcher but not the unit that uses it
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertTrue(self.roots["launcher"].exists() and self.release.exists() and self.roots["unit"].exists())
        self.assertTrue(result["problems"])

    def test_a_file_changed_after_the_plan_is_not_removed(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env)
        self.roots["launcher"].write_text("#!/bin/sh\necho mine\n")
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertTrue(self.roots["launcher"].exists())
        self.assertTrue(any("changed after the plan" in p for p in result["problems"]))

    def test_an_unrelated_unit_in_the_same_folder_is_untouched(self) -> None:
        self._setup()
        other = self.roots["unit"].parent / "something-else.service"
        other.write_text("[Unit]\n")
        setup_reset.apply(self.env, setup_reset.build_plan(self.env), FakeRunner())
        self.assertEqual("[Unit]\n", other.read_text())

    def test_a_release_folder_without_installed_is_kept(self) -> None:
        self._setup()
        (self.release / "INSTALLED").unlink()
        plan = setup_reset.build_plan(self.env)
        self.assertNotIn(str(self.release), [e["path"] for e in plan["entries"] if e["action"] == "REMOVE"])
        setup_reset.apply(self.env, plan, FakeRunner())
        self.assertTrue((self.release / "venv/bin/python").exists())

    def test_a_release_folder_that_holds_the_controller_root_is_kept(self) -> None:
        self.env["XDG_STATE_HOME"] = str(self.release / "state")
        self.roots = setup_reset.setup_roots(self.env)
        self.state, self.root_dir = self.roots["state"], self.roots["controller"]
        self._setup()
        plan = setup_reset.build_plan(self.env)
        self.assertEqual("KEEP", self._action(plan, self.roots["releases"])["action"])
        setup_reset.apply(self.env, plan, FakeRunner())
        self.assertTrue(self.root_dir.exists() and self.state.exists())

    def test_a_wrong_confirm_digest_removes_nothing(self) -> None:
        self._setup()
        for digest in ("0" * 64, "short"):
            args = argparse.Namespace(plan=False, confirm=digest)
            with mock.patch.object(cli, "emit"), self.assertRaises(ConductorError):
                setup_reset.run(args, FakeRunner(), self.env)
        self.assertTrue(self.roots["launcher"].exists() and self.roots["unit"].exists() and self.release.exists())

    def test_plan_changes_nothing_and_confirm_with_the_digest_resets(self) -> None:
        self._setup()
        emitted: list[dict] = []
        with mock.patch.object(cli, "emit", side_effect=emitted.append):
            self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, setup_reset.run(argparse.Namespace(plan=True, confirm=None), FakeRunner(), self.env))
            self.assertTrue(self.roots["launcher"].exists())
            digest = emitted[0]["digest"]
            self.assertEqual(cli.EXIT_OK, setup_reset.run(argparse.Namespace(plan=False, confirm=digest), FakeRunner(), self.env))
        self.assertEqual("RESET", emitted[1]["status"])
        self.assertFalse(self.roots["launcher"].exists())

    def _all_kept(self, result: dict) -> None:
        self.assertTrue(self.roots["unit"].exists())
        self.assertTrue(self.roots["launcher"].exists())
        self.assertTrue((self.release / "venv/bin/python").exists() and (self.release / "INSTALLED").exists())

    def test_a_failing_stop_keeps_the_unit_the_launcher_and_the_release_and_says_the_command(self) -> None:
        self._setup()
        runner = FakeRunner(code=1)
        result = setup_reset.apply(self.env, setup_reset.build_plan(self.env), runner)
        self._all_kept(result)
        self.assertEqual([show_args()[1:], ["stop", ws.UNIT_NAME], ["disable", ws.UNIT_NAME], ["is-active", ws.UNIT_NAME]], [c[1:] for c in runner.calls])
        self.assertEqual([("stop", 1), ("disable", 1), ("is-active", 0)], [(i["step"], i["exit_code"]) for i in result["service"]])
        problem = result["problems"][0]
        self.assertIn("stop failed", problem)
        self.assertIn(f"`systemctl --user stop {ws.UNIT_NAME}`", problem)
        self.assertIn(f"`systemctl --user is-active {ws.UNIT_NAME}`", problem)
        self.assertIn("launcher", problem)
        self.assertNotIn(str(self.roots["launcher"]), result["removed"])
        self.assertTrue(self.release.is_dir())
        self.assertTrue(any(str(self.release) in item and "not proven stopped" in item for item in result["problems"]))

    def test_a_stop_that_returns_zero_while_the_unit_is_still_active_removes_nothing_it_depends_on(self) -> None:
        self._setup()
        runner = FakeRunner(answers={"is-active": (0, "active\n")})
        result = setup_reset.apply(self.env, setup_reset.build_plan(self.env), runner)
        self._all_kept(result)
        self.assertEqual([("stop", 0), ("disable", 0), ("is-active", 0)], [(i["step"], i["exit_code"]) for i in result["service"]])
        self.assertIn("is-active said 'active'", result["problems"][0])
        self.assertNotIn(["--user", "daemon-reload"], runner.calls)

    def test_a_disable_that_fails_after_a_good_stop_keeps_the_unit(self) -> None:
        self._setup()
        result = setup_reset.apply(self.env, setup_reset.build_plan(self.env), FakeRunner(answers={"disable": (1, "no")}))
        self._all_kept(result)
        self.assertIn("disable failed", result["problems"][0])

    def test_a_runner_that_raises_is_a_failed_step_not_a_crash(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env)

        def boom(argv, _env):
            if argv[2] == "show":
                return FakeRunner()(argv, self.env)
            raise RuntimeError("did not answer")
        result = setup_reset.apply(self.env, plan, boom)
        self._all_kept(result)

    def test_a_missing_systemctl_keeps_the_unit_and_what_depends_on_it(self) -> None:
        self._setup()
        (self.bin / "systemctl").unlink()
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env, runner=runner)
        unit = self._action(plan, self.roots["unit"])
        self.assertEqual("KEEP", unit["action"])
        self.assertIn("systemctl is not installed", unit["reason"])
        self.assertEqual("KEEP", self._action(plan, self.roots["launcher"])["action"])
        result = setup_reset.apply(self.env, plan, runner)
        self._all_kept(result)
        self.assertEqual([], runner.calls)

    def test_an_unreachable_manager_keeps_the_unit_and_what_depends_on_it(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env, runner=FakeRunner(answers={"show": (1, "Failed to connect to bus: No medium found")}))
        unit = self._action(plan, self.roots["unit"])
        self.assertEqual("KEEP", unit["action"])
        self.assertIn("could not be reached", unit["reason"])
        runner = FakeRunner()
        result = setup_reset.apply(self.env, plan, runner)
        self._all_kept(result)
        self.assertEqual([], runner.calls)

    def test_show_output_that_cannot_be_read_keeps_the_unit(self) -> None:
        self._setup()
        for text in ("", "garbage\n", "FragmentPath=x\nActiveState=active\n", "FragmentPath=x\nActiveState=\nUnitFileState=y\n",
                     f"FragmentPath={self.roots['unit']}\nActiveState=active\nUnitFileState=enabled\nMainPID=1\n",
                     f"FragmentPath={self.roots['unit']}\nFragmentPath={self.roots['unit']}\nActiveState=active\nUnitFileState=enabled\n"):
            with self.subTest(text=text):
                plan = setup_reset.build_plan(self.env, runner=FakeRunner(answers={"show": (0, text)}))
                self.assertEqual("KEEP", self._action(plan, self.roots["unit"])["action"])
                self.assertIn("could not be read", self._action(plan, self.roots["unit"])["reason"])
                self.assertEqual("KEEP", self._action(plan, self.roots["launcher"])["action"])

    # --- FC-44d1r2: the plan binds systemd's view of the unit
    def test_the_plan_binds_what_systemd_says_and_the_enablement_links(self) -> None:
        self._setup()
        wants = self.roots["unit"].parent / "default.target.wants"
        wants.mkdir()
        (wants / ws.UNIT_NAME).symlink_to(self.roots["unit"])
        (self.roots["unit"].parent / "other.target.requires").mkdir()
        (self.roots["unit"].parent / "elsewhere.wants").mkdir()
        (self.roots["unit"].parent / "elsewhere.wants" / "unrelated.service").symlink_to(self.roots["unit"])
        plan = setup_reset.build_plan(self.env)
        unit = self._action(plan, self.roots["unit"])
        self.assertEqual("REMOVE", unit["action"])
        self.assertEqual({"state": "ok", "FragmentPath": str(self.roots["unit"]), "ActiveState": "active", "UnitFileState": "enabled", "DropInPaths": "",
                          "links": [{"path": str(wants / ws.UNIT_NAME), "kind": "symlink", "target": str(self.roots["unit"])}]}, unit["systemd"])

    def _stale(self, other: FakeRunner) -> None:
        digest = setup_reset.build_plan(self.env)["digest"]
        with mock.patch.object(cli, "emit"), self.assertRaises(ConductorError) as caught:
            setup_reset.run(argparse.Namespace(plan=False, confirm=digest), other, self.env)
        self.assertEqual("SETUP_RESET_PLAN_STALE", caught.exception.code)
        self.assertTrue(self.roots["unit"].exists() and self.roots["launcher"].exists() and self.release.exists())
        self.assertNotIn("stop", [c[1] for c in other.calls])

    def test_a_unit_that_stopped_being_active_after_the_plan_makes_confirm_stale(self) -> None:
        self._setup()
        self._stale(FakeRunner(active="inactive"))          # the plan saw it active

    def test_a_unit_that_became_active_after_the_plan_makes_confirm_stale(self) -> None:
        self._setup()
        with mock.patch.object(setup_reset, "run_systemctl", FakeRunner(active="inactive")):
            digest = setup_reset.build_plan(self.env)["digest"]
        with mock.patch.object(cli, "emit"), self.assertRaises(ConductorError) as caught:
            setup_reset.run(argparse.Namespace(plan=False, confirm=digest), FakeRunner(active="active"), self.env)
        self.assertEqual("SETUP_RESET_PLAN_STALE", caught.exception.code)
        self.assertTrue(self.roots["unit"].exists() and self.release.exists())

    def test_a_changed_unit_file_state_makes_confirm_stale(self) -> None:
        self._setup()
        self._stale(FakeRunner(unit_file_state="disabled"))

    def test_a_fragment_path_in_another_unit_directory_after_the_plan_makes_confirm_stale(self) -> None:
        self._setup()
        self._stale(FakeRunner(fragment=str(self.base / "elsewhere" / ws.UNIT_NAME)))

    def test_a_link_added_or_retargeted_after_the_plan_makes_confirm_stale(self) -> None:
        self._setup()
        digest = setup_reset.build_plan(self.env)["digest"]
        wants = self.roots["unit"].parent / "default.target.wants"
        wants.mkdir()
        (wants / ws.UNIT_NAME).symlink_to(self.roots["unit"])
        with mock.patch.object(cli, "emit"), self.assertRaises(ConductorError) as caught:
            setup_reset.run(argparse.Namespace(plan=False, confirm=digest), FakeRunner(), self.env)
        self.assertEqual("SETUP_RESET_PLAN_STALE", caught.exception.code)
        changed = setup_reset.build_plan(self.env)["digest"]
        (wants / ws.UNIT_NAME).unlink()
        (wants / ws.UNIT_NAME).symlink_to(self.base / "somewhere-else")
        self.assertNotEqual(changed, setup_reset.build_plan(self.env)["digest"])

    def test_another_loaded_unit_of_the_same_name_is_kept_and_never_stopped(self) -> None:
        self._setup()
        elsewhere = self.base / "other-units" / ws.UNIT_NAME
        runner = FakeRunner(fragment=str(elsewhere))
        plan = setup_reset.build_plan(self.env, runner=runner)
        unit = self._action(plan, self.roots["unit"])
        self.assertEqual("KEEP", unit["action"])
        self.assertIn(str(elsewhere), unit["reason"])
        self.assertIn("different unit", unit["reason"])
        self.assertIn(f"systemctl --user show {ws.UNIT_NAME} -p FragmentPath", unit["reason"])
        self.assertEqual("KEEP", self._action(plan, self.roots["launcher"])["action"])
        self.assertEqual("KEEP", self._action(plan, self.roots["releases"])["action"])
        apply_runner = FakeRunner(fragment=str(elsewhere))
        result = setup_reset.apply(self.env, plan, apply_runner)
        self.assertEqual([], apply_runner.calls)
        self._all_kept(result)

    def test_a_not_loaded_unit_with_no_fragment_path_is_kept(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env, runner=FakeRunner(fragment="", active="inactive"))
        self.assertEqual("KEEP", self._action(plan, self.roots["unit"])["action"])
        self.assertIn("no file", self._action(plan, self.roots["unit"])["reason"])



    def test_a_unit_changed_between_plan_and_confirm_is_not_stopped(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env)
        with self.roots["unit"].open("a") as handle:
            handle.write("# mine\n")
        runner = FakeRunner()
        result = setup_reset.apply(self.env, plan, runner)
        self.assertEqual([], runner.calls)
        self.assertTrue(self.roots["unit"].exists())
        self.assertTrue(any("changed after the plan" in p for p in result["problems"]))

    def test_a_failing_daemon_reload_is_reported_and_partial(self) -> None:
        self._setup()

        class Reload(FakeRunner):
            def __call__(self, argv, _env):
                answer = super().__call__(argv, _env)
                return (1, "no bus") if "daemon-reload" in argv else answer
        emitted: list[dict] = []
        digest = setup_reset.build_plan(self.env)["digest"]
        with mock.patch.object(cli, "emit", side_effect=emitted.append):
            code = setup_reset.run(argparse.Namespace(plan=False, confirm=digest), Reload(), self.env)
        self.assertEqual(cli.EXIT_REFUSED, code)
        self.assertEqual("RESET_PARTIAL", emitted[0]["status"])
        self.assertTrue(any("systemctl --user daemon-reload" in p for p in emitted[0]["problems"]))
        self.assertFalse(self.roots["unit"].exists())


    # --- FC-44d3: reset never deletes a folder; it prints the command (a path with a space is in the fixture on purpose)
    def _data(self) -> Path:
        self._setup()
        (self.root_dir / "db").mkdir(parents=True, exist_ok=True)
        (self.root_dir / "db" / "controller.sqlite").write_bytes(b"x" * 10)
        self.repo = self.base / "outside-repo"
        self.repo.mkdir()
        (self.repo / "file.txt").write_text("keep")
        return self.repo

    def _run(self, **kw) -> tuple[int, list[dict]]:
        emitted: list[dict] = []
        runner = kw.pop("runner", FakeRunner())
        with mock.patch.object(cli, "emit", side_effect=emitted.append):
            code = setup_reset.run(argparse.Namespace(plan=kw.pop("plan", False), confirm=kw.pop("confirm", None), **kw), runner, self.env)
        return code, emitted





    def _command_for(self, out: dict, path: Path) -> str:
        return next(item["command"] for item in out["delete_by_hand"] if item["path"] == str(path))

    def test_the_plan_names_the_release_folder_with_no_command_and_no_listing_and_the_result_shows_a_labelled_snapshot(self) -> None:
        self._setup()
        (self.release / "venv" / "extra.txt").write_text("12345")
        code, out = self._run(plan=True)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        self.assertNotIn("delete_by_hand", out[0])
        entry = self._action(setup_reset.build_plan(self.env), self.release)
        self.assertEqual("REMOVE", entry["action"])
        for key in ("command", "contents"):
            self.assertNotIn(key, entry)
        self.assertNotIn("rm -rf", json.dumps(out[0]))
        digest = out[0]["digest"]
        (self.release / "venv" / "extra.txt").write_text("changed contents")          # a listing change does not stale the plan
        (self.release / "venv" / "added.txt").write_text("new")
        self.assertEqual(digest, setup_reset.build_plan(self.env)["digest"])
        code, done = self._run(confirm=digest)
        self.assertEqual(cli.EXIT_OK, code)
        self.assertEqual("RESET", done[0]["status"])
        self.assertEqual([], done[0]["delete_by_hand"])
        self.assertIn(str(self.release), done[0]["removed"])
        self.assertFalse(os.path.lexists(self.release))
        self.assertTrue(self.root_dir.is_dir() and self.other_release.is_dir())

    def test_the_listings_are_not_in_the_digest_so_a_running_controller_does_not_stale_the_plan(self) -> None:
        self._data()
        before = setup_reset.build_plan(self.env, True)["digest"]
        (self.root_dir / "db" / "controller.sqlite").write_bytes(b"x" * 99)
        (self.root_dir / "db" / "added").write_text("a")
        (self.root_dir / "db" / "controller.sqlite").rename(self.root_dir / "db" / "moved")
        self.assertEqual(before, setup_reset.build_plan(self.env, True)["digest"])

    def test_delete_data_adds_only_the_data_folder_and_deletes_nothing(self) -> None:
        repo = self._data()
        plain = setup_reset.build_plan(self.env)
        code, out = self._run(plan=True, delete_data=True)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        self.assertNotEqual(plain["digest"], out[0]["digest"])
        self.assertEqual("controller", self._action(setup_reset.build_plan(self.env, True), self.root_dir)["folder"])
        self.assertNotIn("folder", self._action(plain, self.root_dir))
        with self.assertRaises(ConductorError):          # a plan made without the flag cannot confirm the data folder
            self._run(confirm=plain["digest"], delete_data=True)
        code, done = self._run(confirm=out[0]["digest"], delete_data=True)
        self.assertEqual(cli.EXIT_OK, code, done)
        self.assertEqual([str(self.root_dir)], [item["path"] for item in done[0]["delete_by_hand"]])
        self.assertEqual(["rm", "-rf", "--one-file-system", "--", str(self.root_dir)], shlex.split(self._command_for(done[0], self.root_dir)))
        db = next(line for line in done[0]["delete_by_hand"][0]["holds"] if line.startswith("db ("))
        self.assertIn("directory, 1 entry, 10 bytes", db)
        self.assertTrue((self.root_dir / "db" / "controller.sqlite").exists() and not self.release.exists() and (repo / "file.txt").exists())
        self.assertTrue((self.state / "setup").is_dir())

    def test_the_words_option_is_gone(self) -> None:
        import argparse as ap
        sub = ap.ArgumentParser().add_subparsers()
        setup_reset.add_parser(sub)
        with mock.patch("sys.stderr"), self.assertRaises(SystemExit):
            sub.choices["reset"].parse_args(["--plan", "--delete-data", "--words", "delete my data"])
        self.assertNotIn("delete my data", Path(setup_reset.__file__).read_text(encoding="utf-8"))

    def test_a_blocked_stop_prints_no_delete_commands(self) -> None:
        self._data()
        code, done = self._run(confirm=setup_reset.build_plan(self.env, True)["digest"], delete_data=True, runner=FakeRunner(code=1))
        self.assertEqual(cli.EXIT_REFUSED, code)
        self.assertEqual([], done[0]["delete_by_hand"])
        self.assertTrue(any("not shown" in p for p in done[0]["problems"]))

    def test_a_folder_that_became_unsafe_is_not_named_at_confirm(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env)
        (self.release / "INSTALLED").unlink()
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertEqual([], result["delete_by_hand"])
        self.assertTrue(any("INSTALLED record changed" in p for p in result["problems"]))
        self.assertTrue(self.release.is_dir())

    # --- S3: no unit file does not mean no service
    def test_a_missing_unit_file_with_the_service_still_loaded_keeps_everything_and_says_why(self) -> None:
        self._setup()
        self.roots["unit"].unlink()
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env, runner=runner)
        for path in (self.roots["launcher"], self.state / "wizard.json", self.state / "wizard.json.sha256"):
            self.assertEqual("KEEP", self._action(plan, path)["action"], path)
        reason = self._action(plan, self.roots["unit"])["reason"]
        self.assertIn("still reports", reason)
        self.assertIn(f"systemctl --user stop {ws.UNIT_NAME}", reason)
        self.assertIn("daemon-reload", reason)
        self.assertEqual("KEEP", self._action(plan, self.roots["releases"])["action"])        # the release folder is not named without its launcher
        self.assertFalse(any("folder" in e for e in plan["entries"]))
        apply_runner = FakeRunner()
        result = setup_reset.apply(self.env, plan, apply_runner)
        self.assertEqual([], result["removed"])
        self.assertTrue(self.roots["launcher"].exists() and (self.state / "wizard.json").exists() and (self.state / "wizard.json.sha256").exists())
        self.assertNotIn("stop", [c[1] for c in apply_runner.calls])

    def test_a_missing_unit_file_with_an_active_but_unloaded_service_keeps_everything(self) -> None:
        self._setup()
        self.roots["unit"].unlink()
        plan = setup_reset.build_plan(self.env, runner=FakeRunner(fragment="", active="active"))
        self.assertEqual("KEEP", self._action(plan, self.roots["launcher"])["action"])
        self.assertIn("'active'", self._action(plan, self.roots["unit"])["reason"])

    def test_a_missing_unit_file_with_systemd_unreachable_keeps_everything(self) -> None:
        self._setup()
        self.roots["unit"].unlink()
        plan = setup_reset.build_plan(self.env, runner=FakeRunner(answers={"show": (1, "Failed to connect to bus: No medium found")}))
        for path in (self.roots["launcher"], self.state / "wizard.json"):
            self.assertEqual("KEEP", self._action(plan, path)["action"], path)
        self.assertIn("could not be reached", self._action(plan, self.roots["unit"])["reason"])

    def test_a_missing_unit_file_and_a_service_systemd_does_not_know_lets_the_rest_go(self) -> None:
        self._setup()
        self.roots["unit"].unlink()
        quiet = lambda: FakeRunner(fragment="", active="inactive")   # noqa: E731
        plan = setup_reset.build_plan(self.env, runner=quiet())
        for path in (self.roots["launcher"], self.state / "wizard.json", self.state / "wizard.json.sha256"):
            self.assertEqual("REMOVE", self._action(plan, path)["action"], path)
        result = setup_reset.apply(self.env, plan, quiet())
        self.assertEqual([], result["problems"])
        self.assertFalse(self.roots["launcher"].exists() or (self.state / "wizard.json").exists())
        self.assertFalse(self.release.exists())

    def test_a_service_that_appeared_after_a_plan_with_no_unit_file_keeps_the_launcher(self) -> None:
        self._setup()
        self.roots["unit"].unlink()
        plan = setup_reset.build_plan(self.env, runner=FakeRunner(fragment="", active="inactive"))
        result = setup_reset.apply(self.env, plan, FakeRunner())       # now systemd reports it loaded and active
        self.assertTrue(self.roots["launcher"].exists())
        self.assertTrue(result["problems"] and result["delete_by_hand"] == [])

    def test_a_root_setup_never_wrote_config_into_is_kept(self) -> None:
        patched = mock.patch.object(setup_reset, "_custom_locations", return_value=[])    # these tests move the controller root on purpose to exercise the delete guard
        patched.start()
        self.addCleanup(patched.stop)
        self._data()
        unrelated = self.base / "documents"
        (unrelated / "config").mkdir(parents=True)
        (unrelated / "config" / "notes.txt").write_text("mine")
        env = dict(self.env, FORGECOMMAND_ROOT=str(unrelated))
        entry = self._action(setup_reset.build_plan(env, True), unrelated)
        self.assertEqual("KEEP", entry["action"])
        self.assertIn("not provably a controller root", entry["reason"])

    def _kept(self, reason: str) -> None:
        entry = self._action(setup_reset.build_plan(self.env, True), self.root_dir)
        self.assertEqual("KEEP", entry["action"])
        self.assertIn(reason, entry["reason"])

    def test_a_symlinked_root_is_kept(self) -> None:
        self._setup()
        real = self.base / "real-data"
        real.mkdir()
        (real / "f").write_text("d")
        import shutil
        shutil.rmtree(self.root_dir)
        os.symlink(real, self.root_dir)
        self._kept("symbolic link")
        setup_reset.apply(self.env, setup_reset.build_plan(self.env, True), FakeRunner())
        self.assertTrue((real / "f").exists())

    def test_a_link_in_the_roots_parents_is_kept(self) -> None:
        patched = mock.patch.object(setup_reset, "_custom_locations", return_value=[])    # these tests move the controller root on purpose to exercise the delete guard
        patched.start()
        self.addCleanup(patched.stop)
        self._setup()
        alias = self.base / "alias"
        os.symlink(self.root_dir.parent, alias)
        self.env["FORGECOMMAND_ROOT"] = str(alias / self.root_dir.name)
        self.roots = setup_reset.setup_roots(self.env)
        self.root_dir = self.roots["controller"]
        self._kept("link in its path")

    def test_a_root_that_is_or_holds_a_protected_folder_is_kept(self) -> None:
        patched = mock.patch.object(setup_reset, "_custom_locations", return_value=[])    # these tests move the controller root on purpose to exercise the delete guard
        patched.start()
        self.addCleanup(patched.stop)
        self._setup()
        home = Path(self.env["HOME"])
        cases = {"home": home, "above home": home.parent, "state": self.state, "above state": self.state.parent,
                 "releases": self.roots["releases"], "config home": Path(self.env["XDG_CONFIG_HOME"])}
        for label, path in cases.items():
            env = dict(self.env, FORGECOMMAND_ROOT=str(path))
            entry = self._action(setup_reset.build_plan(env, True), path)
            self.assertEqual("KEEP", entry["action"], label)
            self.assertIn("kept", entry["reason"], label)

    def test_a_root_of_slash_is_kept(self) -> None:
        env = dict(self.env, FORGECOMMAND_ROOT="/")
        roots = setup_reset.setup_roots(env)
        self.assertEqual(Path("/"), roots["controller"])
        with mock.patch.object(setup_reset.os, "lstat", return_value=os.stat(self.base)):
            self.assertIn("top of the file system", setup_reset.delete_unsafe(env, roots))





    # --- FC-44d1r1: the release manifest and descriptor-relative removal



    @staticmethod
    def _other_device(real):
        def look(*args, **kw):
            info = real(*args, **kw)
            return os.stat_result((info.st_mode, info.st_ino, info.st_dev + 1, *tuple(info)[3:]))
        return look


    def test_a_mount_inside_the_controller_root_keeps_it(self) -> None:
        self._data()
        with mock.patch.object(setup_reset, "_stat_at_path", self._other_device(os.lstat)):
            entry = self._action(setup_reset.build_plan(self.env, True), self.root_dir)
        self.assertEqual("KEEP", entry["action"])
        self.assertIn("another device", entry["reason"])



    # --- FC-44d3r S1: no command through a symlinked parent or around a mount
    def _mountinfo(self, *points: str) -> str:
        path = self.base / "mountinfo"
        lines = ["22 28 0:21 / /proc rw,nosuid - proc proc rw"] + [f"{40 + i} 28 8:1 /elsewhere {point.replace(' ', chr(92) + '040')} rw - ext4 /dev/sda1 rw" for i, point in enumerate(points)]
        path.write_text("\n".join(lines) + "\n")
        return str(path)

    def test_a_release_folder_reached_through_a_symlinked_parent_is_not_named(self) -> None:
        self._setup()
        real = self.base / "real-data"
        self.roots["releases"].rename(real)
        self.roots["releases"].symlink_to(real)
        plan = setup_reset.build_plan(self.env)
        entry = self._action(plan, self.roots["releases"])
        self.assertNotIn("folder", entry)
        # the release area itself is a link: the launcher interpreter path stays under the link, so the folder is not named
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertEqual([], result["delete_by_hand"])
        self.assertTrue((real / RELEASE).is_dir())

    def test_a_release_folder_whose_parent_chain_has_a_link_reports_the_real_folder(self) -> None:
        self._setup()
        link = self.base / "link"
        link.symlink_to(self.roots["releases"])
        reason = setup_reset._folder_hazard(link / RELEASE)
        self.assertIn("symbolic link", reason)
        self.assertIn(str(self.release), reason)
        self.assertEqual("", setup_reset._folder_hazard(self.release))

    def test_a_mount_under_the_release_or_data_folder_keeps_it_unnamed_with_a_reason(self) -> None:
        self._data()
        for folder in (self.release, self.root_dir):
            for point in (str(folder), str(folder / "venv" / "bin"), str(folder / "a dir")):
                with self.subTest(folder=folder.name, point=point), mock.patch.object(setup_reset, "MOUNTINFO_PATH", self._mountinfo(point)):
                    plan = setup_reset.build_plan(self.env, True)
                    entry = self._action(plan, self.roots["releases"] if folder == self.release else folder)
                    self.assertNotIn("folder", entry)
                    self.assertIn("mount point", entry["reason"])
                    self.assertIn("Unmount", entry["reason"])
        with mock.patch.object(setup_reset, "MOUNTINFO_PATH", self._mountinfo(str(self.base), str(self.release) + "-sibling")):     # a parent or a sibling is fine
            plan = setup_reset.build_plan(self.env, True)
            self.assertEqual("release", self._action(plan, self.release)["folder"])
            self.assertEqual("controller", self._action(plan, self.root_dir)["folder"])

    def test_a_mount_that_appears_after_the_plan_is_not_named_at_confirm(self) -> None:
        self._data()
        plan = setup_reset.build_plan(self.env, True)
        with mock.patch.object(setup_reset, "MOUNTINFO_PATH", self._mountinfo(str(self.release / "venv"), str(self.root_dir / "db"))):
            result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertEqual([], result["delete_by_hand"])
        self.assertEqual(1, sum("no longer safe to name" in p and "mount point" in p for p in result["problems"]))      # the data folder's command
        self.assertEqual(1, sum(str(self.release) in p and "was kept" in p and "mount point" in p for p in result["problems"]))   # the release folder is kept
        self.assertTrue(self.release.is_dir())

    def test_an_unreadable_mount_table_names_nothing(self) -> None:
        self._data()
        with mock.patch.object(setup_reset, "MOUNTINFO_PATH", str(self.base / "no-such-file")):
            plan = setup_reset.build_plan(self.env, True)
        self.assertNotIn("folder", self._action(plan, self.roots["releases"]))
        self.assertIn("could not be read", self._action(plan, self.roots["releases"])["reason"])

    # --- S5: drop-ins
    def test_no_drop_ins_passes_and_a_drop_in_refuses_with_the_paths_listed(self) -> None:
        self._setup()
        self.assertEqual("REMOVE", self._action(setup_reset.build_plan(self.env), self.roots["unit"])["action"])
        drop = "/home/x/.config/systemd/user/forgecommand-workstation.service.d/override.conf"
        runner = FakeRunner(drop_ins=drop)
        plan = setup_reset.build_plan(self.env, runner=runner)
        unit = self._action(plan, self.roots["unit"])
        self.assertEqual("KEEP", unit["action"])
        self.assertIn(drop, unit["reason"])
        self.assertEqual("KEEP", self._action(plan, self.roots["launcher"])["action"])
        result = setup_reset.apply(self.env, plan, runner)
        self.assertNotIn("stop", [c[1] for c in runner.calls])
        self.assertTrue(self.roots["unit"].exists() and self.roots["launcher"].exists())
        self.assertNotIn(str(self.roots["unit"]), result["removed"])

    def test_a_drop_in_added_after_the_plan_refuses_and_stops_nothing(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env)
        runner = FakeRunner(drop_ins="/x/override.conf")
        result = setup_reset.apply(self.env, plan, runner)
        self.assertNotIn("stop", [c[1] for c in runner.calls])
        self.assertTrue(any("what systemd says about the service changed" in p for p in result["problems"]))
        self.assertTrue(self.roots["unit"].exists() and self.roots["launcher"].exists())
        self._stale(FakeRunner(drop_ins="/x/override.conf"))          # and through run(): the digest no longer matches

    def test_a_drop_in_set_that_changes_after_the_plan_refuses(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env, runner=FakeRunner(drop_ins="/x/a.conf"))
        runner = FakeRunner(drop_ins="/x/a.conf /x/b.conf")
        result = setup_reset.apply(self.env, plan, runner)
        self.assertNotIn(str(self.roots["unit"]), result["removed"])
        self.assertNotIn("stop", [c[1] for c in runner.calls])
        self.assertTrue(self.roots["unit"].exists() and self.roots["launcher"].exists())

    # --- S3: a failure after stop and disable is a partial result, not a crash
    def test_an_unlink_failure_after_the_service_stopped_is_partial_and_says_what_was_observed(self) -> None:
        self._setup()
        real = setup_reset._unlink_leaf

        def boom(parent, name, sha, label, dev=None):
            if name == ws.UNIT_NAME:
                raise PermissionError(13, "denied")
            return real(parent, name, sha, label, dev)
        emitted: list[dict] = []
        digest = setup_reset.build_plan(self.env)["digest"]
        with mock.patch.object(cli, "emit", side_effect=emitted.append), mock.patch.object(setup_reset, "_unlink_leaf", boom):
            code = setup_reset.run(argparse.Namespace(plan=False, confirm=digest), FakeRunner(), self.env)
        self.assertEqual(cli.EXIT_REFUSED, code)
        self.assertEqual("RESET_PARTIAL", emitted[0]["status"])
        text = " ".join(emitted[0]["problems"])
        self.assertIn("stop worked, disable worked", text)
        self.assertIn("forgecommand setup reset --plan", text)
        self.assertEqual(["stop", "disable", "is-active"], [i["step"] for i in emitted[0]["service"]])
        self.assertTrue(self.roots["unit"].exists() and self.roots["launcher"].exists())

    def test_a_daemon_reload_that_raises_is_partial_with_the_line_to_rerun(self) -> None:
        self._setup()

        def raising(args):
            raise TimeoutError("timed out")
        emitted: list[dict] = []
        digest = setup_reset.build_plan(self.env)["digest"]
        with mock.patch.object(cli, "emit", side_effect=emitted.append):
            code = setup_reset.run(argparse.Namespace(plan=False, confirm=digest), FakeRunner(answers={"daemon-reload": raising}), self.env)
        self.assertEqual(cli.EXIT_REFUSED, code)
        self.assertEqual("RESET_PARTIAL", emitted[0]["status"])
        text = " ".join(emitted[0]["problems"])
        self.assertIn("stop worked, disable worked", text)
        self.assertIn("systemctl --user daemon-reload", text)
        self.assertFalse(self.roots["unit"].exists())

    # --- S7: the release line comes from the bytes whose digest was verified
    def test_a_launcher_swapped_between_the_decision_and_the_release_lookup_does_not_change_the_named_folder(self) -> None:
        self._setup()
        launcher = self.roots["launcher"]
        real = setup_reset._release_target
        other = self.other_release
        (other / "INSTALLED").write_text("marker\n")

        def swapping(roots, data):
            launcher.unlink()
            launcher.write_text(f'#!/bin/sh\nexec {other / "venv/bin/python"} -m forgecommand "$@"\n')
            return real(roots, data)
        with mock.patch.object(setup_reset, "_release_target", swapping):
            plan = setup_reset.build_plan(self.env)
        self.assertEqual("release", self._action(plan, self.release)["folder"])          # the folder the verified bytes name, not the swapped file's
        self.assertIn("the one the launcher names", self._action(plan, self.release)["what"])
        self.assertNotIn("the one the launcher names", self._action(plan, other)["what"])     # the other one is listed too (FC-49c), but is not the launcher's
        self.assertEqual("the launcher does not name a release folder", real(self.roots, None)[1])

    # --- S8: cheap regression matrix
    def test_the_plan_never_carries_a_command_or_a_listing_for_any_entry(self) -> None:
        self._data()
        plan = setup_reset.build_plan(self.env, True)
        for entry in plan["entries"]:
            self.assertFalse({"command", "contents", "holds"} & set(entry), entry["path"])
        self.assertNotIn("rm -rf", json.dumps(plan))

    def test_an_added_removed_or_replaced_file_in_a_listed_folder_leaves_the_digest_alone(self) -> None:
        self._setup()
        digest = setup_reset.build_plan(self.env)["digest"]
        (self.release / "added").write_text("1")
        self.assertEqual(digest, setup_reset.build_plan(self.env)["digest"])
        (self.release / "added").write_text("2")
        (self.release / "added").unlink()
        (self.release / "venv" / "bin" / "python").write_text("replaced, same folder")
        self.assertEqual(digest, setup_reset.build_plan(self.env)["digest"])

    def test_the_launcher_swapped_between_check_and_unlink_is_not_removed(self) -> None:
        self._setup()
        launcher = self.roots["launcher"]

        def hook(dir_fd, name):
            if name == launcher.name:
                launcher.with_name("new").write_text("replacement")
                os.rename("new", name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        with mock.patch.object(setup_reset, "_between_check_and_unlink", hook):
            result = setup_reset.apply(self.env, setup_reset.build_plan(self.env), FakeRunner())
        self.assertEqual("replacement", launcher.read_text())
        self.assertTrue(any("changed after the plan" in p for p in result["problems"]))







    # --- the reset journal (R-S4)











    def state_text(self, plan: dict, name: str) -> str:
        return " ".join(str(e.get("reason")) for e in plan["entries"] if e["action"] == "KEEP")






    # --- R-S6: the wizard's record and reset's journal are removed only while their digest matches the recorded one
    def _wizard(self) -> Path:
        return self.state / "wizard.json"

    def test_the_wizard_records_the_digest_of_the_record_it_wrote(self) -> None:
        self._setup()
        record = self._wizard()
        note = self.state / "wizard.json.sha256"
        self.assertEqual("wizard.json" + setup_reset.NOTE_SUFFIX, note.name)
        self.assertEqual(hashlib.sha256(record.read_bytes()).hexdigest() + "\n", note.read_text())
        self.assertEqual(0o600, note.stat().st_mode & 0o777)

    def test_a_wizard_record_matching_its_note_is_removed_with_the_note(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env)
        self.assertEqual("REMOVE", self._action(plan, self._wizard())["action"])
        self.assertEqual("REMOVE", self._action(plan, self.state / "wizard.json.sha256")["action"])
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertEqual([], result["problems"])
        self.assertFalse(self._wizard().exists() or (self.state / "wizard.json.sha256").exists())

    def test_a_wizard_record_changed_since_setup_is_kept_with_its_note(self) -> None:
        self._setup()
        self._wizard().write_text('{"mine": true}')
        plan = setup_reset.build_plan(self.env)
        self.assertEqual("KEEP", self._action(plan, self._wizard())["action"])
        self.assertEqual("changed since setup, kept", self._action(plan, self._wizard())["reason"])
        self.assertEqual("KEEP", self._action(plan, self.state / "wizard.json.sha256")["action"])
        setup_reset.apply(self.env, plan, FakeRunner())
        self.assertEqual('{"mine": true}', self._wizard().read_text())
        self.assertTrue((self.state / "wizard.json.sha256").exists())

    def test_a_wizard_record_with_no_recorded_digest_is_kept(self) -> None:
        self._setup()
        (self.state / "wizard.json.sha256").unlink()
        plan = setup_reset.build_plan(self.env)
        self.assertEqual("KEEP", self._action(plan, self._wizard())["action"])
        self.assertIn("not written by this setup", self._action(plan, self._wizard())["reason"])
        setup_reset.apply(self.env, plan, FakeRunner())
        self.assertTrue(self._wizard().exists())

    def test_an_orphaned_digest_note_is_kept_when_the_record_is_gone(self) -> None:
        self._setup()
        self._wizard().unlink()
        plan = setup_reset.build_plan(self.env)
        self.assertEqual("KEEP", self._action(plan, self.state / "wizard.json.sha256")["action"])
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertTrue((self.state / "wizard.json.sha256").exists())
        self.assertNotIn(str(self.state / "wizard.json.sha256"), result["removed"])

    def test_the_note_replaced_between_the_check_and_the_unlink_is_kept(self) -> None:
        self._setup()
        note = self.state / "wizard.json.sha256"

        def hook(dir_fd, name):
            if name == note.name:
                note.with_name("new").write_text("replacement")
                os.rename("new", name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        with mock.patch.object(setup_reset, "_between_check_and_unlink", hook):
            result = setup_reset.apply(self.env, setup_reset.build_plan(self.env), FakeRunner())
        self.assertEqual("replacement", note.read_text())
        self.assertTrue(any(str(note) in p and "changed after the plan" in p for p in result["problems"]))

    def test_a_note_edited_after_the_plan_is_kept(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env)
        (self.state / "wizard.json.sha256").write_text("0" * 64 + "\n")
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertTrue((self.state / "wizard.json.sha256").exists())
        self.assertTrue(result["problems"])

    def test_a_wizard_record_changed_after_the_plan_is_not_removed(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env)
        self._wizard().write_text("edited after the plan")
        result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertEqual("edited after the plan", self._wizard().read_text())
        self.assertTrue((self.state / "wizard.json.sha256").exists())     # the note stays with the record it describes
        self.assertTrue(result["problems"])






    # --- R-S8: default locations only
    def _rewrite_records(self, change) -> None:
        for path in self._record_files():
            body = json.loads(path.read_text())
            change(body["payload"])
            body["payload_sha256"] = ws.payload_sha256(body["payload"])
            path.write_text(json.dumps(body))

    def _everything(self) -> dict[Path, bytes]:
        return {p: p.read_bytes() for p in self.base.rglob("*") if p.is_file() and not p.is_symlink()}

    def _refused_naming(self, *names: str) -> None:
        before = self._everything()
        for args in (argparse.Namespace(plan=True, confirm=None), argparse.Namespace(plan=False, confirm="0" * 64)):
            with self.assertRaises(ConductorError) as caught:
                setup_reset.run(args, FakeRunner(), self.env)
            message = str(caught.exception)
            for name in names:
                self.assertIn(name, message)
            self.assertIn("removed nothing", message)
            self.assertIn("Next:", message)
        self.assertEqual(before, self._everything())

    @staticmethod
    def _make_file(path: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text("someone's file\n")

    def test_a_custom_launcher_path_is_refused_with_the_path_named_and_nothing_removed(self) -> None:
        self._setup()
        custom = str(self.base / "elsewhere" / "bin" / "forgecommand")
        self._make_file(custom)                 # R19: a recorded path outside the defaults refuses while something is there
        self._rewrite_records(lambda p: p["artifacts"][0].update(path=custom))
        self._refused_naming(custom, "a command launcher")

    def test_a_custom_unit_path_is_refused_with_the_path_named_and_nothing_removed(self) -> None:
        self._setup()
        custom = str(self.base / "elsewhere" / "units" / ws.UNIT_NAME)
        self._make_file(custom)
        self._rewrite_records(lambda p: p["artifacts"][0].update(path=custom))
        self._refused_naming(custom, "a service unit")

    def test_a_custom_state_root_is_refused_with_its_paths_named_and_nothing_removed(self) -> None:
        self._setup()
        journal = str(self.base / "custom-state" / "setup" / "journal" / "x.json")
        backup = str(self.base / "custom-state" / "setup" / "backups" / "y")
        self._make_file(journal)
        self._make_file(backup)
        def change(payload):
            payload["journal_path"] = journal
            payload["artifacts"][0]["backup"] = backup
        self._rewrite_records(change)
        self._refused_naming(journal, backup)

    # --- R19: an old record naming out-of-default paths that are all gone no longer blocks reset
    def _add_old_record(self, name: str, change) -> None:
        """Add a valid apply record beside the real ones: a copy of the first, changed by ``change`` (the real records stay at the defaults)."""
        source = self._record_files()[0]
        body = json.loads(source.read_text())
        change(body["payload"])
        body["payload_sha256"] = ws.payload_sha256(body["payload"])
        (source.parent / name).write_text(json.dumps(body))

    def _old_paths(self) -> dict[str, str]:
        old = self.base / "old place"
        return {"launcher": str(old / "bin" / "forgecommand"), "unit": str(old / "units" / ws.UNIT_NAME), "config": str(old / "config" / "settings.toml"),
                "journal": str(old / "state" / "setup" / "journal" / "j.json"), "backup": str(old / "state" / "setup" / "backups" / "b")}

    def _add_stale_records(self) -> dict[str, str]:
        old = self._old_paths()
        def moved(payload):
            payload["artifacts"] = [{**item, "path": path, "backup": None} for item, path in zip(payload["artifacts"], (old["launcher"], old["unit"], old["config"]))]
            payload["journal_path"] = old["journal"]
        def only_evidence(payload):            # the only out-of-default paths in this one are its backup and its journal
            payload["artifacts"][0]["backup"] = old["backup"]
            payload["journal_path"] = old["journal"]
        self._add_old_record("old-a.json", moved)
        self._add_old_record("old-b.json", only_evidence)
        return old

    def _absent_entries(self, plan: dict) -> dict[str, dict]:
        return {e["path"]: e for e in plan["entries"] if e["reason"] == setup_reset.RECORDED_ABSENT_REASON}

    def test_absent_out_of_default_paths_in_an_old_record_are_named_and_the_plan_proceeds(self) -> None:
        self._setup()
        old = self._add_stale_records()
        plan = setup_reset.build_plan(self.env)
        absent = self._absent_entries(plan)
        self.assertEqual(sorted(old.values()), sorted(absent))
        for entry in absent.values():
            self.assertEqual("KEEP", entry["action"])
            self.assertIsNone(entry["sha256"])
        for path in self._small_files():                  # the records at the defaults still authorise exactly what they did
            self.assertEqual("REMOVE", self._action(plan, path)["action"], path)
        printed = self._printed_plan(verbose=True)             # issue 170: --verbose still names every path
        for path in old.values():
            self.assertIn(path, printed)
        self.assertIn("recorded, no longer present, nothing to remove", printed)
        counted = self._cli_plan(FakeRunner())                 # through the real command: without --verbose the same rows are counted in one line
        self.assertIn(f"{len(old)} paths that an older setup record names are already gone", counted)
        for path in old.values():
            self.assertNotIn(path, counted)
        listed = self._cli_plan(FakeRunner(), "--verbose")
        for path in old.values():
            self.assertIn(path, listed)

    def _printed_plan(self, verbose: bool = False) -> str:
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = setup_reset.run(argparse.Namespace(plan=True, confirm=None, verbose=verbose), FakeRunner(), self.env)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        return out.getvalue()

    def _cli_plan(self, runner: FakeRunner, *flags: str) -> str:
        import contextlib
        import io
        out = io.StringIO()
        with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(setup_reset, "run_systemctl", runner), contextlib.redirect_stdout(out):
            code = cli.main(["setup", "reset", "--plan", *flags])
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        return out.getvalue()

    def _long_plan(self) -> tuple[FakeRunner, dict]:
        """A plan with more than ten entries, a unit reason over 300 characters (drop-in files) and the long data note."""
        self._setup()
        for number in range(12):
            (self.roots["releases"] / f"release-extra-{number:02}").mkdir()
        drop_ins = " ".join(f"/etc/systemd/user/example.service.d/override-{number}.conf" for number in range(3))
        runner = FakeRunner(drop_ins=drop_ins)
        plan = setup_reset.build_plan(self.env, False, runner)
        self.assertGreater(len(plan["entries"]), 10)
        self.assertGreater(max(len(entry["reason"]) for entry in plan["entries"][:10]), 300)
        self.assertGreater(len(plan["data_kept"]), 300)
        return runner, plan

    def test_the_plain_plan_shows_each_shown_reason_and_the_data_line_in_full(self) -> None:
        runner, plan = self._long_plan()
        printed = self._cli_plan(runner)
        for entry in plan["entries"]:        # USE-14: every entry has its own line, none is left to "more; full list in the log"
            self.assertIn(" ".join(entry["reason"].split()), printed)
        self.assertIn("Data: " + " ".join(plan["data_kept"].split()) + "\n", printed)
        self.assertNotIn("more; full list in the log", printed)

    def test_the_plain_plan_counts_every_entry_to_remove_and_kept(self) -> None:
        runner, plan = self._long_plan()
        removed = sum(entry["action"] == "REMOVE" for entry in plan["entries"])
        kept = sum(entry["action"] == "KEEP" for entry in plan["entries"])
        self.assertEqual(len(plan["entries"]), removed + kept)
        self.assertIn(f"\nIn total: {removed} to remove, {kept} kept\n", self._cli_plan(runner))

    def test_the_json_plan_has_no_count_and_other_commands_still_shorten_long_text(self) -> None:
        from forgecommand.render import render
        runner, plan = self._long_plan()
        printed = json.loads(self._cli_plan(runner, "--json"))
        self.assertEqual({"status", "entries", "digest", "data", "next"}, set(printed))
        self.assertEqual((plan["entries"], plan["data_kept"]), (printed["entries"], printed["data"]))
        other = render(("task", "show"), {"reason": "word " * 100, "data": "word " * 100})
        self.assertEqual(2, other.count("..."))
        self.assertNotIn("to remove", other)

    def test_a_record_whose_only_out_of_default_paths_are_an_absent_backup_and_journal_does_not_block(self) -> None:
        self._setup()
        old = self._old_paths()
        def only_evidence(payload):
            payload["artifacts"][0]["backup"] = old["backup"]
            payload["journal_path"] = old["journal"]
        self._add_old_record("old-b.json", only_evidence)
        plan = setup_reset.build_plan(self.env)
        self.assertEqual(sorted([old["backup"], old["journal"]]), sorted(self._absent_entries(plan)))

    def test_a_stale_record_tolerated_grants_no_removal_and_confirm_resets_as_before(self) -> None:
        self._setup()
        old = self._add_stale_records()
        records = {p: p.read_bytes() for p in self._record_files()}
        result = setup_reset.apply(self.env, setup_reset.build_plan(self.env), FakeRunner())
        self.assertEqual([], result["problems"])
        self.assertEqual(sorted(str(p) for p in [*self._small_files(), self.release]), sorted(result["removed"]))   # nothing more than before
        self.assertTrue(self.root_dir.is_dir())
        self.assertEqual(records, {p: p.read_bytes() for p in self._record_files()})      # no apply record is deleted, moved or rewritten
        for path in old.values():
            self.assertFalse(os.path.lexists(path))
        again = setup_reset.build_plan(self.env)                                            # a second plan afterwards still names them and proceeds
        self.assertEqual(sorted(old.values()), sorted(self._absent_entries(again)))
        self.assertFalse(any(e["action"] == "REMOVE" for e in again["entries"]))

    def test_the_digest_covers_the_absent_list(self) -> None:
        self._setup()
        before = setup_reset.build_plan(self.env)["digest"]
        self._add_stale_records()
        self.assertNotEqual(before, setup_reset.build_plan(self.env)["digest"])

    def test_a_recorded_path_that_appears_after_the_plan_refuses_at_confirm_with_nothing_removed(self) -> None:
        self._setup()
        old = self._add_stale_records()
        plan = setup_reset.build_plan(self.env)
        self._make_file(old["unit"])
        before = self._everything()
        with self.assertRaises(ConductorError) as caught:
            setup_reset.run(argparse.Namespace(plan=False, confirm=plan["digest"]), FakeRunner(), self.env)
        self.assertIn(old["unit"], str(caught.exception))
        self.assertEqual(before, self._everything())

    def test_apply_rechecks_absence_before_its_first_change(self) -> None:
        self._setup()
        old = self._add_stale_records()
        plan = setup_reset.build_plan(self.env)
        self._make_file(old["backup"])           # appears after the confirm's own plan was made, before apply changes anything
        before = self._everything()
        runner = FakeRunner()
        result = setup_reset.apply(self.env, plan, runner)
        self.assertEqual([], result["removed"])
        self.assertEqual([], runner.calls)       # the service was not even asked about, let alone stopped
        self.assertTrue(any(old["backup"] in problem for problem in result["problems"]))
        self.assertEqual(before, self._everything())

    def test_apply_refuses_when_the_absent_list_changed_after_the_plan(self) -> None:
        self._setup()
        plan = setup_reset.build_plan(self.env)
        self._add_stale_records()                # a new record (still absent paths) after the plan: the plan no longer describes the machine
        runner = FakeRunner()
        result = setup_reset.apply(self.env, plan, runner)
        self.assertEqual([], result["removed"])
        self.assertEqual([], runner.calls)
        self.assertTrue(result["problems"])

    def _assert_refused_for(self, make) -> None:
        """A stale record names out-of-default paths; ``make(old)`` puts something at (or above) one of them: reset refuses, naming that path."""
        self._setup()
        old = self._add_stale_records()
        make(old)
        before = self._everything()
        with self.assertRaises(ConductorError) as caught:
            setup_reset.build_plan(self.env)
        self.assertEqual(setup_reset.CODE + "_CUSTOM_LOCATION", getattr(caught.exception, "code", None))
        self.assertIn(old["launcher"], str(caught.exception))
        self.assertEqual(before, self._everything())

    def test_a_present_regular_file_still_refuses(self) -> None:
        self._assert_refused_for(lambda old: self._make_file(old["launcher"]))

    def test_a_present_directory_still_refuses(self) -> None:
        self._assert_refused_for(lambda old: Path(old["launcher"]).mkdir(parents=True))

    def test_a_dangling_symlink_still_refuses(self) -> None:
        def make(old):
            Path(old["launcher"]).parent.mkdir(parents=True)
            os.symlink(str(self.base / "nowhere"), old["launcher"])
        self._assert_refused_for(make)

    def test_a_symlink_to_a_file_still_refuses(self) -> None:
        def make(old):
            Path(old["launcher"]).parent.mkdir(parents=True)
            target = self.base / "target-file"
            target.write_text("x\n")
            os.symlink(str(target), old["launcher"])
        self._assert_refused_for(make)

    def test_a_path_reached_through_a_symlinked_parent_still_refuses(self) -> None:
        def make(old):
            Path(old["launcher"]).parent.parent.mkdir(parents=True)
            real = self.base / "real-bin"
            real.mkdir()                          # empty: the path is absent even through the link, but proving that would mean following the link
            os.symlink(str(real), str(Path(old["launcher"]).parent))
        self._assert_refused_for(make)

    def test_a_non_directory_parent_still_refuses(self) -> None:
        self._assert_refused_for(lambda old: self._make_file(str(Path(old["launcher"]).parent)))

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "permissions do not bind the superuser")
    def test_an_unsearchable_parent_still_refuses(self) -> None:
        def make(old):
            parent = Path(old["launcher"]).parent
            parent.mkdir(parents=True)
            parent.chmod(0o600)
            self.addCleanup(parent.chmod, 0o700)
        self._assert_refused_for(make)

    def test_an_unexpected_lstat_error_still_refuses(self) -> None:
        self._setup()
        old = self._add_stale_records()
        Path(old["unit"]).parent.mkdir(parents=True)          # the folders on the way are real, so the check reaches the path itself
        real = os.lstat
        def failing(path, *a, **k):
            if str(path) == old["unit"]:
                raise PermissionError(13, "denied")
            return real(path, *a, **k)
        with mock.patch.object(setup_reset.os, "lstat", failing), self.assertRaises(ConductorError) as caught:
            setup_reset.build_plan(self.env)
        self.assertIn(old["unit"], str(caught.exception))

    def test_odd_recorded_strings_refuse(self) -> None:
        odd = ["relative/forgecommand", str(self.base / "a" / ".." / "forgecommand"), str(self.base / "a") + "/", str(self.base) + "//x",
               str(self.base / "nul\x00name"), "/" + "x" * 5000, "/" + "/".join(["y" * 300, "z"])]
        for text in odd:
            with self.subTest(text=text[:40]):
                self.assertTrue(setup_reset.absence_unproven(text))
        for text in (None, 7):
            self.assertTrue(setup_reset.absence_unproven(text))
        self.assertEqual("", setup_reset.absence_unproven(str(self.base / "never" / "there")))

    def test_a_record_the_saved_plan_does_not_back_authorises_nothing(self) -> None:
        self._setup()
        for plan_file in (self.state / "setup" / "plans").glob("*.json"):
            plan_file.unlink()
        plan = setup_reset.build_plan(self.env)
        for target in (self.roots["launcher"], self.roots["unit"]):
            self.assertEqual("KEEP", self._action(plan, target)["action"])
            self.assertIn("not written by setup", self._action(plan, target)["reason"])

    def test_the_module_never_calls_a_record_authentic(self) -> None:
        self.assertNotIn("authentic", Path(setup_reset.__file__).read_text(encoding="utf-8").lower())


    def test_an_old_launcher_naming_python3_still_names_its_release_in_the_plan(self) -> None:
        """FC-UPGRADE-LAUNCHER: older releases wrote ``exec <release>/venv/bin/python3 -B -P -m forgecommand.cli "$@"``."""
        (self.release / "venv/bin/python3").write_text("")
        with mock.patch.object(sys, "executable", str(self.release / "venv/bin/python3")):
            self.assertEqual(f'#!/bin/sh\nexec {shlex.quote(str(self.release / "venv/bin/python3"))} -B -P -m forgecommand.cli "$@"\n', ws.launcher_script())
        interpreter = str(self.release / "venv/bin/python3")
        inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.state, repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.roots["unit"], env=self.env)
        with mock.patch.object(sys, "executable", interpreter):
            planned = ws.plan(inspection, mode="CLEAN")
            ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        self.assertIn(b"/venv/bin/python3' -B -P", self.roots["launcher"].read_bytes())
        plan = setup_reset.build_plan(self.env)
        self.assertEqual("REMOVE", self._action(plan, self.roots["launcher"])["action"])
        self.assertEqual("REMOVE", self._action(plan, self.release)["action"])
        self.assertEqual((self.release, ""), setup_reset._release_target(self.roots, self.roots["launcher"].read_bytes()))
        wrong = f'#!/bin/sh\nexec {self.release}/venv/bin/python3.12 -m forgecommand.cli "$@"\n'.encode()
        self.assertIsNone(setup_reset._release_target(self.roots, wrong)[0])

class ReleaseManifestTests(unittest.TestCase):
    def test_round_trip_is_deterministic_and_skips_its_own_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a" / "b").mkdir(parents=True)
            (root / "a" / "b" / "f.txt").write_text("x")
            (root / "link").symlink_to("a/b/f.txt")
            (root / "INSTALLED").write_text("marker")
            first = release_manifest.build_manifest(tmp)
            self.assertEqual(first, release_manifest.build_manifest(tmp))
            digest = release_manifest.write_manifest(tmp)
            self.assertEqual(hashlib.sha256(first).hexdigest(), digest)
            self.assertEqual(first, (root / release_manifest.MANIFEST_NAME).read_bytes())
            entries = release_manifest.parse_manifest(first)
            self.assertEqual({"a", "a/b", "a/b/f.txt", "link"}, set(entries))
            self.assertEqual(("d", "f", "l"), (entries["a"]["type"], entries["a/b/f.txt"]["type"], entries["link"]["type"]))
            self.assertEqual(hashlib.sha256(b"x").hexdigest(), entries["a/b/f.txt"]["sha256"])
            self.assertEqual("a/b/f.txt", entries["link"]["target"])
            self.assertEqual(first, release_manifest.build_manifest(tmp))      # writing it does not change the next build

    def test_a_malformed_manifest_is_refused(self) -> None:
        good = {"version": "1", "entries": [{"path": "a", "type": "d"}]}
        release_manifest.parse_manifest(release_manifest.canonical(good))
        for bad in ({"version": "2", "entries": []}, {"version": "1", "entries": [{"path": "../x", "type": "d"}]},
                    {"version": "1", "entries": [{"path": "/x", "type": "d"}]}, {"version": "1", "entries": [{"path": "a", "type": "d"}, {"path": "a", "type": "d"}]},
                    {"version": "1", "entries": [{"path": "a", "type": "f"}]}, {"version": "1", "entries": [{"path": "a", "type": "x"}]}):
            with self.assertRaises(ValueError):
                release_manifest.parse_manifest(release_manifest.canonical(bad))
        with self.assertRaises(ValueError):
            release_manifest.parse_manifest(b"not json")


if __name__ == "__main__":
    unittest.main()
