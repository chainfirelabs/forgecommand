"""FC-47g2 (contract D8): the wizard's menu for a machine that has an earlier install: Repair, Upgrade, Remove and start over, Exit.

Every test runs in a scratch HOME.  The service manager is an injected fake; no test touches a live controller, a port or a network.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import release_manifest, setup_existing, setup_reset
from forgecommand import setup_wizard as sw
from forgecommand import workstation_setup as ws
from tests import wizard_fakes as fakes
from tests.test_setup_reset import FakeRunner

_OMP = {"omp_executable": "/opt/omp/bin/omp", "omp_configuration_root": "/opt/omp/config"}


class World(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        home = self.base / "home"
        home.mkdir()
        self.env = {"HOME": str(home), "XDG_STATE_HOME": str(home / "state"), "XDG_CONFIG_HOME": str(home / "cfg"),
                    "XDG_DATA_HOME": str(home / "data"), "PATH": str(self.base / "bin")}
        (self.base / "bin").mkdir()
        (self.base / "bin" / "git").write_text("#!/bin/sh\nexit 0\n")
        (self.base / "bin" / "git").chmod(0o755)
        (self.base / "bin" / "systemctl").write_text("#!/bin/sh\nexit 0\n")
        (self.base / "bin" / "systemctl").chmod(0o755)
        self.roots = setup_reset.setup_roots(self.env)
        self.state = self.roots["state"]
        self.release_one = self.roots["releases"] / "release-one"
        self.release_two = self.roots["releases"] / "release-two"
        for release in (self.release_one, self.release_two):
            (release / "venv/bin").mkdir(parents=True)
            (release / "venv/bin/python").write_text("")
            (release / "INSTALLED").write_text("marker\n")
            release_manifest.write_manifest(str(release))
        self.python_one = str(self.release_one / "venv/bin/python")
        self.python_two = str(self.release_two / "venv/bin/python")

    def install(self, python: str | None = None) -> None:
        """A real setup apply (launcher, unit, configuration) with the launcher naming ``python``, plus the wizard's resume record."""
        python = python or self.python_one
        inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.state, repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.roots["unit"], env=self.env)
        with mock.patch.object(sys, "executable", python):
            planned = ws.plan(inspection, mode="CLEAN")
            ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        sw.write_record(self.state, sw.ResumeRecord(reached_step="install"))
        (self.roots["controller"] / "database.sqlite").write_text("the data")

    def tree(self) -> dict[str, bytes]:
        return {str(p): p.read_bytes() for p in self.base.rglob("*") if p.is_file() and not p.is_symlink()}

    def session(self, replies: list[str], *, runner: object = None, answers: sw.Answers | None = None, interactive: bool = True,
                env: dict[str, str] | None = None, record: bool = True, look: sw.Look | None = None) -> tuple[sw.Session, list[str], io.StringIO]:
        queue, prompts, out = list(replies), [], io.StringIO()

        def read_line(prompt: str) -> str:
            prompts.append(prompt)
            if not queue:
                raise EOFError
            reply = queue.pop(0)
            if isinstance(reply, BaseException):
                raise reply
            if callable(reply):
                return reply()
            return reply

        resume = sw.read_record(self.state) if record and (self.state / sw.RECORD_NAME).exists() else None
        session = sw.Session(steps=(), look=look or sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.state, runner=sw.CommandRunner(env or self.env),
                             answers=answers, interactive=interactive, resume=resume, read_line=read_line)
        return session, prompts, out

    def offer(self, session: sw.Session, python: str | None = None, **kwargs: object) -> int | None:
        with mock.patch.object(sys, "executable", python or self.python_one):
            return setup_existing.offer(session, service_runner=kwargs.pop("runner", FakeRunner()), **kwargs)   # type: ignore[arg-type]


class DetectTests(World):
    def detect(self, python: str | None = None) -> setup_existing.Existing:
        return setup_existing.detect(self.env, python=python or self.python_one)

    def test_a_machine_with_nothing_found_has_no_previous_install(self) -> None:
        shutil.rmtree(self.release_two)
        found = self.detect()
        self.assertFalse(found.previous_install)
        self.assertEqual(("missing", "missing", "missing", "missing"), (found.launcher, found.unit, found.resume_record, found.controller_root))

    def test_the_release_folder_of_the_running_install_and_a_resume_record_alone_are_a_first_run(self) -> None:
        sw.write_record(self.state, sw.ResumeRecord(reached_step="prereqs"))
        found = self.detect(self.python_two)           # only release-one and release-two folders exist, and release-two is running
        self.assertEqual(("release-one", "release-two"), found.releases)
        self.assertTrue(found.previous_install)        # another release folder is an earlier install
        self.release_one.rename(self.base / "gone")
        self.assertFalse(self.detect(self.python_two).previous_install)
        self.assertEqual("present", self.detect(self.python_two).resume_record)

    def test_a_release_folder_with_no_install_record_is_not_an_earlier_install(self) -> None:
        """HO-INST-04: a half-made folder moved aside (or left by a failed install) has no INSTALLED record, so it does not make a first install look like an earlier one."""
        (self.release_one / "INSTALLED").unlink()
        found = self.detect(self.python_two)
        self.assertFalse(found.previous_install)

    def test_a_stopped_first_run_that_made_its_launcher_resumes_without_the_earlier_install_menu(self) -> None:
        """HO-INST-04: this release, its launcher and the resume record are one install carried on, not an earlier install."""
        shutil.rmtree(self.release_two)
        self.install()
        found = self.detect()
        self.assertEqual("present", found.launcher)
        self.assertEqual("present", found.resume_record)
        self.assertFalse(found.previous_install)

    def test_a_finished_install_of_this_release_shows_the_earlier_install_menu(self) -> None:
        """The resume record stays after a finished setup, so a record that says the Fleet was activated is an earlier install: a re-run of the
        same release offers Continue, Delete, Reset, Start over and Exit again.  Only an unfinished first run carries on without the menu."""
        shutil.rmtree(self.release_two)
        self.install()
        sw.write_record(self.state, sw.ResumeRecord(reached_step="agent-tool", first_activation_at="2026-11-29T20:00:00+00:00"))
        self.assertTrue(self.detect().previous_install)
        session, prompts, out = self.session(["X"])
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
        self.assertIn("An earlier ForgeCommand install was found on this machine.", out.getvalue())
        self.assertEqual(["Type C, D, R, S or X: "], prompts)

    def test_a_setup_that_reached_complete_is_an_earlier_install(self) -> None:
        """A setup that ended Complete without activating in that record (the Fleet was already active, e.g. data kept by Reset) is finished too."""
        shutil.rmtree(self.release_two)
        self.install()
        sw.write_record(self.state, sw.ResumeRecord(reached_step="agent-tool", completed_at="2026-11-29T20:00:00+00:00"))
        self.assertEqual("2026-11-29T20:00:00+00:00", sw.read_record(self.state).completed_at)
        self.assertTrue(self.detect().previous_install)

    def test_a_run_that_ends_complete_marks_the_record_finished_and_a_stopped_run_does_not(self) -> None:
        step = sw.Step(name="alpha", title="Alpha", phase=sw.PHASES[0], check=lambda context: sw.FactResult(True, "done"), act=lambda context: None)
        for done, finished in ((False, False), (True, True)):
            with self.subTest(complete=done):
                (self.state / sw.RECORD_NAME).unlink(missing_ok=True)
                session = sw.Session(steps=[step], look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(), state_root=self.state,
                                     runner=sw.CommandRunner(self.env), interactive=False, completion=lambda done=done: sw.FactResult(done, "the check"))
                sw.run_wizard(session)
                self.assertEqual(finished, sw.read_record(self.state).finished)
                self.assertEqual("", sw.read_record(self.state).first_activation_at, "Complete is not an activation time")

    def test_an_unreadable_record_is_read_as_a_stopped_first_run(self) -> None:
        shutil.rmtree(self.release_two)
        self.install()
        (self.state / sw.RECORD_NAME).write_text("{not json")
        self.assertFalse(self.detect().previous_install)

    def test_a_launcher_that_names_another_release_is_still_an_earlier_install(self) -> None:
        self.install(self.python_two)
        self.assertTrue(self.detect(self.python_one).previous_install)

    def test_a_data_folder_alone_is_reported_but_is_not_an_earlier_install(self) -> None:
        shutil.rmtree(self.release_two)
        self.roots["controller"].mkdir(parents=True)
        found = self.detect()
        self.assertEqual("present", found.controller_root)
        self.assertFalse(found.previous_install)

    def test_no_home_means_nothing_is_looked_for(self) -> None:
        found = setup_existing.detect({"PATH": ""}, python=self.python_one)
        self.assertFalse(found.previous_install)
        self.assertTrue(found.unknown)

    def test_each_artifact_is_found_and_the_launcher_names_its_release(self) -> None:
        self.install()
        found = self.detect()
        self.assertEqual(("present", "release-one"), (found.launcher, found.launcher_release))
        self.assertEqual(("present", str(self.roots["launcher"]), True), (found.unit, found.unit_starts, found.unit_has_path_line))
        self.assertEqual(("present", "present", ("release-one", "release-two")), (found.resume_record, found.controller_root, found.releases))
        self.assertEqual("release-one", found.running_release)
        self.assertEqual((), found.unknown)
        self.assertTrue(found.previous_install)

    def test_a_unit_without_the_path_line_is_reported(self) -> None:
        self.install()
        text = self.roots["unit"].read_text()
        self.roots["unit"].write_text("\n".join(line for line in text.splitlines() if not line.startswith("Environment=")) + "\n")
        self.assertIs(False, self.detect().unit_has_path_line)

    def test_path_line_is_found_among_other_assignments_but_not_by_a_longer_name(self) -> None:
        from forgecommand.setup_wizard_steps import unit_has_path_line as has
        for line in ("Environment=PATH=/y", 'Environment="PATH=/y"', "Environment=HOME=/x PATH=/y", 'Environment="HOME=/x" "PATH=/y"',
                     'Environment=HOME=/x "PATH=/y"', "Environment=PATH=/y HOME=/x"):
            with self.subTest(line=line):
                self.assertTrue(has("[Service]\n" + line + "\n"), line)
        for text in ("Environment=MYPATH=/x\n", "Environment=HOME=/x MYPATH=/y\n", 'Environment="MYPATH=/x"\n', "[Service]\nExecStart=/x\n", "", None):
            with self.subTest(text=text):
                self.assertFalse(has(text))

    def test_detect_reads_only(self) -> None:
        self.install()
        before = self.tree()
        self.detect()
        self.assertEqual(before, self.tree())

    def test_unreadable_or_foreign_state_is_unknown_and_offers_only_remove_and_exit(self) -> None:
        self.install()
        real = self.base / "real-launcher"
        real.write_text(self.roots["launcher"].read_text())
        self.roots["launcher"].unlink()
        self.roots["launcher"].symlink_to(real)
        found = self.detect()
        self.assertEqual("unknown", found.launcher)
        self.assertTrue(found.unknown)
        self.assertEqual(["delete", "remove", "start_over", "exit"], [key for _l, key, _t in found.options()])
        self.roots["launcher"].unlink()
        self.roots["launcher"].write_text("#!/bin/sh\nexec /usr/bin/python3 -m something\n")      # a launcher that names no release folder of this machine
        found = self.detect()
        self.assertEqual("unknown", found.launcher)
        self.assertNotIn("upgrade", [key for _l, key, _t in found.options()])
        self.assertEqual("unknown", self.detect().launcher)

    def test_a_running_program_outside_any_release_folder_cannot_tell_upgrade_from_repair(self) -> None:
        self.install()
        found = self.detect("/usr/bin/python3")
        self.assertIsNone(found.running_release)
        self.assertEqual(["delete", "remove", "start_over", "exit"], [key for _l, key, _t in found.options()])


class SetAsideTests(World):
    """FC-NOFILE N4: the earlier-install menu lists the older ``<name>.removed-YYYY-MM-DD-HHMM`` and the newer ``<name>-removed_YYYY-MM-DD_HH-MM-SS`` set-asides."""

    def test_an_older_and_a_newer_set_aside_are_both_found_and_shown(self) -> None:
        self.install()
        data = self.roots["controller"]
        older = data.with_name(data.name + ".removed-2026-11-10-2035")
        newer = data.with_name(file_names_word(data.name) + "_2026-11-11_14-05-09")
        newer_again = data.with_name(file_names_word(data.name) + "_2026-11-11_14-05-09_2")
        evidence = self.state.with_name(file_names_word(self.state.name) + "_2026-11-11_14-05-10")
        for folder in (older, newer, newer_again, evidence):
            folder.mkdir()
        (data.parent / "unrelated.removed-2026-11-10-2035").mkdir()          # not beside a folder of this install: not listed
        (data.parent / (data.name + ".removed-bad")).mkdir()                 # not the pattern: not listed
        link = data.with_name(data.name + ".removed-2025-01-01-0101")
        link.symlink_to(older)                                               # a link is never listed as a folder
        found = setup_existing.detect(self.env, python=self.python_one)
        self.assertEqual(sorted(map(str, (older, newer, newer_again, evidence))), sorted(found.set_asides))
        session, _p, out = self.session(["x"])
        self.offer(session, self.python_one)
        for folder in (older, newer, evidence):
            self.assertIn(str(folder), out.getvalue())

    def test_no_set_aside_adds_no_line(self) -> None:
        self.install()
        session, _p, out = self.session(["x"])
        self.offer(session, self.python_one)
        self.assertNotIn("set aside earlier", out.getvalue())


def file_names_word(name: str) -> str:
    from forgecommand import file_names
    return file_names.set_aside_word(name)


class MenuTests(World):
    def test_repair_is_offered_when_the_launcher_names_the_running_release(self) -> None:
        self.install()
        session, prompts, out = self.session(["X"])
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
        self.assertEqual(["Type C, D, R, S or X: "], prompts)
        self.assertIn("C  Continue", out.getvalue())
        self.assertNotIn("Upgrade:", out.getvalue())

    def test_upgrade_is_offered_when_the_launcher_names_another_release(self) -> None:
        self.install(self.python_one)
        session, prompts, out = self.session(["u"])
        self.assertIsNone(self.offer(session, self.python_two))     # release-two is running; the launcher names release-one
        self.assertEqual(["Type D, R, S, U or X: "], prompts)
        self.assertIn("U  Upgrade", out.getvalue())
        self.assertNotIn("C  Continue", out.getvalue())

    def test_repair_continues_and_keeps_everything(self) -> None:
        self.install()
        before = self.tree()
        session, _prompts, out = self.session(["c"])
        self.assertIsNone(self.offer(session))
        self.assertEqual(before, self.tree())
        self.assertIsNotNone(session.resume)
        self.assertIn("nothing is written without your confirmation", out.getvalue())

    def test_a_bad_answer_prints_one_line_with_the_letters_shown_and_asks_again(self) -> None:
        self.install()
        session, prompts, _out = self.session(["what", "U", "", "x"])      # U is not offered when the launcher names the running release
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
        self.assertEqual(["Type C, D, R, S or X: ", "Please type C, D, R, S or X: ", "Please type C, D, R, S or X: ", "Please type C, D, R, S or X: "], prompts)

    def test_unknown_state_shows_only_d_r_s_and_x(self) -> None:
        self.install()
        self.roots["launcher"].write_text("#!/bin/sh\nexec /usr/bin/python3 -m something\n")
        session, prompts, out = self.session(["c", "x"])
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
        self.assertEqual(["Type D, R, S or X: ", "Please type D, R, S or X: "], prompts)
        self.assertIn("Continue and Upgrade are not offered", out.getvalue())

    def test_exit_ctrl_c_and_end_of_input_change_nothing(self) -> None:
        self.install()
        before = self.tree()
        for reply, code in (("x", sw.EXIT_NOT_COMPLETE), (KeyboardInterrupt(), sw.EXIT_INTERRUPTED), (EOFError(), sw.EXIT_NOT_COMPLETE)):
            session, _prompts, out = self.session([reply])
            self.assertEqual(code, self.offer(session))
            self.assertIn("Nothing was changed", out.getvalue())
            self.assertEqual(before, self.tree())

    def test_few_release_folders_are_listed_and_many_are_counted(self) -> None:
        self.install()
        session, _p, out = self.session(["x"])
        self.offer(session)
        self.assertIn("release folders:    release-one, release-two", out.getvalue())
        self.assertIn("this installer's release: release-one", out.getvalue())
        self.assertNotIn("running release", out.getvalue())
        for number in range(3, 7):
            (self.roots["releases"] / f"release-{number}").mkdir()
        session, _p, out = self.session(["x"])
        self.offer(session)
        self.assertIn("release folders:    6 (the launcher uses release-one; this installer is release-one)", out.getvalue())
        self.assertNotIn("release-5", out.getvalue())

    def test_exit_names_this_installers_folder_only_when_the_launcher_uses_another_release(self) -> None:
        self.install()
        before = self.tree()
        session, _p, out = self.session(["x"])
        self.offer(session, self.python_two)        # the launcher uses release-one; this installer is release-two
        self.assertIn(f"release folder {self.release_two} was left in place", out.getvalue())
        session, _p, out = self.session([], answers=sw.Answers(confirmations={}, inputs={}, existing_install="exit"))
        self.offer(session, self.python_two)
        self.assertIn("was left in place", out.getvalue())
        session, _p, out = self.session(["x"])
        self.offer(session, self.python_one)        # the same release as the launcher: nothing to say
        self.assertNotIn("left in place", out.getvalue())
        self.assertEqual(before, self.tree())
        self.assertTrue(self.release_two.exists())

    def test_no_previous_install_shows_no_menu(self) -> None:
        shutil.rmtree(self.release_two)
        session, prompts, out = self.session([])
        self.assertIsNone(self.offer(session))
        self.assertEqual(([], ""), (prompts, out.getvalue()))

    def test_resume_skips_the_menu_unless_the_installer_started_the_run(self) -> None:
        self.install()
        session, prompts, _out = self.session([])
        self.assertIsNone(self.offer(session, resume_requested=True))
        self.assertEqual([], prompts)
        installer = self.base / "install.sh"
        installer.write_text("#!/bin/sh\n")
        session, prompts, _out = self.session(["x"], env={**self.env, sw.INSTALLER_VARIABLE: str(installer)})
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session, resume_requested=True))
        self.assertEqual(["Type C, D, R, S or X: "], prompts)


class NonInteractiveTests(World):
    def answers(self, value: object = None) -> sw.Answers:
        return sw.Answers(confirmations={}, inputs={}, existing_install=value)    # type: ignore[arg-type]

    def test_no_answer_is_exit_with_a_plain_message_and_nothing_changes(self) -> None:
        self.install()
        before = self.tree()
        for session, _p, out in (self.session([], interactive=False), self.session([], answers=self.answers())):
            self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
            text = out.getvalue()
            self.assertIn('"existing_install": "repair"', text)
            self.assertIn("--answers FILE", text)
            self.assertIn("Remove is only offered at a terminal", text)
            self.assertEqual(before, self.tree())

    def test_repair_continues_exit_stops_and_upgrade_needs_a_different_release(self) -> None:
        self.install()
        session, _p, _o = self.session([], answers=self.answers("repair"))
        self.assertIsNone(self.offer(session))
        session, _p, _o = self.session([], answers=self.answers("exit"))
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
        session, _p, out = self.session([], answers=self.answers("upgrade"))
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))      # the launcher names the running release: only repair is offered
        self.assertIn("offers only", out.getvalue())
        session, _p, _o = self.session([], answers=self.answers("upgrade"))
        self.assertIsNone(self.offer(session, self.python_two))

    def test_remove_is_never_taken_from_an_answers_file(self) -> None:
        path = self.base / "answers.json"
        for value in ("remove", "start over", "yes", True):
            path.write_text(json.dumps({"schema_version": "1.0", "existing_install": value}))
            path.chmod(0o600)
            with self.assertRaises(sw.WizardError) as caught:
                sw.load_answers(path)
            self.assertIn("never taken from a file", str(caught.exception))
        path.write_text(json.dumps({"schema_version": "1.0", "existing_install": "repair"}))
        self.assertEqual("repair", sw.load_answers(path).existing_install)
        self.install()
        before = self.tree()
        session, _p, _o = self.session([], answers=self.answers("exit"))
        self.offer(session)
        self.assertEqual(before, self.tree())

    def test_the_command_line_run_stops_at_the_menu_and_a_repair_answer_runs_the_steps(self) -> None:
        self.install()
        world = self.base / "world"
        world.mkdir()
        step = fakes.simple_step(world, "only", "prerequisites")
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "executable", self.python_one):
            code = sw.run_from_arguments(resume=False, answers_path=None, plain=True, state_root=str(self.state), out=out, err=err, env=self.env,
                                         steps=[step], interactive=False)
        self.assertEqual(1, code)
        self.assertFalse((world / "done-only").exists())      # no step ran
        self.assertIn("An earlier ForgeCommand install was found", out.getvalue())
        answers = self.base / "answers.json"
        answers.write_text(json.dumps({"schema_version": "1.0", "existing_install": "repair"}))
        answers.chmod(0o600)
        out = io.StringIO()
        with mock.patch.object(sys, "executable", self.python_one):
            code = sw.run_from_arguments(resume=False, answers_path=str(answers), plain=True, state_root=str(self.state), out=out, err=io.StringIO(),
                                         env=self.env, steps=[step], interactive=False, completion=lambda: sw.FactResult(True, "done"))
        self.assertEqual(0, code, out.getvalue())
        self.assertTrue((world / "done-only").exists())


class AppearanceTests(World):
    """FC-49r4d (R4-9, R4-10a): letters alphabetical and orange, one short line each, the typed words orange and never a default."""
    ORANGE = "\x1b[1;38;5;208m"

    def menu_text(self, look: sw.Look, **session_args: object) -> tuple[str, list[str]]:
        session, prompts, out = self.session(["x"], look=look, **session_args)       # type: ignore[arg-type]
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
        return out.getvalue(), prompts

    def test_the_letters_are_alphabetical_in_every_state_and_upgrade_replaces_continue(self) -> None:
        self.install()
        letters = lambda found: [letter for letter, _key, _label in found.options()]      # noqa: E731
        self.assertEqual(["C", "D", "R", "S", "X"], letters(self.detect_found(self.python_one)))
        self.assertEqual(["D", "R", "S", "U", "X"], letters(self.detect_found(self.python_two)))
        self.assertEqual(["D", "R", "S", "X"], letters(setup_existing.Existing(unknown=("a reason",))))

    def detect_found(self, python: str) -> setup_existing.Existing:
        return setup_existing.detect(self.env, python=python)

    def test_each_description_is_one_short_line_that_says_what_happens_to_the_data(self) -> None:
        for key, text in setup_existing.DESCRIPTIONS.items():
            self.assertLessEqual(len(text), 90, key)
            self.assertNotIn("\n", text)
        said = setup_existing.DESCRIPTIONS
        self.assertIn("keep your data", said["remove"])
        self.assertIn("never deleted", said["start_over"])
        self.assertIn("you type delete", said["delete"])
        self.assertIn("asks first", said["start_over"].lower())

    def test_styled_letters_are_orange_on_256_colours_yellow_on_16_and_plain_has_no_escape(self) -> None:
        self.install()
        plain, _ = self.menu_text(sw.Look(styled=False))
        self.assertNotIn("\x1b", plain)
        self.assertIn("  C  Continue: ", plain)
        orange, _ = self.menu_text(sw.Look(styled=True, colors256=True))
        for letter in "CDRSX":
            self.assertIn(f"  {self.ORANGE}{letter}\x1b[0m  ", orange)
        self.assertEqual(5, orange.count(self.ORANGE), "only the five letters are orange in the menu")
        yellow, _ = self.menu_text(sw.Look(styled=True))
        self.assertEqual(5, yellow.count("\x1b[1;33m"))

    def test_the_removal_confirmations_mark_yes_and_the_word_delete_orange_but_not_a_default(self) -> None:
        self.install()
        look = sw.Look(styled=True, colors256=True)
        session, prompts, _out = self.session(["r", "no", "x"], look=look)
        self.offer(session)
        asked = prompts[1]
        self.assertEqual(2, asked.count(self.ORANGE), "yes and no")
        self.assertIn(f"Type {self.ORANGE}yes\x1b[0m to remove", asked)
        session, prompts, _out = self.session(["d", "nope", "x"], look=look)
        self.offer(session)
        self.assertIn(f"Type the word {self.ORANGE}delete\x1b[0m to remove", prompts[1])
        self.assertEqual(1, prompts[1].count(self.ORANGE), "only the word to type, not the delete in the rest of the sentence")
        plain_session, plain_prompts, _out = self.session(["r", "no", "x"])
        self.offer(plain_session)
        self.assertNotIn("\x1b", plain_prompts[1])


class RemoveTests(World):
    def small_files(self) -> list[Path]:
        return [self.roots["unit"], self.roots["launcher"], self.state / "wizard.json", self.state / "wizard.json.sha256"]

    def test_remove_prints_the_plan_and_removes_only_after_the_yes_and_never_the_controller_root(self) -> None:
        self.install()
        data = self.roots["controller"]
        kept = {p: p.read_bytes() for p in self.base.rglob("*") if p.is_file() and p not in self.small_files()}
        runner = FakeRunner()
        session, prompts, out = self.session(["r", "yes"], runner=runner)
        self.assertEqual(0, self.offer(session, runner=runner))
        text = out.getvalue()
        self.assertIn("REMOVE  the command launcher", text)
        self.assertIn(f"    path:   {self.roots['launcher']}", text)
        self.assertIn("    why:    ", text)
        self.assertIn("KEEP  the controller data folder", text)
        self.assertRegex(text, r"digest: [0-9a-f]{64}")
        self.assertEqual(2, len(prompts))
        self.assertTrue(prompts[1].startswith("Type yes to remove exactly the items marked REMOVE"))
        for path in self.small_files():
            self.assertFalse(os.path.lexists(path), path)
        self.assertIsNone(session.resume)                                  # the run ends here
        self.assertTrue(data.is_dir() and (data / "database.sqlite").read_text() == "the data")
        self.assertFalse(os.path.lexists(self.release_one) or os.path.lexists(self.release_two))      # FC-49c: the provable release folders are removed
        kept = {p: b for p, b in kept.items() if self.roots["releases"] not in p.parents}
        now = {p: p.read_bytes() for p in self.base.rglob("*") if p.is_file() and p not in self.small_files()}
        self.assertEqual(kept, {p: now[p] for p in kept})                 # nothing kept was edited or deleted (FC-49h adds one journal event, so new files are allowed)
        self.assertIn(f"kept: {data}", text)                              # the data folder and the evidence are named by path
        self.assertIn(f"kept: {self.state / 'setup'}", text)
        self.assertIn(["--user", "stop", ws.UNIT_NAME], runner.calls)

    def test_nothing_is_removed_without_the_whole_word_yes(self) -> None:
        self.install()
        before = self.tree()
        outputs = []
        for replies in (["r", "no", "x"], ["r", "y", "no", "x"], ["r", EOFError()]):
            session, _p, out = self.session(replies)
            self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
            outputs.append(out.getvalue())
            self.assertEqual(before, self.tree())
        self.assertIn("Please type the whole word yes", outputs[1])       # "y" is not enough for a removal

    def test_a_machine_that_changed_after_the_plan_was_shown_removes_nothing(self) -> None:
        self.install()
        launcher = self.roots["launcher"]
        session, _p, out = self.session(["r", lambda: (launcher.write_text(launcher.read_text() + "# edited\n"), "yes")[1], "x"])
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
        self.assertIn("changed after the plan was shown", out.getvalue())
        self.assertTrue(launcher.exists() and self.roots["unit"].exists())

    def test_a_plan_with_nothing_to_remove_goes_back_to_the_menu(self) -> None:
        self.install()
        launcher = self.roots["launcher"]
        real = self.base / "real-launcher"
        real.write_text(launcher.read_text())
        launcher.unlink()
        launcher.symlink_to(real)                      # a link: reset keeps it
        self.roots["unit"].unlink()
        self.state.joinpath("wizard.json").unlink()
        session, prompts, out = self.session(["r", "x"])
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
        self.assertIn("there is nothing for the wizard to remove", out.getvalue())
        self.assertEqual(["Type D, R, S or X: ", "Type D, R, S or X: "], prompts)

    def test_a_failing_stop_removes_nothing_and_stops_without_starting_over(self) -> None:
        self.install()
        runner = FakeRunner(code=1)
        session, _p, out = self.session(["r", "yes"], runner=runner)
        code = self.offer(session, runner=runner)
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code)
        self.assertTrue(self.roots["unit"].exists() and self.roots["launcher"].exists())
        self.assertIsNotNone(session.resume)
        self.assertIn("were not removed", out.getvalue())

    def test_delete_data_only_prints_the_command_after_its_own_yes(self) -> None:
        self.install()
        data = self.roots["controller"]
        session, prompts, out = self.session(["r", "yes", "yes"])
        self.assertEqual(0, self.offer(session, delete_data=True))
        self.assertEqual(3, len(prompts))
        self.assertTrue(prompts[2].startswith("Type yes to be shown the command that deletes it"))
        self.assertIn(f"rm -rf --one-file-system -- {data}", out.getvalue())
        self.assertTrue((data / "database.sqlite").exists())          # printed, never run

    def test_a_file_that_reappears_after_the_removal_is_not_removed_by_the_data_yes(self) -> None:
        self.install()
        data = self.roots["controller"]
        record = self.state / "wizard.json"
        real_clear = setup_existing._clear_record

        def clear_then_reappear(session: sw.Session) -> None:
            real_clear(session)
            sw.write_record(self.state, sw.ResumeRecord(reached_step="install"))   # a file the data plan would mark REMOVE comes back

        session, prompts, out = self.session(["r", "yes", "yes"])
        with mock.patch.object(setup_existing, "_clear_record", clear_then_reappear):
            self.assertEqual(0, self.offer(session, delete_data=True))
        self.assertTrue(record.exists())
        self.assertEqual("the data", (data / "database.sqlite").read_text())
        self.assertNotIn(f"rm -rf --one-file-system -- {data}", out.getvalue())
        self.assertIn("changed after the removal", out.getvalue())
        self.assertEqual(2, len(prompts))

    def test_delete_data_declined_prints_no_command_for_the_data(self) -> None:
        self.install()
        session, prompts, out = self.session(["r", "yes", "no"])
        self.assertEqual(0, self.offer(session, delete_data=True))
        self.assertNotIn(f"rm -rf --one-file-system -- {self.roots['controller']}", out.getvalue())
        self.assertEqual(3, len(prompts))
        self.assertTrue(self.roots["controller"].is_dir())

    def test_without_the_flag_the_data_folder_is_not_asked_about(self) -> None:
        self.install()
        session, prompts, out = self.session(["r", "yes"])
        self.assertEqual(0, self.offer(session))
        self.assertEqual(2, len(prompts))
        self.assertNotIn(f"rm -rf --one-file-system -- {self.roots['controller']}", out.getvalue())


class UnitRepairTests(World):
    def planned_for_repair(self) -> list[tuple[str, Path, str, str]]:
        from forgecommand import setup_wizard_steps as steps_module
        world = self.base / "world"
        world.mkdir(exist_ok=True)
        step = fakes.simple_step(world, "only", "prerequisites")
        session = sw.Session(steps=(step,), look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(), state_root=self.state,
                             runner=sw.CommandRunner(self.env), interactive=False)
        with mock.patch.object(sys, "executable", self.python_one):
            return steps_module._service_files_needing_repair(sw.StepContext(session, step))

    def test_a_whole_install_needs_no_repair_and_a_unit_without_the_path_line_does(self) -> None:
        self.install()
        self.assertEqual([], self.planned_for_repair())
        unit = self.roots["unit"]
        unit.write_text("\n".join(line for line in unit.read_text().splitlines() if not line.startswith("Environment=")) + "\n")
        found = self.planned_for_repair()
        self.assertEqual(["the service unit"], [name for name, *_rest in found])
        self.assertIn("no PATH line", found[0][2])
        self.assertEqual(str(self.roots["launcher"]), found[0][3])

    def test_a_unit_without_the_control_socket_is_repaired(self) -> None:
        self.install()
        unit = self.roots["unit"]
        self.assertIn(" --control-socket ", unit.read_text())
        unit.write_text("\n".join(line.split(" --control-socket ")[0] if line.startswith("ExecStart=") else line for line in unit.read_text().splitlines()) + "\n")
        found = self.planned_for_repair()
        self.assertEqual(["the service unit"], [name for name, *_rest in found])
        self.assertIn("without a control socket", found[0][2])


class LongRootUnitRepairTests(World):
    """A controller root too long for <root>/.runtime/state/control.sock: setup and Upgrade (REPAIR of the unit) use the runtime directory."""

    def setUp(self) -> None:
        super().setUp()
        self.runtime = self.base / "run"
        self.runtime.mkdir(mode=0o700)
        self.env["FORGECOMMAND_ROOT"] = str(self.base / ("r" * 90) / "forgecommand")
        self.roots = setup_reset.setup_roots(self.env)
        self.state = self.roots["state"]
        patcher = mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(self.runtime)})
        patcher.start()
        self.addCleanup(patcher.stop)

    planned_for_repair = UnitRepairTests.planned_for_repair

    @staticmethod
    def socket_argument(text: str) -> str:
        line = next(line for line in text.splitlines() if line.startswith("ExecStart="))
        return line.split(" --control-socket ", 1)[1].split(" ", 1)[0]

    def test_setup_and_upgrade_of_an_older_unit_on_a_long_root_use_the_runtime_directory(self) -> None:
        self.install()
        unit = self.roots["unit"]
        self.assertRegex(self.socket_argument(unit.read_text()), r"^%t/forgecommand-[0-9a-f]{16}\.sock$")
        self.assertEqual([], self.planned_for_repair())
        # An older setup wrote no --control-socket: Upgrade flags the unit and its REPAIR re-renders it with the runtime-directory socket.
        unit.write_text("\n".join(line.split(" --control-socket ")[0] if line.startswith("ExecStart=") else line for line in unit.read_text().splitlines()) + "\n")
        self.assertIn("without a control socket", self.planned_for_repair()[0][2])
        inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.state, repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.roots["unit"], env=self.env)
        with mock.patch.object(sys, "executable", self.python_one):
            planned = ws.plan(inspection, mode="REPAIR", scope="SERVICE")
            ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        self.assertRegex(self.socket_argument(unit.read_text()), r"^%t/forgecommand-[0-9a-f]{16}\.sock$")
        self.assertEqual([], self.planned_for_repair())


class OlderLauncherTests(World):
    """FC-UPGRADE-LAUNCHER: releases whose installer ran the venv's ``python3`` wrote the launcher with that name; upgrading from one must still be offered."""

    def old_launcher(self, release: Path) -> bytes:
        (release / "venv/bin/python3").write_text("")
        data = f'#!/bin/sh\nexec {release}/venv/bin/python3 -B -P -m forgecommand.cli "$@"\n'.encode()
        self.roots["launcher"].write_bytes(data)
        return data

    def strip_unit_path_line(self) -> None:
        unit = self.roots["unit"]
        unit.write_text("\n".join(line for line in unit.read_text().split("\n") if not line.startswith(("Environment=PATH=", 'Environment="PATH='))))

    def test_the_old_launcher_names_its_release(self) -> None:
        self.install()
        self.old_launcher(self.release_one)
        found = setup_existing.detect(self.env, python=self.python_two)
        self.assertEqual(("present", "release-one", ()), (found.launcher, found.launcher_release, found.unknown))

    def test_upgrade_is_offered_from_an_old_launcher_and_an_old_unit(self) -> None:
        self.install()
        self.old_launcher(self.release_one)
        self.strip_unit_path_line()
        session, prompts, out = self.session(["u"])
        self.assertIsNone(self.offer(session, self.python_two))
        self.assertEqual(["Type D, R, S, U or X: "], prompts)
        self.assertIn("U  Upgrade", out.getvalue())
        self.assertIn("it has no PATH line", out.getvalue())       # shown, and does not block the upgrade

    def test_continue_is_offered_when_the_old_launcher_names_the_running_release(self) -> None:
        self.install()
        self.old_launcher(self.release_one)
        session, prompts, out = self.session(["X"])
        self.assertEqual(sw.EXIT_NOT_COMPLETE, self.offer(session))
        self.assertEqual(["Type C, D, R, S or X: "], prompts)
        self.assertIn("C  Continue", out.getvalue())

    def test_only_python_and_python3_directly_in_the_release_venv_are_accepted(self) -> None:
        base = self.roots["releases"]
        self.assertEqual("release-one", setup_existing._release_of(str(base / "release-one/venv/bin/python3"), base))
        for wrong in ("release-one/venv/bin/python3.12", "release-one/venv/bin/pythonw", "release-one/bin/python3", "release-one/venv/sbin/python3",
                      ".hidden/venv/bin/python3", "release-one/venv/bin/python3/x"):
            self.assertIsNone(setup_existing._release_of(str(base / wrong), base), wrong)
        self.assertIsNone(setup_existing._release_of(str(self.base / "elsewhere/venv/bin/python3"), base))


if __name__ == "__main__":
    unittest.main()