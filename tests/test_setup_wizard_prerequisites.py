"""FC-41.1c: the setup wizard's prerequisite steps and ``forgecommand doctor --prerequisites`` (read-only, no network, no controller)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import doctor_prerequisites as dp
from forgecommand import setup_wizard as sw

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
GUARD = ROOT.parent / "test-guard"
ESCAPE = "\x1b"


def make_program(directory: Path, name: str, *, executable: bool = True, body: str = "#!/bin/sh\necho omp/18.0.6\n") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(body)
    path.chmod(0o755 if executable else 0o644)
    return path


def listing(directory: Path) -> list[str]:
    return sorted(str(path.relative_to(directory)) for path in directory.rglob("*"))


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.base = Path(self._temporary.name)
        self.bin = self.base / "bin"

    def by_id(self, report: dict, check_id: str) -> dict:
        return {item["check_id"]: item for item in report["checks"]}[check_id]


class DoctorPrerequisitesTests(Base):
    def test_minimum_python_equals_the_project_requirement(self) -> None:
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
        self.assertEqual(pyproject["project"]["requires-python"], ">=%d.%d" % dp.MINIMUM_PYTHON)

    def test_python_passes_and_fails(self) -> None:
        good = dp.run_prerequisites(env={"PATH": ""}, version=(3, 12, 1))
        self.assertEqual(self.by_id(good, "prerequisites.python")["status"], "HEALTHY")
        old = dp.run_prerequisites(env={"PATH": ""}, version=(3, 11, 9))
        item = self.by_id(old, "prerequisites.python")
        self.assertEqual(item["status"], "BLOCKED")
        self.assertIn("too old", item["reason"])
        self.assertIn("apt install", item["remediation"])
        self.assertIn("dnf install", item["remediation"])

    def test_git_passes_when_it_runs(self) -> None:
        make_program(self.bin, "git", body="#!/bin/sh\necho 'git version 9.9.9'\n")
        item = self.by_id(dp.run_prerequisites(env={"PATH": str(self.bin)}), "prerequisites.git")
        self.assertEqual(item["status"], "HEALTHY")
        self.assertIn("9.9.9", item["reason"])

    def test_git_fails_when_missing(self) -> None:
        self.bin.mkdir()
        item = self.by_id(dp.run_prerequisites(env={"PATH": str(self.bin)}), "prerequisites.git")
        self.assertEqual(item["status"], "BLOCKED")
        self.assertIn("not found on PATH", item["reason"])
        self.assertIn("sudo apt install git", item["remediation"])
        self.assertIn("sudo dnf install git", item["remediation"])

    def test_git_fails_when_it_does_not_run(self) -> None:
        make_program(self.bin, "git", body="#!/bin/sh\nexit 3\n")
        item = self.by_id(dp.run_prerequisites(env={"PATH": str(self.bin)}), "prerequisites.git")
        self.assertEqual(item["status"], "BLOCKED")
        self.assertIn("failed", item["reason"])

    def test_sandbox_passes_and_fails(self) -> None:
        with mock.patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "bubblewrap sandbox starts")):
            good = self.by_id(dp.run_prerequisites(env={"PATH": ""}), "prerequisites.sandbox")
        self.assertEqual(good["status"], "HEALTHY")
        with mock.patch("forgecommand.verification.probe_check_sandbox", return_value=(False, "bubblewrap is not installed at /usr/bin/bwrap")):
            missing = self.by_id(dp.run_prerequisites(env={"PATH": ""}), "prerequisites.sandbox")
        self.assertEqual(missing["status"], "BLOCKED")
        self.assertIn("apt install bubblewrap", missing["remediation"])
        self.assertIn("dnf install bubblewrap", missing["remediation"])
        with mock.patch("forgecommand.verification.probe_check_sandbox", return_value=(False, "bubblewrap cannot create its sandbox here: Operation not permitted")):
            blocked = self.by_id(dp.run_prerequisites(env={"PATH": ""}), "prerequisites.sandbox")
        self.assertEqual(blocked["status"], "BLOCKED")
        self.assertIn("AppArmor", blocked["remediation"])
        self.assertIn("user namespaces", blocked["remediation"])

    def test_python_and_sqlite_versions_are_reported(self) -> None:
        item = self.by_id(dp.run_prerequisites(env={"PATH": ""}, version=(3, 12, 1), sqlite_version="3.45.1"), "prerequisites.python")
        self.assertEqual(item["status"], "HEALTHY")
        self.assertEqual((item["evidence"]["found"], item["evidence"]["sqlite_version"]), ("3.12.1", "3.45.1"))
        self.assertIn("3.12.1", item["reason"])
        self.assertIn("SQLite 3.45.1", item["reason"])

    def test_an_unreadable_sqlite_version_is_unknown_and_changes_no_status(self) -> None:
        item = self.by_id(dp.run_prerequisites(env={"PATH": ""}, version=(3, 12, 1), sqlite_version=""), "prerequisites.python")
        self.assertEqual(item["status"], "HEALTHY")
        self.assertEqual(item["evidence"]["sqlite_version"], "unknown")
        self.assertIn("SQLite unknown", item["reason"])

    def test_git_version_is_reported_and_unreadable_is_unknown_with_the_same_status(self) -> None:
        make_program(self.bin, "git", body="#!/bin/sh\necho 'git version 9.9.9'\n")
        item = self.by_id(dp.run_prerequisites(env={"PATH": str(self.bin)}), "prerequisites.git")
        self.assertEqual((item["status"], item["evidence"]["version"]), ("HEALTHY", "9.9.9"))
        make_program(self.bin, "git", body="#!/bin/sh\necho 'something odd'\n")
        odd = self.by_id(dp.run_prerequisites(env={"PATH": str(self.bin)}), "prerequisites.git")
        self.assertEqual((odd["status"], odd["evidence"]["version"]), ("HEALTHY", "unknown"))

    def test_bubblewrap_version_is_reported_and_unreadable_is_unknown_with_the_same_status(self) -> None:
        with mock.patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "bubblewrap sandbox starts")), \
                mock.patch.object(dp.Path, "is_file", return_value=True):
            good = self.by_id(dp.run_prerequisites(env={"PATH": ""}, bwrap_version=lambda: "0.9.0"), "prerequisites.sandbox")
            lost = self.by_id(dp.run_prerequisites(env={"PATH": ""}, bwrap_version=lambda: ""), "prerequisites.sandbox")
            broken = self.by_id(dp.run_prerequisites(env={"PATH": ""}, bwrap_version=self._raise_os_error), "prerequisites.sandbox")
        self.assertEqual((good["status"], good["evidence"]["sandbox_program_version"]), ("HEALTHY", "0.9.0"))
        self.assertIn("bubblewrap 0.9.0", good["reason"])
        for item in (lost, broken):
            self.assertEqual((item["status"], item["evidence"]["sandbox_program_version"]), ("HEALTHY", "unknown"))

    @staticmethod
    def _raise_os_error() -> str:
        raise OSError("no bwrap")

    def test_agent_program_by_name_and_by_path(self) -> None:
        make_program(self.bin, "agent-tool")
        by_name = self.by_id(dp.run_prerequisites("agent-tool", env={"PATH": str(self.bin)}), "prerequisites.agent_program")
        self.assertEqual(by_name["status"], "HEALTHY")
        by_path = self.by_id(dp.run_prerequisites(str(self.bin / "agent-tool"), env={"PATH": ""}), "prerequisites.agent_program")
        self.assertEqual(by_path["status"], "HEALTHY")

    def test_agent_program_fails_when_missing_or_not_executable(self) -> None:
        make_program(self.bin, "plain-file", executable=False)
        for given in ("no-such-tool", str(self.bin / "plain-file"), str(self.bin / "nothing-here")):
            item = self.by_id(dp.run_prerequisites(given, env={"PATH": str(self.bin)}), "prerequisites.agent_program")
            self.assertEqual(item["status"], "BLOCKED", given)
            self.assertIn("--agent-program", item["remediation"])

    def test_no_agent_program_is_not_checked_and_never_healthy(self) -> None:
        report = dp.run_prerequisites(env={"PATH": ""})
        item = self.by_id(report, "prerequisites.agent_program")
        self.assertNotEqual(item["status"], "HEALTHY")
        self.assertIn("not checked: no agent program given", item["reason"].lower())
        self.assertNotEqual(report["exit_code"], 0)

    def test_exit_code_zero_only_when_all_pass(self) -> None:
        make_program(self.bin, "git", body="#!/bin/sh\necho 'git version 2'\n")
        make_program(self.bin, "agent-tool")
        with mock.patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "bubblewrap sandbox starts")):
            report = dp.run_prerequisites("agent-tool", env={"PATH": str(self.bin)}, version=(3, 13, 0))
        self.assertEqual((report["status"], report["exit_code"]), ("HEALTHY", 0))
        self.assertEqual([item["check_id"] for item in report["checks"]], list(dp.CHECK_IDS))

    def test_a_check_that_raises_is_blocked_not_healthy(self) -> None:
        with mock.patch("forgecommand.verification.probe_check_sandbox", side_effect=RuntimeError("boom secret")):
            item = self.by_id(dp.run_prerequisites(env={"PATH": ""}), "prerequisites.sandbox")
        self.assertEqual(item["status"], "BLOCKED")
        self.assertNotIn("boom", item["reason"])


class RealCommandBase(Base):
    def setUp(self) -> None:
        super().setUp()
        self.shim_dir = self.base / "shim"
        shim = make_program(self.shim_dir, "forgecommand", body=f"#!{sys.executable}\nimport sys\nfrom forgecommand.cli import main\nsys.exit(main())\n")
        self.assertTrue(shim.exists())
        self.home = self.base / "home"
        self.home.mkdir()
        self.state_root = self.base / "state-root"

    def env(self, path: str) -> dict[str, str]:
        return {"PATH": path, "HOME": str(self.home), "PYTHONPATH": f"{SRC}{os.pathsep}{GUARD}", "TERM": "dumb", "XDG_STATE_HOME": str(self.base / "xdg"),
                "XDG_CONFIG_HOME": str(self.base / "xdgc")}

    def run_cli(self, args: list[str], path: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, "-c", "import sys; from forgecommand.cli import main; sys.exit(main())", *args], env=self.env(path), cwd=self.base,
                              capture_output=True, text=True, timeout=120, input=stdin, stdin=None if stdin else subprocess.DEVNULL)


class DoctorPrerequisitesCommandTests(RealCommandBase):
    def test_runs_with_a_missing_state_root_and_writes_nothing(self) -> None:
        make_program(self.bin, "agent-tool")
        before = listing(self.base)
        done = self.run_cli(["doctor", "--prerequisites", "--agent-program", "agent-tool", "--json"], f"{self.bin}{os.pathsep}/usr/bin")
        self.assertEqual(listing(self.base), before)
        report = json.loads(done.stdout)
        self.assertEqual([item["check_id"] for item in report["checks"]], list(dp.CHECK_IDS))
        self.assertEqual(done.returncode, report["exit_code"])
        self.assertFalse(self.state_root.exists())
        self.assertFalse((self.base / "xdg").exists())

    def test_plain_output_has_no_escape_byte_and_exits_nonzero_without_an_agent(self) -> None:
        done = self.run_cli(["doctor", "--prerequisites"], "/usr/bin")
        self.assertNotIn(ESCAPE, done.stdout + done.stderr)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("not checked: no agent program given", done.stdout.lower())

    def test_agent_program_alone_is_a_usage_error(self) -> None:
        done = self.run_cli(["doctor", "--agent-program", "x", "--json"], "/usr/bin")
        self.assertEqual(done.returncode, 2)
        self.assertEqual(json.loads(done.stdout)["error"]["code"], "USAGE")


class WizardStepsTests(RealCommandBase):
    def run_wizard(self, path: str, answers: Path | None = None) -> tuple[int, str]:
        args = ["setup", "wizard", "--plain", "--state-root", str(self.state_root)]
        if answers is not None:
            args += ["--answers", str(answers)]
        done = self.run_cli(args, path)
        return done.returncode, done.stdout + done.stderr

    def test_four_steps_are_registered_in_the_prerequisites_phase(self) -> None:
        steps = [step for step in sw.default_steps() if step.phase == "prerequisites"]
        self.assertEqual([step.name for step in steps], ["python", "git", "sandbox", "agent-program"])
        self.assertEqual({step.phase for step in steps}, {"prerequisites"})

    def test_a_forged_record_and_answers_cannot_make_the_git_step_done(self) -> None:
        self.state_root.mkdir()
        record = {"schema_version": "1.0", "reached_step": "agent-program",
                  "steps": {name: {"input_digest": "0" * 64} for name in ("python", "git", "sandbox", "agent-program")}}
        (self.state_root / "wizard.json").write_text(json.dumps(record))
        (self.state_root / "wizard.json").chmod(0o600)
        make_program(self.bin, "agent-tool")
        answers = self.base / "answers.json"
        answers.write_text(json.dumps({"schema_version": "1.0", "confirmations": {"git": True, "python": True, "sandbox": True, "agent-program": True},
                                       "inputs": {"agent-program": {"agent_program": "agent-tool"}}}))
        answers.chmod(0o600)
        # a PATH with the forgecommand shim and the agent tool, and no git
        code, text = self.run_wizard(f"{self.shim_dir}{os.pathsep}{self.bin}", answers)
        self.assertNotEqual(code, 0)
        git_part = text.split("Git is installed", 1)[1]
        self.assertRegex(git_part, r"(?s)^.*?Not done: Git was not found on PATH")
        self.assertNotIn("Done: Git", text)
        self.assertNotIn("complete", text.lower().replace("not complete", ""))
        self.assertNotIn(ESCAPE, text)

    def test_a_failing_step_shows_reason_and_fix_and_a_present_tool_is_done(self) -> None:
        make_program(self.bin, "agent-tool")
        make_program(self.bin, "git", body="#!/bin/sh\necho 'git version 2'\n")
        answers = self.base / "answers.json"
        answers.write_text(json.dumps({"schema_version": "1.0", "confirmations": {}, "inputs": {"agent-program": {"agent_program": "missing-tool"}}}))
        answers.chmod(0o600)
        code, text = self.run_wizard(f"{self.shim_dir}{os.pathsep}{self.bin}", answers)
        self.assertNotEqual(code, 0)
        self.assertIn("Done: Git is available", text)
        self.assertIn("Done: Python", text)
        self.assertIn("The agent program was not found or cannot be run", text)
        self.assertNotIn("--agent-program", text)
        self.assertNotIn("forgecommand doctor", text)
        self.assertNotIn(ESCAPE, text)


class WizardWordsTests(Base):
    """HO-INST-06 and HO-INST-07: what the wizard says on a prerequisite it cannot pass, and the program the sandbox needs."""

    REPORT = {"checks": [
        {"check_id": "prerequisites.python", "status": "HEALTHY", "reason": "Python 3.12 is new enough", "remediation": None},
        {"check_id": "prerequisites.git", "status": "BLOCKED", "reason": "Git was not found on PATH.",
         "remediation": "Install Git, make sure it is on your PATH, then run `forgecommand doctor --prerequisites` again. On Debian or Ubuntu run `sudo apt install git`."},
        {"check_id": "prerequisites.sandbox", "status": "BLOCKED", "reason": "bubblewrap is not installed",
         "remediation": "Install bubblewrap and its helper tools. On Debian or Ubuntu run `sudo apt install bubblewrap util-linux`."},
    ]}

    def context(self, said: list[str]) -> object:
        class Context:
            environment: dict[str, str] = {}

            def say(self, text: str) -> None:
                said.append(text)

            def read_json(self, _args: list[str]) -> object:
                return mock.Mock(data=WizardWordsTests.REPORT)

        return Context()

    def test_a_blocked_step_says_retry_not_a_doctor_command(self) -> None:
        step = next(item for item in sw.default_steps() if item.name == "git")
        fact = step.check(self.context([]))      # type: ignore[arg-type]
        self.assertFalse(fact.done)
        self.assertNotIn("forgecommand doctor", fact.reason)
        self.assertIn("choose R (retry)", fact.reason)
        self.assertIn("sudo apt install git", fact.reason)

    def test_the_first_step_lists_every_blocked_prerequisite_together(self) -> None:
        said: list[str] = []
        step = next(item for item in sw.default_steps() if item.name == "python")
        step.check(self.context(said))      # type: ignore[arg-type]
        words = " ".join(said)
        self.assertIn("Git", words)
        self.assertIn("check sandbox", words)
        self.assertIn("choose R (retry)", words)

    def test_the_agent_step_does_not_send_the_person_to_a_doctor_flag(self) -> None:
        report = dp.run_prerequisites("nosuchagent", env={"PATH": ""})
        shown = sw.wizard_words(self.by_id(report, "prerequisites.agent_program")["remediation"])
        self.assertNotIn("--agent-program", shown)
        self.assertNotIn("forgecommand doctor", shown)
        self.assertIn("choose C", shown)

    def test_the_sandbox_needs_the_system_python_the_worker_relay_runs(self) -> None:
        with mock.patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "ok")), \
                mock.patch("forgecommand.runtime.acp.RELAY_PYTHON", "/nonexistent/usr/bin/python3"):
            item = self.by_id(dp.run_prerequisites(env={"PATH": ""}), "prerequisites.sandbox")
        self.assertEqual("BLOCKED", item["status"])
        self.assertIn("/nonexistent/usr/bin/python3", item["reason"])
        self.assertIn("apt install python3", item["remediation"])


class AgentProgramWordsTests(unittest.TestCase):
    def test_the_step_says_what_the_tool_is_and_asks_for_the_path_not_the_configuration(self) -> None:
        said: list[str] = []

        class Context:
            def say(self, text: str) -> None:
                said.append(text)

            environment: dict[str, str] = {}

            def say_once(self, text: str) -> None:
                said.append(text)

            given: dict[str, object] = {}

            def value(self, key: str, prompt: str, default: str | None = None) -> str:
                return "agent-tool"

            def checked_value(self, key: str, prompt: str, _problem: object, default: str | None = None) -> str:
                return self.value(key, prompt, default)

            def offer(self, key: str, value: str) -> None:
                pass

            def read_json(self, args: list[str]) -> object:
                return mock.Mock(data={"checks": []})

        step = next(item for item in sw.default_steps() if item.name == "agent-program")
        step.check(Context())      # type: ignore[arg-type]
        words = " ".join(said)
        for expected in ("runs a coding agent against a model", "workers launch it", "open-source agent harness", "not its configuration"):
            self.assertIn(expected, words)


class StepEngineIntegrationTests(unittest.TestCase):
    def test_each_step_reads_only_its_own_check(self) -> None:
        report = {"checks": [{"check_id": "prerequisites.python", "status": "BLOCKED", "reason": "old", "remediation": "upgrade"},
                             {"check_id": "prerequisites.git", "status": "HEALTHY", "reason": "fine", "remediation": None}]}
        outcome = sw.CommandOutcome(1, "", "", report)
        session = mock.Mock()
        session.runner.capture.return_value = outcome
        steps = {step.name: step for step in sw.default_steps()}
        context = sw.StepContext(session, steps["git"])
        self.assertTrue(steps["git"].check(context).done)
        self.assertFalse(steps["python"].check(sw.StepContext(session, steps["python"])).done)
        self.assertFalse(steps["sandbox"].check(sw.StepContext(session, steps["sandbox"])).done)   # absent from the report: not confirmed
        session.runner.capture.return_value = sw.CommandOutcome(0, "garbage", "", None)
        self.assertFalse(steps["git"].check(context).done)


if __name__ == "__main__":
    unittest.main()
