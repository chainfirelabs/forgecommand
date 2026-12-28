"""``forgecommand-worker setup`` choice 2 (a work machine): after enrollment setup asks for the agent program and the model server, writes both, starts the user service and only then
prints the approve command; ``--resume`` carries on from each step; the resume refusals print the commands themselves (P5-03, P5-11)."""
from __future__ import annotations

import argparse
import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.worker import setup as worker_setup
from forgecommand.worker.config import WorkerEndpoint, load_config
from forgecommand.worker.selftest import MODE_WORK_MACHINE, run_self_test
from forgecommand.worker.service_lookup import ServiceFound
from tests.services_world import fake_system
from tests.test_worker_setup import ADDRESS, CODE, HostCase
from tests.user_unit_world import fake_account

SERVER = "model-server-1.example.test:9000"
IDENTITY = "example-model-1"
AGENT_PROMPT = "The full path of the agent program"
SERVER_PROMPT = "The model server's address"


class WorkMachineCase(HostCase):
    def setUp(self) -> None:
        super().setUp()
        self.account = fake_account(self)
        self.system = fake_system(self)
        self.asked: list[str] = []
        self.fetched: list[tuple[str, int]] = []
        self.listed = ["example-served"]
        self.agent = Path(self.temp.name) / "agent-bin" / "agent"
        self.agent.parent.mkdir()
        self.agent.write_text("#!/bin/sh\necho agent/1.2.3\n", encoding="utf-8")
        self.agent.chmod(0o755)

    def fetch(self, host: str, port: int) -> list[str]:
        self.fetched.append((host, port))
        return list(self.listed)

    def go(self, answers: list[str], *, resume: bool = False) -> int:
        queue = list(answers)

        def ask(prompt: str) -> str:
            if prompt.startswith("Install "):
                return "y"
            self.asked.append(prompt)
            return queue.pop(0) if queue else ""
        args = argparse.Namespace(root=str(self.root), json=False, resume=resume)
        with patch.object(worker_setup, "run_self_test", lambda config, quick=False, mode=MODE_WORK_MACHINE: run_self_test(config, quick=True, mode=mode)):
            return worker_setup.run_setup(args, enroll=self.enroll_stub, ask=ask, ask_secret=lambda _p: CODE, say=self.said.append, report=lambda _c, _b: (200, {}), fetch_models=self.fetch,
                                          sleep=lambda _s: None, lookup=lambda _a, _p: ServiceFound("x.service", "system", 1, "/usr/bin/x"), services_target=self.system.target,
                                          unit_target=self.account.target, pair_check=lambda _a, _p: None)

    def full_answers(self) -> list[str]:
        return ["2", ADDRESS, str(self.agent), SERVER, "", IDENTITY, "", "", ""]

    def progress(self) -> dict:
        return json.loads((self.root / worker_setup.PROGRESS_NAME).read_text(encoding="utf-8"))

    def asked_for(self, prompt: str) -> int:
        return sum(1 for item in self.asked if item.startswith(prompt))

    def endpoint(self) -> WorkerEndpoint:
        return WorkerEndpoint("example-served", "http://model-server-1.example.test:9000/v1", IDENTITY, "example-served")

    def record(self, step: str, **extra: object) -> None:
        self.enrolled_root()
        worker_setup.write_progress(self.root, step=step, mode=MODE_WORK_MACHINE, machine_id="example-machine", **extra)

    def set_config(self, *, agent: bool = False, endpoint: bool = False) -> None:
        load_config(self.root).with_changes(agent_executable=str(self.agent) if agent else None, endpoints=(self.endpoint(),) if endpoint else ()).save()

    def started(self) -> dict:
        return {"name": "forgecommand-worker-example-machine.service", "sha256": "0" * 64}


class FirstRunTests(WorkMachineCase):
    def test_choice_2_writes_the_agent_and_endpoint_starts_the_service_then_prints_approve(self) -> None:
        self.assertEqual(0, self.go(self.full_answers()), self.text)
        config = load_config(self.root)
        self.assertEqual(str(self.agent), config.agent_executable)
        self.assertEqual([self.endpoint()], list(config.endpoints))
        self.assertEqual([("model-server-1.example.test", 9000)], self.fetched)
        self.assertIn("systemctl --user enable --now forgecommand-worker-example-machine.service", self.account.commands())
        self.assertTrue(self.account.unit_path().is_file())
        self.assertEqual("worker-started", self.progress()["step"])
        started, approve = self.text.index("The worker is running as the user service"), self.text.index("forgecommand machine approve --machine-id example-machine")
        self.assertLess(started, approve)
        self.assertIn("--trust-zone restricted", self.text)

    def test_the_closing_lines_enroll_prints_no_longer_send_the_person_to_start_the_worker_by_hand(self) -> None:
        text = "\n".join(worker_setup._closing(MODE_WORK_MACHINE)("example-machine", self.root))
        self.assertNotIn("forgecommand machine approve", text)
        self.assertNotIn(" run", text.replace("running", ""))
        self.assertIn("starts this worker as a service", text)

    def test_the_closing_prints_the_absolute_worker_program_path(self) -> None:
        program = self.root / "venv" / "bin" / "forgecommand-worker"
        program.parent.mkdir(parents=True)
        program.write_text("#!/bin/sh\n")
        for mode in (MODE_WORK_MACHINE, "model-host"):
            with patch("sys.argv", [str(program), "setup"]):
                lines = worker_setup._closing(mode)("example-machine", self.root)
            shown = next(item for item in lines if item.startswith("Worker program: "))
            path = shown.removeprefix("Worker program: ")
            self.assertTrue(os.path.isabs(path) and path.endswith("/forgecommand-worker"), shown)
            self.assertIn(f"--worker-program {path}", "\n".join(lines))
        with patch("sys.argv", ["pytest"]), patch("sys.executable", str(self.root / "nowhere" / "python")):
            self.assertEqual([], worker_setup.worker_program_lines(self.root))

    def test_a_service_that_does_not_start_prints_no_approve_command(self) -> None:
        self.account.fail["systemctl --user enable"] = (1, "boom")
        self.assertEqual(1, self.go(self.full_answers()))
        self.assertNotIn("forgecommand machine approve", self.text)
        self.assertEqual("unit-written", self.progress()["step"])
        self.assertIn("setup --resume", self.text)

    def test_a_bad_agent_path_is_refused_with_a_plain_line_and_a_good_one_is_then_taken(self) -> None:
        missing = Path(self.temp.name) / "no-such-agent"
        answers = ["2", ADDRESS, "agent", str(missing), str(self.agent), SERVER, "", IDENTITY, "", "", ""]
        self.assertEqual(0, self.go(answers), self.text)
        self.assertIn("agent is not a full path", self.text)
        self.assertIn(f"{missing} cannot be used as the agent program: the configured agent program is not an installed file", self.text)
        self.assertEqual(str(self.agent), load_config(self.root).agent_executable)

    def test_agent_paths_that_never_pass_stop_setup_with_nothing_written_and_the_resume_command(self) -> None:
        directory = str(self.agent.parent)
        self.assertEqual(1, self.go(["2", ADDRESS, "x", directory, directory, directory, directory]))
        self.assertIsNone(load_config(self.root).agent_executable)
        self.assertEqual("enrolled", self.progress()["step"])
        self.assertIn("setup --resume", self.text)
        self.assertEqual(0, self.asked_for(SERVER_PROMPT))
        self.assertNotIn("forgecommand machine approve", self.text)

    def test_a_model_server_that_does_not_list_the_model_is_not_written(self) -> None:
        answers = ["2", ADDRESS, str(self.agent), SERVER, "other-model", "other-model", "other-model", "x"]
        self.assertEqual(1, self.go(answers))
        self.assertIn("does not list other-model", self.text)
        self.assertEqual((), load_config(self.root).endpoints)
        self.assertEqual("agent-written", self.progress()["step"])
        self.assertFalse(self.account.unit_path().exists())


class ResumeTests(WorkMachineCase):
    def test_resume_from_enrolled_asks_for_everything(self) -> None:
        self.record("enrolled")
        self.assertEqual(0, self.go([str(self.agent), SERVER, "", IDENTITY, "", "", ""], resume=True), self.text)
        self.assertEqual(1, self.asked_for(AGENT_PROMPT))
        self.assertEqual("worker-started", self.progress()["step"])
        self.assertIn("forgecommand machine approve --machine-id example-machine", self.text)

    def test_resume_from_agent_written_asks_only_for_the_model_server(self) -> None:
        self.record("agent-written")
        self.set_config(agent=True)
        self.assertEqual(0, self.go([SERVER, "", IDENTITY, "", "", ""], resume=True), self.text)
        self.assertEqual(0, self.asked_for(AGENT_PROMPT))
        self.assertEqual(1, self.asked_for(SERVER_PROMPT))
        self.assertEqual([self.endpoint()], list(load_config(self.root).endpoints))

    def test_resume_from_agent_written_asks_again_when_the_agent_is_gone(self) -> None:
        self.record("agent-written")
        self.set_config()
        self.assertEqual(0, self.go([str(self.agent), SERVER, "", IDENTITY, "", "", ""], resume=True), self.text)
        self.assertEqual(1, self.asked_for(AGENT_PROMPT))

    def test_resume_from_written_only_starts_the_service(self) -> None:
        self.record("written", address="model-server-1.example.test")
        self.set_config(agent=True, endpoint=True)
        self.assertEqual(0, self.go([], resume=True), self.text)
        self.assertEqual([], [item for item in self.asked if not item.startswith(("Is ", "Install "))])
        self.assertIn("systemctl --user enable --now forgecommand-worker-example-machine.service", self.account.commands())
        self.assertEqual("worker-started", self.progress()["step"])
        self.assertIn("forgecommand machine approve --machine-id example-machine", self.text)

    def test_resume_from_written_asks_again_for_a_missing_endpoint(self) -> None:
        self.record("written", address="model-server-1.example.test")
        self.set_config(agent=True)
        self.assertEqual(0, self.go([SERVER, "", IDENTITY, "", "", ""], resume=True), self.text)
        self.assertEqual(0, self.asked_for(AGENT_PROMPT))
        self.assertEqual(1, self.asked_for(SERVER_PROMPT))

    def test_resume_from_unit_written_starts_the_service_again(self) -> None:
        self.record("written", address="x.example.test")
        self.set_config(agent=True, endpoint=True)
        self.assertEqual(0, self.go([], resume=True), self.text)       # first writes the unit and the record
        self.account.calls.clear()
        self.record("unit-written", address="x.example.test", unit=self.started())
        self.set_config(agent=True, endpoint=True)
        self.assertEqual(0, self.go([], resume=True), self.text)
        self.assertIn("systemctl --user enable --now forgecommand-worker-example-machine.service", self.account.commands())
        self.assertIn("forgecommand machine approve", self.text)

    def test_resume_of_a_finished_work_machine_says_so_and_prints_approve_without_touching_the_service(self) -> None:
        self.record("worker-started", address="x.example.test", unit=self.started())
        self.set_config(agent=True, endpoint=True)
        self.assertEqual(0, self.go([], resume=True), self.text)
        self.assertIn("already done", self.text)
        self.assertIn("forgecommand machine approve --machine-id example-machine", self.text)
        self.assertEqual([], self.account.calls)

    def test_resume_of_a_started_worker_whose_agent_is_gone_asks_and_says_to_restart(self) -> None:
        self.record("worker-started", address="x.example.test", unit=self.started())
        self.set_config(endpoint=True)
        self.assertEqual(0, self.go([str(self.agent)], resume=True), self.text)
        self.assertIn("systemctl --user restart forgecommand-worker-example-machine.service", self.text)

    def test_ctrl_c_in_the_middle_names_the_resume_command(self) -> None:
        self.record("enrolled")
        with patch.object(worker_setup, "agent_check", side_effect=KeyboardInterrupt):
            self.assertEqual(130, self.go([str(self.agent)], resume=True))
        self.assertIn("setup --resume", self.text)


class RefusalLineTests(WorkMachineCase):
    def check_lines(self) -> None:
        self.assertNotIn("the guide", self.text)
        self.assertIn(f"forgecommand-worker --root {self.root} run", self.text)
        self.assertIn("forgecommand machine approve --machine-id example-machine --trust-zone restricted --repository REPOSITORY --concurrency 1 --actor operator --reason 'new machine'", self.text)

    def test_a_missing_progress_record_prints_the_commands_not_the_guide(self) -> None:
        self.enrolled_root()
        self.assertEqual(1, self.go([], resume=True))
        self.assertIn("progress record is missing", self.text)
        self.assertIn("forgecommand-worker --root NEW_FOLDER setup", self.text)
        self.check_lines()

    def test_a_record_for_another_machine_prints_the_commands_too(self) -> None:
        self.enrolled_root()
        worker_setup.write_progress(self.root, step="enrolled", mode=MODE_WORK_MACHINE, machine_id="another-machine")
        self.assertEqual(1, self.go([], resume=True))
        self.assertIn("names another machine", self.text)
        self.check_lines()


if __name__ == "__main__":
    unittest.main()
