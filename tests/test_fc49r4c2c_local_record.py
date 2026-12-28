"""FC-49r4c r4c2c (R11, D9): the guided install records the local telemetry source itself; nobody types a unit name for a model server on this machine.

* ``setup endpoint telemetry ENDPOINT --local`` finds the unit, scope and container with the service lookup (a seam here), plans, and writes the entry with the machine form's plan/apply.
* The wizard shows that plan with one yes, says "already recorded" and asks nothing when the entry is already that, runs qualification with the recorded container, and treats a
  local container-client entry without its container as not done.
"""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import setup_endpoint, setup_wizard as sw, setup_wizard_steps as steps_module
from forgecommand.config import Settings
from forgecommand.worker.service_lookup import LookupRefused, ServiceFound
from tests import test_setup_endpoint as endpoints
from tests import test_setup_wizard_fleet as fleet

BOX = "box-a"
UNIT = "model-server.service"


def found(container: str | None = BOX, scope: str = "user", unit: str = UNIT) -> ServiceFound:
    return ServiceFound(unit=unit, scope=scope, pid=7, executable="/usr/bin/example", container=container)


class Local(endpoints.World):
    def setUp(self) -> None:
        super().setUp()
        status, result = self.plan_then_confirm("local-model", "http://127.0.0.1:8000/v1")
        self.assertEqual(0, status, result)
        self.answer: ServiceFound | Exception = found()
        patcher = patch.object(setup_endpoint, "detect_service", self.lookup)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.asked: list[tuple[str, int]] = []

    def lookup(self, address: str, port: int) -> ServiceFound:
        self.asked.append((address, port))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def telemetry(self, *words: str) -> tuple[int, dict]:
        return self.run_cli("setup", "endpoint", "telemetry", *words)

    def record(self) -> dict:
        status, plan = self.telemetry("local-model", "--local", "--reason", "scratch", "--plan")
        self.assertEqual(4, status, plan)
        status, done = self.telemetry("local-model", "--local", "--reason", "scratch", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        return done


class CommandTests(Local):
    def test_a_container_is_found_planned_and_written_with_a_backup_and_an_audit_record(self) -> None:
        before = self.config.read_bytes()
        status, plan = self.telemetry("local-model", "--local", "--reason", "scratch", "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual([("127.0.0.1", 8000)], self.asked)
        self.assertEqual("The model server runs in the container box-a, which the user service model-server.service runs in the foreground.", plan["sentence"])
        self.assertEqual({"before": None, "after": {"unit": UNIT, "system": False, "container": BOX}}, plan["changes"]["qualification_service_units"])
        self.assertIs(False, plan["unchanged"])
        self.assertNotIn("edit", " ".join(plan["next"]).lower())
        status, done = self.telemetry("local-model", "--local", "--reason", "scratch", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual(before, Path(done["backup"]).read_bytes())
        self.assertEqual("setup endpoint telemetry", json.loads(Path(done["record"]).read_text())["action"])
        self.assertEqual({"local-model": {"unit": UNIT, "system": False, "container": BOX}}, self.body()["qualification_service_units"])
        settings = Settings.from_root(self.root)
        self.assertEqual(BOX, settings.service_container("local-model"))
        self.assertIn("--container box-a", " ".join(done["next"]))

    def test_a_plain_unit_is_recorded_without_a_container_and_a_system_scope_is_kept(self) -> None:
        self.answer = found(None, "system")
        self.record()
        self.assertEqual({"local-model": {"unit": UNIT, "system": True}}, self.body()["qualification_service_units"])

    def test_an_entry_that_is_already_that_is_planned_as_unchanged(self) -> None:
        self.record()
        status, plan = self.telemetry("local-model", "--local", "--reason", "scratch", "--plan")
        self.assertEqual(4, status, plan)
        self.assertIs(True, plan["unchanged"])
        self.assertEqual(plan["changes"]["qualification_service_units"]["before"], plan["changes"]["qualification_service_units"]["after"])

    def test_an_old_entry_without_the_container_is_planned_as_a_change(self) -> None:
        body = self.body()
        body["qualification_service_units"] = {"local-model": {"unit": UNIT}}
        self.write(body)
        status, plan = self.telemetry("local-model", "--local", "--plan")
        self.assertIs(False, plan["unchanged"])
        self.assertEqual({"unit": UNIT}, plan["changes"]["qualification_service_units"]["before"])

    def test_a_refused_lookup_is_shown_in_its_own_words_and_nothing_is_written(self) -> None:
        self.answer = LookupRefused("Two services publish this port, so setup cannot tell which one runs the model server.")
        before = self.config.read_bytes()
        for words in (("--plan",), ("--confirm", "ab" * 32)):
            status, result = self.telemetry("local-model", "--local", *words)
            self.assertEqual(1, status, result)
            self.assertEqual("SETUP_ENDPOINT_LOOKUP", result["error"]["code"])
            self.assertIn("Two services publish this port", json.dumps(result))
            self.assertNotIn("--service-unit", json.dumps(result))
            self.assertEqual(before, self.config.read_bytes())

    def test_a_stale_digest_is_refused_when_the_found_service_changed(self) -> None:
        status, plan = self.telemetry("local-model", "--local", "--plan")
        self.answer = found("box-b")
        before = self.config.read_bytes()
        status, result = self.telemetry("local-model", "--local", "--confirm", plan["digest"])
        self.assertEqual("SETUP_ENDPOINT_PLAN_STALE", result["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())

    def test_the_forms_are_exclusive_and_one_is_required(self) -> None:
        before = self.config.read_bytes()
        with self.assertRaises(SystemExit):
            self.telemetry("local-model", "--local", "--machine", "example-machine", "--plan")
        with self.assertRaises(SystemExit):
            self.telemetry("local-model", "--plan")
        status, result = self.telemetry("local-model", "--local", "--service", "model-a", "--plan")
        self.assertEqual("SETUP_ENDPOINT_FORM", result["error"]["code"])
        status, result = self.telemetry("local-model", "--machine", "example-machine", "--plan")
        self.assertEqual("SETUP_ENDPOINT_FORM", result["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual([], self.asked)

    def test_a_server_on_another_machine_and_an_unknown_one_are_refused(self) -> None:
        status, result = self.plan_then_confirm("lan-model", f"http://{endpoints.LAN}:8000/v1", "--private-target", endpoints.LAN, "--plain-http-statement", endpoints.STATEMENT)
        self.assertEqual(0, status, result)
        for name, code in (("lan-model", "NOT_LOCAL"), ("nobody", "UNKNOWN")):
            status, result = self.telemetry(name, "--local", "--plan")
            self.assertEqual(f"SETUP_ENDPOINT_{code}", result["error"]["code"], result)
        self.assertEqual([], self.asked)


class WizardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_steps(self, runner: fleet.FakeFleetRunner, *, confirmations: dict[str, bool]) -> tuple[int, str]:
        out = io.StringIO()
        steps = [step for step in steps_module.fleet_steps() if step.name == "qualification"]
        answers = sw.Answers(confirmations=confirmations, inputs={"qualification": fleet.NAMES})
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner, answers=answers, interactive=False)
        return sw.run_wizard(session), out.getvalue()

    def runner(self, **found_changes: object) -> fleet.FakeFleetRunner:
        runner = fleet.FakeFleetRunner()
        runner.imported = fleet.DIGEST_A
        runner.found.update(found_changes)
        return runner

    def applies(self, runner: fleet.FakeFleetRunner) -> list[list[str]]:
        return [command for command in runner.argv if command[:3] == ["setup", "endpoint", "telemetry"] and "--plan" not in command]

    def test_the_container_the_plan_found_is_passed_to_the_qualification(self) -> None:
        runner = self.runner(container=BOX)
        code, text = self.run_steps(runner, confirmations={"qualification": True})
        runs = [command for command in runner.argv if command[:2] == ["qualification", "run"]]
        self.assertEqual(1, len(runs), text)
        self.assertEqual(BOX, runs[0][runs[0].index("--container") + 1])
        self.assertEqual("model.service", runs[0][runs[0].index("--service-unit") + 1])
        self.assertIn("--system-service", runs[0])
        self.assertEqual(1, len(self.applies(runner)))
        self.assertIn("runs in the container box-a", text)
        self.assertNotIn("Name of the system service", text)

    def test_no_yes_means_nothing_is_recorded_and_nothing_runs(self) -> None:
        runner = self.runner(container=BOX)
        code, text = self.run_steps(runner, confirmations={"qualification": False})
        self.assertNotEqual(0, code)
        self.assertEqual([], self.applies(runner))
        self.assertEqual([], [command for command in runner.argv if command[:2] == ["qualification", "run"]])

    def test_an_entry_that_is_already_recorded_is_said_and_not_asked_again(self) -> None:
        runner = self.runner(container=BOX, unchanged=True)
        code, text = self.run_steps(runner, confirmations={"qualification": True})
        self.assertIn("already recorded: The model server runs in the container box-a", text)
        self.assertEqual([], self.applies(runner))
        self.assertNotIn("Nothing has been changed yet", text)
        self.assertEqual(1, len([command for command in runner.argv if command[:2] == ["qualification", "run"]]))

    def test_a_refused_lookup_stops_in_its_own_words_with_no_unit_prompt(self) -> None:
        runner = self.runner()
        runner.found_refusal = "Two services publish this port, so setup cannot tell which one runs the model server."
        code, text = self.run_steps(runner, confirmations={"qualification": True})
        self.assertNotEqual(0, code)
        self.assertIn("Two services publish this port", text)
        self.assertNotIn("Name of the system service", text)
        self.assertEqual([], self.applies(runner))
        self.assertEqual([], [command for command in runner.argv if command[:2] == ["qualification", "run"]])

    def test_check_a_container_client_entry_without_its_container_is_not_done(self) -> None:
        runner = self.runner(container=BOX, unchanged=False)
        runner.records = [fleet.good_record()]
        code, text = self.run_steps(runner, confirmations={})
        self.assertIn("Not done", text)
        self.assertIn("choose the qualification step", text)
        self.assertEqual([], [command for command in runner.argv if command[:2] == ["qualification", "run"]])

    def test_check_is_done_when_the_container_is_recorded_or_the_listener_is_no_container(self) -> None:
        for changes in ({"container": BOX, "unchanged": True}, {"container": None, "unchanged": False}):
            runner = self.runner(**changes)
            runner.records = [fleet.good_record()]
            code, text = self.run_steps(runner, confirmations={})
            self.assertIn("Done: The model server 'local-1' is qualified", text, changes)

    def test_check_a_refused_lookup_is_not_done_with_its_words(self) -> None:
        runner = self.runner()
        runner.found_refusal = "The service manager did not answer."
        runner.records = [fleet.good_record()]
        code, text = self.run_steps(runner, confirmations={})
        self.assertIn("Not done", text)
        self.assertIn("The service manager did not answer.", text)

    def test_check_an_unreadable_endpoint_list_is_not_done_never_skipped(self) -> None:
        """FC-49r4c r4c3: when the list of model servers cannot be read, whether the source names the container is not confirmed, so the step is not done."""
        runner = self.runner(container=BOX, unchanged=False)
        runner.records = [fleet.good_record()]
        plain = runner.capture

        def capture(args, **kwargs):  # noqa: ANN001, ANN003
            if list(args)[:3] == ["setup", "endpoint", "list"]:
                runner.argv.append(list(args))
                return fleet.outcome(1, None)
            return plain(args, **kwargs)
        runner.capture = capture  # type: ignore[method-assign]
        code, text = self.run_steps(runner, confirmations={})
        self.assertIn("Not done", text)
        self.assertNotIn("Done: The model server 'local-1' is qualified", text)


if __name__ == "__main__":
    unittest.main()
