"""R22-ADD-ROLES-WIZARD-GUIDE: the wizard asks which worker roles a model server takes, and says which stay uncovered and why repair tasks wait."""
from __future__ import annotations

import io
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

from forgecommand import setup_endpoint as se
from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps
from tests import test_setup_wizard_models as models
from tests.test_setup_wizard_models import LIMITS, FakeRunner, fake_resolver, outcome

BASIC_WORKERS = ["implementation", "test", "documentation", "refactor", "verification"]


class WorkerRolesAnswerTests(unittest.TestCase):
    run_server_step = models.FakeRunTests.run_server_step

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def declare(self, extra: dict[str, str | bool], runner: FakeRunner | None = None) -> tuple[int, str, FakeRunner]:
        inputs = {"endpoint_id": "local-server-1", "server": "127.0.0.1:8123", **LIMITS, **extra}
        return self.run_server_step(fake_resolver([]), inputs, runner=runner)

    def test_a_new_server_takes_every_worker_role_its_tier_allows_by_default(self) -> None:
        _code, text, runner = self.declare({})
        self.assertEqual(BASIC_WORKERS, runner.endpoints[0]["model_roles"], text)

    def test_the_answers_file_can_narrow_the_worker_roles(self) -> None:
        _code, text, runner = self.declare({"worker_roles": "test"})
        self.assertEqual(["implementation", "test"], runner.endpoints[0]["model_roles"], text)

    def test_a_role_above_the_new_server_tier_is_refused_with_the_tier_command(self) -> None:
        code, text, runner = self.declare({"worker_roles": "bounded_repair"})
        self.assertNotEqual(0, code)
        flat = " ".join(text.split())
        self.assertRegex(flat, r"forgecommand --root \S+ setup setting capability_tier --endpoint local-server-1 --set advanced")
        self.assertRegex(flat, r"forgecommand --root \S+ setup endpoint add-roles local-server-1 --role bounded_repair --plan")
        self.assertEqual([], [command for command in runner.argv if command[:3] == ["setup", "endpoint", "add"]])

    def test_a_server_already_declared_keeps_its_worker_roles(self) -> None:
        runner = FakeRunner()
        runner.endpoints.append({"endpoint_id": "local-server-1", "url": "http://127.0.0.1:8123/v1", "model_roles": ["implementation"]})
        code, text, runner = self.declare({}, runner)
        self.assertIn("with the roles implementation.", " ".join(text.split()))
        self.assertEqual([], [command for command in runner.argv if command[:3] == ["setup", "endpoint", "add"]])

    def test_the_add_command_accepts_the_offered_worker_roles(self) -> None:
        self.assertEqual(BASIC_WORKERS, se.roles_for(BASIC_WORKERS))


class ServerLimitAnswerTests(unittest.TestCase):
    """The tier, the max risk and the slots a new model server is given reach the add command."""

    run_server_step = models.FakeRunTests.run_server_step

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def declare(self, extra: dict[str, str | bool | int]) -> tuple[int, str, FakeRunner]:
        inputs = {"endpoint_id": "local-server-1", "server": "127.0.0.1:8123", **LIMITS, **extra}
        return self.run_server_step(fake_resolver([]), inputs)

    @staticmethod
    def adds(runner: FakeRunner) -> list[list[str]]:
        return [command for command in runner.argv if command[:3] == ["setup", "endpoint", "add"]]

    def test_the_default_path_passes_no_tier_risk_or_slots(self) -> None:
        _code, text, runner = self.declare({})
        self.assertTrue(self.adds(runner), text)
        for command in self.adds(runner):
            for flag in ("--tier", "--max-risk", "--slots"):
                self.assertNotIn(flag, command)

    def test_the_answers_reach_the_add_command(self) -> None:
        _code, text, runner = self.declare({"capability_tier": "standard", "max_risk": "high", "slots": 3})
        self.assertTrue(self.adds(runner), text)
        for command in self.adds(runner):
            self.assertEqual("standard", command[command.index("--tier") + 1])
            self.assertEqual("HIGH", command[command.index("--max-risk") + 1])
            self.assertEqual("3", command[command.index("--slots") + 1])

    def test_tier_advanced_offers_bounded_repair_and_basic_does_not(self) -> None:
        _code, text, runner = self.declare({"capability_tier": "advanced"})
        for command in self.adds(runner):
            self.assertIn("bounded_repair", command, text)
        self.assertIn("bounded_repair", runner.endpoints[0]["model_roles"])
        _code, text, runner = self.declare({"capability_tier": "basic"})
        self.assertNotIn("bounded_repair", runner.endpoints[0]["model_roles"], text)

    def test_bounded_repair_is_refused_at_tier_standard_in_plain_words(self) -> None:
        code, text, runner = self.declare({"capability_tier": "standard", "worker_roles": "bounded_repair"})
        self.assertNotEqual(0, code)
        self.assertIn("with capability tier standard, so it cannot take bounded_repair", " ".join(text.split()))
        self.assertEqual([], self.adds(runner))

    def test_invalid_answers_are_refused_before_anything_is_changed(self) -> None:
        cases = ({"capability_tier": "huge"}, {"max_risk": "extreme"}, {"slots": "0"}, {"slots": "many"}, {"slots": 2.5})
        for extra in cases:
            code, text, runner = self.declare(extra)
            self.assertNotEqual(0, code, extra)
            self.assertIn("Nothing was changed", text, extra)
            self.assertEqual([], self.adds(runner), extra)


def uncovered(rows: list[dict[str, object]], root: str | None = None) -> str:
    return steps._uncovered_words(rows, root)  # noqa: SLF001 - the unit under test


def row(roles: list[str], tier: str = "basic") -> dict[str, object]:
    return {"endpoint_id": "local-server-1", "primary": True, "model_roles": roles, "capability_tier": tier}


class UncoveredWordsTests(unittest.TestCase):
    def test_uncovered_roles_and_the_repair_sentence_are_named(self) -> None:
        words = uncovered([row(["implementation", "test"])], "/opt/example")
        self.assertIn("No model server has the worker roles documentation, refactor and verification.", words)
        self.assertIn("waits, READY", words)
        self.assertIn("forgecommand --root /opt/example setup endpoint add-roles local-server-1 --role documentation --role refactor --role verification --plan", words)
        self.assertIn("Repair tasks wait, READY", words)
        self.assertIn("forgecommand --root /opt/example setup setting capability_tier --endpoint local-server-1 --set advanced", words)

    def test_without_a_known_root_the_commands_stay_plain(self) -> None:
        words = uncovered([row(["implementation", "test"])])
        self.assertIn("`forgecommand setup endpoint add-roles local-server-1 --role", words)
        self.assertNotIn("--root", words)

    def test_no_repair_sentence_when_a_server_tier_is_high_enough(self) -> None:
        self.assertEqual("", uncovered([row(BASIC_WORKERS, "advanced")]))

    def test_a_tier_that_was_not_read_is_not_asserted(self) -> None:
        unread = {"endpoint_id": "local-server-1", "model_roles": BASIC_WORKERS}
        self.assertEqual("", uncovered([unread]))


class _StatusRunner(sw.CommandRunner):
    def __init__(self, switches: dict[str, bool] | None) -> None:
        super().__init__(env={"PATH": ""})
        self.switches = switches

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        del args, secret, answer_yes, as_json
        return outcome(0, self.switches) if self.switches is not None else outcome(1, {"error": {"code": "UNAVAILABLE"}})


class NextStepsTests(unittest.TestCase):
    def finish(self, switches: dict[str, bool] | None) -> str:
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            session = sw.Session(steps=[], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=Path(folder), runner=_StatusRunner(switches), answers=None, interactive=False)
            with mock.patch.object(sw.Session, "dashboard_sentence", return_value="Dashboard sentence."):
                session.say_next_steps()
        return " ".join(out.getvalue().split())

    def test_nothing_to_resume_is_said_when_neither_switch_is_on(self) -> None:
        text = self.finish({"paused": False, "workers_drain": False, "emergency_stop": False})
        self.assertIn("nothing to resume", text)
        self.assertNotIn("forgecommand resume", text)

    def test_only_the_switch_that_is_on_gets_its_command(self) -> None:
        text = self.finish({"paused": False, "workers_drain": True, "emergency_stop": False})
        self.assertIn("its workers are drained", text)
        self.assertIn("workers resume", text)
        self.assertNotRegex(text, r"forgecommand(?: --root \S+)? resume\b")

    def test_unread_switches_are_not_asserted(self) -> None:
        text = self.finish(None)
        self.assertIn("could not read", text)
        self.assertIn("If either is", text)


if __name__ == "__main__":
    unittest.main()
