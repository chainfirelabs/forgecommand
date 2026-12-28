"""11m2b: when the wizard runs as an Upgrade, the model-server step keeps the declared endpoints unless the person chooses change, and never keeps a retirement silently.

Fake runner, scratch directories, no network, no live controller.
"""
from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_existing import World
from tests.test_setup_wizard_models import FakeRunner, fake_resolver, outcome

EIGHT_ROLES = ["implementation", "planner", "reviewer", "approval_recommender", "answer", "summarizer", "router", "judge"]


def declared(runner: FakeRunner, name: str, roles: list[str] | None = None) -> FakeRunner:
    runner.endpoints.append({"endpoint_id": name, "url": "http://127.0.0.1:8123/v1", "model_roles": roles or ["implementation"]})
    return runner


class ConnectionRunner(FakeRunner):
    """The model-server runner that also answers `models list` (no connection exists), so the connection step's own check can run."""

    def capture(self, args, **kwargs):      # type: ignore[no-untyped-def]
        if list(args)[:2] == ["models", "list"]:
            self.argv.append(list(args))
            return outcome(0, {"connections": []})
        return super().capture(args, **kwargs)


class UpgradeStepTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_step(self, runner: FakeRunner, inputs: dict[str, str | int | bool] | None = None, *, choice: str | None = "upgrade") -> tuple[int, str, FakeRunner]:
        out = io.StringIO()
        base = {"context_capacity": 65536, "output_limit": 8192, "developer_role": "yes", "server": "127.0.0.1:8124", **(inputs or {})}
        answers = sw.Answers(confirmations={"model-server": True}, inputs={"model-server": base})
        session = sw.Session(steps=steps_module.local_model_steps(fake_resolver([]))[:1], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root,
                             runner=runner, answers=answers, interactive=False, existing_choice=choice)
        return sw.run_wizard(session), out.getvalue(), runner

    @staticmethod
    def commands(runner: FakeRunner, verb: str) -> list[list[str]]:
        return [command for command in runner.argv if command[:3] == ["setup", "endpoint", verb]]

    def test_one_endpoint_with_eight_roles_passes_with_no_role_name_or_address_question(self) -> None:
        runner = declared(FakeRunner(), "model-server-9", EIGHT_ROLES)
        code, text, runner = self.run_step(runner, None)
        self.assertNotIn("Not done", text)
        self.assertIn("Upgrade keeps the declared model server as it is: model-server-9", text)
        self.assertNotIn("roles", text.replace("model_roles", ""))
        self.assertEqual([], self.commands(runner, "add") + self.commands(runner, "remove"))
        self.assertEqual(EIGHT_ROLES, runner.endpoints[0]["model_roles"])

    def later_step(self, runner: FakeRunner, *, choice: str | None) -> str:
        out = io.StringIO()
        answers = sw.Answers(confirmations={}, inputs={})       # an answers file that names no model server for the later steps
        session = sw.Session(steps=steps_module.local_model_steps(fake_resolver([]))[1:2], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root,
                             runner=runner, answers=answers, interactive=False, existing_choice=choice)
        sw.run_wizard(session)
        return out.getvalue()

    def test_a_later_step_of_an_upgrade_uses_the_one_declared_server_not_the_fallback_name(self) -> None:
        text = self.later_step(declared(ConnectionRunner(), "example-server-a"), choice="upgrade")
        self.assertNotIn("no answer 'endpoint_id'", text)
        self.assertNotIn("model-server-1", text)
        self.assertIn("No model connection called 'example-server-a' exists yet", text)

    def test_the_same_later_step_without_an_upgrade_still_needs_the_name_in_an_answers_file(self) -> None:
        self.assertIn("no answer 'endpoint_id'", self.later_step(declared(ConnectionRunner(), "example-server-a"), choice=None))

    def test_two_endpoints_are_both_kept_and_a_retire_answer_is_named_as_not_done(self) -> None:
        for extra in ({}, {"retire_model-server-1": True, "retire_model-server-2": True}):
            runner = declared(declared(FakeRunner(), "model-server-1"), "model-server-2")
            code, text, runner = self.run_step(runner, extra)
            self.assertNotIn("Not done", text)
            self.assertIn("model-server-1, model-server-2", text)
            for name in ("model-server-1", "model-server-2"):
                self.assertEqual(bool(extra), f"'{name}' was NOT retired" in text)      # never silently kept
            self.assertEqual([], self.commands(runner, "remove") + self.commands(runner, "add"))
            self.assertEqual(2, len(runner.endpoints))

    def test_an_answers_file_naming_an_undeclared_endpoint_is_refused_and_changes_nothing(self) -> None:
        runner = declared(FakeRunner(), "model-server-1")
        code, text, runner = self.run_step(runner, {"endpoint_id": "model-server-2"})
        self.assertNotEqual(0, code)
        self.assertIn("An Upgrade keeps the declared model servers and adds none", text)
        self.assertEqual([], self.commands(runner, "add") + self.commands(runner, "remove"))
        self.assertEqual(["model-server-1"], [row["endpoint_id"] for row in runner.endpoints])

    def test_an_answers_file_naming_a_declared_endpoint_passes(self) -> None:
        runner = declared(declared(FakeRunner(), "model-server-1"), "model-server-2")
        code, text, _runner = self.run_step(runner, {"endpoint_id": "model-server-2"})
        self.assertNotIn("Not done", text)

    def test_a_retired_endpoint_does_not_count_as_kept(self) -> None:
        runner = declared(FakeRunner(), "model-server-1")
        runner.endpoints[0]["retired"] = True
        code, text, runner = self.run_step(runner, {"endpoint_id": "model-server-2"})
        self.assertIn("Added.", text)
        self.assertEqual(["model-server-1", "model-server-2"], [row["endpoint_id"] for row in runner.endpoints])

    def test_an_upgrade_with_no_endpoint_declares_one_normally(self) -> None:
        code, text, runner = self.run_step(FakeRunner(), {"endpoint_id": "model-server-1"})
        self.assertEqual(2, len(self.commands(runner, "add")))        # the plan and the confirm
        self.assertEqual(["model-server-1"], [row["endpoint_id"] for row in runner.endpoints])

    def test_change_during_an_upgrade_offers_retirement_and_keeps_what_was_not_confirmed(self) -> None:
        runner = declared(FakeRunner(), "model-server-1")
        replies = iter(["no", "no"])            # retire it? no; add a new server? no
        session = sw.Session(steps=(), look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(), state_root=self.root, runner=runner, existing_choice="upgrade",
                             read_line=lambda _prompt: next(replies))
        step = steps_module.local_model_steps(fake_resolver([]))[0]
        context = sw.StepContext(session, step)
        context.given["endpoint_id"] = "model-server-1"
        self.assertFalse(step.change(context))
        self.assertEqual([], self.commands(runner, "remove"))
        self.assertIn("An Upgrade changes a model server only here", session.out.getvalue())
        self.assertIn("No new model server was added. Still declared: model-server-1.", session.out.getvalue())

    def test_repair_still_offers_retirement(self) -> None:
        runner = declared(FakeRunner(), "model-server-1")
        _code, text, runner = self.run_step(runner, {"endpoint_id": "model-server-2", "retire_model-server-1": True}, choice="repair")
        self.assertEqual(2, len(self.commands(runner, "remove")))
        self.assertIn("Retired 'model-server-1'", text)

    def test_a_fresh_install_is_unchanged(self) -> None:
        runner = declared(FakeRunner(), "model-server-1")
        _code, text, runner = self.run_step(runner, {"endpoint_id": "model-server-2"}, choice=None)
        self.assertIn("already declared", text)
        self.assertEqual([], self.commands(runner, "remove"))


class ChoiceCarriedTests(World):
    def test_the_interactive_menu_carries_repair_and_upgrade(self) -> None:
        self.install(self.python_one)
        for letter, running, key in (("C", self.python_one, "repair"), ("U", self.python_two, "upgrade")):     # Upgrade is offered when another release is running
            session, _prompts, out = self.session([letter])
            self.assertIsNone(self.offer(session, running), out.getvalue())
            self.assertEqual(key, session.existing_choice)

    def test_the_answers_file_carries_repair_and_upgrade_and_exit_carries_nothing(self) -> None:
        self.install(self.python_one)
        for key, running in (("repair", self.python_one), ("upgrade", self.python_two)):
            session, _prompts, _out = self.session([], answers=sw.Answers(confirmations={}, inputs={}, existing_install=key), interactive=False)
            self.assertIsNone(self.offer(session, running))
            self.assertEqual(key, session.existing_choice)
        session, _prompts, _out = self.session([], answers=sw.Answers(confirmations={}, inputs={}, existing_install="exit"), interactive=False)
        self.assertIsNotNone(self.offer(session))
        self.assertIsNone(session.existing_choice)


if __name__ == "__main__":
    unittest.main()
