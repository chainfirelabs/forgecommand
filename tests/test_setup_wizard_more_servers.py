"""FC-41.1g1: the setup wizard's optional "more model servers" step.

A stateful fake controller (the commands the step runs, nothing else) lets these tests pin: no extra server changes nothing; two extra servers are declared with their
own jobs; a name that exists with other facts is refused while an identical one is counted done (replay, after any interruption); answers files use indexed keys and
a yes per change (the step's own confirmation covers none of them); too many servers, an https address and a repeated name are refused; and no secret appears anywhere.
"""
from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module

STATEMENT = "I accept unencrypted traffic to this server on my own network"
FIRST = {"endpoint_id": "model-server-1", "url": "http://192.168.1.20:9000/v1", "model_roles": ["implementation"], "primary": True,
         "context_capacity": 65536, "max_output_tokens": 8192, "supports_developer_role": True}


def reply(code: int, data: Any = None) -> sw.CommandOutcome:
    return sw.CommandOutcome(code, "", "", data)


def digest_of(endpoint_id: str) -> str:
    return hashlib.sha256(endpoint_id.encode()).hexdigest()


class Interrupted(Exception):
    """A change was made in the controller and then the run was lost before anything else happened."""


class World:
    """The fake controller's state: it outlives a run, so a second run (a re-run) sees what the first one did."""

    def __init__(self) -> None:
        self.endpoints: list[dict[str, Any]] = [dict(FIRST)]
        self.connections: list[dict[str, Any]] = [{"id": "model-server-1", "kind": "local-model", "endpoint_id": "model-server-1"}]
        self.active_fleet: str | None = None
        self.changes: list[str] = []            # "endpoint:<id>" and "connection:<id>", in the order they were made
        self.test_ok = True


class FakeRunner(sw.CommandRunner):
    def __init__(self, world: World, *, interrupt_after: str | None = None) -> None:
        super().__init__(env={"PATH": ""})
        self.world = world
        self.argv: list[list[str]] = []
        self.confirmed: list[list[str]] = []          # commands run through the answers-file path (``--yes``, reason "confirmed by answers file")
        self.interrupt_after = interrupt_after

    def _changed(self, what: str) -> None:
        self.world.changes.append(what)
        if self.interrupt_after == what:
            raise Interrupted(what)

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        assert secret is None and not any(item in ("--yes", "-y") for item in command), command
        world = self.world
        if command[:3] == ["setup", "endpoint", "list"]:
            return reply(0, {"endpoints": [dict(item) for item in world.endpoints]})
        if command[:3] == ["setup", "endpoint", "probe-role"]:
            return reply(0, {"result": "yes", "reason": "The server answered the test message normally."})
        if command[:2] == ["models", "list"]:
            return reply(0, {"connections": [dict(item) for item in world.connections]})
        if command[:2] == ["models", "test"]:
            return reply(0, {"ok": True}) if world.test_ok else reply(1, {"ok": False, "words": "the server did not answer"})
        if command[:2] == ["fleet", "list"]:
            rows = [{"fleet_id": world.active_fleet, "state": "ACTIVE", "manifest_digest": digest_of("v"), "active_manifest_digest": digest_of("v")}] if world.active_fleet else []
            return reply(0, {"fleets": rows, "active_fleet_id": world.active_fleet})
        if command[:2] == ["fleet", "status"]:          # the active Fleet holds one server this setup did not declare
            return reply(0, {"fleet_id": world.active_fleet, "manifest_digest": digest_of("v"), "activation": "ACTIVE", "deployment_profile_id": "deployment-9",
                             "capabilities": {"cap-other": {"endpoint_id": "other-server"}}})
        if command[:3] == ["setup", "endpoint", "add"]:
            assert as_json and not answer_yes, command
            endpoint_id = command[3]
            if "--plan" in command:
                return reply(4, {"status": "PLAN", "digest": digest_of(endpoint_id), "recorded_as_unobserved": ["provider"],
                                 "changes": {"inference_endpoints.endpoints": {"before": "1 endpoint(s)", "after": f"2 endpoint(s), adding {json.dumps({'endpoint_id': endpoint_id})}"}}})
            assert command[-2:] == ["--confirm", digest_of(endpoint_id)], command
            value = lambda flag: command[command.index(flag) + 1]      # noqa: E731 - a throwaway reader of one option
            roles = [command[index + 1] for index, word in enumerate(command) if word == "--role"]
            world.endpoints.append({"endpoint_id": endpoint_id, "url": value("--url"), "model_roles": ["implementation", *roles], "primary": False,
                                    "context_capacity": int(value("--context-capacity")), "max_output_tokens": int(value("--max-output-tokens")),
                                    "supports_developer_role": value("--developer-role") == "yes",
                                    "capability_tier": value("--tier") if "--tier" in command else "basic", "max_risk": value("--max-risk") if "--max-risk" in command else "LOW",
                                    "slots": int(value("--slots")) if "--slots" in command else 1})
            self._changed(f"endpoint:{endpoint_id}")
            return reply(0, {"status": "ADDED"})
        if command[:2] == ["models", "add"]:
            # P4-10: the real command refuses without a terminal (ACCOUNT_NEEDS_TERMINAL) and never takes a piped yes; the wizard must use capture_confirmed.
            raise AssertionError(f"models add without a terminal or a named confirmation: {command}")
        raise AssertionError(f"unexpected command {command}")

    def add_connection(self, command: list[str]) -> sw.CommandOutcome:
        """``models add`` once it has its yes: at the person's terminal, or from the answers file's exact id (``capture_confirmed``)."""
        assert command[:2] == ["models", "add"] and command[3:5] == ["--kind", "local-model"] and command[5] == "--endpoint", command
        self.world.connections.append({"id": command[2], "kind": "local-model", "endpoint_id": command[6]})
        self._changed(f"connection:{command[2]}")
        return reply(0)

    def capture_confirmed(self, args: Sequence[str]) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        self.confirmed.append(command)
        return self.add_connection(command)


def inputs_for(index: int, endpoint_id: str, server: str, jobs: str = "", *, statement: bool = True) -> dict[str, str | int | bool]:
    found: dict[str, str | int | bool] = {f"server_{index}": server, f"endpoint_id_{index}": endpoint_id, f"context_capacity_{index}": 65536,
                                          f"output_limit_{index}": 8192, f"developer_role_{index}": "yes", f"jobs_{index}": jobs,
                                          f"worker_roles_{index}": "implementation"}
    if statement:
        found[f"plain_http_statement_{index}"] = STATEMENT
    return found


def yes_for(*endpoint_ids: str) -> dict[str, str | bool]:
    """The server's yes is exactly true; its connection's yes names the exact connection id (P4-10, as for the first server)."""
    found: dict[str, str | bool] = {}
    for endpoint_id in endpoint_ids:
        found[f"confirm_endpoint@{endpoint_id}"] = True
        found[f"confirm_connection@{endpoint_id}"] = endpoint_id
    return found


TWO_EXTRA = {"count": 2, **inputs_for(2, "second", "http://192.168.1.21:9000/v1", "planner, reviewer"), **inputs_for(3, "third", "127.0.0.1:9002", "", statement=False)}


class MoreServersCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.world = World()

    def run_step(self, inputs: dict[str, str | int | bool], extra_yes: dict[str, str | bool] | None = None, *, confirmations: dict[str, bool] | None = None,
                 interrupt_after: str | None = None, world: World | None = None,
                 resolver: Callable[[str], list[str]] | None = None) -> tuple[int, str, FakeRunner]:
        runner = FakeRunner(world or self.world, interrupt_after=interrupt_after)
        out = io.StringIO()
        answers = sw.Answers(confirmations=confirmations or {}, inputs={steps_module.MORE_SERVERS_STEP: {**inputs, **(extra_yes or {})}})
        session = sw.Session(steps=steps_module.more_server_steps(resolver), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner,
                             answers=answers, interactive=False)
        return sw.run_wizard(session), out.getvalue(), runner

    def add_commands(self, runner: FakeRunner) -> list[list[str]]:
        return [command for command in runner.argv if command[:3] == ["setup", "endpoint", "add"] and "--plan" not in command]

    def connection_commands(self, runner: FakeRunner) -> list[list[str]]:
        return [command for command in runner.argv if command[:2] == ["models", "add"]]

    def server(self, endpoint_id: str) -> dict[str, Any]:
        return next(item for item in self.world.endpoints if item["endpoint_id"] == endpoint_id)

    # --- no extra server ---------------------------------------------------------------------------------------------------------------------------

    def test_a_refused_connection_shows_the_commands_own_words_not_the_word_above(self) -> None:
        class Refusing(FakeRunner):
            text = "models add refused: that connection name is reserved."

            def capture_confirmed(self, args: Sequence[str]) -> sw.CommandOutcome:
                self.argv.append(list(args))
                return sw.CommandOutcome(1, "", self.text, None)

        for text, expect in (("models add refused: that connection name is reserved.", "that connection name is reserved"),
                             ("ACCOUNT_NEEDS_TERMINAL: this is a decision for a person at a terminal.", "at a terminal")):
            with self.subTest(text):
                Refusing.text = text
                world = World()
                runner = Refusing(world)
                out = io.StringIO()
                answers = sw.Answers(confirmations={}, inputs={steps_module.MORE_SERVERS_STEP: {"count": 1, **inputs_for(2, "second", "127.0.0.1:9001", "", statement=False), **yes_for("second")}})
                session = sw.Session(steps=steps_module.more_server_steps(), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner,
                                     answers=answers, interactive=False)
                sw.run_wizard(session)
                self.assertIn(expect, out.getvalue())
                self.assertNotIn("is above", out.getvalue())

    def test_extra_servers_already_declared_are_said_to_be_kept(self) -> None:
        self.run_step(TWO_EXTRA, yes_for("second", "third"))
        _code, text, _runner = self.run_step({})
        self.assertIn("second, third are already declared and kept; no more are being added", text)

    def test_no_extra_server_changes_nothing_and_runs_no_command(self) -> None:
        _code, text, runner = self.run_step({})
        self.assertIn("Skipped by your choice", text)
        self.assertEqual([["setup", "endpoint", "list"]], runner.argv)      # only the read that says which servers are already kept
        self.assertEqual([], self.world.changes)

    def test_a_count_of_zero_is_the_same_as_no(self) -> None:
        _code, _text, runner = self.run_step({"count": 0})
        self.assertEqual([["setup", "endpoint", "list"]], runner.argv)

    def test_the_step_is_registered_after_the_hosted_steps_and_before_the_fleet(self) -> None:
        names = [step.name for step in sw.default_steps()]
        self.assertEqual(["assistant-jobs", steps_module.MORE_SERVERS_STEP, "fleet-import"], names[names.index("assistant-jobs"):names.index("assistant-jobs") + 3])
        self.assertEqual("Advanced: more model servers (optional)", next(step.title for step in steps_module.more_server_steps()))
        self.assertEqual(steps_module.MODELS_PHASE, steps_module.more_server_steps()[0].phase)

    # --- two extra servers -------------------------------------------------------------------------------------------------------------------------

    def test_two_extra_servers_are_declared_each_with_its_own_jobs_and_its_own_yes(self) -> None:
        code, text, runner = self.run_step(TWO_EXTRA, yes_for("second", "third"))
        self.assertEqual(["endpoint:second", "connection:second", "endpoint:third", "connection:third"], self.world.changes)
        self.assertEqual(["implementation", "planner", "reviewer"], self.server("second")["model_roles"])
        self.assertEqual(["implementation"], self.server("third")["model_roles"])
        self.assertEqual("http://192.168.1.21:9000/v1", self.server("second")["url"])
        second_add = self.add_commands(runner)[0]
        self.assertEqual(["--role", "planner", "--role", "reviewer"], second_add[second_add.index("--role"):second_add.index("--role") + 4])
        self.assertIn("--private-target", second_add)               # a server on the network says it accepts plain http
        self.assertNotIn("--private-target", self.add_commands(runner)[1])    # this machine does not
        self.assertEqual(["second", "third"], [command[2] for command in self.connection_commands(runner)])
        self.assertIn("Done", text)
        self.assertIn("Advanced: more model servers", text)
        self.assertNotEqual(0, code)                                # only this step ran: no final check exists here

    def test_the_declared_servers_and_their_roles_are_offered_to_later_steps(self) -> None:
        seen: list[list[tuple[str, list[str]]]] = []
        runner = FakeRunner(self.world)
        base = steps_module.more_server_steps()[0]

        def check(context: sw.StepContext) -> sw.FactResult:
            fact = base.check(context)
            if fact.done:
                seen.append(steps_module.declared_extra_servers(context))
            return fact

        answers = sw.Answers(confirmations={}, inputs={base.name: {**TWO_EXTRA, **yes_for("second", "third")}})
        session = sw.Session(steps=(sw.Step(base.name, base.title, base.phase, check, base.act),), look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(),
                             state_root=self.root, runner=runner, answers=answers, interactive=False)
        sw.run_wizard(session)
        self.assertEqual([[("second", ["implementation", "planner", "reviewer"]), ("third", ["implementation"])]], seen[-1:])
        self.assertEqual("second,third", session.offered[steps_module.EXTRA_SERVERS_OFFER])

    def test_the_jobs_answer_is_checked_and_implementation_is_always_there(self) -> None:
        _code, text, runner = self.run_step({"count": 1, **inputs_for(2, "second", "127.0.0.1:9001", "planner, nonsense", statement=False)}, yes_for("second"))
        self.assertIn("nonsense", text)
        self.assertEqual([], self.add_commands(runner))
        self.assertEqual([], self.world.changes)
        _code, _text, runner = self.run_step({"count": 1, **inputs_for(2, "second", "127.0.0.1:9001", "answer, approval_recommender", statement=False)}, yes_for("second"))
        self.assertEqual({"implementation", "approval_recommender", "answer"}, set(self.server("second")["model_roles"]))

    # --- refused: repeated name, other facts -------------------------------------------------------------------------------------------------------

    def test_a_name_used_twice_in_one_run_is_refused_before_anything_changes(self) -> None:
        inputs = {"count": 2, **inputs_for(2, "second", "127.0.0.1:9001", statement=False), **inputs_for(3, "second", "127.0.0.1:9002", statement=False)}
        _code, text, runner = self.run_step(inputs, yes_for("second"))
        self.assertIn("already used for another server", text)
        self.assertEqual([], self.add_commands(runner))
        self.assertEqual([], self.world.changes)

    def test_the_first_servers_name_cannot_be_used_for_an_extra_one(self) -> None:
        _code, text, _runner = self.run_step({"count": 1, **inputs_for(2, "model-server-1", "127.0.0.1:9001", statement=False)}, yes_for("model-server-1"))
        self.assertIn("already used for another server", text)
        self.assertEqual([], self.world.changes)

    def test_an_existing_name_with_different_facts_is_refused_in_plain_words(self) -> None:
        self.run_step({"count": 1, **inputs_for(2, "second", "127.0.0.1:9001", "planner", statement=False)}, yes_for("second"))
        self.assertEqual(["endpoint:second", "connection:second"], self.world.changes)
        variants = {"another address": {**inputs_for(2, "second", "127.0.0.1:9005", "planner", statement=False)},
                    "other jobs": {**inputs_for(2, "second", "127.0.0.1:9001", "reviewer", statement=False)},
                    "another context window": {**inputs_for(2, "second", "127.0.0.1:9001", "planner", statement=False), "context_capacity_2": 131072},
                    "another output limit": {**inputs_for(2, "second", "127.0.0.1:9001", "planner", statement=False), "output_limit_2": 4096},
                    "another developer role": {**inputs_for(2, "second", "127.0.0.1:9001", "planner", statement=False), "developer_role_2": "no"}}
        for label, inputs in variants.items():
            with self.subTest(label):
                _code, text, runner = self.run_step({"count": 1, **inputs}, yes_for("second"))
                self.assertIn("already exists but is not the one you described", text)
                self.assertIn("give this server another short name", text)
                self.assertEqual([], self.add_commands(runner))
                self.assertEqual(["endpoint:second", "connection:second"], self.world.changes)

    def test_a_connection_of_that_name_on_another_server_is_refused(self) -> None:
        self.world.connections.append({"id": "second", "kind": "local-model", "endpoint_id": "model-server-1"})
        _code, text, runner = self.run_step({"count": 1, **inputs_for(2, "second", "127.0.0.1:9001", statement=False)}, yes_for("second"))
        self.assertIn("it is not a local model on the server 'second'", text)
        self.assertEqual([], self.connection_commands(runner))

    # --- replay (R2) ------------------------------------------------------------------------------------------------------------------------------

    def test_an_exact_replay_counts_as_done_and_changes_nothing(self) -> None:
        self.run_step(TWO_EXTRA, yes_for("second", "third"))
        before = list(self.world.changes)
        code, text, runner = self.run_step(TWO_EXTRA, yes_for("second", "third"))
        self.assertEqual(before, self.world.changes)
        self.assertEqual([], self.add_commands(runner))
        self.assertEqual([], self.connection_commands(runner))
        self.assertEqual(2, text.count("are in place and its test passed"))
        self.assertNotIn("Failed", text)
        self.assertNotEqual(0, code)                                # (only this step ran; no final check)

    def test_a_replay_needs_no_confirmation_at_all_when_everything_is_in_place(self) -> None:
        self.run_step(TWO_EXTRA, yes_for("second", "third"))
        _code, text, runner = self.run_step(TWO_EXTRA)
        self.assertNotIn("Needs you", text)
        self.assertEqual([], self.add_commands(runner))

    def test_a_run_lost_after_the_endpoint_was_applied_resumes_at_the_connection(self) -> None:
        _code, text, _runner = self.run_step(TWO_EXTRA, yes_for("second", "third"), interrupt_after="endpoint:second")
        self.assertIn("stopped unexpectedly", text)
        self.assertEqual(["endpoint:second"], self.world.changes)
        _code, _text, runner = self.run_step(TWO_EXTRA, yes_for("second", "third"))
        self.assertEqual(["endpoint:second", "connection:second", "endpoint:third", "connection:third"], self.world.changes)
        self.assertEqual(["third"], [command[3] for command in self.add_commands(runner)])           # the second server's endpoint is not added again
        self.assertEqual(["second", "third"], [command[2] for command in self.connection_commands(runner)])

    def test_a_run_lost_after_the_connection_was_added_resumes_at_the_next_server(self) -> None:
        self.run_step(TWO_EXTRA, yes_for("second", "third"), interrupt_after="connection:second")
        self.assertEqual(["endpoint:second", "connection:second"], self.world.changes)
        _code, _text, runner = self.run_step(TWO_EXTRA, yes_for("second", "third"))
        self.assertEqual(["endpoint:second", "connection:second", "endpoint:third", "connection:third"], self.world.changes)
        self.assertEqual(["third"], [command[3] for command in self.add_commands(runner)])
        self.assertEqual(["third"], [command[2] for command in self.connection_commands(runner)])

    def test_a_run_lost_after_the_first_extra_server_is_whole_resumes_with_the_second(self) -> None:
        self.run_step(TWO_EXTRA, yes_for("second", "third"), interrupt_after="endpoint:third")
        self.assertEqual(["endpoint:second", "connection:second", "endpoint:third"], self.world.changes)
        self.run_step(TWO_EXTRA, yes_for("second", "third"))
        self.assertEqual(["endpoint:second", "connection:second", "endpoint:third", "connection:third"], self.world.changes)

    def test_a_connection_whose_test_does_not_pass_is_not_done_but_is_not_added_again(self) -> None:
        self.run_step({"count": 1, **inputs_for(2, "second", "127.0.0.1:9001", statement=False)}, yes_for("second"))
        self.world.test_ok = False
        _code, text, runner = self.run_step({"count": 1, **inputs_for(2, "second", "127.0.0.1:9001", statement=False)}, yes_for("second"))
        self.assertIn("its test did not pass", text)
        self.assertEqual([], self.connection_commands(runner))

    # --- one yes per change (R1) -------------------------------------------------------------------------------------------------------------------

    def test_the_steps_own_confirmation_covers_no_extra_server(self) -> None:
        code, text, runner = self.run_step(TWO_EXTRA, confirmations={steps_module.MORE_SERVERS_STEP: True})
        self.assertNotEqual(0, code)
        self.assertIn('does not say true for "confirm_endpoint@second"', text)
        self.assertEqual([], self.add_commands(runner))
        self.assertEqual([], self.world.changes)

    def test_a_missing_or_false_yes_for_the_third_server_leaves_it_untouched_after_the_second_is_applied(self) -> None:
        for label, third in (("missing", {}), ("false", {"confirm_endpoint@third": False, "confirm_connection@third": False}),
                             ("connection only missing", {"confirm_endpoint@third": True})):
            with self.subTest(label):
                self.world = World()
                _code, text, runner = self.run_step(TWO_EXTRA, {**yes_for("second"), **third})
                self.assertEqual(["endpoint:second", "connection:second"] + (["endpoint:third"] if label == "connection only missing" else []), self.world.changes)
                if label == "connection only missing":       # P4-10: the connection is confirmed by its exact id, and the stop says which answer to give
                    self.assertIn('give "confirm_connection@third": "third" in the inputs of the "more-servers" step', text)
                else:
                    self.assertIn('does not say true for "confirm_endpoint@third"', text)
                self.assertEqual(["second"] + (["third"] if label == "connection only missing" else []), [command[3] for command in self.add_commands(runner)])

    def test_p4_10_an_answers_file_adds_each_extra_connection_by_its_exact_id_with_its_own_yes(self) -> None:
        _code, text, runner = self.run_step(TWO_EXTRA, yes_for("second", "third"))
        self.assertIn("its connection 'third' are in place", text)      # the step completes (the code is not 0 only because no final check runs here)
        self.assertEqual(["endpoint:second", "connection:second", "endpoint:third", "connection:third"], self.world.changes)
        self.assertEqual([["models", "add", "second", "--kind", "local-model", "--endpoint", "second"],
                          ["models", "add", "third", "--kind", "local-model", "--endpoint", "third"]], runner.confirmed)

    def test_p4_10_a_true_or_another_id_for_an_extra_connection_is_refused_and_adds_no_connection(self) -> None:
        for label, said in (("true", True), ("another id", "third"), ("empty", "")):
            with self.subTest(label):
                self.world = World()
                inputs = {"count": 1, **inputs_for(2, "second", "127.0.0.1:9001", statement=False)}
                code, text, runner = self.run_step(inputs, {"confirm_endpoint@second": True, "confirm_connection@second": said})
                self.assertNotEqual(0, code)
                self.assertEqual(["endpoint:second"], self.world.changes)
                self.assertEqual([], runner.confirmed)
                self.assertIn('Give "confirm_connection@second": "second"', text)

    def test_p4_10_a_named_connection_id_is_the_one_the_file_must_name(self) -> None:
        inputs = {"count": 1, **inputs_for(2, "second", "127.0.0.1:9001", statement=False), "connection_id_2": "second-link"}
        _code, text, runner = self.run_step(inputs, {"confirm_endpoint@second": True, "confirm_connection@second": "second"})
        self.assertEqual([], runner.confirmed)
        self.assertIn('"confirm_connection@second": "second-link"', text)
        _code, text, runner = self.run_step(inputs, {"confirm_endpoint@second": True, "confirm_connection@second": "second-link"})
        self.assertIn("its connection 'second-link' are in place", text)
        self.assertEqual([["models", "add", "second-link", "--kind", "local-model", "--endpoint", "second"]], runner.confirmed)

    def test_p4_10_the_guide_example_answers_file_loads_and_names_the_connection(self) -> None:
        guide = (Path(__file__).resolve().parents[1] / "docs" / "guides" / "setup-wizard.md").read_text(encoding="utf-8")
        self.assertIn('"confirm_connection@model-server-2": "model-server-2"', guide)
        self.assertNotIn('"confirm_connection@model-server-2": true', guide)
        block = next(part.split("```", 1)[0] for part in guide.split("```json\n")[1:] if '"confirm_connection@model-server-2"' in part)
        path = self.root / "answers.json"
        path.write_text(block)
        path.chmod(0o600)
        step = sw.load_answers(path).inputs[steps_module.MORE_SERVERS_STEP]
        self.assertEqual(step["endpoint_id_2"], step["confirm_connection@model-server-2"])    # names the connection id the step will add (no connection_id_2)
        self.assertNotIn("connection_id_2", step)

    def test_the_yes_for_one_server_does_not_cover_another(self) -> None:
        _code, text, _runner = self.run_step(TWO_EXTRA, {"confirm_endpoint@third": True, "confirm_connection@third": True})
        self.assertIn('"confirm_endpoint@second"', text)
        self.assertEqual([], self.world.changes)

    def test_a_confirmation_that_is_not_exactly_true_is_refused(self) -> None:
        for bad in ("yes", 1):
            with self.subTest(bad):
                runner = FakeRunner(self.world)
                inputs: dict[str, Any] = {**TWO_EXTRA, "confirm_endpoint@second": bad}
                out = io.StringIO()
                session = sw.Session(steps=steps_module.more_server_steps(), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner,
                                     answers=sw.Answers(confirmations={}, inputs={steps_module.MORE_SERVERS_STEP: inputs}), interactive=False)
                sw.run_wizard(session)
                self.assertIn("must be exactly true or false", out.getvalue())
                self.assertEqual([], self.world.changes)

    def test_the_authorisation_is_cleared_after_each_change(self) -> None:
        seen: list[bool] = []
        base = steps_module.more_server_steps()[0]

        def act(context: sw.StepContext) -> None:
            try:
                base.act(context)
            finally:
                seen.append(context.person_confirmed)

        session = sw.Session(steps=(sw.Step(base.name, base.title, base.phase, base.check, act),), look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(),
                             state_root=self.root, runner=FakeRunner(self.world),
                             answers=sw.Answers(confirmations={}, inputs={base.name: {**TWO_EXTRA, **yes_for("second", "third")}}), interactive=False)
        sw.run_wizard(session)
        self.assertEqual([False], seen)

    # --- the answers file --------------------------------------------------------------------------------------------------------------------------

    def test_the_indexed_and_per_server_keys_load_from_an_answers_file_and_others_are_refused(self) -> None:
        path = self.root / "answers.json"
        good = {"schema_version": "1.0", "inputs": {steps_module.MORE_SERVERS_STEP: {**TWO_EXTRA, "confirm_endpoint@second": True, "confirm_connection@second": True,
                                                                                          "confirm_endpoint@a.b-c": True}}}
        path.write_text(json.dumps(good))
        path.chmod(0o600)
        loaded = sw.load_answers(path)
        self.assertIs(True, loaded.inputs[steps_module.MORE_SERVERS_STEP]["confirm_endpoint@second"])
        for key in ("confirm_endpoint@", "confirm_endpoint@Bad", "confirm_other@second", "confirm_endpoint@-x", "other@second", "confirm_endpoint@" + "a" * 64):
            with self.subTest(key):
                path.write_text(json.dumps({"schema_version": "1.0", "inputs": {steps_module.MORE_SERVERS_STEP: {key: True}}}))
                with self.assertRaises(sw.WizardError):
                    sw.load_answers(path)

    def test_a_secret_like_indexed_answer_is_refused_by_the_file_reader(self) -> None:
        path = self.root / "answers.json"
        path.write_text(json.dumps({"schema_version": "1.0", "inputs": {steps_module.MORE_SERVERS_STEP: {"api_key_2": "x"}}}))
        path.chmod(0o600)
        with self.assertRaises(sw.WizardError):
            sw.load_answers(path)

    def test_a_hostname_needs_its_own_indexed_accepted_address(self) -> None:
        resolver = lambda host: ["192.168.1.30", "8.8.8.8"]            # noqa: E731
        inputs = {"count": 1, **inputs_for(2, "second", "models.example.test:9001"), "accepted_address_2": "192.168.1.30"}
        self.run_step(inputs, yes_for("second"), resolver=resolver)
        self.assertEqual("http://192.168.1.30:9001/v1", self.server("second")["url"])      # the exact address, never the name
        self.assertNotIn("models.example.test", json.dumps(self.world.endpoints))

    def test_more_servers_than_fit_the_per_step_input_cap_are_refused_saying_so(self) -> None:
        self.assertEqual(3, steps_module.MAX_EXTRA_SERVERS)      # twelve answers a server (tier, max risk, slots) within forty answers a step
        _code, text, runner = self.run_step({"count": steps_module.MAX_EXTRA_SERVERS + 1})
        self.assertIn(f"asks for {steps_module.MAX_EXTRA_SERVERS + 1} more model servers", text)
        self.assertIn(f"at most {steps_module.MAX_EXTRA_SERVERS}", text)
        self.assertIn(f"a step takes at most {sw.MAX_STEP_INPUTS} from an answers file", text)
        self.assertEqual([], runner.argv)
        self.assertEqual([], self.world.changes)
        for bad in (-1, True, "2"):
            with self.subTest(bad):
                _code, text, runner = self.run_step({"count": bad})
                self.assertIn('"count" in the answers file', text)
                self.assertEqual([], runner.argv)

    def test_the_most_servers_that_fit_can_be_declared_in_one_file(self) -> None:
        inputs: dict[str, str | int | bool] = {"count": 2}
        for index in (2, 3):
            inputs.update(inputs_for(index, f"extra-{index}", f"127.0.0.1:{9000 + index}", statement=False))
            inputs.update({f"max_risk_{index}": "MEDIUM", f"slots_{index}": 2, f"capability_tier_{index}": "standard"})      # the three newer answers, so every key is used
        _code, _text, _runner = self.run_step(inputs, yes_for("extra-2", "extra-3"))
        self.assertEqual(4, len(self.world.changes))
        self.assertLessEqual(len(inputs) + 3, sw.MAX_STEP_INPUTS)

    # --- plain http only (R3) ----------------------------------------------------------------------------------------------------------------------

    def test_an_https_address_is_refused_with_the_reason(self) -> None:
        for address in ("https://192.168.1.21:9443/v1", "HTTPS://127.0.0.1:9443/v1"):
            with self.subTest(address):
                _code, text, runner = self.run_step({"count": 1, **inputs_for(2, "second", address)}, yes_for("second"))
                self.assertIn("An https:// address cannot be used for an extra model server yet", text)
                self.assertIn("one encryption setting for all its servers", text)
                self.assertEqual([], [command for command in runner.argv if command[:3] == ["setup", "endpoint", "add"]])
                self.assertEqual([], self.world.changes)

    def test_an_address_that_is_not_private_is_refused_as_for_the_first_server(self) -> None:
        _code, text, runner = self.run_step({"count": 1, **inputs_for(2, "second", "http://8.8.8.8:9000/v1")}, yes_for("second"))
        self.assertIn("global address", text)
        self.assertEqual([], [command for command in runner.argv if command[:3] == ["setup", "endpoint", "add"]])

    def test_the_plain_http_statement_is_asked_for_a_server_on_the_network(self) -> None:
        inputs = inputs_for(2, "second", "http://192.168.1.21:9000/v1", statement=False)
        _code, text, runner = self.run_step({"count": 1, **inputs}, yes_for("second"))
        self.assertIn("unencrypted", text)
        self.assertIn("plain_http_statement_2", text)
        self.assertEqual([], self.add_commands(runner))

    # --- a Fleet is already active -----------------------------------------------------------------------------------------------------------------

    def test_with_an_active_fleet_the_step_says_it_is_not_supported_yet_and_skips(self) -> None:
        self.world.active_fleet = "fleet-1"
        _code, text, runner = self.run_step(TWO_EXTRA, yes_for("second", "third"))
        self.assertIn("adding model servers after setup is complete is not supported yet", text)
        self.assertEqual([], self.world.changes)
        self.assertEqual({"list", "status", "endpoint"}, {command[1] for command in runner.argv})          # reads only, to see whose Fleet it is
        self.assertIn("it does not include this setup's first model server 'model-server-1'", text)

    # --- secrets -----------------------------------------------------------------------------------------------------------------------------------

    def test_no_secret_is_in_any_command_or_in_the_resume_record(self) -> None:
        _code, text, runner = self.run_step(TWO_EXTRA, yes_for("second", "third"))
        words = " ".join(word for command in runner.argv for word in command).lower()
        record = (self.root / sw.RECORD_NAME).read_text()
        for secret_word in ("secret", "password", "passphrase", "credential", "apikey", "api_key", "--key"):
            for where in (words, text.lower(), record.lower()):
                self.assertNotIn(secret_word, where)
        # R16: the record keeps the answers the person gave (so a resume does not ask again), only inside a step's "answers"; no secret and no confirmation
        for entry in json.loads(record)["steps"].values():
            self.assertLessEqual(set(entry), {"input_digest", "answers"})
            self.assertFalse([key for key in entry.get("answers", {}) if key.startswith("confirm_")])

    # --- at a terminal: each plan its own yes --------------------------------------------------------------------------------------------------------

    def test_at_a_terminal_each_server_has_its_own_yes_and_a_no_stops_that_server_only(self) -> None:
        script = iter(["yes",                                  # add more servers?
                       "second", "127.0.0.1:9001", "65536", "8192",              # name, address, limits (the developer role is tested)
                       "", "", "",                             # max risk, slots and tier: the defaults
                       "2",                                   # worker roles: implementation only
                       "yes", "no", "no", "no",                # jobs: planning yes, the rest no
                       "yes",                                  # add another server?
                       "third", "127.0.0.1:9002", "65536", "8192", "", "", "", "2", "no", "no", "no", "no",
                       "no",                                   # add another server? (three extra servers are allowed now)
                       "yes",                                  # the yes for the second server
                       "no",                                   # a no for the third
                       "exit"])                                # the recovery menu that follows
        prompts: list[str] = []
        runner = FakeRunner(self.world)

        def passthrough(args: Sequence[str]) -> sw.CommandOutcome:      # the real command asks y/N itself; the wizard adds no yes of its own
            runner.argv.append(list(args))
            return runner.add_connection(list(args))

        runner.passthrough = passthrough            # type: ignore[method-assign]

        def read(prompt: str) -> str:
            prompts.append(prompt)
            return next(script)

        out = io.StringIO()
        session = sw.Session(steps=steps_module.more_server_steps(), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner,
                             interactive=True, read_line=read)
        sw.run_wizard(session)
        self.assertEqual(["endpoint:second", "connection:second"], self.world.changes)
        self.assertEqual(["implementation", "planner"], self.server("second")["model_roles"])
        self.assertEqual(1, sum("Add the model server 'second'?" in prompt for prompt in prompts))
        self.assertEqual(1, sum("Add the model server 'third'?" in prompt for prompt in prompts))
        self.assertIn("You did not say yes to 'third'", out.getvalue())


if __name__ == "__main__":
    unittest.main()
