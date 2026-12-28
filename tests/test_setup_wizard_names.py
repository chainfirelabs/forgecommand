"""FC-47f (contract D6): one name for the model server, reused by the connection, Fleet and deployment; a numbered pick when several servers exist."""
from __future__ import annotations

import io
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_models import outcome

SEEN: dict[str, Any] = {}


class ListRunner(sw.CommandRunner):
    def __init__(self, endpoints: list[str]) -> None:
        super().__init__(env={"PATH": ""})
        self.endpoints = endpoints

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        if list(args) == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": name, "url": f"http://127.0.0.1:{8791 + index}/v1"} for index, name in enumerate(self.endpoints)]})
        if list(args) == ["fleet", "list"]:          # the pick labels each server by its Fleet
            return outcome(0, {"active_fleet_id": None, "fleets": []})
        raise AssertionError(list(args))


def probe_step() -> sw.Step:
    def check(_context: sw.StepContext) -> sw.FactResult:
        return sw.FactResult("endpoint" in SEEN, "done" if "endpoint" in SEEN else "not yet")

    def act(context: sw.StepContext) -> None:
        endpoint = steps_module._endpoint_id(context, None, entered=True) if SEEN.get("later") else steps_module._endpoint_id(context, steps_module.DEFAULT_ENDPOINT_ID)
        if not SEEN.get("later"):
            steps_module._show_names(context, endpoint)
        SEEN["endpoint"] = endpoint
        SEEN["names"] = [context.reused(key, endpoint) for key in ("connection_id", "fleet_id", "deployment_profile_id")]

    return sw.Step(name="probe", title="probe", phase=steps_module.MODELS_PHASE, check=check, act=act)


class NamesTest(unittest.TestCase):
    def run_probe(self, *, replies: list[str] | None = None, inputs: dict[str, str] | None = None, endpoints: list[str] | None = None, later: bool = False) -> tuple[int, str, list[str]]:
        SEEN.clear()
        SEEN["later"] = later
        out = io.StringIO()
        asked: list[str] = []
        feed = iter(replies or [])

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            return next(feed, "3")
        with tempfile.TemporaryDirectory() as root:
            answers = None if inputs is None else sw.Answers(confirmations={}, inputs={"probe": inputs})
            session = sw.Session(steps=[probe_step()], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=Path(root), runner=ListRunner(endpoints or []),
                                 answers=answers, interactive=answers is None, read_line=read_line)
            code = sw.run_wizard(session)
        return code, out.getvalue(), asked

    def test_defaults_are_model_server_1_and_the_name_is_asked_once(self) -> None:
        self.assertEqual("model-server-1", steps_module.DEFAULT_ENDPOINT_ID)
        self.assertEqual("model-server-1", steps_module.DEFAULT_FLEET_ID)
        self.assertEqual("model-server-1", steps_module.DEFAULT_PROFILE_ID)
        _code, text, asked = self.run_probe(replies=["", "", ""])
        self.assertEqual("model-server-1", SEEN["endpoint"])
        self.assertEqual(["model-server-1"] * 3, SEEN["names"])
        self.assertEqual(1, len([prompt for prompt in asked if "A short name for this model server; it may run on this machine or another" in prompt]))
        self.assertIn("connection: model-server-1 (how agents reach the server)", text)
        self.assertIn("Fleet: model-server-1 (the set of models qualified together)", text)
        self.assertIn("deployment: model-server-1 (what the controller runs now)", text)

    def test_a_typed_name_is_reused_and_change_edits_exactly_one(self) -> None:
        _code, text, _asked = self.run_probe(replies=["box-a", "change", "Fleet", "lab", ""])
        self.assertEqual("box-a", SEEN["endpoint"])
        self.assertEqual(["box-a", "lab", "box-a"], SEEN["names"])
        self.assertIn("Fleet: lab (the set of models qualified together)", text)

    def test_explicit_answers_win_and_missing_ones_fall_back_to_the_name(self) -> None:
        _code, _text, asked = self.run_probe(inputs={"endpoint_id": "box-a", "fleet_id": "fleet-x"})
        self.assertEqual("box-a", SEEN["endpoint"])
        self.assertEqual(["box-a", "fleet-x", "box-a"], SEEN["names"])
        self.assertEqual([], asked)

    def test_with_two_servers_the_pick_is_numbered_and_a_free_name_is_refused(self) -> None:
        _code, text, _asked = self.run_probe(replies=["2"], endpoints=["one", "two"], later=True)
        self.assertEqual("two", SEEN["endpoint"])
        self.assertIn("  1) one (not the primary; not in any Fleet)", text)
        self.assertIn("  2) two (not the primary; not in any Fleet)", text)
        code, text, _asked = self.run_probe(replies=["three"], endpoints=["one", "two"], later=True)
        self.assertNotEqual(0, code)
        self.assertNotIn("endpoint", SEEN)
        self.assertIn("not one of the choices", text)
        code, text, _asked = self.run_probe(inputs={"endpoint_id": "three"}, endpoints=["one", "two"], later=True)
        self.assertNotEqual(0, code)
        self.assertIn("not one of the choices", text)

    def test_an_invalid_name_after_change_is_asked_again(self) -> None:
        _code, text, _asked = self.run_probe(replies=["box-a", "change", "Fleet", "Bad Name!", "change", "Fleet", "lab", ""])
        self.assertIn("cannot be used as a name", text)
        self.assertEqual(["box-a", "lab", "box-a"], SEEN["names"])
        self.assertNotIn("Bad Name!", SEEN["names"])


DIGEST = "ab" * 32


class WorldRunner(ListRunner):
    """The live controller as a resumed run finds it: one server, some connections and some Fleets that already exist.  Records every command."""

    def __init__(self, *, connections: list[dict[str, Any]] | None = None, fleets: dict[str, str] | None = None, unreadable: str | None = None) -> None:
        super().__init__(["box-a"])
        self.connections = connections or []
        self.fleets = fleets or {}          # Fleet id -> its deployment profile id
        self.unreadable = unreadable
        self.argv: list[list[str]] = []

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        if self.unreadable is not None and " ".join(command[:2]) == self.unreadable:
            return outcome(1, None)
        if command[:2] == ["models", "list"]:
            return outcome(0, {"connections": self.connections})
        if command[:2] == ["fleet", "list"]:
            return outcome(0, {"active_fleet_id": None, "fleets": [{"fleet_id": name, "manifest_digest": DIGEST, "versions": 1, "state": "INACTIVE"} for name in self.fleets]})
        if command[:2] == ["fleet", "status"]:
            return outcome(0, {"fleet_id": command[3], "deployment_profile_id": self.fleets[command[3]], "capabilities": {"omp-acp:box-a": {"endpoint_id": "box-a"}}})
        if command[:2] == ["fleet", "plan-activate"]:
            return outcome(1, {"error": {"code": "FLEET_NOT_QUALIFIED"}})   # an imported Fleet that is not yet qualified refuses to plan
        return super().capture(args, secret=secret, answer_yes=answer_yes, as_json=as_json)


class ResumedNamesTest(unittest.TestCase):
    """A resumed run starts with a fresh Session: a name typed after "change" in an earlier run is not remembered, so the live controller decides."""

    def resume(self, runner: WorldRunner, *, replies: list[str] | None = None) -> tuple[int, str, dict[str, str]]:
        found: dict[str, str] = {}
        feed = iter(replies or [])

        def read_line(_prompt: str) -> str:
            try:
                return next(feed)
            except StopIteration:
                raise EOFError from None

        def act(context: sw.StepContext) -> None:
            endpoint, fleet, profile, why = steps_module._fleet_inputs(context)
            if why:
                raise sw.WizardError(why)
            found.update(endpoint=endpoint, fleet=fleet, profile=profile, connection=steps_module._existing_connection(context, endpoint))

        step = sw.Step(name="probe", title="probe", phase=steps_module.MODELS_PHASE, check=lambda _context: sw.FactResult(bool(found), "not yet"), act=act)
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as root:
            session = sw.Session(steps=[step], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=Path(root), runner=runner,
                                 answers=None, interactive=True, read_line=read_line)
            code = sw.run_wizard(session)
        return code, out.getvalue(), found

    def test_a_renamed_fleet_and_its_deployment_are_found_again_and_nothing_is_imported(self) -> None:
        runner = WorldRunner(fleets={"fleet-x": "deploy-y"})
        _code, _text, found = self.resume(runner)
        self.assertEqual(("fleet-x", "deploy-y"), (found["fleet"], found["profile"]))
        self.assertEqual([], [command for command in runner.argv if command[:2] in (["fleet", "import"], ["fleet", "draft"], ["fleet", "check-id"])])

    def test_an_imported_unqualified_fleet_is_reused_without_planning_or_importing(self) -> None:
        runner = WorldRunner(fleets={"fleet-x": "deploy-y"})
        _code, text, found = self.resume(runner)
        self.assertNotIn("did not name its deployment", text)
        self.assertEqual(("fleet-x", "deploy-y"), (found["fleet"], found["profile"]))
        self.assertEqual([], [command for command in runner.argv if command[:2] in (["fleet", "plan-activate"], ["fleet", "import"], ["fleet", "draft"])])

    def test_a_status_without_a_deployment_name_fails_closed(self) -> None:
        runner = WorldRunner(fleets={"fleet-x": ""})
        code, _text, found = self.resume(runner)
        self.assertNotEqual(0, code)
        self.assertEqual({}, found)

    def test_a_renamed_connection_is_found_again(self) -> None:
        rows = [{"id": "conn-z", "kind": "local-model", "endpoint_id": "box-a"}, {"id": "other", "kind": "local-model", "endpoint_id": "elsewhere"},
                {"id": "hosted", "kind": "hosted", "endpoint_id": "box-a"}]
        runner = WorldRunner(connections=rows)
        _code, _text, found = self.resume(runner)
        self.assertEqual("conn-z", found["connection"])
        self.assertEqual([], [command for command in runner.argv if command[:2] == ["models", "add"]])

    def test_nothing_existing_falls_back_to_the_server_name(self) -> None:
        _code, _text, found = self.resume(WorldRunner())
        self.assertEqual(("box-a", "box-a", "box-a"), (found["fleet"], found["profile"], found["connection"]))

    def test_two_fleets_on_this_server_give_a_numbered_pick(self) -> None:
        _code, text, found = self.resume(WorldRunner(fleets={"fleet-x": "deploy-x", "fleet-y": "deploy-y"}), replies=["2"])
        self.assertIn("  1) fleet-x", text)
        self.assertIn("  2) fleet-y", text)
        self.assertEqual(("fleet-y", "deploy-y"), (found["fleet"], found["profile"]))

    def test_two_connections_on_this_server_give_a_numbered_pick(self) -> None:
        rows = [{"id": "c1", "kind": "local-model", "endpoint_id": "box-a"}, {"id": "c2", "kind": "local-model", "endpoint_id": "box-a"}]
        _code, text, found = self.resume(WorldRunner(connections=rows), replies=["1"])
        self.assertIn("  2) c2", text)
        self.assertEqual("c1", found["connection"])

    def test_an_unreadable_list_fails_closed_and_guesses_nothing(self) -> None:
        code, _text, found = self.resume(WorldRunner(unreadable="fleet list"))
        self.assertNotEqual(0, code)
        self.assertEqual({}, found)


if __name__ == "__main__":
    unittest.main()
