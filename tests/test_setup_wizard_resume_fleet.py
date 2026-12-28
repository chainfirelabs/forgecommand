"""R18-RESUME-FLEET: ``setup wizard --resume`` qualifies and activates the Fleet the stopped run recorded or chose, never the active Fleet in its place.

Two ways a run settles on a Fleet that is not the active one: (a) model servers are added to a set-up, active Fleet, so a NEW Fleet is recorded under the next free id;
(b) the Fleet step offers an identical Fleet recorded earlier ("Use Fleet X instead of recording another?") and the person takes it.  The run stops at the qualification
step and is resumed: the earlier steps are checked again quietly, and the qualification and activation steps must name that Fleet.  Also: when servers are added, a Fleet
that was activated before (and since replaced) is never taken as "the Fleet of an earlier, interrupted add", even when it names the same servers.
Fake controllers, neutral names, no network, no live controller."""
from __future__ import annotations

import io
from collections.abc import Sequence
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests import test_setup_wizard_add_server as added
from tests import test_setup_wizard_remembered as remembered
from tests.test_setup_wizard_models import outcome

SERVER, ACTIVE, EARLIER = remembered.SERVER, remembered.ACTIVE, remembered.EARLIER


def fleet_ids(commands: Sequence[Sequence[str]], *prefix: str) -> list[str]:
    """The ``--fleet-id`` of every command that starts with ``prefix``, in order."""
    return [list(command)[list(command).index("--fleet-id") + 1] for command in commands if list(command)[:len(prefix)] == list(prefix) and "--fleet-id" in command]


class TerminalRuns:
    """Runs the wizard at a terminal: replies in order, then the person stops (end of input).  Every run uses the same state folder, so a resume finds the record."""

    root: Any
    runner: sw.CommandRunner

    def at_terminal(self, steps: Sequence[sw.Step], replies: Sequence[str], *, resume: bool = False) -> tuple[str, list[str]]:
        out = io.StringIO()
        pending = list(replies)
        asked: list[str] = []

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            if not pending or len(asked) > 40:
                raise EOFError
            reply = pending.pop(0)
            out.write(prompt + reply + "\n")
            return reply
        session = sw.Session(steps=list(steps), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=self.runner, interactive=True,
                             read_line=read_line)
        if resume:
            session.resume = sw.read_record(self.root)
        try:
            sw.run_wizard(session)
        except EOFError:
            pass
        return out.getvalue(), asked


# ----------------------------------------------------------------------------- (a) servers added to a set-up, active Fleet: the NEW Fleet

ADDED_STEPS = ("more-servers", "fleet-import", "qualification", "activation")


TYPED = "example-added"            # a free name the person types for the new Fleet instead of the suggested one


class AddedFleetResumeTests(added.AddServerCase, TerminalRuns):
    def steps(self) -> list[sw.Step]:
        return [step for step in (*steps_module.more_server_steps(), *steps_module.fleet_steps()) if step.name in ADDED_STEPS]

    def stop_at_qualification(self, name: str = "") -> str:
        """The first run, at a terminal: add the server gamma, say yes to a new Fleet, record it (Enter takes the suggested name), then stop at the qualification
        step's first question (nothing qualified, nothing activated).  Returns the new Fleet's id."""
        replies = ["yes", "yes", added.NEW_SERVER, "127.0.0.1:9002", "65536", "8192", "", "", "", "2", "", "", "", "", "", "yes", name, "yes"]      # max risk, slots and tier take their defaults; the developer role is tested
        text, _asked = self.at_terminal(self.steps(), replies)
        made = name or added.NEW_FLEET
        self.assertEqual([made], [key for key in self.world.fleets if key != added.ACTIVE], text)
        self.assertEqual("qualification", sw.read_record(self.root).reached_step, text)
        self.assertEqual(added.ACTIVE, self.world.active_id)
        self.runner.argv.clear()
        return made

    def test_the_resumed_qualification_step_reads_the_new_fleet(self) -> None:
        for name in ("", TYPED):
            with self.subTest(name=name or "suggested"):
                self.setUp()
                made = self.stop_at_qualification(name)
                text, _asked = self.at_terminal(self.steps(), [], resume=True)
                self.assertEqual([], self.commands("fleet", "import"), text)
                read = fleet_ids(self.runner.argv, "qualification", "list")
                self.assertTrue(read, text)
                self.assertEqual({made}, set(read), text)

    def test_the_resumed_activation_activates_the_new_fleet(self) -> None:
        made = self.stop_at_qualification()
        self.world.qualified_for[made] = {name: roles for name, _url, roles in self.world.servers}       # qualified before the resume
        text, _asked = self.at_terminal(self.steps(), ["yes"], resume=True)
        self.assertEqual({made}, set(fleet_ids(self.runner.argv, "fleet", "plan-activate")), text)
        self.assertEqual(made, self.world.active_id, text)
        self.assertEqual([added.ACTIVE], self.world.superseded, text)


# ----------------------------------------------------------------------------- (b) "Use Fleet X instead of recording another?": the Fleet recorded earlier

class Controller(remembered.Fleets):
    """The remembered-answer test's Fleets (an active Fleet older than the configuration, and an identical Fleet recorded earlier), with a model server on another
    machine and a plan step that stops: the test reads which Fleet each command names."""

    def __init__(self) -> None:
        super().__init__()
        self.record(EARLIER)
        self.calls: list[list[str]] = []

    def qualify(self, fleet_id: str) -> None:
        body = self.fleets[fleet_id]
        self.records[fleet_id] = [{"endpoint_id": SERVER, "roles": ["implementation"], "manifest_digest": remembered.digest_of(body), "result": "PASS",
                                   "availability": "AVAILABLE", "observed_at": "2026-01-01T00:00:00+00:00", "expires_at": "2999-01-01T00:00:00+00:00"}]

    def capture(self, args: Sequence[str], **kwargs: Any) -> sw.CommandOutcome:
        command = list(args)
        self.calls.append(command)
        if command[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": SERVER, "url": "http://model.example.test:1/v1", "primary": True}]})
        if command == ["doctor"]:
            return outcome(0, {"checks": [{"check_id": "inference.network_policy", "evidence": {"disabled_endpoint_names": [], "disabled_endpoints": []}}]})
        if command[:2] == ["fleet", "plan-activate"]:
            return outcome(1, {"error": {"code": "STOPPED", "message": "This test stops before a plan is made."}})
        try:
            return super().capture(args, **kwargs)
        except AssertionError:
            return outcome(1, {"error": {"code": "UNKNOWN", "message": "This test's controller does not answer that command."}})


class RecordedFleetResumeTests(remembered.Harness, TerminalRuns):
    def setUp(self) -> None:
        super().setUp()
        self.runner = Controller()
        self.steps = list(steps_module.fleet_steps()[:3])          # import, qualification, activation

    def stop_at_qualification(self) -> None:
        text, asked = self.at_terminal(self.steps, [""])           # Enter takes "Use Fleet ... instead of recording another? [yes]"
        self.assertTrue(any(remembered.USE in prompt for prompt in asked), asked + [text])
        self.assertEqual([], self.runner.imported, text)
        self.assertIn(f"Qualify {SERVER!r} for Fleet {EARLIER!r} (chosen at the Fleet step).", text)
        self.assertEqual(EARLIER, fleet_ids(self.runner.calls, "qualification", "list")[-1], text)          # the first run's qualification step reads the Fleet it took
        self.assertEqual("qualification", sw.read_record(self.root).reached_step, text)
        self.runner.calls.clear()

    def test_the_resumed_qualification_step_reads_the_fleet_taken_instead(self) -> None:
        self.stop_at_qualification()
        text, _asked = self.at_terminal(self.steps, [], resume=True)
        self.assertEqual([], self.runner.imported, text)
        self.assertNotIn(f"This step is about the Fleet {ACTIVE!r}", text)
        read = fleet_ids(self.runner.calls, "qualification", "list")
        self.assertTrue(read, text)
        self.assertEqual({EARLIER}, set(read), text)

    def test_the_resumed_activation_plans_the_fleet_taken_instead(self) -> None:
        self.stop_at_qualification()
        self.runner.qualify(EARLIER)                                # qualified before the resume
        text, _asked = self.at_terminal(self.steps, [], resume=True)
        self.assertEqual([EARLIER], sorted(set(fleet_ids(self.runner.calls, "fleet", "plan-activate"))), text)
        self.assertNotIn(f"Fleet {ACTIVE!r} is active on its newest version", text)

    def test_a_kept_fleet_the_controller_no_longer_holds_is_not_used(self) -> None:
        self.stop_at_qualification()
        del self.runner.fleets[EARLIER]                             # gone since the person stopped: the kept name is checked live, never trusted
        text, _asked = self.at_terminal(self.steps, [], resume=True)
        self.assertNotIn(EARLIER, set(fleet_ids(self.runner.calls, "qualification", "list")), text)
        self.assertEqual([], fleet_ids(self.runner.calls, "fleet", "plan-activate"), text)


# ----------------------------------------------------------------------------- an earlier add: never a Fleet that was activated before

class EarlierAddTests(added.AddServerCase):
    """The add-server fake's ``fleet status`` reports ``activation_head`` as the controller does: set for a Fleet that was ever activated, else null."""

    def test_a_fleet_activated_before_with_the_same_servers_is_not_reused(self) -> None:
        """fleet-0 held alpha, beta and gamma, was active, and was replaced by fleet-1 (alpha, beta).  Adding gamma again records a NEW Fleet that is qualified again;
        fleet-0 (with its old qualifications) is not taken as an interrupted add."""
        old ={"digest": added.digest_of("fleet-0", ["alpha", "beta", added.NEW_SERVER]), "endpoints": ["alpha", "beta", added.NEW_SERVER], "profile": added.PROFILE}
        self.world.fleets = {"fleet-0": old, **self.world.fleets}             # oldest first, as `fleet list` orders them
        self.world.qualified_for["fleet-0"] = {name: ["implementation"] for name in old["endpoints"]}
        self.world.superseded.append("fleet-0")
        _code, text = self.add_everything()
        self.assertNotIn("'fleet-0' already holds exactly these model servers", text)
        imported = [key for key in self.world.fleets if key not in ("fleet-0", added.ACTIVE)]
        self.assertEqual(1, len(imported), text)
        self.assertEqual(set(imported), set(fleet_ids(self.commands("qualification", "run"), "qualification", "run")), text)

    def test_a_fleet_whose_activation_history_is_not_reported_is_not_reused(self) -> None:
        class Unreported(added.FakeRunner):
            def capture(self, args: Sequence[str], **kwargs: Any) -> sw.CommandOutcome:
                result = super().capture(args, **kwargs)
                if list(args)[:2] == ["fleet", "status"] and isinstance(result.data, dict):
                    result.data.pop("activation_head", None)
                return result

        self.runner = Unreported(self.world, home=str(self.root / "home"))
        self.assertNotIn("Failed", self.add_everything()[1])
        _code, text = self.add_everything()
        self.assertNotIn("already holds exactly these model servers", text)
        self.assertEqual(2, len(self.commands("fleet", "import")), text)       # fail closed: another inactive Fleet is recorded, which grants nothing by itself

    def test_a_never_activated_fleet_of_an_interrupted_add_is_still_reused(self) -> None:
        self.assertNotIn("Failed", self.add_everything()[1])
        _code, text = self.add_everything()
        self.assertNotIn("Failed", text)
        self.assertEqual(1, len(self.commands("fleet", "import")))
        self.assertIn(f"The Fleet {added.NEW_FLEET!r} already holds exactly these model servers", text)


if __name__ == "__main__":
    import unittest
    unittest.main()
