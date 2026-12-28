"""FC-41.1e2: the setup wizard's activation step and the final check (D5, D6, S1, S7).

Fake-runner tests pin the argument lists and the screen.  The real-command tests run in a scratch controller root (a fake model server on a scratch
loopback port, never the live controller's port, no qualification case ever runs) and prove that an answers file cannot activate, that the person's
yes does, and that the final check follows the controller, not the wizard's record.
"""
from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests import test_setup_wizard_fleet as fleet_tests
from tests.test_setup_wizard_fleet import DIGEST_A, DIGEST_B, FakeFleetRunner, good_record, instant, listing, outcome

PLAN_DIGEST = "dd" * 32
ACTIVATING_WORDS = ("plan-activate", "confirm-activation", "activate")


def activating(argv: Sequence[Sequence[str]]) -> list[list[str]]:
    return [list(command) for command in argv if len(command) > 1 and command[0] == "fleet" and command[1] in ACTIVATING_WORDS]


def fleet_list(*, active: bool = True, running: str = DIGEST_A, newest: str = DIGEST_A) -> dict[str, Any]:
    row: dict[str, Any] = {"fleet_id": "fleet-1", "versions": 1, "manifest_digest": newest, "endpoint_count": 1, "state": "INACTIVE"}
    if active:
        row.update(state="ACTIVE", active_manifest_digest=running)
    return {"active_fleet_id": "fleet-1" if active else None, "fleets": [row]}


def fleet_status(*, activation: str = "ACTIVE", digest: str = DIGEST_A) -> dict[str, Any]:
    return {"fleet_id": "fleet-1", "manifest_digest": digest, "activation": activation, "capabilities": {}, "logical_only": True}


class ActivationRunner(FakeFleetRunner):
    """The fake Fleet, plus the activation commands.  Needs ``required`` confirmations; activation is recorded only after every one is confirmed."""

    def __init__(self, required: Sequence[str] = ("FLEET_ACTIVATION",), **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.imported = DIGEST_A
        self.required = list(required)
        self.active = False
        self.confirmed: list[str] = []
        self.plan_ids: list[str] = []

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        if command == ["status"]:
            return outcome(0, {"paused": True, "workers_drain": True, "emergency_stop": False})
        if command[:2] == ["fleet", "list"]:
            self.argv.append(command)
            return outcome(0, fleet_list(active=self.active))
        if command[:2] == ["fleet", "status"]:
            self.argv.append(command)
            return outcome(0, fleet_status(activation="ACTIVE" if self.active else "INACTIVE"))
        if command[:2] == ["fleet", "plan-activate"]:
            assert not any(item in ("--yes", "-y") for item in command), command
            self.argv.append(command)
            ids = [command[index + 1] for index, item in enumerate(command) if item == "--confirm-id"]
            self.plan_ids = ids
            plan = {"fleet_id": "fleet-1", "manifest_digest": DIGEST_A, "plan_digest": PLAN_DIGEST, "confirmation_ids": ids,
                    "network_posture": {"network": "PRIVATE", "tls": "NONE", "auth": "NONE"}}
            note = f"note: activating this plan needs {len(self.required)} confirmation(s), one `fleet confirm-activation` each: {', '.join(self.required)}. Name one --confirm-id per type."
            return sw.CommandOutcome(0, json.dumps(plan), note, plan)
        if command[:2] == ["fleet", "confirm-activation"]:
            assert not any(item in ("--yes", "-y") for item in command), command
            self.argv.append(command)
            self.confirmed.append(command[command.index("--confirmation-type") + 1])
            return outcome(0, {"confirmation_id": command[command.index("--confirmation-id") + 1]})
        if command[:2] == ["fleet", "activate"]:
            assert not any(item in ("--yes", "-y") for item in command), command
            self.argv.append(command)
            if sorted(self.confirmed) != sorted(self.required) or command[command.index("--confirm") + 1] != PLAN_DIGEST:
                return outcome(1, {"error": {"code": "CONFLICT", "message": "activation confirmation type is missing"}})
            self.active = True
            return outcome(0, {"event_id": command[command.index("--event-id") + 1]})
        return super().capture(args, secret=secret, answer_yes=answer_yes, as_json=as_json)


class ActivationStepTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def session(self, runner: sw.CommandRunner, *, answers: sw.Answers | None = None, replies: Sequence[str] = (), names: Sequence[str] = ("activation",)) -> tuple[sw.Session, io.StringIO]:
        out = io.StringIO()
        queue = list(replies)
        steps = [step for step in steps_module.fleet_steps() if step.name in names]
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner, answers=answers,
                             interactive=answers is None, read_line=(lambda prompt: queue.pop(0)) if answers is None else None)
        session.names["fleet_id"] = "fleet-1"      # the Fleet was named earlier in the run (by default after the model server)
        return session, out

    def test_answers_mode_never_builds_an_activation_argv_and_says_qualified_not_active(self) -> None:
        runner = ActivationRunner(records=[good_record()])
        answers = sw.Answers(confirmations={"activation": True}, inputs={"activation": {"fleet_id": "fleet-1"}})
        session, out = self.session(runner, answers=answers)
        code = sw.run_wizard(session)
        text = out.getvalue()
        self.assertNotEqual(0, code)
        self.assertIn("qualified, not active", text)
        self.assertIn("forgecommand setup wizard --resume", text)
        self.assertIn("forgecommand fleet plan-activate --fleet-id fleet-1", text)
        self.assertIn("    forgecommand fleet activate --event-id", text)
        self.assertIn("setup is not complete", text)
        self.assertEqual([], activating(runner.argv))
        for command in runner.argv:
            self.assertNotIn("--yes", command)
            self.assertNotIn("--confirm", command)
        self.assertFalse(runner.active)
        self.assertFalse(list(self.root.glob("activation-plan-*")))

    def test_interactive_y_alone_does_not_activate(self) -> None:
        runner = ActivationRunner(required=("FLEET_ACTIVATION",), records=[good_record()])
        session, _out = self.session(runner, replies=["y", "no"])    # y alone is asked again, then no
        self.assertEqual(1, sw.run_wizard(session))
        self.assertEqual(["plan-activate", "plan-activate"], [command[1] for command in activating(runner.argv)])
        self.assertFalse(runner.active)
        self.assertFalse(list(self.root.glob("activation-plan-*")))

    def test_interactive_yes_plans_confirms_each_type_and_activates_with_the_plan_digest(self) -> None:
        runner = ActivationRunner(required=("FLEET_ACTIVATION", "LAN_HTTP_DATA_BOUNDARY"), records=[good_record()])
        session, out = self.session(runner, replies=["yes"])
        code = sw.run_wizard(session)
        text = out.getvalue()
        self.assertEqual(1, code)                 # no completion check in this session: the step itself is done
        self.assertIn("Done: Fleet 'fleet-1' is active on its newest version", text)
        for words in ("Fleet:", "fleet-1", DIGEST_A[:12], "local-1", "implementation", "data crosses the network unencrypted", "FLEET_ACTIVATION", "Nothing has been activated yet"):
            self.assertIn(words, text)
        self.assertLess(text.index("Nothing has been activated yet"), text.index("Done:"))
        commands = activating(runner.argv)
        self.assertEqual(["plan-activate", "plan-activate", "confirm-activation", "confirm-activation", "activate"], [command[1] for command in commands])
        self.assertEqual([], [item for item in commands[0] if item == "--confirm-id"])          # the first plan only learns the types
        self.assertEqual(2, commands[1].count("--confirm-id"))
        self.assertEqual(["FLEET_ACTIVATION", "LAN_HTTP_DATA_BOUNDARY"], sorted(runner.confirmed))
        activate = commands[-1]
        self.assertEqual(PLAN_DIGEST, activate[activate.index("--confirm") + 1])
        plan_file = Path(activate[activate.index("--plan") + 1])
        self.assertEqual(self.root, plan_file.parent)
        self.assertEqual(0o600, plan_file.stat().st_mode & 0o777)
        self.assertEqual(PLAN_DIGEST, json.loads(plan_file.read_text())["plan_digest"])
        for command in runner.argv:
            self.assertNotIn("--yes", command)
            self.assertNotIn("-y", command)
        for command in commands[2:]:
            self.assertIn("--actor", command)
            self.assertIn("--reason", command)

    def test_anything_but_yes_stops_the_run_with_the_resume_command_and_changes_nothing(self) -> None:
        for reply in ("no", "", "maybe", "yes please"):
            with self.subTest(reply=reply):
                runner = ActivationRunner(records=[good_record()])
                session, out = self.session(runner, replies=[reply] if reply == "no" else [reply, "no"])    # an unknown reply is asked again, then no
                self.assertNotEqual(0, sw.run_wizard(session))
                self.assertIn("you did not say yes, so nothing was confirmed or activated", out.getvalue())
                self.assertIn("forgecommand setup wizard --resume", out.getvalue())
                self.assertEqual([], [command for command in activating(runner.argv) if command[1] in ("confirm-activation", "activate")])
                self.assertFalse(runner.active)
                self.assertFalse(list(self.root.glob("activation-plan-*")))

    def test_an_unqualified_fleet_is_not_even_planned(self) -> None:
        runner = ActivationRunner(records=[good_record(manifest_digest=DIGEST_B)])
        session, out = self.session(runner, replies=["3"])
        self.assertNotEqual(0, sw.run_wizard(session))
        self.assertIn("The Fleet is not fully qualified", out.getvalue())
        self.assertEqual([], activating(runner.argv))

    def test_an_unknown_confirmation_type_is_refused_before_the_person_is_asked(self) -> None:
        runner = ActivationRunner(required=("FLEET_ACTIVATION", "SOMETHING_NEW"), records=[good_record()])
        session, out = self.session(runner, replies=["3"])
        self.assertNotEqual(0, sw.run_wizard(session))
        self.assertIn("cannot explain", out.getvalue())
        self.assertEqual({"plan-activate"}, {command[1] for command in activating(runner.argv)})

    def test_the_fact_is_a_fresh_read_of_the_newest_version(self) -> None:
        runner = ActivationRunner(records=[good_record()])
        runner.active = True
        session, out = self.session(runner, answers=sw.Answers(confirmations={}, inputs={"activation": {"fleet_id": "fleet-1"}}))
        sw.run_wizard(session)
        self.assertIn("Done: Fleet 'fleet-1' is active on its newest version", out.getvalue())
        self.assertEqual([], activating(runner.argv))

    def test_the_active_fleet_read_separates_inactive_older_and_newest(self) -> None:
        def read(body: dict[str, Any]) -> Any:
            return lambda args: outcome(0, body) if args[:2] == ["fleet", "list"] else outcome(0, fleet_status(digest=DIGEST_B if body["fleets"][0].get("active_manifest_digest") == DIGEST_B else DIGEST_A))
        inactive = steps_module._active_fleet(read(fleet_list(active=False)), "fleet-1")
        self.assertIsNone(inactive[0])
        self.assertIn("No Fleet is active", inactive[1])
        older = steps_module._active_fleet(read(fleet_list(running=DIGEST_B)), "fleet-1")
        self.assertEqual(("fleet-1", DIGEST_B, DIGEST_A), older[0])           # active, but not on the newest version: the step's check says "older version"
        newest = steps_module._active_fleet(read(fleet_list()), "fleet-1")
        self.assertEqual(("fleet-1", DIGEST_A, DIGEST_A), newest[0])
        other = steps_module._active_fleet(read(fleet_list()), "fleet-2")
        self.assertIsNone(other[0])
        self.assertIn("The new Fleet 'fleet-2' is qualified but not active yet. The active Fleet is 'fleet-1'.", other[1])


class Reader:
    """A fake controller for the final check: three answers, each of which a test may change."""

    def __init__(self) -> None:
        self.fleets: sw.CommandOutcome = outcome(0, fleet_list())
        self.status: sw.CommandOutcome = outcome(0, fleet_status())
        self.listing: sw.CommandOutcome = outcome(0, listing(good_record()))
        self.jobs: sw.CommandOutcome = outcome(0, {"jobs": []})
        self.argv: list[list[str]] = []

    def __call__(self, args: Sequence[str]) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        if command[:2] == ["fleet", "list"]:
            return self.fleets
        if command[:2] == ["fleet", "status"]:
            return self.status
        if command[:2] == ["qualification", "list"]:
            return self.listing
        if command[:2] == ["jobs", "show"]:
            return self.jobs
        raise AssertionError(f"the final check ran {command}")


class FinalCheckTests(unittest.TestCase):
    """S7.  Every test asserts unconditionally; the verdict follows the controller's answers only."""

    def test_complete_when_the_active_fleet_is_bound_to_a_current_valid_qualification(self) -> None:
        reader = Reader()
        result = steps_module.final_check(reader)
        self.assertTrue(result.done, result.reason)
        self.assertIn("Fleet 'fleet-1'", result.reason)
        self.assertIn("local-1", result.reason)
        self.assertEqual([["fleet", "list"], ["fleet", "status", "--fleet-id", "fleet-1", "--manifest-digest", DIGEST_A],
                          ["qualification", "list", "--fleet-id", "fleet-1", "--manifest-digest", DIGEST_A], ["jobs", "show"]], reader.argv)

    def test_not_complete_when_the_controller_read_fails(self) -> None:
        for broken in ("list", "status", "qualification"):
            with self.subTest(broken=broken):
                reader = Reader()
                failed = outcome(1, {"error": {"code": "DATABASE_ERROR", "message": "The controller database could not be read."}})
                setattr(reader, {"list": "fleets", "status": "status", "qualification": "listing"}[broken], failed)
                result = steps_module.final_check(reader)
                self.assertFalse(result.done)
                self.assertIn("What is left", result.reason)

    def test_not_complete_when_the_command_cannot_be_run_at_all(self) -> None:
        def broken(_args: Sequence[str]) -> sw.CommandOutcome:
            raise sw.WizardError("The installed `forgecommand` command was not found on PATH.")
        result = steps_module.final_check(broken)
        self.assertFalse(result.done)
        self.assertIn("What is left", result.reason)

    def test_not_complete_when_the_fleet_is_not_active(self) -> None:
        reader = Reader()
        reader.fleets = outcome(0, fleet_list(active=False))
        result = steps_module.final_check(reader)
        self.assertFalse(result.done)
        self.assertIn("No Fleet is active", result.reason)
        self.assertIn("What is left", result.reason)
        reader = Reader()
        reader.status = outcome(0, fleet_status(activation="INVALIDATED"))      # listed as active, but the controller's own status disagrees
        self.assertFalse(steps_module.final_check(reader).done)

    def test_not_complete_when_the_qualification_is_for_another_manifest_digest(self) -> None:
        reader = Reader()
        reader.listing = outcome(0, listing(good_record(manifest_digest=DIGEST_B)))
        result = steps_module.final_check(reader)
        self.assertFalse(result.done)
        self.assertIn("implementation", result.reason)
        reader = Reader()
        reader.listing = outcome(0, listing(good_record(), digest=DIGEST_B))          # the whole listing is for another version
        self.assertFalse(steps_module.final_check(reader).done)

    def test_not_complete_when_the_qualification_is_for_another_fleet(self) -> None:
        reader = Reader()
        reader.listing = outcome(0, {**listing(good_record()), "fleet_id": "fleet-2"})
        result = steps_module.final_check(reader)
        self.assertFalse(result.done)
        self.assertIn("not for Fleet 'fleet-1'", result.reason)

    def test_not_complete_when_the_qualification_has_expired(self) -> None:
        reader = Reader()
        reader.listing = outcome(0, listing(good_record(expires_at=instant(datetime.now(UTC) - timedelta(seconds=1)))))
        result = steps_module.final_check(reader)
        self.assertFalse(result.done)
        self.assertIn("not current", result.reason)
        reader = Reader()
        reader.listing = outcome(0, listing(good_record(availability="UNAVAILABLE")))       # the controller itself no longer counts it
        self.assertFalse(steps_module.final_check(reader).done)

    def test_not_complete_when_a_newer_version_is_imported_but_not_active(self) -> None:
        reader = Reader()
        reader.fleets = outcome(0, fleet_list(running=DIGEST_A, newest=DIGEST_B))
        result = steps_module.final_check(reader)
        self.assertFalse(result.done)
        self.assertIn("newer version", result.reason)

    def test_the_real_wizard_uses_the_final_check_and_it_fails_closed(self) -> None:
        captured: list[sw.Session] = []
        with mock.patch.object(sw, "run_wizard", side_effect=lambda session: captured.append(session) or 0):
            sw.run_from_arguments(resume=False, answers_path=None, plain=True, state_root=str(Path("/nonexistent-for-test")), out=io.StringIO(), err=io.StringIO(),
                                  env={"HOME": os.environ["HOME"], "PATH": ""}, interactive=False)
        self.assertEqual(1, len(captured))
        completion = captured[0].completion
        self.assertIsNotNone(completion)
        self.assertFalse(completion().done)          # type: ignore[misc] - no `forgecommand` on this PATH: not complete, never complete

    def test_the_wizard_exits_zero_only_when_the_final_check_says_complete(self) -> None:
        for reader_change, expected in ((None, 0), ("fleets", 1)):
            with self.subTest(change=reader_change):
                runner = ActivationRunner(records=[good_record()])
                runner.active = reader_change is None
                reader = Reader()
                if reader_change:
                    reader.fleets = outcome(0, fleet_list(active=False))
                out = io.StringIO()
                steps = [step for step in steps_module.fleet_steps() if step.name == "activation"]
                answers = sw.Answers(confirmations={}, inputs={"activation": {"fleet_id": "fleet-1"}})
                state = tempfile.TemporaryDirectory()
                self.addCleanup(state.cleanup)
                session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=Path(state.name), runner=runner,
                                     answers=answers, interactive=False, completion=lambda reader=reader: steps_module.final_check(reader))
                self.assertEqual(expected, sw.run_wizard(session))
                self.assertIn("Complete:" if expected == 0 else "Not complete:", out.getvalue())


class RealActivationTests(fleet_tests.FleetWorld):
    """The real commands in a scratch controller root: a qualification record is written straight into the ledger (no case runs)."""

    record = fleet_tests.ControllerFactTests.record

    def prepare(self) -> dict[str, Any]:
        self.declare_endpoint()
        draft = self.import_fleet()
        now = datetime.now(UTC)
        self.record("qual-current", draft["payload_sha256"], observed=now - timedelta(hours=1), expires=now + timedelta(days=29))
        return draft

    def fleet_active(self) -> bool:
        _code, data, _words = self.command("fleet", "list")
        return data.get("active_fleet_id") == "fleet-1"

    def test_an_answers_file_with_every_true_still_cannot_activate_and_no_activation_argv_is_built(self) -> None:
        self.prepare()
        answers = self.write_answers({"fleet-import": {"endpoint_id": "local-1", "fleet_id": "fleet-1", "deployment_profile_id": "deployment-1"},
                                      "qualification": {"endpoint_id": "local-1", "fleet_id": "fleet-1", "deployment_profile_id": "deployment-1", "service_unit": "scratch-model.service"},
                                      "activation": {"fleet_id": "fleet-1"}},
                                     {"fleet-import": True, "qualification": True, "activation": True})
        code, text = self.wizard_fleet(answers, resume=False)
        self.assertNotEqual(0, code, text)
        self.assertIn("qualified, not active", text)
        self.assertIn("forgecommand setup wizard --resume", text)
        self.assertIn("Done: The model server 'local-1' is qualified", text)
        self.assert_never_activates()
        self.assertEqual([], [command for command in self.argv_words() if command[:2] == ["qualification", "run"]])
        self.assertFalse(self.fleet_active())
        self.assertFalse(list(self.state_root.glob("activation-plan-*")))

    def test_a_typed_yes_activates_for_real_and_the_final_check_follows_the_controller(self) -> None:
        draft = self.prepare()
        runner = sw.CommandRunner(self.env())
        before = steps_module.final_check(runner.capture)
        self.assertFalse(before.done)
        self.assertIn("No Fleet is active", before.reason)
        out = io.StringIO()
        replies = ["", "yes"]
        step = [item for item in steps_module.fleet_steps() if item.name == "activation"]
        session = sw.Session(steps=step, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.state_root, runner=runner, interactive=True,
                             read_line=lambda _prompt: replies.pop(0), completion=lambda: steps_module.final_check(runner.capture))
        session.names["fleet_id"] = "fleet-1"
        code = sw.run_wizard(session)
        text = out.getvalue()
        self.assertEqual(0, code, text)
        self.assertIn("Complete:", text)
        self.assertIn(draft["payload_sha256"][:12], text)
        self.assertTrue(self.fleet_active())
        self.assertTrue(steps_module.final_check(runner.capture).done)
        self.assert_no_yes_flag()
        # deactivating in the controller makes the very next final check say not complete, whatever the wizard's record says
        code, _data, words = self.command("fleet", "deactivate", "--event-id", "scratch-deactivate", "--fleet-id", "fleet-1", "--actor", "tester", "--reason", "scratch")
        self.assertEqual(0, code, words)
        after = steps_module.final_check(runner.capture)
        self.assertFalse(after.done)
        self.assertIn("No Fleet is active", after.reason)


if __name__ == "__main__":
    unittest.main()
