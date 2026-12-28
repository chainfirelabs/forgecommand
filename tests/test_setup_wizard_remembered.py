"""R18-WIZARD-BACK: an answer remembered from an earlier run is offered only when it still answers the question as asked, and the Fleet step offers an identical
Fleet recorded earlier (never activated, not qualified) instead of recording another.  Fake runner, neutral names, no network, no live controller."""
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
from tests.test_setup_wizard_models import outcome

SERVER, ACTIVE, EARLIER, NEXT = "example-server", "example-fleet", "example-fleet-001", "example-fleet-002"
USE = "instead of recording another?"
PICK = getattr(steps_module, "_pick")
ASSISTANT_KIND = getattr(steps_module, "_assistant_kind")
CHOOSE_MODEL = getattr(steps_module, "_choose_model")
CHOOSE_NEW_FLEET_ID = getattr(steps_module, "_choose_new_fleet_id")
CHANGE_FLEET = getattr(steps_module, "_change_fleet")
NEW_SERVER_NAME = getattr(steps_module, "_new_server_name")
ENTERED_PREFIX = getattr(steps_module, "_ENTERED_PREFIX")


def digest_of(payload: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def manifest(fleet_id: str, *, endpoints: Sequence[str] = (SERVER,), max_output: int = 1000) -> dict[str, Any]:
    return {"fleet_id": fleet_id, "deployment_profile_id": "example-deploy", "network": "LOOPBACK",
            "endpoints": [{"endpoint_id": name, "url": "http://127.0.0.1:1/v1", "model": "example-model", "roles": ["implementation"], "max_output": max_output}
                          for name in endpoints]}


class Fleets(sw.CommandRunner):
    """An active Fleet whose content is older than the configuration, and whatever other Fleets a test records."""

    def __init__(self, *, servers: Sequence[str] = (SERVER,)) -> None:
        super().__init__(env={"PATH": ""})
        self.servers = list(servers)
        self.imported: list[str] = []
        self.fleets: dict[str, dict[str, Any]] = {ACTIVE: manifest(ACTIVE, max_output=500)}
        self.status: dict[str, dict[str, Any]] = {}
        self.records: dict[str, list[dict[str, Any]]] = {}

    def record(self, fleet_id: str, payload: dict[str, Any] | None = None, **status: Any) -> None:
        self.fleets[fleet_id] = payload or manifest(fleet_id)
        self.status[fleet_id] = {"activation": "INACTIVE", "activation_head": None, **status}

    def capture(self, args: Sequence[str], **_kwargs: Any) -> sw.CommandOutcome:
        command = list(args)

        def named(flag: str) -> str:
            return command[command.index(flag) + 1]
        if command[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": name, "url": "http://127.0.0.1:1/v1", "primary": index == 0} for index, name in enumerate(self.servers)]})
        if command[:2] == ["fleet", "list"]:
            return outcome(0, {"active_fleet_id": ACTIVE, "fleets": [{"fleet_id": name, "manifest_digest": digest_of(body), "state": "ACTIVE" if name == ACTIVE else "INACTIVE"}
                                                                     for name, body in self.fleets.items()]})
        if command[:2] == ["fleet", "status"]:
            fleet_id = named("--fleet-id")
            body = self.fleets[fleet_id]
            extra = self.status.get(fleet_id, {"activation": "ACTIVE", "activation_head": {"event_id": "e"}})
            return outcome(0, {"fleet_id": fleet_id, "manifest_digest": digest_of(body), "deployment_profile_id": body["deployment_profile_id"],
                               "capabilities": {entry["endpoint_id"]: {"endpoint_id": entry["endpoint_id"]} for entry in body["endpoints"]}, **extra})
        if command[:2] == ["fleet", "check-id"]:
            fleet_id = command[2]
            if fleet_id == ACTIVE:
                free = EARLIER if EARLIER not in self.fleets else NEXT
                return outcome(0, {"fleet_id": ACTIVE, "available": False, "suggested_id": free, "message": f"Fleet '{ACTIVE}' is active and taken."})
            return outcome(0, {"fleet_id": fleet_id, "available": True, "message": "free"})
        if command[:2] == ["fleet", "draft"]:
            fleet_id = named("--fleet-id")
            payload = manifest(fleet_id, endpoints=[command[index + 1] for index, word in enumerate(command) if word == "--endpoint"])
            draft = {"object_id": fleet_id, "payload": payload, "payload_sha256": digest_of(payload), "schema_version": "1.0"}
            return sw.CommandOutcome(0, json.dumps(draft), "", draft)
        if command[:2] == ["qualification", "list"]:
            fleet_id = named("--fleet-id")
            body = self.fleets[fleet_id]
            return outcome(0, {"fleet_id": fleet_id, "manifest_digest": digest_of(body), "payload": body, "records": self.records.get(fleet_id, []),
                               "endpoints": [{"endpoint_id": entry["endpoint_id"], "roles": entry["roles"],
                                              "dispatch_ready_roles": entry["roles"] if self.records.get(fleet_id) else []} for entry in body["endpoints"]]})
        if command[:2] == ["fleet", "import"]:
            sent = json.loads(Path(named("--manifest")).read_text())
            self.imported.append(sent["object_id"])
            self.record(sent["object_id"], sent["payload"])
            return outcome(0, {"fleet_id": sent["object_id"]})
        if command == ["status"]:
            return outcome(0, {"paused": True, "workers_drain": True, "emergency_stop": False})
        raise AssertionError(f"unexpected command {command}")


class Harness(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_steps(self, steps: Sequence[sw.Step], replies: list[str], *, runner: sw.CommandRunner | None = None, earlier: dict[str, dict[str, Any]] | None = None,
                  prepare: Callable[[sw.Session], None] | None = None) -> tuple[str, list[str]]:
        out = io.StringIO()
        lines = iter(replies)
        self.asked: list[str] = []

        def read_line(prompt: str) -> str:
            self.asked.append(prompt)
            reply = next(lines, None)
            if reply is None:
                raise EOFError
            out.write(prompt + reply + "\n")
            return reply
        session = sw.Session(steps=list(steps), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root / "state", runner=runner or Fleets(),
                             interactive=True, read_line=read_line)
        if earlier is not None:
            session.resume = sw.ResumeRecord(answers=earlier)
        if prepare is not None:
            prepare(session)
        try:
            sw.run_wizard(session)
        except EOFError:
            pass
        return out.getvalue(), self.asked

    def ask(self, question: Callable[[sw.StepContext], object], replies: list[str], **kwargs: Any) -> tuple[list[object], str, list[str]]:
        got: list[object] = []
        step = sw.Step(name="s", title="Ask", phase="models", check=lambda _c: sw.FactResult(bool(got), "x"), act=lambda c: got.append(question(c)))
        text, asked = self.run_steps([step], replies, **kwargs)
        return got, text, asked


NAMES = ["assistant-1", "assistant-2"]


class RememberedNumberTests(Harness):
    def pick(self, context: sw.StepContext) -> str:
        return PICK(context, "connection_id", "Which connection?", NAMES, default="assistant-1")

    def test_a_remembered_name_is_offered_as_its_number_now(self) -> None:
        got, text, asked = self.ask(self.pick, [""], earlier={"s": {"connection_id": "assistant-2"}})
        self.assertEqual("Type its number [2]: ", asked[0], text)
        self.assertEqual(["assistant-2"], got, text)

    def test_a_remembered_name_that_is_gone_leaves_the_computed_default(self) -> None:
        got, text, asked = self.ask(self.pick, [""], earlier={"s": {"connection_id": "assistant-9"}})
        self.assertEqual("Type its number [1]: ", asked[0], text)
        self.assertEqual(["assistant-1"], got, text)

    def test_back_offers_the_earlier_pick_as_its_number(self) -> None:
        def question(context: sw.StepContext) -> str:
            chosen = self.pick(context)
            context.value("more", "More")
            return chosen
        got, text, asked = self.ask(question, ["2", "back", "", "x"])
        self.assertEqual("Type its number [2]: ", asked[2], text)
        self.assertEqual(["assistant-2"], got, text)

    def test_the_agent_program_question_offers_a_number(self) -> None:
        kinds = steps_module.assistant_kinds()
        got, text, asked = self.ask(ASSISTANT_KIND, [""], earlier={"s": {"agent_kind": kinds[1]}})
        self.assertEqual("Type its number [2]: ", asked[0], text)
        self.assertEqual([kinds[1]], got, text)

    def test_back_after_picking_a_listed_model_by_number_offers_its_name(self) -> None:
        def question(context: sw.StepContext) -> str:
            chosen = CHOOSE_MODEL(context, ["example-model", "example-model-b"])
            context.value("more", "More")
            return chosen
        got, text, asked = self.ask(question, ["2", "back", "", "x"])
        self.assertTrue(asked[2].endswith("Type its name or number [example-model-b]: "), asked)
        self.assertEqual(["example-model-b"], got, text)

    def test_a_remembered_model_the_server_no_longer_lists_is_not_offered(self) -> None:
        _got, _text, asked = self.ask(lambda c: CHOOSE_MODEL(c, ["example-model"]), [], earlier={"s": {"served_model_id": "example-model-b"}})
        self.assertTrue(asked[0].endswith("Type its name or number: "), asked)


class RememberedNameTests(Harness):
    def new_fleet(self, context: sw.StepContext) -> str:
        return CHOOSE_NEW_FLEET_ID(context, NEXT)

    def test_a_new_fleet_name_taken_since_is_not_offered(self) -> None:
        runner = Fleets()
        runner.record(EARLIER)
        got, text, asked = self.ask(self.new_fleet, [""], runner=runner, earlier={"s": {"new_fleet_id": EARLIER}})
        self.assertIn(f"The new Fleet will be recorded as {NEXT!r}. Press Enter to use that", text)
        self.assertEqual(f"A name for the new Fleet (letters, digits, dashes) [{NEXT}]: ", asked[0], text)
        self.assertEqual([NEXT], got, text)

    def test_a_remembered_new_fleet_name_still_free_is_offered_and_the_sentence_says_so(self) -> None:
        got, text, asked = self.ask(self.new_fleet, [""], earlier={"s": {"new_fleet_id": "example-own"}})
        self.assertIn("The new Fleet will be recorded as 'example-own'. Press Enter to use that", text)
        self.assertTrue(asked[0].endswith("[example-own]: "), asked)
        self.assertEqual(["example-own"], got, text)

    def test_back_offers_the_typed_free_fleet_name_again(self) -> None:
        def question(context: sw.StepContext) -> str:
            chosen = self.new_fleet(context)
            context.value("more", "More")
            return chosen
        got, text, asked = self.ask(question, ["example-own", "back", "", "x"])
        self.assertTrue(asked[2].endswith("[example-own]: "), asked)
        self.assertEqual(["example-own"], got, text)

    def test_changing_a_fleet_never_offers_the_name_being_left(self) -> None:
        def question(context: sw.StepContext) -> object:
            context.set_name("fleet_id", ACTIVE)
            return CHANGE_FLEET(context)
        _got, text, asked = self.ask(question, [], earlier={"s": {"fleet_id": ACTIVE}})
        self.assertTrue(asked[0].startswith("A short name for the new Fleet"), asked)
        self.assertTrue(asked[0].endswith(f"[{EARLIER}]: "), asked + [text])

    def test_a_new_server_name_taken_since_is_not_offered(self) -> None:
        _got, text, asked = self.ask(lambda c: NEW_SERVER_NAME(c, {SERVER}), [], earlier={"s": {"endpoint_id": SERVER}})
        self.assertTrue(asked[0].endswith("(letters, digits, dots, dashes): "), asked + [text])


class RecordedFleetTests(Harness):
    def import_step(self, runner: Fleets, replies: list[str]) -> tuple[str, list[str]]:
        def prepare(session: sw.Session) -> None:
            session.names["fleet_id"] = ACTIVE
        return self.run_steps(steps_module.fleet_steps()[:1], replies, runner=runner, prepare=prepare)

    def test_an_identical_unqualified_fleet_is_offered_and_nothing_is_recorded(self) -> None:
        runner = Fleets()
        runner.record(EARLIER)
        text, asked = self.import_step(runner, [""])
        self.assertTrue(any(f"Use Fleet {EARLIER!r} {USE} [yes]" in prompt for prompt in asked), asked + [text])
        self.assertEqual([], runner.imported, text)
        self.assertIn(f"Fleet {EARLIER!r} is imported", text)

    def test_saying_no_records_a_new_fleet(self) -> None:
        runner = Fleets()
        runner.record(EARLIER)
        text, _asked = self.import_step(runner, ["no", "", "yes"])
        self.assertEqual([NEXT], runner.imported, text)

    def assert_not_offered(self, runner: Fleets) -> None:
        text, asked = self.import_step(runner, ["", "yes"])
        self.assertFalse(any(USE in prompt for prompt in asked), asked)
        self.assertEqual([NEXT], runner.imported, text)

    def test_a_fleet_with_different_content_is_not_offered(self) -> None:
        runner = Fleets()
        runner.record(EARLIER, manifest(EARLIER, max_output=900))
        self.assert_not_offered(runner)

    def test_a_fleet_that_was_active_before_is_not_offered(self) -> None:
        for status in ({"activation": "INVALIDATED", "activation_head": {"event_id": "e"}}, {"activation": "INACTIVE", "activation_head": {"event_id": "e"}}):
            with self.subTest(status=status):
                self.setUp()
                runner = Fleets()
                runner.record(EARLIER, **status)
                self.assert_not_offered(runner)

    def test_a_fleet_whose_history_is_not_reported_is_not_offered(self) -> None:
        runner = Fleets()
        runner.record(EARLIER)
        runner.status[EARLIER] = {}
        self.assert_not_offered(runner)

    def test_a_qualified_fleet_is_not_offered(self) -> None:
        runner = Fleets()
        runner.record(EARLIER)
        runner.records[EARLIER] = [{"endpoint_id": SERVER, "roles": ["implementation"], "manifest_digest": digest_of(runner.fleets[EARLIER]), "result": "PASS",
                                    "availability": "AVAILABLE", "observed_at": "2026-01-01T00:00:00+00:00", "expires_at": "2999-01-01T00:00:00+00:00"}]
        self.assert_not_offered(runner)

    def test_replacing_a_server_offers_the_new_set_recorded_earlier(self) -> None:
        runner = Fleets(servers=("example-old", SERVER))
        runner.fleets[ACTIVE] = manifest(ACTIVE, endpoints=("example-old",))
        runner.record(EARLIER)

        def prepare(session: sw.Session) -> None:
            session.offered[ENTERED_PREFIX + SERVER] = "yes"
            session.names["fleet_id"] = ACTIVE
        text, asked = self.run_steps(steps_module.fleet_steps()[:1], [""], runner=runner, prepare=prepare)
        self.assertTrue(any(f"Use Fleet {EARLIER!r} {USE}" in prompt for prompt in asked), asked + [text])
        self.assertFalse(any("as a new Fleet instead?" in prompt for prompt in asked), asked)
        self.assertEqual([], runner.imported, text)


if __name__ == "__main__":
    unittest.main()
