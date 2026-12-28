"""FC-41.1g4: adding a model server in the setup wizard after setup is complete (G7, R8, and the r2 amendment).

A stateful fake controller with several Fleets pins: with Fleet A active and the wizard's Fleet being A, the Advanced step says what adding a server does (a new Fleet under
the next free id, qualification again for every server with the active Fleet serving meanwhile, idle servers and the drain and resume commands) before any change and asks
yes or no; a no, a missing key in an answers file, another Fleet and an unreadable active Fleet change nothing; the import drafts every server under the suggested id (never A's
id, which the ledger refuses, D-016) and A stays active; qualification and activation then target the new Fleet, and activating it (at a terminal only) supersedes A.
"""
from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from forgecommand import fleet_ids
from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests import test_setup_wizard_more_servers_fleet as base

NEW_SERVER = "gamma"
ACTIVE = "fleet-1"
NEW_FLEET = "fleet-1-001"
PROFILE = "deployment-1"
STEPS = ("more-servers", "fleet-import", "qualification")
ADD_YES = {"count": 1, "add_server_new_fleet": True, "server_2": "127.0.0.1:9002", "endpoint_id_2": NEW_SERVER, "context_capacity_2": 65536, "output_limit_2": 8192,
           "developer_role_2": "yes", "jobs_2": "", "confirm_endpoint@gamma": True, "confirm_connection@gamma": NEW_SERVER}
QUALIFY = {"confirm_telemetry@alpha": True, "confirm_telemetry@beta": True, "confirm_telemetry@gamma": True,
           "confirm_qualification@alpha": True, "confirm_qualification@beta": True, "confirm_qualification@gamma": True}
ADD_OFFERS = {steps_module.ADD_FLEET_OFFER: NEW_FLEET, steps_module.ADD_BASE_OFFER: "alpha,beta", steps_module.ADD_PROFILE_OFFER: PROFILE,
              steps_module.EXTRA_SERVERS_OFFER: NEW_SERVER, steps_module.EXTRA_ROLES_OFFER + NEW_SERVER: "implementation"}


def digest_of(fleet_id: str, endpoints: Sequence[str]) -> str:
    return hashlib.sha256(json.dumps([fleet_id, sorted(endpoints)]).encode()).hexdigest()


class World(base.World):
    """Controller state with several Fleets: ``fleets`` maps an id to its newest version; ``active_id`` is the id whose activation is the newest event."""

    def __init__(self) -> None:
        super().__init__(base.LOCAL_TWO)
        self.fleets: dict[str, dict[str, Any]] = {}
        self.active_id: str | None = None
        self.superseded: list[str] = []
        self.connections: list[str] = []
        self.qualified_for: dict[str, dict[str, list[str]]] = {}
        self.unreadable_status = False
        self.set_up_fleet(ACTIVE, ["alpha", "beta"])

    def set_up_fleet(self, fleet_id: str, endpoints: Sequence[str]) -> None:
        """A Fleet that was imported, qualified and activated by an earlier run."""
        self.fleets[fleet_id] = {"digest": digest_of(fleet_id, endpoints), "endpoints": list(endpoints), "profile": PROFILE}
        self.qualified_for[fleet_id] = {name: next(roles for server, _url, roles in self.servers if server == name) for name in endpoints}
        self.active_id = fleet_id


class FakeRunner(base.FakeRunner):
    def capture_confirmed(self, args: Sequence[str]) -> sw.CommandOutcome:
        """P4-10: the answers file named the connection's exact id, so ``models add`` runs with its own ``--yes``."""
        assert list(args)[:2] == ["models", "add"], args
        return self.capture(args, as_json=False)

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        world: World = self.world      # type: ignore[assignment]

        def option(flag: str) -> str:
            return command[command.index(flag) + 1]

        if command == ["status"]:
            return base.reply(0, {"paused": True, "workers_drain": True, "emergency_stop": False})
        if command[:3] == ["setup", "endpoint", "probe-role"]:
            return base.reply(0, {"result": "yes", "reason": "The server answered the test message normally."})
        if command[:3] == ["setup", "endpoint", "list"]:
            self.argv.append(command)
            return base.reply(0, {"endpoints": [{"endpoint_id": name, "url": url, "primary": index == 0, "served_model_id": "example-model", "model_roles": roles,
                                                 "context_capacity": 65536, "max_output_tokens": 8192, "supports_developer_role": True}
                                                for index, (name, url, roles) in enumerate(world.servers)]})
        if command[:3] == ["setup", "endpoint", "add"]:
            self.argv.append(command)
            if "--plan" in command:
                return base.reply(4, {"status": "PLAN", "digest": base.PLAN_DIGEST, "recorded_as_unobserved": ["provider"],
                                      "changes": {"inference_endpoints.endpoints": {"before": "2", "after": "3"}}})
            world.servers.append((command[3], option("--url"), ["implementation", *[command[i + 1] for i, word in enumerate(command) if word == "--role"]]))
            return base.reply(0, {"status": "ADDED"})
        if command[:2] == ["models", "add"]:
            self.argv.append(command)
            world.connections.append(command[2])
            return base.reply(0)
        if command[:2] == ["models", "test"]:
            self.argv.append(command)
            return base.reply(0, {"ok": True})
        if command[:2] == ["models", "list"]:
            self.argv.append(command)
            names = [*(server[0] for server in world.servers[:2]), *world.connections]
            return base.reply(0, {"connections": [{"id": name, "kind": "local-model", "endpoint_id": name} for name in names]})
        if command[:2] == ["fleet", "list"]:
            self.argv.append(command)
            rows = [{"fleet_id": fleet_id, "manifest_digest": item["digest"], "versions": 1, "state": "ACTIVE" if fleet_id == world.active_id else "INACTIVE",
                     **({"active_manifest_digest": item["digest"]} if fleet_id == world.active_id else {})} for fleet_id, item in world.fleets.items()]
            return base.reply(0, {"active_fleet_id": world.active_id, "fleets": rows})
        if command[:2] == ["fleet", "status"]:
            self.argv.append(command)
            fleet_id = option("--fleet-id")
            if world.unreadable_status and fleet_id == world.active_id:
                return base.reply(1, {"error": {"code": "INTERNAL", "message": "the controller could not read the Fleet"}})
            item = world.fleets[fleet_id]
            return base.reply(0, {"fleet_id": fleet_id, "manifest_digest": item["digest"], "deployment_profile_id": item["profile"],
                                  "activation": "ACTIVE" if fleet_id == world.active_id else "INACTIVE",
                                  "activation_head": {"event_id": f"e-{fleet_id}"} if fleet_id == world.active_id or fleet_id in world.superseded else None,
                                  "capabilities": {f"cap-{name}": {"endpoint_id": name} for name in item["endpoints"]}})
        if command[:2] == ["fleet", "check-id"]:
            self.argv.append(command)
            return base.reply(0, fleet_ids.describe_fleet_id(command[2], {key: 1 for key in world.fleets}, world.active_id))
        if command[:2] == ["fleet", "draft"]:
            self.argv.append(command)
            names = [command[i + 1] for i, word in enumerate(command) if word == "--endpoint"]
            payload = {"fleet_id": option("--fleet-id"), "deployment_profile_id": option("--deployment-profile-id"), "network": "PRIVATE",
                       "endpoints": [{"endpoint_id": name, "url": url, "model": "example-model", "roles": roles} for name, url, roles in world.servers if name in names]}
            return base.reply(0, {"object_id": payload["fleet_id"], "payload": payload, "payload_sha256": digest_of(payload["fleet_id"], names), "schema_version": "1.0"})
        if command[:2] == ["fleet", "import"]:
            self.argv.append(command)
            body = json.loads(Path(option("--manifest")).read_text())
            fleet_id = body["object_id"]
            if fleet_id == world.active_id:         # the ledger's rule (D-016): no import under the active Fleet's id
                return base.reply(1, {"error": {"code": "FLEET_ID_ACTIVE", "message": "the active Fleet's id cannot hold a different manifest"}})
            names = [entry["endpoint_id"] for entry in body["payload"]["endpoints"]]
            world.fleets[fleet_id] = {"digest": body["payload_sha256"], "endpoints": names, "profile": body["payload"]["deployment_profile_id"]}
            return base.reply(0, {"fleet_id": fleet_id})
        if command[:2] == ["qualification", "list"]:
            self.argv.append(command)
            fleet_id = option("--fleet-id")
            item = world.fleets[fleet_id]
            listing: dict[str, Any] = {"fleet_id": fleet_id, "manifest_digest": item["digest"], "records": [],
                                       "endpoints": [{"endpoint_id": name, "capability_id": name, "roles": next(r for s, _u, r in world.servers if s == name),
                                                      "dispatch_ready_roles": list(next(r for s, _u, r in world.servers if s == name))}      # QF-3b: the controller accepts what the fake qualified
                                                     for name in item["endpoints"]]}
            for name, roles in world.qualified_for.get(fleet_id, {}).items():
                listing["records"].append({"qualification_id": f"q-{name}", "manifest_digest": item["digest"], "endpoint_id": name, "capability_id": name, "roles": roles,
                                           "result": "PASS", "observed_at": "2020-01-01T00:00:00+00:00", "expires_at": "2099-01-01T00:00:00+00:00",
                                           "availability": "AVAILABLE"})
            return base.reply(0, listing)
        if command[:2] == ["qualification", "run"]:
            self.argv.append(command)
            name = option("--endpoint")
            world.qualified_for.setdefault(option("--fleet-id"), {})[name] = next(roles for server, _url, roles in world.servers if server == name)
            return base.reply(0, None)
        if command[:2] == ["fleet", "plan-activate"]:
            self.argv.append(command)
            fleet_id = option("--fleet-id")
            ids = [command[i + 1] for i, word in enumerate(command) if word == "--confirm-id"]
            plan = {"fleet_id": fleet_id, "manifest_digest": world.fleets[fleet_id]["digest"], "plan_digest": base.PLAN_DIGEST, "confirmation_ids": ids,
                    "network_posture": {"network": "PRIVATE", "tls": "NONE", "auth": "NONE"}}
            note = "note: activating this plan needs 1 confirmation(s), one `fleet confirm-activation` each: FLEET_ACTIVATION. Name one --confirm-id per type."
            return sw.CommandOutcome(0, json.dumps(plan), note, plan)
        if command[:2] == ["fleet", "activate"]:
            self.argv.append(command)
            fleet_id = json.loads(Path(option("--plan")).read_text())["fleet_id"]
            if world.active_id is not None and world.active_id != fleet_id:
                world.superseded.append(world.active_id)
            world.active_id = fleet_id
            return base.reply(0, {"event_id": "e"})
        return super().capture(args, secret=secret, answer_yes=answer_yes, as_json=as_json)


class AddServerCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.world = World()
        self.runner = FakeRunner(self.world, home=str(self.root / "home"))

    def session(self, names: Sequence[str], inputs: dict[str, dict[str, Any]], confirmations: dict[str, bool] | None = None, *, terminal: Sequence[str] | None = None) -> tuple[sw.Session, io.StringIO]:
        out = io.StringIO()
        steps = [step for step in (*steps_module.more_server_steps(), *steps_module.fleet_steps()) if step.name in names]
        replies = list(terminal or [])
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=self.runner,
                             answers=None if terminal is not None else sw.Answers(confirmations=confirmations or {}, inputs=inputs), interactive=terminal is not None,
                             read_line=(lambda _prompt: replies.pop(0) if replies else "x") if terminal is not None else None)
        return session, out

    def run_file(self, inputs: dict[str, dict[str, Any]], names: Sequence[str] = STEPS, confirmations: dict[str, bool] | None = None) -> tuple[int, str]:
        session, out = self.session(names, inputs, confirmations)
        return sw.run_wizard(session), out.getvalue()

    def run_terminal(self, names: Sequence[str], replies: Sequence[str]) -> tuple[int, str]:
        session, out = self.session(names, {}, terminal=replies)
        session.offered.update(ADD_OFFERS)
        session.names.update({"fleet_id": ACTIVE, "deployment_profile_id": PROFILE})
        return sw.run_wizard(session), out.getvalue()

    def add_everything(self) -> tuple[int, str]:
        inputs = {"more-servers": ADD_YES, "fleet-import": {"fleet_id": ACTIVE, "deployment_profile_id": PROFILE}, "qualification": QUALIFY}
        return self.run_file(inputs, confirmations={"fleet-import": True, "qualification": True})

    def commands(self, *prefix: str) -> list[list[str]]:
        return self.runner.of(*prefix)

    def assert_nothing_changed(self) -> None:
        for prefix in (("setup", "endpoint", "add"), ("models", "add"), ("fleet", "import"), ("qualification", "run"), ("fleet", "activate"), ("fleet", "confirm-activation")):
            self.assertEqual([], [command for command in self.commands(*prefix) if "--plan" not in command], prefix)
        self.assertEqual(ACTIVE, self.world.active_id)
        self.assertEqual([ACTIVE], list(self.world.fleets))
        self.assertEqual(2, len(self.world.servers))


class SayingYesTests(AddServerCase):
    def test_a_new_fleet_is_imported_under_the_suggested_id_and_the_active_fleet_stays_active(self) -> None:
        _code, text = self.add_everything()
        self.assertNotIn("Failed", text)
        self.assertEqual(1, len(self.commands("fleet", "import")))
        self.assertEqual(NEW_FLEET, fleet_ids.suggest_fleet_id(ACTIVE, {ACTIVE: 1}, ACTIVE))
        self.assertEqual(["alpha", "beta", NEW_SERVER], self.world.fleets[NEW_FLEET]["endpoints"])          # every server: the active Fleet's own, then the new one
        self.assertEqual(PROFILE, self.world.fleets[NEW_FLEET]["profile"])
        self.assertEqual(ACTIVE, self.world.active_id)
        self.assertEqual([], self.world.superseded)
        self.assertIn(f"'{NEW_FLEET}'", text)
        self.assertEqual([], self.commands("fleet", "activate"))

    def test_the_active_fleets_id_is_never_imported_under(self) -> None:
        self.add_everything()
        for command in self.commands("fleet", "draft"):
            self.assertEqual(NEW_FLEET, command[command.index("--fleet-id") + 1], command)
        for command in self.commands("fleet", "import"):
            self.assertNotEqual(ACTIVE, json.loads(Path(command[command.index("--manifest") + 1]).read_text())["object_id"])
        # the fake enforces the ledger's rule (D-016), so a regression would fail the run above rather than pass silently
        path = self.root / "manifest.json"
        path.write_text(json.dumps({"object_id": ACTIVE, "payload": {"endpoints": [], "deployment_profile_id": PROFILE}, "payload_sha256": "00"}))
        self.assertEqual(1, self.runner.capture(["fleet", "import", "--manifest", str(path)]).code)

    def test_every_server_of_the_new_fleet_is_qualified_against_the_new_fleet(self) -> None:
        _code, text = self.add_everything()
        self.assertNotIn("Failed", text)
        runs = self.commands("qualification", "run")
        self.assertEqual(["alpha", "beta", NEW_SERVER], [run[run.index("--endpoint") + 1] for run in runs])
        self.assertEqual({NEW_FLEET}, {run[run.index("--fleet-id") + 1] for run in runs})
        self.assertIn("Every model server in the newest version of the Fleet ('alpha', 'beta', 'gamma') is qualified", text)

    def test_activating_the_new_fleet_at_a_terminal_supersedes_the_active_one(self) -> None:
        self.assertNotIn("Failed", self.add_everything()[1])
        code, text = self.run_terminal(("activation",), ["yes"])
        self.assertNotIn("Failed", text)
        self.assertIn(f"Fleet:            {NEW_FLEET}", text)
        self.assertEqual(NEW_FLEET, self.world.active_id)
        self.assertEqual([ACTIVE], self.world.superseded)
        for command in self.commands("fleet", "plan-activate"):
            self.assertEqual(NEW_FLEET, command[command.index("--fleet-id") + 1])

    def test_an_answers_file_still_never_activates(self) -> None:
        self.assertNotIn("Failed", self.add_everything()[1])
        session, _out = self.session(("more-servers", "fleet-import", "qualification", "activation"), {"more-servers": ADD_YES, "fleet-import": {}, "qualification": QUALIFY},
                                     {"activation": True, "fleet-import": True, "qualification": True})
        self.assertNotEqual(0, sw.run_wizard(session))
        self.assertEqual(ACTIVE, self.world.active_id)
        self.assertEqual([], self.commands("fleet", "activate"))

    def test_a_second_run_after_the_import_reuses_the_imported_fleet(self) -> None:
        self.assertNotIn("Failed", self.add_everything()[1])
        _code, text = self.add_everything()
        self.assertNotIn("Failed", text)
        self.assertEqual(1, len(self.commands("fleet", "import")))
        self.assertEqual([ACTIVE, NEW_FLEET], list(self.world.fleets))
        self.assertIn("already holds exactly these model servers", text)

    def test_the_person_can_type_another_free_id_and_the_id_is_checked(self) -> None:
        self.world.servers.append((NEW_SERVER, "http://127.0.0.1:9002/v1", ["implementation"]))
        code, text = self.run_terminal(("fleet-import",), ["fleet-1", "yes"])       # the active Fleet's own id: refused by `fleet check-id` before anything is imported
        self.assertEqual([], self.commands("fleet", "import"))
        self.assertIn("is active and taken", text)
        code, text = self.run_terminal(("fleet-import",), ["fleet-7", "yes"])
        self.assertEqual(["fleet-7"], [key for key in self.world.fleets if key != ACTIVE], text)
        self.assertIn(f"The new Fleet will be recorded as '{NEW_FLEET}'", text)


class WordsTests(AddServerCase):
    def test_the_plan_says_the_three_things_and_names_drain_and_resume_before_any_change(self) -> None:
        _code, text = self.add_everything()
        self.assertNotIn("Failed", text)
        for words in (f"It makes a new Fleet under the next free id, '{NEW_FLEET}'", f"must pass qualification again before '{NEW_FLEET}' can be activated",
                      "'fleet-1' keeps serving until then", "must be idle while it is qualified", "`forgecommand workers drain`", "`forgecommand workers resume`",
                      "Work does not continue on a server while it is being qualified."):
            self.assertIn(words, text)
        self.assertLess(text.index("`forgecommand workers drain`"), text.index("Nothing has been imported yet"))
        self.assertIn("run `forgecommand workers drain`, and afterward `forgecommand workers resume`", text)           # the import plan repeats it


class SayingNoTests(AddServerCase):
    def test_saying_no_changes_nothing(self) -> None:
        code, text = self.run_file({"more-servers": {**ADD_YES, "add_server_new_fleet": False}}, ("more-servers",))
        self.assertNotIn("Failed", text)
        self.assertIn("You did not say yes to making a new Fleet, so nothing was changed", text)
        self.assert_nothing_changed()

    def test_an_answers_file_without_the_key_does_nothing_and_names_the_key(self) -> None:
        without = {key: value for key, value in ADD_YES.items() if key != "add_server_new_fleet"}
        code, text = self.run_file({"more-servers": without}, ("more-servers",))
        self.assertNotIn("Failed", text)
        self.assertIn('"add_server_new_fleet": true', text)
        self.assert_nothing_changed()

    def test_a_key_that_is_not_true_or_false_is_refused(self) -> None:
        _code, text = self.run_file({"more-servers": {**ADD_YES, "add_server_new_fleet": "yes"}}, ("more-servers",))
        self.assertIn("must be exactly true or false", text)
        self.assert_nothing_changed()

    def test_the_steps_own_confirmation_is_not_the_yes(self) -> None:
        without = {key: value for key, value in ADD_YES.items() if key != "add_server_new_fleet"}
        self.run_file({"more-servers": without}, ("more-servers",), {"more-servers": True})
        self.assert_nothing_changed()

    def test_no_extra_server_asked_for_means_no_question(self) -> None:
        code, text = self.run_file({"more-servers": {}}, ("more-servers",))
        self.assertNotIn("Failed", text)
        self.assertNotIn("workers drain", text)
        self.assert_nothing_changed()


class FailClosedTests(AddServerCase):
    def test_an_unreadable_active_fleet_fails_closed_in_plain_words(self) -> None:
        self.world.unreadable_status = True
        code, text = self.run_file({"more-servers": ADD_YES}, ("more-servers",))
        self.assertIn("Failed", text)
        self.assertIn("the controller could not read the Fleet Nothing was changed", text)
        self.assert_nothing_changed()

    def test_a_fleet_list_that_cannot_be_read_fails_closed(self) -> None:
        class Broken(FakeRunner):
            def capture(self, args: Sequence[str], **kwargs: Any) -> sw.CommandOutcome:
                if list(args)[:2] == ["fleet", "list"]:
                    self.argv.append(list(args))
                    return base.reply(1, {"error": {"code": "INTERNAL", "message": "unreadable"}})
                return super().capture(args, **kwargs)

        self.runner = Broken(self.world, home=str(self.root / "home"))
        _code, text = self.run_file({"more-servers": ADD_YES}, ("more-servers",))
        self.assertIn("Failed", text)
        self.assert_nothing_changed()

    def test_a_check_id_that_names_no_free_id_fails_closed(self) -> None:
        class NoSuggestion(FakeRunner):
            def capture(self, args: Sequence[str], **kwargs: Any) -> sw.CommandOutcome:
                if list(args)[:2] == ["fleet", "check-id"]:
                    self.argv.append(list(args))
                    return base.reply(0, {"fleet_id": ACTIVE, "available": False, "state": "ACTIVE", "suggested_id": None, "message": "taken"})
                return super().capture(args, **kwargs)

        self.runner = NoSuggestion(self.world, home=str(self.root / "home"))
        _code, text = self.run_file({"more-servers": ADD_YES}, ("more-servers",))
        self.assertIn("Failed", text)
        self.assert_nothing_changed()

    def test_a_wizard_fleet_that_is_not_the_active_one_keeps_the_old_refusal(self) -> None:
        _code, text = self.run_file({"more-servers": {**ADD_YES, "fleet_id": "another-fleet"}}, ("more-servers",))
        self.assertIn("adding model servers after setup is complete is not supported yet", text)
        self.assertNotIn("workers drain", text)
        self.assert_nothing_changed()

    def test_a_new_server_cannot_reuse_a_name_the_active_fleet_holds(self) -> None:
        _code, text = self.run_file({"more-servers": {**ADD_YES, "endpoint_id_2": "beta"}}, ("more-servers",))
        self.assertIn("Failed", text)
        self.assertIn("already used for another server in this setup", text)
        self.assert_nothing_changed()


class ResumedRunTests(AddServerCase):
    """FC-41.1g5 (D2): a new session forgets the extra servers a run declared; the live controller's Fleet is the authority."""

    def test_a_resumed_session_keeps_both_servers_of_the_imported_fleet_and_offers_no_one_server_version(self) -> None:
        self.world.fleets.clear()
        self.world.set_up_fleet("fleet-2", ["alpha", "beta"])
        _code, text = self.run_file({}, ("fleet-import",))
        self.assertEqual([], self.commands("fleet", "import"))
        self.assertNotIn("Which model server", text)
        self.assertNotIn("Failed", text)
        self.assertIn("'alpha', 'beta'", text)
        drafts = [command for command in self.commands("fleet", "draft")]
        self.assertTrue(drafts)
        for draft in drafts:
            self.assertEqual(["alpha", "beta"], [draft[i + 1] for i, word in enumerate(draft) if word == "--endpoint"])

    def test_importing_a_narrower_set_is_refused_naming_the_dropped_server(self) -> None:
        self.world.servers.append((NEW_SERVER, "127.0.0.1:9002", ["implementation"]))
        self.world.fleets.clear()
        self.world.set_up_fleet("fleet-3", ["alpha", "beta", NEW_SERVER])
        session, out = self.session(("fleet-import",), {"fleet-import": {}}, {"fleet-import": True})
        session.offered.update({steps_module.EXTRA_SERVERS_OFFER: "beta", steps_module.EXTRA_ROLES_OFFER + "beta": "implementation"})
        sw.run_wizard(session)
        text = out.getvalue()
        self.assertEqual([], self.commands("fleet", "import"))
        self.assertIn(f"would drop '{NEW_SERVER}'", text)
        self.assertIn("Nothing was changed", text)

    def test_unreadable_fleet_status_fails_closed_with_one_cause(self) -> None:
        self.world.unreadable_status = True
        code, text = self.run_file({}, ("fleet-import",))
        self.assertNotEqual(0, code)
        self.assertIn("could not read the Fleet", text)
        self.assertEqual([], self.commands("fleet", "import"))


class FirstRunUnchangedTests(AddServerCase):
    def test_with_no_active_fleet_nothing_of_this_path_runs(self) -> None:
        self.world.fleets.clear()
        self.world.active_id = None
        code, text = self.run_file({"more-servers": ADD_YES}, ("more-servers",))
        self.assertNotIn("Failed", text)
        self.assertNotIn("workers drain", text)
        self.assertEqual([], self.commands("fleet", "check-id"))
        self.assertEqual([NEW_SERVER], [command[3] for command in self.commands("setup", "endpoint", "add") if "--plan" not in command])


if __name__ == "__main__":
    unittest.main()
