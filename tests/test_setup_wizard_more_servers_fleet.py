"""FC-41.1g2a: the setup wizard's Fleet import, qualification and activation steps for several model servers (first run, no active Fleet).

A stateful fake controller (the commands those steps run, nothing else) lets these tests pin: the Fleet draft names every declared server; each server is qualified on
its own with its own keyed answers (``service_unit@<id>``, ``system_service@<id>``, ``telemetry_machine@<id>``) and its own yes; no value of one server reaches
another; two servers on one enrolled machine are refused before any grant, code or listener changes; the step's fact is true only when every server in the newest
version is qualified for every role it declares; activation shows every server and its roles and still never happens from an answers file; and the one-server
flow keeps its unkeyed answer names.
"""
from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module

DIGEST = "aa" * 32
PLAN_DIGEST = "dd" * 32
LISTEN = "192.168.1.10:9443"
NAMES = {"fleet_id": "fleet-1", "deployment_profile_id": "deployment-1"}
ACTIVATING = ("plan-activate", "confirm-activation", "activate")


def reply(code: int, data: Any = None) -> sw.CommandOutcome:
    return sw.CommandOutcome(code, "", "", data)


class World:
    """The controller's state, as far as these steps read it."""

    def __init__(self, servers: Sequence[tuple[str, str, Sequence[str]]]) -> None:
        self.servers = [(name, url, list(roles)) for name, url, roles in servers]       # (endpoint id, url, roles); the first one is the primary
        self.imported: dict[str, Any] | None = None
        self.qualified: dict[str, list[str]] = {}          # endpoint id -> roles with a current PASS for the imported version
        self.grants: dict[str, str] = {}                    # machine id -> endpoint id of its open telemetry grant
        self.machines: dict[str, str] = {}                  # machine id -> the endpoint id its worker reports a service for
        self.active = False


class FakeRunner(sw.CommandRunner):
    def __init__(self, world: World, *, home: str = "") -> None:
        super().__init__(env={"PATH": "", "HOME": home})
        self.world = world
        self.argv: list[list[str]] = []
        if home:
            unit = Path(home, ".config", "systemd", "user", "forgecommand-workstation.service")
            unit.parent.mkdir(parents=True, exist_ok=True)
            unit.write_text(f"[Service]\nExecStart=/x/forgecommand serve --worker-listen {LISTEN} --worker-name 192.168.1.10\n", encoding="utf-8")

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        return self.capture(args)         # at a terminal the real runner hands its own terminal to the command; here nothing is started

    def spawn(self, args: Sequence[str]) -> subprocess.Popen[bytes]:
        """QF-4b: the runs the wizard starts together.  The controller's answer is recorded as ``passthrough`` always did; the child that stands in for the command only exits."""
        code = self.capture(args).code
        return subprocess.Popen([sys.executable, "-c", f"raise SystemExit({code})"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)

    def of(self, *prefix: str) -> list[list[str]]:
        return [command for command in self.argv if command[: len(prefix)] == list(prefix)]

    def listing(self) -> dict[str, Any]:
        world = self.world
        endpoints = [{"endpoint_id": name, "capability_id": name, "roles": roles, "dispatch_ready_roles": list(roles)} for name, _url, roles in world.servers if world.imported and name in world.imported["endpoints"]]
        now = datetime.now(UTC)
        records = [{"qualification_id": f"q-{name}", "manifest_digest": DIGEST, "endpoint_id": name, "capability_id": name, "roles": roles, "result": "PASS",
                    "observed_at": (now - timedelta(hours=1)).isoformat(), "expires_at": (now + timedelta(days=29)).isoformat(), "availability": "AVAILABLE"}
                   for name, roles in world.qualified.items()]
        return {"fleet_id": "fleet-1", "manifest_digest": DIGEST, "endpoints": endpoints, "records": records}

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        assert secret is None and not any(item in ("--yes", "-y") for item in command), command
        assert as_json is not answer_yes, command          # a read asks for JSON; the wizard's one scripted answer to a command's own prompt asks for text
        world = self.world
        if command == ["status"]:
            return reply(0, {"paused": True, "workers_drain": True, "emergency_stop": False})
        if command[:3] == ["setup", "endpoint", "list"]:
            return reply(0, {"endpoints": [{"endpoint_id": name, "url": url, "primary": index == 0, "served_model_id": "example-model", "model_roles": roles}
                                           for index, (name, url, roles) in enumerate(world.servers)]})
        if command[:1] == ["doctor"]:
            return reply(0, {"checks": [{"check_id": "inference.network_policy", "status": "HEALTHY", "evidence": {"disabled_endpoints": [], "disabled_endpoint_names": []}}]})
        if command[:2] == ["fleet", "list"]:
            rows = [] if world.imported is None else [{"fleet_id": "fleet-1", "manifest_digest": DIGEST, "versions": 1, "state": "ACTIVE" if world.active else "INACTIVE",
                                                       **({"active_manifest_digest": DIGEST} if world.active else {})}]
            return reply(0, {"active_fleet_id": "fleet-1" if world.active else None, "fleets": rows})
        if command[:2] == ["fleet", "status"]:
            names = (world.imported or {}).get("endpoints", [])
            return reply(0, {"fleet_id": "fleet-1", "manifest_digest": DIGEST, "deployment_profile_id": "deployment-1", "activation": "ACTIVE" if world.active else "INACTIVE",
                             "capabilities": {f"cap-{name}": {"endpoint_id": name} for name in names}})
        if command[:2] == ["fleet", "check-id"]:
            return reply(0, {"fleet_id": command[2], "available": True, "state": "UNUSED", "message": "free"})
        if command[:2] == ["fleet", "draft"]:
            names = [command[index + 1] for index, word in enumerate(command) if word == "--endpoint"]
            payload = {"fleet_id": command[command.index("--fleet-id") + 1], "deployment_profile_id": command[command.index("--deployment-profile-id") + 1], "network": "PRIVATE",
                       "endpoints": [{"endpoint_id": name, "url": url, "model": "example-model", "roles": roles} for name, url, roles in world.servers if name in names]}
            return reply(0, {"object_id": payload["fleet_id"], "payload": payload, "payload_sha256": DIGEST, "schema_version": "1.0", "_names": names})
        if command[:2] == ["fleet", "import"]:
            body = json.loads(Path(command[command.index("--manifest") + 1]).read_text())
            world.imported = {"endpoints": [entry["endpoint_id"] for entry in body["payload"]["endpoints"]]}
            return reply(0, {"fleet_id": body["object_id"]})
        if command[:3] == ["setup", "setting", "list"]:
            return reply(0, {"settings": [{"key": "qualification_parallel", "current": 2}]})
        if command[:2] == ["qualification", "list"]:
            return reply(0, self.listing())
        if command[:2] == ["qualification", "run"]:
            name = command[command.index("--endpoint") + 1]
            world.qualified[name] = next(roles for server, _url, roles in world.servers if server == name)
            return reply(0, None)
        if command[:2] == ["fleet", "plan-activate"]:
            ids = [command[index + 1] for index, word in enumerate(command) if word == "--confirm-id"]
            plan = {"fleet_id": "fleet-1", "manifest_digest": DIGEST, "plan_digest": PLAN_DIGEST, "confirmation_ids": ids, "network_posture": {"network": "PRIVATE", "tls": "NONE", "auth": "NONE"}}
            return sw.CommandOutcome(0, json.dumps(plan), "note: activating this plan needs 1 confirmation(s), one `fleet confirm-activation` each: FLEET_ACTIVATION. Name one --confirm-id per type.", plan)
        if command[:2] == ["fleet", "confirm-activation"]:
            return reply(0, {"confirmation_id": command[command.index("--confirmation-id") + 1]})
        if command[:2] == ["fleet", "activate"]:
            world.active = True
            return reply(0, {"event_id": "e"})
        if command[:2] == ["machine", "pending"]:
            return reply(0, {"machines": [{"machine_id": machine} for machine in world.machines], "count": len(world.machines)})
        if command[:3] == ["machine", "code", "list"]:
            return reply(0, {"codes": []})
        if command[:2] == ["machine", "show"]:
            machine = command[-1]
            if machine not in world.machines:
                return reply(1, {"error": {"code": "NOT_FOUND", "message": "no such machine"}})
            held = world.grants.get(machine)
            grant = {"endpoint_id": held, "granted_at": "2030-01-01T00:00:00+00:00", "expires_at": "2030-02-01T00:00:00Z"} if held else None
            return reply(0, {"enrollment": {"machine_id": machine, "state": "QUARANTINED", "telemetry_grant": grant, "last_report_at": "2030-01-01T00:01:00+00:00",
                                            "services": [{"name": "model-a", "unit": "model-a.service", "scope": "user", "endpoint": world.machines[machine], "active": "active"}],
                                            "self_test": {"sandbox": {"ok": True, "detail": "fine"}}, "certificates": [{"state": "CURRENT", "public_key_sha256": "ab" * 28 + "0123456789abcdef"}]}})
        if command[:2] == ["model", "observe"]:
            return reply(1, {"endpoint_id": command[command.index("--endpoint") + 1], "status": "UNOBSERVABLE", "observed": None,
                             "problems": [{"source": "harness", "reason": "this endpoint declares no harness identity source"}]})
        if command[:3] == ["setup", "endpoint", "telemetry"] and "--local" in command:      # FC-49r4c2c: the service is found, never typed (alpha is a system service)
            name = command[3]
            if "--plan" not in command:
                return reply(0, {"status": "TELEMETRY_SET"})
            unit, system = f"{name}.service", name == "alpha"
            return reply(4, {"status": "PLAN", "digest": PLAN_DIGEST, "unit": unit, "system": system, "container": None, "unchanged": False, "sentence": f"The model server is run by the {'system' if system else 'user'} service {unit}.",
                             "changes": {"qualification_service_units": {"before": None, "after": {"unit": unit, "system": system}}}})
        if command[:3] == ["setup", "endpoint", "telemetry"]:
            if "--plan" in command:
                return reply(4, {"status": "PLAN", "digest": PLAN_DIGEST, "unchanged": bool(getattr(world, "recorded", False)),
                                 "changes": {"qualification_service_units": {"before": None, "after": {"machine": command[command.index("--machine") + 1]}}}})
            return reply(0, {"status": "TELEMETRY_SET"})
        if command[:2] == ["agent-tool", "status"]:          # read before a Fleet qualification: no candidate agent tool here
            return reply(0, {"candidate": {"status": "HEALTHY", "reason": "The agent tool is qualified."}})
        raise AssertionError(f"unexpected command {command}")


LOCAL_TWO = (("alpha", "http://127.0.0.1:8123/v1", ["implementation"]), ("beta", "http://127.0.0.1:8124/v1", ["implementation", "review"]))
REMOTE_TWO = (("alpha", "http://192.168.1.20:8000/v1", ["implementation"]), ("beta", "http://192.168.1.21:8000/v1", ["implementation"]))
LOCAL_THREE = (*LOCAL_TWO, ("gamma", "http://127.0.0.1:8125/v1", ["implementation"]))

KEYED_LOCAL = {"confirm_telemetry@alpha": True, "confirm_telemetry@beta": True, "confirm_qualification@alpha": True, "confirm_qualification@beta": True}


class MoreServersFleetCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.home = str(self.root / "home")

    def run_steps(self, runner: FakeRunner, names: Sequence[str], inputs: dict[str, dict[str, Any]], *, confirmations: dict[str, bool] | None = None,
                  declared: Sequence[tuple[str, str]] = (("beta", "implementation,review"),)) -> tuple[int, str]:
        out = io.StringIO()
        steps = [step for step in steps_module.fleet_steps() if step.name in names]
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner,
                             answers=sw.Answers(confirmations=confirmations or {}, inputs=inputs), interactive=False)
        self.declare(session, declared)
        return sw.run_wizard(session), out.getvalue()

    @staticmethod
    def declare(session: sw.Session, declared: Sequence[tuple[str, str]]) -> None:
        """What the ``more-servers`` step records in a run that declared extra servers."""
        if declared:
            session.offered[steps_module.EXTRA_SERVERS_OFFER] = ",".join(name for name, _roles in declared)
            for name, roles in declared:
                session.offered[steps_module.EXTRA_ROLES_OFFER + name] = roles

    def import_fleet(self, runner: FakeRunner, declared: Sequence[tuple[str, str]] = (("beta", "implementation,review"),)) -> None:
        names = {**NAMES, **({} if declared else {"endpoint_id": "alpha"})}        # with no declared extra server the one-server flow is asked which server this is
        code, text = self.run_steps(runner, ("fleet-import",), {"fleet-import": names}, confirmations={"fleet-import": True}, declared=declared)
        self.assertIsNotNone(runner.world.imported, text)

    def assert_nothing_activates(self, runner: FakeRunner) -> None:
        for command in runner.argv:
            self.assertEqual([], [word for word in ACTIVATING if word in command[:2]], command)
            self.assertNotIn("--yes", command)


class FleetImportTests(MoreServersFleetCase):
    def test_the_draft_names_every_server_in_a_stable_order(self) -> None:
        runner = FakeRunner(World(LOCAL_THREE))
        self.import_fleet(runner, (("beta", "implementation,review"), ("gamma", "implementation")))
        drafts = runner.of("fleet", "draft")
        self.assertTrue(drafts)
        for draft in drafts:
            self.assertEqual(["alpha", "beta", "gamma"], [draft[index + 1] for index, word in enumerate(draft) if word == "--endpoint"], draft)
        self.assertEqual(["alpha", "beta", "gamma"], runner.world.imported["endpoints"])  # type: ignore[index]
        self.assert_nothing_activates(runner)

    def test_the_fact_compares_the_newest_version_with_the_draft_of_every_server(self) -> None:
        runner = FakeRunner(World(LOCAL_TWO))
        self.import_fleet(runner)
        code, text = self.run_steps(runner, ("fleet-import",), {"fleet-import": NAMES})        # no confirmation: the step is done, so none is asked
        self.assertIn("Done: Fleet 'fleet-1' is imported", text)
        self.assertIn("'alpha', 'beta'", text)
        self.assertEqual(1, len(runner.of("fleet", "import")))

    def test_with_no_extra_server_the_draft_names_the_one_server_as_before(self) -> None:
        runner = FakeRunner(World(LOCAL_TWO[:1]))
        self.import_fleet(runner, ())
        self.assertEqual([["--endpoint", "alpha"]], [draft[-2:] for draft in runner.of("fleet", "draft")][:1])
        self.assertEqual(1, runner.of("fleet", "draft")[0].count("--endpoint"))

    def test_a_declared_server_the_controller_does_not_list_fails_closed(self) -> None:
        runner = FakeRunner(World(LOCAL_TWO[:1]))
        code, text = self.run_steps(runner, ("fleet-import",), {"fleet-import": NAMES}, confirmations={"fleet-import": True})
        self.assertNotEqual(0, code)
        self.assertIn("beta", text)
        self.assertIn("not all in the controller's configuration", text)
        self.assertEqual([], runner.of("fleet", "import"))


class QualificationTests(MoreServersFleetCase):
    def qualify(self, runner: FakeRunner, inputs: dict[str, Any], confirmations: dict[str, bool] | None = None) -> tuple[int, str]:
        return self.run_steps(runner, ("qualification",), {"qualification": {**NAMES, **inputs}}, confirmations=confirmations)

    def test_two_local_servers_each_get_their_own_keyed_unit_scope_and_yes(self) -> None:
        runner = FakeRunner(World(LOCAL_TWO))
        self.import_fleet(runner)
        code, text = self.qualify(runner, KEYED_LOCAL)
        runs = runner.of("qualification", "run")
        self.assertEqual(["alpha", "beta"], [run[run.index("--endpoint") + 1] for run in runs], text)
        self.assertEqual(["alpha.service", "beta.service"], [run[run.index("--service-unit") + 1] for run in runs])
        self.assertEqual([True, False], ["--system-service" in run for run in runs])
        self.assertTrue(all(run[run.index("--fleet-id") + 1] == "fleet-1" for run in runs))
        self.assertIn("Done: Every model server in the newest version of the Fleet ('alpha', 'beta') is qualified for every role it declares", text)
        self.assert_nothing_activates(runner)

    def test_the_steps_own_yes_covers_no_server_and_nothing_runs(self) -> None:
        runner = FakeRunner(World(LOCAL_TWO))
        self.import_fleet(runner)
        inputs = {key: value for key, value in KEYED_LOCAL.items() if not key.startswith("confirm_")}
        code, text = self.qualify(runner, inputs, {"qualification": True})
        self.assertNotEqual(0, code)
        self.assertEqual([], runner.of("qualification", "run"))
        self.assertIn('"confirm_telemetry@alpha"', text)

    def test_a_yes_for_one_server_does_not_cover_the_next(self) -> None:
        runner = FakeRunner(World(LOCAL_TWO))
        self.import_fleet(runner)
        inputs = {**KEYED_LOCAL, "confirm_qualification@beta": False}
        code, text = self.qualify(runner, inputs)
        self.assertNotEqual(0, code)
        self.assertEqual([], runner.of("qualification", "run"))          # QF-4b: every question is asked first, so a missing yes for beta starts nothing
        self.assertIn('"confirm_qualification@beta"', text)

    def test_each_server_is_asked_for_its_own_yes_when_its_turn_comes_and_no_unit_name_is_asked(self) -> None:
        runner = FakeRunner(World(LOCAL_TWO))
        self.import_fleet(runner)
        inputs = {"confirm_telemetry@alpha": True, "confirm_qualification@alpha": True, "confirm_qualification@beta": True}
        code, text = self.qualify(runner, inputs)
        self.assertNotEqual(0, code)
        self.assertEqual([], runner.of("qualification", "run"))          # beta's own yes is missing, and nothing starts until every question is answered (QF-4b)
        self.assertIn("confirm_telemetry@beta", text)
        self.assertNotIn("Name of the system service", text)
        runner = FakeRunner(World(LOCAL_TWO))
        self.import_fleet(runner)
        unkeyed = {"confirm_telemetry": True, "confirm_qualification@alpha": True, "confirm_qualification@beta": True}
        code, text = self.qualify(runner, unkeyed)         # the one-server yes is not read for several servers
        self.assertNotEqual(0, code)
        self.assertEqual([], runner.of("qualification", "run"))
        self.assertIn("confirm_telemetry@alpha", text)

    def test_an_already_qualified_server_is_skipped_and_the_rest_resume(self) -> None:
        world = World(LOCAL_TWO)
        runner = FakeRunner(world)
        self.import_fleet(runner)
        world.qualified["alpha"] = ["implementation"]
        code, text = self.qualify(runner, {"confirm_telemetry@beta": True, "confirm_qualification@beta": True})
        self.assertEqual(["beta"], [run[run.index("--endpoint") + 1] for run in runner.of("qualification", "run")])
        self.assertIn("Already qualified: 'alpha'", text)
        self.assertIn("Done: Every model server", text)

    def test_the_fact_is_false_until_the_last_server_passes(self) -> None:
        world = World(LOCAL_THREE)
        runner = FakeRunner(world)
        self.import_fleet(runner, (("beta", "implementation,review"), ("gamma", "implementation")))
        declared = (("beta", "implementation,review"), ("gamma", "implementation"))
        for passed in ([], ["alpha"], ["alpha", "beta"]):
            world.qualified = {name: next(roles for server, _url, roles in LOCAL_THREE if server == name) for name in passed}
            out = io.StringIO()
            session = sw.Session(steps=[step for step in steps_module.fleet_steps() if step.name == "qualification"], look=sw.Look(styled=False), out=out, err=io.StringIO(),
                                 state_root=self.root, runner=runner, answers=sw.Answers(confirmations={}, inputs={"qualification": NAMES}), interactive=False)
            self.declare(session, declared)
            sw.run_wizard(session)
            self.assertIn("Not done", out.getvalue(), passed)
            self.assertIn(f"{3 - len(passed)} of the 3 model servers in the Fleet are not qualified yet", out.getvalue())
        world.qualified["gamma"] = ["implementation"]
        code, text = self.qualify(runner, {})
        self.assertIn("Done: Every model server in the newest version of the Fleet ('alpha', 'beta', 'gamma')", text)
        self.assertEqual([], runner.of("qualification", "run"))

    def test_a_server_with_one_role_missing_is_not_qualified(self) -> None:
        world = World(LOCAL_TWO)
        runner = FakeRunner(world)
        self.import_fleet(runner)
        world.qualified = {"alpha": ["implementation"], "beta": ["implementation"]}          # beta also declares review
        code, text = self.qualify(runner, {})
        self.assertIn("Not done", text)
        self.assertIn("'beta'", text)
        self.assertIn("review", text)
        self.assertNotIn("Done: Every model server", text)

    def test_a_partly_qualified_server_is_run_by_default_so_only_its_missing_roles_run(self) -> None:
        """QF-3: the wizard runs the server per server and leaves the role choice to ``qualification run``, whose default keeps the roles that already passed.  It never
        passes --all-roles (which would rerun them) or --roles (which would name them itself)."""
        world = World(LOCAL_TWO)
        runner = FakeRunner(world)
        self.import_fleet(runner)
        world.qualified = {"alpha": ["implementation"], "beta": ["implementation"]}          # beta also declares review
        self.qualify(runner, {"confirm_telemetry@beta": True, "confirm_qualification@beta": True})
        runs = runner.of("qualification", "run")
        self.assertEqual(["beta"], [run[run.index("--endpoint") + 1] for run in runs])
        self.assertTrue(all("--all-roles" not in run and "--roles" not in run for run in runs), runs)

    def test_a_newest_version_that_lacks_a_declared_server_is_refused(self) -> None:
        world = World(LOCAL_TWO)
        runner = FakeRunner(world)
        self.import_fleet(runner, ())            # imported with the first server only (before the second was declared)
        code, text = self.qualify(runner, KEYED_LOCAL)
        self.assertNotEqual(0, code)
        self.assertIn("does not name 'beta'", text)
        self.assertEqual([], runner.of("qualification", "run"))

    def test_the_single_server_flow_keeps_its_unkeyed_answers_and_prompts(self) -> None:
        world = World(LOCAL_TWO[:1])
        runner = FakeRunner(world)
        self.import_fleet(runner, ())
        code, text = self.run_steps(runner, ("qualification",), {"qualification": {**NAMES, "endpoint_id": "alpha", "service_unit": "alpha.service", "system_service": True}},
                                    confirmations={"qualification": True}, declared=())
        runs = runner.of("qualification", "run")
        self.assertEqual(1, len(runs), text)
        self.assertEqual("alpha.service", runs[0][runs[0].index("--service-unit") + 1])
        self.assertIn("--system-service", runs[0])
        self.assertIn("quick check against the model server: it sends", text)
        self.assertNotIn("Every model server", text)

    def test_the_single_server_prompts_are_unchanged_at_a_terminal(self) -> None:
        asked: list[str] = []
        replies = ["yes", "yes", "x"]

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            return replies.pop(0)

        world = World(LOCAL_TWO[:1])
        runner = FakeRunner(world)
        self.import_fleet(runner, ())
        out = io.StringIO()
        session = sw.Session(steps=[step for step in steps_module.fleet_steps() if step.name == "qualification"], look=sw.Look(styled=False), out=out, err=io.StringIO(),
                             state_root=self.root, runner=runner, answers=None, interactive=True, read_line=read_line)
        session.names.update({**NAMES, "endpoint_id": "alpha"})
        sw.run_wizard(session)
        self.assertTrue(asked[0].startswith("Record this as the model server's telemetry source?"), asked)          # found, never typed
        self.assertFalse(any("Name of the system service" in prompt for prompt in asked), asked)
        text = out.getvalue()
        first, plan = text.index("1 of 2: record the telemetry source"), text.index("Nothing has been changed yet")
        second, run = text.index("2 of 2: run the qualification"), text.index("quick check against the model server")
        self.assertTrue(first < plan < second < run, text)

    def test_at_a_terminal_each_server_is_asked_by_name(self) -> None:
        asked: list[str] = []
        replies = ["yes", "yes", "yes", "yes", "x"]

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            return replies.pop(0)

        world = World(LOCAL_TWO)
        runner = FakeRunner(world)
        self.import_fleet(runner)
        out = io.StringIO()
        session = sw.Session(steps=[step for step in steps_module.fleet_steps() if step.name == "qualification"], look=sw.Look(styled=False), out=out, err=io.StringIO(),
                             state_root=self.root, runner=runner, answers=None, interactive=True, read_line=read_line)
        session.names.update(NAMES)
        self.declare(session, (("beta", "implementation,review"),))
        sw.run_wizard(session)
        self.assertTrue(asked[0].startswith("Record this as the model server's telemetry source?"), asked)
        self.assertFalse(any("Name of the system service" in prompt for prompt in asked), asked)
        self.assertEqual(["alpha", "beta"], [run[run.index("--endpoint") + 1] for run in runner.of("qualification", "run")])


class SharedMachineTests(MoreServersFleetCase):
    def remote(self, servers: Sequence[tuple[str, str, Sequence[str]]] = REMOTE_TWO) -> FakeRunner:
        world = World(servers)
        runner = FakeRunner(world, home=self.home)
        self.import_fleet(runner)
        return runner

    def assert_no_change_was_made(self, runner: FakeRunner) -> None:
        for prefix in (("machine", "telemetry-grant"), ("machine", "code", "create"), ("machine", "code", "revoke"), ("setup", "worker-listener"), ("qualification", "run")):
            self.assertEqual([], runner.of(*prefix), prefix)
        self.assertEqual([], [command for command in runner.of("setup", "endpoint", "telemetry") if "--confirm" in command])

    def test_two_servers_on_one_enrolled_machine_are_refused_before_any_grant_change(self) -> None:
        runner = self.remote()
        runner.world.machines["example-machine"] = "alpha"
        code, text = self.run_steps(runner, ("qualification",), {"qualification": {**NAMES, "telemetry_machine@alpha": "example-machine", "telemetry_machine@beta": "example-machine",
                                                                                  "confirm_telemetry@alpha": True, "confirm_qualification@alpha": True}},
                                    confirmations={"qualification": True})
        self.assertNotEqual(0, code)
        self.assertIn("'alpha' and 'beta' both name the machine 'example-machine'", text)
        self.assertIn("not supported yet", text)
        self.assertIn("one machine a telemetry grant for one model server only", text)
        self.assert_no_change_was_made(runner)

    def test_a_machine_that_already_holds_a_grant_for_another_server_is_refused_too(self) -> None:
        runner = self.remote()
        runner.world.machines.update({"machine-one": "alpha", "machine-two": "beta"})
        runner.world.grants["machine-one"] = "alpha"
        runner.world.qualified = {}
        code, text = self.run_steps(runner, ("qualification",), {"qualification": {**NAMES, "telemetry_machine@alpha": "machine-two", "telemetry_machine@beta": "machine-one"}})
        self.assertNotEqual(0, code)
        self.assertIn("already has a telemetry grant for the model server 'alpha'", text)
        self.assert_no_change_was_made(runner)

    def test_a_bad_machine_name_is_refused_before_any_change(self) -> None:
        runner = self.remote()
        code, text = self.run_steps(runner, ("qualification",), {"qualification": {**NAMES, "telemetry_machine@alpha": "Bad Name", "telemetry_machine@beta": "machine-two"}})
        self.assertNotEqual(0, code)
        self.assertIn("not a usable machine ID", text)
        self.assert_no_change_was_made(runner)

    def test_two_servers_on_two_machines_each_use_their_own_machine_service_and_yes(self) -> None:
        runner = self.remote()
        runner.world.machines.update({"machine-one": "alpha", "machine-two": "beta"})
        runner.world.grants.update({"machine-one": "alpha", "machine-two": "beta"})
        inputs = {**NAMES, "telemetry_machine@alpha": "machine-one", "telemetry_machine@beta": "machine-two", "confirm_telemetry@alpha": True, "confirm_telemetry@beta": True,
                  "confirm_qualification@alpha": True, "confirm_qualification@beta": True}
        code, text = self.run_steps(runner, ("qualification",), {"qualification": inputs}, declared=(("beta", "implementation"),))
        records = [command for command in runner.of("setup", "endpoint", "telemetry") if "--confirm" in command]
        self.assertEqual([("alpha", "machine-one"), ("beta", "machine-two")], [(command[3], command[command.index("--machine") + 1]) for command in records], text)
        runs = runner.of("qualification", "run")
        self.assertEqual([("alpha", "machine-one"), ("beta", "machine-two")], [(run[run.index("--endpoint") + 1], run[run.index("--telemetry-machine") + 1]) for run in runs])
        self.assertTrue(all("--service-unit" not in run for run in runs))
        self.assert_numbered(text)

    def assert_numbered(self, text: str) -> None:
        """R22: each of the two consents has its number, and its own plan or explanation sits under it."""
        first, plan = text.index("1 of 2: record the telemetry source"), text.index("Nothing has been changed yet")
        second, run = text.index("2 of 2: run the qualification"), text.index("quick check against the model server: it sends")
        self.assertTrue(first < plan < second < run, text)

    def test_a_remote_server_already_recorded_asks_once_and_is_not_numbered(self) -> None:
        runner = self.remote()
        runner.world.machines.update({"machine-one": "alpha", "machine-two": "beta"})
        runner.world.grants.update({"machine-one": "alpha", "machine-two": "beta"})
        runner.world.recorded = True
        inputs = {**NAMES, "telemetry_machine@alpha": "machine-one", "telemetry_machine@beta": "machine-two", "confirm_qualification@alpha": True, "confirm_qualification@beta": True}
        _code, text = self.run_steps(runner, ("qualification",), {"qualification": inputs}, declared=(("beta", "implementation"),))
        self.assertIn("already recorded", text)
        self.assertNotIn("of 2:", text)
        self.assertIn("Done: Every model server", text)
        self.assertEqual([], runner.of("machine", "telemetry-grant"))      # both grants were already held: none was made here

    def test_the_second_servers_telemetry_record_needs_its_own_yes(self) -> None:
        runner = self.remote()
        runner.world.machines.update({"machine-one": "alpha", "machine-two": "beta"})
        runner.world.grants.update({"machine-one": "alpha", "machine-two": "beta"})
        inputs = {**NAMES, "telemetry_machine@alpha": "machine-one", "telemetry_machine@beta": "machine-two", "confirm_telemetry@alpha": True, "confirm_qualification@alpha": True,
                  "confirm_qualification@beta": True}
        code, text = self.run_steps(runner, ("qualification",), {"qualification": inputs}, confirmations={"qualification": True}, declared=(("beta", "implementation"),))
        self.assertNotEqual(0, code)
        self.assertEqual([], runner.of("qualification", "run"))          # QF-4b: nothing starts until every server's questions are answered
        self.assertEqual(1, len([command for command in runner.of("setup", "endpoint", "telemetry") if "--confirm" in command]))
        self.assertIn('"confirm_telemetry@beta"', text)


class KeyedAnswersFileTests(unittest.TestCase):
    def load(self, inputs: dict[str, Any]) -> sw.Answers:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "answers.json")
            path.write_text(json.dumps({"schema_version": "1.0", "inputs": {"qualification": inputs}}), encoding="utf-8")
            path.chmod(0o600)
            return sw.load_answers(path)

    def test_the_keyed_names_are_accepted(self) -> None:
        inputs = {"service_unit@model-a": "a.service", "system_service@model-a": True, "telemetry_machine@model-b.test": "example-machine",
                  "confirm_qualification@model-a": True, "confirm_telemetry@model-b": True}
        self.assertEqual(inputs, dict(self.load(inputs).inputs["qualification"]))

    def test_a_bad_keyed_name_is_refused(self) -> None:
        for key in ("service_unit@", "service_unit@Model", "service_unit@a b", "service_unit@a@b", "service_unit@-a", "service_unit@" + "a" * 64, "unit@alpha", "endpoint_id@alpha",
                    "model_host_ip@alpha", "have_code@alpha", "confirm_activation@alpha", "confirm_@alpha", "@alpha", "service_unit@alpha/../x", "service_unit @alpha"):
            with self.assertRaises(sw.WizardError, msg=key):
                self.load({key: "x"})

    def test_a_secret_like_keyed_name_is_still_refused(self) -> None:
        with self.assertRaises(sw.WizardError):
            self.load({"telemetry_machine@secret": "x", "telemetry_machine@token-a": "y"})


class ActivationTests(MoreServersFleetCase):
    def session(self, runner: FakeRunner, *, answers: sw.Answers | None, replies: Sequence[str] = ()) -> tuple[sw.Session, io.StringIO]:
        out = io.StringIO()
        queue = list(replies)
        session = sw.Session(steps=[step for step in steps_module.fleet_steps() if step.name == "activation"], look=sw.Look(styled=False), out=out, err=io.StringIO(),
                             state_root=self.root, runner=runner, answers=answers, interactive=answers is None, read_line=(lambda prompt: queue.pop(0)) if answers is None else None)
        self.declare(session, (("beta", "implementation,review"),))
        return session, out

    def qualified_world(self) -> FakeRunner:
        world = World(LOCAL_TWO)
        runner = FakeRunner(world)
        self.import_fleet(runner)
        world.qualified = {"alpha": ["implementation"], "beta": ["implementation", "review"]}
        return runner

    def test_the_plan_screen_lists_every_server_and_its_roles(self) -> None:
        runner = self.qualified_world()
        session, out = self.session(runner, answers=None, replies=["yes"])
        sw.run_wizard(session)
        text = out.getvalue()
        self.assertIn("Model server:     alpha, roles implementation", text)
        self.assertIn("Model server:     beta, roles implementation, review", text)
        self.assertLess(text.index("Nothing has been activated yet"), text.index("Model server:     alpha"))
        self.assertLess(text.index("Model server:     beta"), text.index("You are confirming"))
        self.assertTrue(runner.world.active)

    def test_an_answers_file_never_activates_several_servers_either(self) -> None:
        runner = self.qualified_world()
        session, out = self.session(runner, answers=sw.Answers(confirmations={"activation": True}, inputs={"activation": {"fleet_id": "fleet-1"}}))
        code = sw.run_wizard(session)
        self.assertNotEqual(0, code)
        self.assertIn("qualified, not active", out.getvalue())
        self.assertFalse(runner.world.active)
        self.assertEqual([], [command for command in runner.argv if command[:1] == ["fleet"] and command[1] in ACTIVATING])

    def test_a_server_that_is_not_qualified_stops_activation(self) -> None:
        runner = self.qualified_world()
        del runner.world.qualified["beta"]
        session, out = self.session(runner, answers=None, replies=["yes", "x"])
        sw.run_wizard(session)
        self.assertIn("not fully qualified", out.getvalue())
        self.assertIn("'beta'", out.getvalue())
        self.assertFalse(runner.world.active)


if __name__ == "__main__":
    unittest.main()
