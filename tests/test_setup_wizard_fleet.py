"""FC-41.1e1: the setup wizard's Fleet import and qualification steps (phase "Fleet and qualification and activation").

Two kinds of test.  The first use a fake command runner, to pin the argument lists the steps build, the explicit-true rule, the loopback-only rule
and the qualification fact.  The second run the REAL commands in a scratch controller root (a fake model server on a scratch loopback port, never
the live controller's port, no outside network, no qualification case ever runs) to pin that a forged record or answers file cannot make a step
look done, and to prove whether the wizard's own endpoint entry (identity "unspecified") passes the qualification preflight.
"""
from __future__ import annotations

import copy
import io
import json
import shutil
import sys
import tempfile
import unittest
from unittest import mock
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests import test_setup_wizard_models as models

FLEET_STEPS = ("fleet-import", "qualification")
DIGEST_A = "aa" * 32
DIGEST_B = "bb" * 32
WORDS_THAT_ACTIVATE = ("activate", "plan-activate", "confirm-activation", "--activate", "release-hold", "deactivate")
DRIVER = ("import shutil, sys\nfrom forgecommand import setup_wizard as sw\nsw.CommandRunner.executable = lambda self: [shutil.which('forgecommand', path=self.environment.get('PATH'))]   # FC-49b: the test's fake on its PATH\nfrom forgecommand.setup_wizard_steps import fleet_steps\n"
          "answers = sys.argv[3] or None\n"
          "sys.exit(sw.run_from_arguments(resume=sys.argv[2] == 'resume', answers_path=answers, plain=True, state_root=sys.argv[1], steps=fleet_steps()))\n")


def outcome(code: int, data: Any = None, stdout: str = "") -> sw.CommandOutcome:
    return sw.CommandOutcome(code, stdout, "", data)


NAMES = {"endpoint_id": "local-1", "fleet_id": "fleet-1", "deployment_profile_id": "deployment-1"}


def instant(moment: datetime) -> str:
    return moment.isoformat()


def listing(*records: dict[str, Any], digest: str = DIGEST_A, roles: Sequence[str] = ("implementation",), ready: Sequence[str] | None | bool = True) -> dict[str, Any]:
    """``ready`` True: the controller accepts every role (QF-3b); a list names the accepted roles; None leaves the field out."""
    entry: dict[str, Any] = {"endpoint_id": "local-1", "capability_id": "local-1", "roles": list(roles)}
    if ready is not None:
        entry["dispatch_ready_roles"] = list(roles) if ready is True else list(ready)    # type: ignore[arg-type]
    return {"fleet_id": "fleet-1", "manifest_digest": digest, "endpoints": [entry], "records": list(records)}


def good_record(**changes: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    record = {"qualification_id": "qual-1", "manifest_digest": DIGEST_A, "endpoint_id": "local-1", "capability_id": "local-1", "roles": ["implementation"],
              "result": "PASS", "observed_at": instant(now - timedelta(hours=1)), "expires_at": instant(now + timedelta(days=29)), "availability": "AVAILABLE"}
    record.update(changes)
    return record


class QualificationFactTests(unittest.TestCase):
    """The fact reads the controller's listing only; a record that is another manifest's, expired, failed or not counted by the controller is not a pass."""

    def fact(self, body: dict[str, Any]) -> sw.FactResult:
        return steps_module._qualification_fact(body, "local-1", datetime.now(UTC))

    def test_a_current_pass_bound_to_the_newest_manifest_is_done(self) -> None:
        self.assertTrue(self.fact(listing(good_record())).done)

    def test_another_manifest_digest_is_not_done(self) -> None:
        result = self.fact(listing(good_record(manifest_digest=DIGEST_B)))
        self.assertFalse(result.done)
        self.assertIn("implementation", result.reason)

    def test_an_expired_record_is_not_done_even_if_it_claims_to_be_available(self) -> None:
        result = self.fact(listing(good_record(expires_at=instant(datetime.now(UTC) - timedelta(seconds=1)))))
        self.assertFalse(result.done)

    def test_a_record_from_the_future_a_fail_and_an_uncounted_pass_are_not_done(self) -> None:
        now = datetime.now(UTC)
        self.assertFalse(self.fact(listing(good_record(observed_at=instant(now + timedelta(hours=1))))).done)
        self.assertFalse(self.fact(listing(good_record(result="FAIL", availability="UNAVAILABLE"))).done)
        self.assertFalse(self.fact(listing(good_record(availability="UNAVAILABLE"))).done)
        self.assertFalse(self.fact(listing(good_record(endpoint_id="other"))).done)
        self.assertFalse(self.fact(listing(good_record(expires_at="not a time"))).done)

    def test_every_role_of_the_endpoint_needs_its_own_pass(self) -> None:
        body = listing(good_record(), roles=("implementation", "review"))
        result = self.fact(body)
        self.assertFalse(result.done)
        self.assertIn("review", result.reason)
        body["records"].append(good_record(qualification_id="qual-2", roles=["review"]))
        self.assertTrue(self.fact(body).done)

    def test_a_record_the_controller_would_not_accept_for_dispatch_is_not_done(self) -> None:
        result = self.fact(listing(good_record(), ready=[]))
        self.assertFalse(result.done)
        self.assertIn("would not accept", result.reason)
        self.assertIn("implementation", result.reason)

    def test_a_listing_without_the_dispatch_field_or_with_a_wrong_type_is_not_done(self) -> None:
        result = self.fact(listing(good_record(), ready=None))
        self.assertFalse(result.done)
        self.assertIn("could not confirm", result.reason)
        body = listing(good_record())
        body["endpoints"][0]["dispatch_ready_roles"] = "implementation"
        self.assertFalse(self.fact(body).done)

    def test_unreadable_answers_are_not_done(self) -> None:
        for body in (None, {}, {"manifest_digest": DIGEST_A}, {"manifest_digest": DIGEST_A, "records": [], "endpoints": []}, "text"):
            self.assertFalse(self.fact(body).done)    # type: ignore[arg-type]


class FakeFleetRunner(sw.CommandRunner):
    """Records every argument list.  The Fleet lives in memory; ``fleet import`` stores the draft's digest."""

    def __init__(self, url: str = "http://127.0.0.1:8123/v1", records: list[dict[str, Any]] | None = None) -> None:
        super().__init__(env={"PATH": ""})
        self.argv: list[list[str]] = []
        self.url = url
        self.imported: str | None = None
        self.records = records if records is not None else []
        self.drafted: dict[str, Any] | None = None
        self.found: dict[str, Any] = {"unit": "model.service", "system": True, "container": None, "unchanged": False}   # what ``setup endpoint telemetry --local --plan`` says
        self.found_refusal: str | None = None

    def local_plan(self, command: Sequence[str]) -> sw.CommandOutcome:
        if self.found_refusal is not None:
            return outcome(1, {"error": {"code": "SETUP_ENDPOINT_LOOKUP", "message": self.found_refusal}})
        if "--plan" not in command:
            return outcome(0, {"status": "TELEMETRY_SET"})
        box, unit = self.found["container"], self.found["unit"]
        sentence = (f"The model server runs in the container {box}, which the system service {unit} runs in the foreground." if box else f"The model server is run by the system service {unit}.")
        return outcome(4, {"status": "PLAN", "digest": "cd" * 32, "sentence": sentence, "changes": {"qualification_service_units": {"before": None, "after": {"unit": unit, "system": True}}}, **self.found})

    def draft(self, command: Sequence[str]) -> dict[str, Any]:
        fleet_id = command[command.index("--fleet-id") + 1]
        payload = {"fleet_id": fleet_id, "deployment_profile_id": command[command.index("--deployment-profile-id") + 1], "network": "LOOPBACK",
                   "endpoints": [{"endpoint_id": "local-1", "url": self.url, "model": "example-model", "roles": ["implementation"]}]}
        return {"object_id": fleet_id, "payload": payload, "payload_sha256": DIGEST_A, "schema_version": "1.0"}

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        assert secret is None and not any(item in ("--yes", "-y") for item in command), command
        if command[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": "local-1", "url": self.url}]})
        if command[:3] == ["setup", "endpoint", "telemetry"] and "--local" in command:
            return self.local_plan(command)
        if command[:1] == ["doctor"]:
            return outcome(0, {"checks": [{"check_id": "inference.network_policy", "status": "HEALTHY", "evidence": {"disabled_endpoints": [], "disabled_endpoint_names": []}}]})
        if command[:2] == ["fleet", "list"]:
            fleets = [] if self.imported is None else [{"fleet_id": "fleet-1", "manifest_digest": self.imported, "versions": 1, "state": "INACTIVE"}]
            return outcome(0, {"active_fleet_id": None, "fleets": fleets})
        if command[:2] == ["fleet", "status"]:
            payload = (self.drafted or {}).get("payload", {})
            return outcome(0, {"fleet_id": command[command.index("--fleet-id") + 1], "deployment_profile_id": payload.get("deployment_profile_id", "local-1"),
                               "capabilities": {"implementation": {"endpoint_id": "local-1"}}})
        if command[:2] == ["fleet", "check-id"]:
            return outcome(0, {"fleet_id": command[2], "available": True, "state": "UNUSED", "message": "free"})
        if command[:2] == ["fleet", "draft"]:
            self.drafted = self.draft(command)
            return outcome(0, self.drafted, stdout=json.dumps(self.drafted))
        if command[:2] == ["fleet", "import"]:
            assert as_json and not answer_yes
            body = json.loads(Path(command[command.index("--manifest") + 1]).read_text())
            self.imported = body["payload_sha256"]
            return outcome(0, {"fleet_id": body["object_id"]})
        if command[:2] == ["qualification", "list"]:
            return outcome(0, listing(*self.records))
        if command[:2] == ["qualification", "run"]:
            return outcome(0, None)
        if command[:2] == ["agent-tool", "status"]:          # read before a Fleet qualification: no candidate agent tool here
            return outcome(0, {"candidate": {"status": "HEALTHY", "reason": "The agent tool is qualified."}})
        if command == ["status"]:
            return outcome(0, {"paused": True, "workers_drain": True, "emergency_stop": False})
        raise AssertionError(f"unexpected command {command}")

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        self.argv.append(list(args))
        return outcome(0, None)


class FakeFleetTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_steps(self, runner: FakeFleetRunner, *, confirmations: dict[str, bool], inputs: dict[str, dict[str, str | int | bool]] | None = None,
                  names: Sequence[str] = FLEET_STEPS) -> tuple[int, str]:
        out = io.StringIO()
        answers = sw.Answers(confirmations=confirmations, inputs=inputs or {})
        steps = [step for step in steps_module.fleet_steps() if step.name in names]
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner, answers=answers, interactive=False)
        return sw.run_wizard(session), out.getvalue()

    def assert_never_activates(self, runner: FakeFleetRunner) -> None:
        for command in runner.argv:
            self.assertNotIn("--yes", command)
            self.assertNotIn("-y", command)
            for word in WORDS_THAT_ACTIVATE:
                self.assertNotIn(word, command, command)

    def test_the_steps_are_registered_after_the_model_steps_in_their_phase(self) -> None:
        steps = sw.ordered_steps(sw.default_steps())
        names = [step.name for step in steps]
        self.assertEqual(["fleet-import", "qualification", "activation", "requalify-activate", "agent-tool", "model-jobs"], names[-6:])
        self.assertLess(names.index("model-connection"), names.index("fleet-import"))
        self.assertEqual({"Fleet and qualification and activation"}, {step.phase for step in steps[-6:]})
        self.assertEqual("Fleet and qualification and activation", sw.PHASES[-1])

    def test_answers_mode_imports_only_with_an_explicit_true(self) -> None:
        inputs = {"fleet-import": NAMES}
        runner = FakeFleetRunner()
        code, text = self.run_steps(runner, confirmations={"fleet-import": False}, inputs=inputs, names=("fleet-import",))
        self.assertNotEqual(0, code)
        self.assertIn("does not say true to apply", text)
        self.assertIn("setup wizard --resume", text)
        self.assertEqual([], [command for command in runner.argv if command[:2] == ["fleet", "import"]])
        self.assertIsNone(runner.imported)
        code, _text = self.run_steps(runner, confirmations={}, inputs=inputs, names=("fleet-import",))        # a missing confirmation is not a yes
        self.assertNotEqual(0, code)
        self.assertEqual([], [command for command in runner.argv if command[:2] == ["fleet", "import"]])
        runner = FakeFleetRunner()
        code, text = self.run_steps(runner, confirmations={"fleet-import": True}, inputs=inputs, names=("fleet-import",))
        self.assertIn("Done: Fleet 'fleet-1' is imported", text)          # the whole run still says "not complete": D6's result screen is slice e2
        imports = [command for command in runner.argv if command[:2] == ["fleet", "import"]]
        self.assertEqual(1, len(imports))
        manifest = Path(imports[0][imports[0].index("--manifest") + 1])
        self.assertEqual(self.root, manifest.parent)
        self.assertEqual(0o600, manifest.stat().st_mode & 0o777)
        self.assertEqual(DIGEST_A, json.loads(manifest.read_text())["payload_sha256"])
        self.assertIn("--actor", imports[0])
        self.assertIn("--reason", imports[0])
        self.assert_never_activates(runner)

    def test_the_import_fact_follows_the_draft_the_current_configuration_gives(self) -> None:
        runner = FakeFleetRunner()
        runner.imported = DIGEST_B          # an older version: the model server or its roles changed since
        code, text = self.run_steps(runner, confirmations={"fleet-import": True}, inputs={"fleet-import": NAMES}, names=("fleet-import",))
        self.assertIn("Done: Fleet 'fleet-1' is imported", text)
        self.assertIn("Not done: The newest imported version of Fleet 'fleet-1' differs from the Fleet the current configuration", text)
        self.assertEqual(DIGEST_A, runner.imported)

    def test_qualification_runs_only_after_a_yes_for_a_loopback_endpoint_and_never_activates(self) -> None:
        inputs = {"qualification": NAMES}
        runner = FakeFleetRunner()
        runner.imported = DIGEST_A
        code, text = self.run_steps(runner, confirmations={"qualification": False}, inputs=inputs, names=("qualification",))
        self.assertNotEqual(0, code)
        self.assertEqual([], [command for command in runner.argv if command[:2] == ["qualification", "run"]])
        runs_before = len(runner.argv)
        code, text = self.run_steps(runner, confirmations={"qualification": True}, inputs=inputs, names=("qualification",))
        runs = [command for command in runner.argv[runs_before:] if command[:2] == ["qualification", "run"]]
        self.assertEqual(1, len(runs), text)
        run = runs[0]
        self.assertEqual("local-1", run[run.index("--endpoint") + 1])
        self.assertEqual("fleet-1", run[run.index("--fleet-id") + 1])
        self.assertEqual("model.service", run[run.index("--service-unit") + 1])
        self.assertIn("--system-service", run)
        self.assertNotEqual(0, code)          # the run's exit is not the fact: with no record in the controller's listing the step is still not done
        self.assertIn("Failed", text)
        self.assert_never_activates(runner)

    def test_a_pass_in_the_controllers_listing_is_what_makes_the_step_done(self) -> None:
        runner = FakeFleetRunner(records=[good_record()])
        runner.imported = DIGEST_A
        code, text = self.run_steps(runner, confirmations={}, inputs={"qualification": NAMES}, names=("qualification",))
        self.assertIn("Done: The model server 'local-1' is qualified", text)
        self.assertEqual([], [command for command in runner.argv if command[:2] == ["qualification", "run"]])
        runner = FakeFleetRunner(records=[good_record(manifest_digest=DIGEST_B)])
        code, text = self.run_steps(runner, confirmations={}, inputs={"qualification": NAMES}, names=("qualification",))
        self.assertNotEqual(0, code)
        self.assertIn("Not done", text)


class FleetWorld(models.RealWorld):
    """The real commands in a scratch controller root, with the repository files the controller needs to open a database."""

    def setUp(self) -> None:
        super().setUp()
        for name in ("repositories.json", "policies.json", "retry-policy.json"):
            shutil.copy(models.ROOT / "config" / name, self.controller_root / "config" / name)

    def declare_endpoint(self) -> None:
        url = f"http://127.0.0.1:{self.port}/v1"
        code, data, words = self.command("setup", "endpoint", "add", "local-1", "--url", url, "--context-capacity", "65536", "--max-output-tokens", "8192", "--developer-role", "yes", "--plan")
        self.assertEqual(4, code, words)
        code, _data, words = self.command("setup", "endpoint", "add", "local-1", "--url", url, "--context-capacity", "65536", "--max-output-tokens", "8192", "--developer-role", "yes", "--confirm", data["digest"])
        self.assertEqual(0, code, words)

    def forge_fleet_record(self) -> None:
        self.state_root.mkdir(exist_ok=True, mode=0o700)
        record = {"schema_version": "1.0", "reached_step": "qualification", "steps": {name: {"input_digest": "0" * 64} for name in FLEET_STEPS}}
        (self.state_root / "wizard.json").write_text(json.dumps(record))
        (self.state_root / "wizard.json").chmod(0o600)

    def wizard_fleet(self, answers: Path, *, resume: bool) -> tuple[int, str]:
        done = models.subprocess.run([sys.executable, "-c", DRIVER, str(self.state_root), "resume" if resume else "start", str(answers)], env=self.env(), cwd=self.base,
                                     capture_output=True, text=True, timeout=300, stdin=models.subprocess.DEVNULL)
        return done.returncode, done.stdout + done.stderr

    def assert_never_activates(self) -> None:
        self.assert_no_yes_flag()
        for command in self.argv_words():
            for word in WORDS_THAT_ACTIVATE:
                self.assertNotIn(word, command, command)

    def fleet_answers(self, confirmations: dict[str, bool]) -> Path:
        return self.write_answers({"fleet-import": {"endpoint_id": "local-1", "fleet_id": "fleet-1", "deployment_profile_id": "deployment-1"},
                                   "qualification": {"endpoint_id": "local-1", "fleet_id": "fleet-1", "deployment_profile_id": "deployment-1", "service_unit": "scratch-model.service"}},
                                  confirmations)

    def import_fleet(self) -> dict[str, Any]:
        code, draft, words = self.command("fleet", "draft", "--fleet-id", "fleet-1", "--deployment-profile-id", "deployment-1", "--endpoint", "local-1")
        self.assertEqual(0, code, words)
        path = self.base / "draft.json"
        path.write_text(json.dumps(draft))
        code, _data, words = self.command("fleet", "import", "--manifest", str(path), "--actor", "tester", "--reason", "scratch")
        self.assertEqual(0, code, words)
        return draft


class ForgedStateTests(FleetWorld):
    def test_a_forged_record_and_answers_without_a_true_cannot_make_the_fleet_look_imported(self) -> None:
        self.declare_endpoint()
        self.forge_fleet_record()
        code, text = self.wizard_fleet(self.fleet_answers({"fleet-import": False, "qualification": False}), resume=True)
        self.assertNotEqual(0, code)
        self.assertIn("Not done: The controller has no database yet, so no Fleet has been imported.", text)
        self.assertIn("does not say true to apply", text)
        self.assertNotIn("Done:", text)
        self.assertFalse((self.controller_root / ".runtime" / "state" / "controller.sqlite3").exists())      # nothing was imported or created
        self.assert_never_activates()

    def test_a_true_imports_the_fleet_and_a_forged_record_still_does_not_qualify_it(self) -> None:
        self.declare_endpoint()
        self.forge_fleet_record()
        code, text = self.wizard_fleet(self.fleet_answers({"fleet-import": True, "qualification": True}), resume=True)
        self.assertNotEqual(0, code)
        self.assertIn("Done: Fleet 'fleet-1' is imported", text)
        saved = self.state_root / "fleet-fleet-1.json"
        self.assertEqual(0o600, saved.stat().st_mode & 0o777)
        _code, data, words = self.command("fleet", "list")
        self.assertEqual(["fleet-1"], [item["fleet_id"] for item in data["fleets"]], words)
        self.assertEqual(json.loads(saved.read_text())["payload_sha256"], data["fleets"][0]["manifest_digest"])
        # the qualification step ran the real command, which refused before any case (no repository to take a policy profile from); the record says nothing
        self.assertIn("Not done: No passing, unexpired qualification for the newest version of the Fleet covers the role(s): implementation.", text)
        self.assertIn("The command said:", text)
        self.assertIn("NO_POLICY_PROFILE", text)
        self.assertIn("Failed: The qualification did not pass", text)
        _code, data, words = self.command("qualification", "list", "--fleet-id", "fleet-1")
        self.assertEqual([], data["records"], words)
        runs = [command for command in self.argv_words() if command[:2] == ["qualification", "run"]]
        self.assertEqual(1, len(runs))
        self.assertNotIn("--activate", runs[0])
        self.assert_never_activates()

    def test_a_second_import_after_the_server_changes_is_needed_and_the_old_fleet_is_not_believed(self) -> None:
        self.declare_endpoint()
        self.import_fleet()
        config = json.loads(self.config.read_text())
        config["inference_endpoints"]["endpoints"][0]["context_capacity"] = 8192          # the declared server changed after the import
        self.config.write_text(json.dumps(config))
        code, text = self.wizard_fleet(self.fleet_answers({"fleet-import": False}), resume=False)
        self.assertNotEqual(0, code)
        self.assertIn("Not done: The newest imported version of Fleet 'fleet-1' differs from the Fleet the current configuration of 'local-1' gives (the model server). Importing records a new version.", text)


class PreflightIdentityTests(FleetWorld):
    def test_the_wizards_endpoint_entry_passes_every_identity_check_of_the_qualification_preflight(self) -> None:
        """The d1 entry records provider, build and resource profile as ``unspecified``.  `fleet draft` (which applies the same identity check) accepts it, and the
        real `qualification run` gets past the identity, manifest, role and suite checks: the only refusal is the empty repository registry of this scratch root."""
        self.declare_endpoint()
        self.import_fleet()
        code, data, words = self.command("qualification", "run", "--endpoint", "local-1", "--fleet-id", "fleet-1", "--service-unit", "scratch-model.service", "--actor", "tester",
                                         "--reason", "scratch")
        self.assertEqual(1, code, words)
        self.assertEqual("NO_POLICY_PROFILE", data["error"]["code"], words)
        for early in ("ENDPOINT_IDENTITY_INCOMPLETE", "RUNTIME_IDENTITY_MISMATCH", "FLEET_NOT_IMPORTED", "ENDPOINT_NOT_IN_FLEET", "ROLE_NOT_REQUIRED_BY_FLEET"):
            self.assertNotIn(early, words)
        entry = json.loads(self.config.read_text())["inference_endpoints"]["endpoints"][0]
        self.assertEqual("unspecified", entry["provider"])
        self.assertEqual("unspecified", entry["build"])


class ControllerFactTests(FleetWorld):
    """`qualification list` against a real database holding records written directly into the ledger (no case runs)."""

    def record(self, qualification_id: str, manifest_digest: str, *, observed: datetime, expires: datetime, result: str = "PASS", build: str | None = None,
               tool_sha: str | None = None) -> None:
        from forgecommand.controller import Controller
        from forgecommand.environment_contracts import QualificationRecord, payload_sha256
        from forgecommand.build_identity import controller_build
        _code, draft, _words = self.command("fleet", "draft", "--fleet-id", "fleet-1", "--deployment-profile-id", "deployment-1", "--endpoint", "local-1")
        entry = draft["payload"]["endpoints"][0]
        payload = {
            "qualification_id": qualification_id, "manifest_digest": manifest_digest, "deployment_profile_id": "deployment-1", "capability_id": entry["capability_id"],
            "endpoint_id": entry["endpoint_id"], "provider": entry["provider"], "model": entry["model"], "build": entry["build"], "catalog_digest": entry["catalog_digest"],
            "config_digest": entry["config_digest"], "harness_digest": entry["harness_digest"], "roles": list(entry["roles"]), "tier": entry["tier"], "context": entry["context"],
            "max_output": entry["max_output"], "slots": entry["slots"], "resource_profile": entry["resource_profile"], "supports_developer_role": entry["supports_developer_role"],
            "supports_multiple_system_messages": entry["supports_multiple_system_messages"], "kind": "QUICK", "suite_id": "forgecommand-quick",
            "suite_version": draft["payload"]["activation_policy"]["required_suites"][0]["suite_version"], "evidence_location": "local:qualification/scratch",
            "evidence_digest": "c" * 64, "observed_at": instant(observed), "expires_at": instant(expires), "result": result, "actor": "tester",
            "telemetry": {"oom": False, "restart_count": 0, "latency_ms": 1, "swap_delta_bytes": 0}, "controller_build": build or controller_build(),
        }
        # FC-48f1: the scratch root runs the default ACP transport, and activation accepts only a record naming a stored agent tool for it.
        from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
        from forgecommand.runtime.agent_tool_store import AgentToolStore
        program = Path(self.controller_root).parent / "scratch-agent-program"
        program.write_bytes(b"#!/bin/sh\nexit 0\n")
        program.chmod(0o755)
        stored = AgentToolStore(Path(self.controller_root)).store(program, adapter_id=RUNTIME_ADAPTER_ID, version="example-agent/0.0.0")
        payload["agent_tool"] = {"adapter_id": RUNTIME_ADAPTER_ID, "version": stored.version, "sha256": tool_sha or stored.sha256}
        item = QualificationRecord.from_object({"schema_version": "1.0", "object_id": qualification_id, "payload": copy.deepcopy(payload), "payload_sha256": payload_sha256(payload)})
        controller = Controller.from_root(self.controller_root)
        controller.contract_ledger.append_qualification(item, actor="tester", reason="scratch")
        return None

    def listed(self) -> dict[str, Any]:
        code, data, words = self.command("qualification", "list", "--fleet-id", "fleet-1")
        self.assertEqual(0, code, words)
        return data

    def fact(self) -> sw.FactResult:
        return steps_module._qualification_fact(self.listed(), "local-1", datetime.now(UTC))

    def check_dispatch_refused(self, **changes: Any) -> None:
        self.declare_endpoint()
        first = self.import_fleet()
        now = datetime.now(UTC)
        self.record("qual-refused", first["payload_sha256"], observed=now - timedelta(hours=1), expires=now + timedelta(days=29), **changes)
        data = self.listed()
        self.assertEqual("AVAILABLE", data["records"][0]["availability"])    # the old check alone would accept it
        self.assertEqual([], data["endpoints"][0]["dispatch_ready_roles"])
        result = self.fact()
        self.assertFalse(result.done)
        self.assertIn("would not accept", result.reason)

    def test_a_record_from_another_controller_build_is_listed_but_not_dispatch_ready(self) -> None:
        self.check_dispatch_refused(build="0" * 64)

    def test_a_record_whose_agent_tool_copy_is_missing_is_not_dispatch_ready(self) -> None:
        self.check_dispatch_refused(tool_sha="e" * 64)

    def test_a_record_for_another_runtime_adapter_is_not_dispatch_ready(self) -> None:
        self.declare_endpoint()
        first = self.import_fleet()
        now = datetime.now(UTC)
        self.record("qual-adapter", first["payload_sha256"], observed=now - timedelta(hours=1), expires=now + timedelta(days=29))
        from forgecommand import qualification_run
        from forgecommand.config import Settings
        from forgecommand.controller import Controller
        controller = Controller.from_root(self.controller_root, read_only=True)
        manifest = controller.fleet_lifecycle._fleet("fleet-1", None)
        entry = manifest.envelope.payload["endpoints"][0]
        settings = Settings.from_root(Path(self.controller_root))

        def ask() -> dict[str, str]:
            return qualification_run.dispatch_ready_roles(settings, manifest, entry, "local-1", list(entry["roles"][:1]), now=now)

        self.assertTrue(ask())
        with mock.patch.object(qualification_run, "runtime_adapter_of", return_value="another-adapter"):
            self.assertEqual({}, ask())

    def test_a_dispatch_grade_record_is_listed_ready_and_the_server_is_skipped(self) -> None:
        self.declare_endpoint()
        first = self.import_fleet()
        now = datetime.now(UTC)
        self.assertEqual([], self.listed()["endpoints"][0]["dispatch_ready_roles"])
        self.record("qual-ok", first["payload_sha256"], observed=now - timedelta(hours=1), expires=now + timedelta(days=29))
        data = self.listed()
        self.assertEqual(sorted(data["endpoints"][0]["roles"]), data["endpoints"][0]["dispatch_ready_roles"])
        self.assertTrue(self.fact().done)

    def test_the_controllers_listing_separates_a_current_pass_from_an_expired_one_and_another_manifest(self) -> None:
        self.declare_endpoint()
        first = self.import_fleet()
        now = datetime.now(UTC)
        self.record("qual-expired", first["payload_sha256"], observed=now - timedelta(days=40), expires=now - timedelta(days=10))
        data = self.listed()
        self.assertEqual("UNAVAILABLE", data["records"][0]["availability"])
        self.assertFalse(self.fact().done)                                           # an expired record is not a pass
        self.record("qual-current", first["payload_sha256"], observed=now - timedelta(hours=1), expires=now + timedelta(days=29))
        result = self.fact()
        self.assertTrue(result.done, result.reason)
        # a new version of the Fleet (another manifest digest): the record of the old one does not carry over
        config = json.loads(self.config.read_text())
        config["inference_endpoints"]["endpoints"][0]["context_capacity"] = 8192
        self.config.write_text(json.dumps(config))
        code, second, words = self.command("fleet", "draft", "--fleet-id", "fleet-1", "--deployment-profile-id", "deployment-1", "--endpoint", "local-1")
        self.assertEqual(0, code, words)
        self.assertNotEqual(first["payload_sha256"], second["payload_sha256"])
        path = self.base / "second.json"
        path.write_text(json.dumps(second))
        code, _data, words = self.command("fleet", "import", "--manifest", str(path), "--actor", "tester", "--reason", "scratch")
        self.assertEqual(0, code, words)
        data = self.listed()
        self.assertEqual(second["payload_sha256"], data["manifest_digest"])
        self.assertEqual([], data["records"])
        self.assertFalse(self.fact().done)
        # even a listing that wrongly carried the old record is refused by the fact itself
        data["records"] = [{**good_record(manifest_digest=first["payload_sha256"]), "endpoint_id": "local-1"}]
        self.assertFalse(steps_module._qualification_fact(data, "local-1", datetime.now(UTC)).done)


if __name__ == "__main__":
    unittest.main()


REFUSAL = ("inference endpoint URL is plain HTTP off loopback, so it is disabled and nothing is sent to it: plain HTTP needs inference_network_policy.allow_plain_http "
           "set to true, a 64-hex acknowledgement and \"insecure_network\": true together, or the endpoint must use https:// with a matching tls entry")


class ChoiceRunner(FakeFleetRunner):
    """Three declared servers: one entered in this run, one from an earlier run's imported Fleet, one the inference policy refuses."""

    def __init__(self, *, servers: Sequence[str] = ("new-1", "old-1", "refused-1"), policy: Any = "ok", aliases: Sequence[str] = ()) -> None:
        super().__init__()
        self.aliases = list(aliases)
        self.servers = list(servers)
        self.policy = policy

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        if command[:3] == ["setup", "endpoint", "list"]:
            self.argv.append(command)
            return outcome(0, {"endpoints": [{"endpoint_id": name, "url": f"http://127.0.0.1:{8123 + index}/v1"} for index, name in enumerate(self.servers)]})
        if command[:1] == ["doctor"]:
            if self.policy is None:
                return outcome(1, {"error": {"code": "DOCTOR_UNAVAILABLE", "message": "no controller"}})
            if self.policy == "nofield":
                return outcome(0, {"checks": [{"check_id": "inference.network_policy", "status": "HEALTHY", "evidence": {"policy": None}}]})
            disabled = [{"name": "refused-1", "reason": REFUSAL}] if "refused-1" in self.servers else []
            names = ["refused-1", *self.aliases] if disabled else []
            return outcome(1, {"checks": [{"check_id": "inference.network_policy", "status": "DEGRADED", "evidence": {"disabled_endpoints": disabled, "disabled_endpoint_names": names}}]})
        if command[:2] == ["fleet", "list"]:
            return outcome(0, {"active_fleet_id": None, "fleets": [{"fleet_id": "fleet-old", "manifest_digest": DIGEST_A, "versions": 1, "state": "INACTIVE"}]})
        if command[:2] == ["fleet", "status"]:
            return outcome(0, {"fleet_id": "fleet-old", "deployment_profile_id": "deploy-old", "capabilities": {"implementation": {"endpoint_id": "old-1"}, "review": {"endpoint_id": "refused-1"}}})
        return super().capture(args, secret=secret, answer_yes=answer_yes, as_json=as_json)


class QualificationChoiceTests(unittest.TestCase):
    def pick(self, runner: ChoiceRunner, replies: list[str], *, entered: str = "new-1") -> tuple[str, str]:
        found: list[str] = []
        feed = iter(replies)

        def read_line(_prompt: str) -> str:
            try:
                return next(feed)
            except StopIteration:
                raise EOFError from None

        def act(context: sw.StepContext) -> None:
            context.offer(steps_module._ENTERED_PREFIX + entered, "yes")
            endpoint, _fleet, _profile, why = steps_module._fleet_inputs(context, qualify=True)
            found.append(why or endpoint)

        step = sw.Step(name="probe", title="probe", phase=steps_module.MODELS_PHASE, check=lambda _context: sw.FactResult(bool(found), "not yet"), act=act)
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as root:
            session = sw.Session(steps=[step], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=Path(root), runner=runner, answers=None, interactive=True, read_line=read_line)
            sw.run_wizard(session)
        return (found[0] if found else ""), out.getvalue()

    def test_each_listed_server_says_where_it_came_from(self) -> None:
        _chosen, text = self.pick(ChoiceRunner(), ["2"])
        self.assertIn("1) new-1 (added just now; not the primary; not in any Fleet)", text)
        self.assertIn("2) old-1 (not the primary; in Fleet fleet-old)", text)

    def test_a_server_the_policy_refuses_is_left_out_with_a_count_and_the_reason(self) -> None:
        chosen, text = self.pick(ChoiceRunner(), ["2"])
        self.assertEqual("old-1", chosen)
        self.assertEqual([], [line for line in text.splitlines() if line.strip().startswith(("1)", "2)", "3)")) and "refused-1" in line])
        self.assertNotIn("3)", text)
        self.assertIn("1 model server left out because the inference policy refuses it", text)

    def test_an_unreadable_policy_fails_closed_and_says_so(self) -> None:
        chosen, text = self.pick(ChoiceRunner(policy=None), [])
        self.assertIn("inference policy could not be read", chosen)
        self.assertNotIn("1)", text)

    def test_a_second_name_for_a_refused_url_is_refused_too(self) -> None:
        chosen, text = self.pick(ChoiceRunner(servers=("new-1", "old-1", "refused-1", "alias-1"), aliases=("alias-1",)), ["2"])
        self.assertEqual("old-1", chosen)
        self.assertNotIn("alias-1", text.split("Which model server")[-1].split("left out")[0])
        self.assertIn("2 model servers left out", text)
        code, said = self.run_qualification(ChoiceRunner(servers=("new-1", "alias-1", "refused-1"), aliases=("alias-1",)), "alias-1")
        self.assertNotEqual(0, code)
        self.assertEqual(1, said.count("Next:"), said)

    def test_no_policy_with_a_remote_server_leaves_it_out(self) -> None:
        class NoPolicy(ChoiceRunner):
            def capture(self, args, **kw):
                if list(args)[:1] == ["doctor"]:
                    names = ["refused-1"]
                    return outcome(1, {"checks": [{"check_id": "inference.network_policy", "status": "DEGRADED",
                                                   "evidence": {"policy": None, "disabled_endpoints": [{"name": "refused-1", "reason": "must be loopback HTTP"}], "disabled_endpoint_names": names}}]})
                return super().capture(args, **kw)
        chosen, text = self.pick(NoPolicy(), ["2"])
        self.assertEqual("old-1", chosen)
        self.assertNotIn("3)", text)
        code, said = self.run_qualification(NoPolicy(), "refused-1")
        self.assertNotEqual(0, code)
        self.assertEqual(1, said.count("Next:"), said)

    def test_a_doctor_answer_without_the_field_fails_closed_with_one_cause_and_one_next(self) -> None:
        runner = ChoiceRunner(policy="nofield")
        chosen, _text = self.pick(runner, [])
        self.assertIn("inference policy could not be read", chosen)
        code, said = self.run_qualification(runner, "new-1")
        self.assertNotEqual(0, code)
        self.assertEqual(1, said.count("could not be read"), said)
        self.assertEqual(1, said.count("Next:"), said)
        self.assertEqual([], [command for command in runner.argv if command[:2] == ["qualification", "run"]])

    def run_qualification(self, runner: ChoiceRunner, endpoint: str) -> tuple[int, str]:
        out = io.StringIO()
        answers = sw.Answers(confirmations={"qualification": True}, inputs={"qualification": {"endpoint_id": endpoint, "fleet_id": "fleet-old", "deployment_profile_id": "deploy-old"}})
        step = next(item for item in steps_module.fleet_steps() if item.name == "qualification")
        with tempfile.TemporaryDirectory() as root:
            session = sw.Session(steps=[step], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=Path(root), runner=runner, answers=answers, interactive=False)
            return sw.run_wizard(session), out.getvalue()

    def test_a_policy_refusal_prints_its_cause_once_with_one_next_that_names_another_server(self) -> None:
        runner = ChoiceRunner()
        code, text = self.run_qualification(runner, "refused-1")
        self.assertNotEqual(0, code)
        self.assertEqual(1, text.count("is plain HTTP off loopback"), text)
        self.assertEqual(1, text.count("Next:"), text)
        self.assertNotIn("Where it stands", text)
        self.assertNotIn("one of two ways", text)
        self.assertIn("pick 'new-1' by its id", text)
        self.assertEqual([], [command for command in runner.argv if command[:2] == ["qualification", "run"]])

    def test_a_refused_only_server_gets_one_fix_and_no_other_server_is_named(self) -> None:
        code, text = self.run_qualification(ChoiceRunner(servers=("refused-1",)), "refused-1")
        self.assertNotEqual(0, code)
        self.assertEqual(1, text.count("Next:"), text)
        self.assertNotIn("by its id", text)
        self.assertEqual(1, text.count("is plain HTTP off loopback"), text)
