"""FC-46g: the setup wizard qualifies a model server that runs on another machine (fake command runner; nothing is contacted, nothing runs)."""
from __future__ import annotations

import io
import re
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_fleet import DIGEST_A, NAMES, FakeFleetRunner, outcome

PLAN_DIGEST = "cd" * 32
REMOTE_URL = "http://192.168.1.20:8000/v1"
INPUTS = {"qualification": {**NAMES, "telemetry_machine": "example-machine", "model_host_ip": "192.168.1.20"}}
LISTEN = "192.168.1.10:9443"


class RemoteRunner(FakeFleetRunner):
    def __init__(self, *, plan_code: int = 4, apply_code: int = 0, home: str = "") -> None:
        super().__init__(url=REMOTE_URL)
        unit = Path(home, ".config", "systemd", "user", "forgecommand-workstation.service")
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text(f"[Service]\nExecStart=/x/forgecommand serve --worker-listen {LISTEN} --worker-name 192.168.1.10\n", encoding="utf-8")
        self._env = {"PATH": "", "HOME": home}
        self.enrolled = True
        self.granted = True
        self.imported = DIGEST_A
        self.plan_code = plan_code
        self.apply_code = apply_code
        self.services: list[dict] = [{"name": "model-a", "unit": "model-a.service", "scope": "user", "endpoint": "local-1", "active": "active"}]
        self.observe: sw.CommandOutcome | None = None       # None: the server serves the configured model
        self.granted_at: object = "2030-01-01T00:00:00+00:00"         # FC-44j2c: the wizard uses only a report received after the grant
        self.last_report_at: object = "2030-01-01T00:01:00+00:00"

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        if command[:3] == ["setup", "endpoint", "telemetry"]:
            self.argv.append(command)
            if "--plan" in command:
                if self.plan_code != 4:
                    return outcome(1, {"error": {"code": "SETUP_ENDPOINT_UNKNOWN", "message": "No model server is configured."}})
                return outcome(4, {"status": "PLAN", "digest": PLAN_DIGEST, "changes": {"qualification_service_units": {"before": None, "after": {"machine": "example-machine", "service": "model-a"}}}})
            return outcome(self.apply_code, {"status": "TELEMETRY_SET"})
        if command[:3] == ["setup", "endpoint", "tls"]:         # ECO-D-071: the real verb: no --front and no record is FRONT_MISSING; with --front the plan succeeds (the first time: no live check), a bad form is FRONT_FORM
            self.argv.append(command)
            if "--front" not in command:
                return outcome(1, {"error": {"code": "SETUP_ENDPOINT_FRONT_MISSING", "message": "No front is recorded. Nothing was changed. Next: give --front."}})
            front = command[command.index("--front") + 1]
            if not re.fullmatch(r"(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]):\d{1,5}", front):
                return outcome(1, {"error": {"code": "SETUP_ENDPOINT_FRONT_FORM", "message": "--front is not a literal address and port. Nothing was changed. Next: write it as 10.42.0.10:8443."}})
            if "--plan" in command:
                return outcome(4, {"status": "PLAN", "digest": "c" * 64, "live_check": False, "changes": {"endpoints": {"before": {"url": self.url}, "after": {"url": f"https://{front}/v1"}}}})
            return outcome(0, {"status": "TLS_SET"})
        if command[:2] == ["machine", "pending"]:
            return outcome(0, {"machines": [{"machine_id": "example-machine"}] if self.enrolled else [], "count": 1})
        if command[:3] == ["machine", "code", "list"]:
            return outcome(0, {"codes": []})
        if command[:2] == ["machine", "show"]:
            grant = {"endpoint_id": "local-1", "granted_at": self.granted_at, "expires_at": "2030-02-01T00:00:00Z"} if self.granted else None
            return outcome(0, {"enrollment": {"machine_id": command[-1], "state": "QUARANTINED", "telemetry_grant": grant, "services": self.services, "last_report_at": self.last_report_at, "self_test": {"sandbox": {"ok": True, "detail": "fine"}},
                                              "certificates": [{"state": "CURRENT", "public_key_sha256": "ab" * 28 + "0123456789abcdef"}]}})
        if command[:2] == ["model", "observe"]:
            self.argv.append(command)
            if self.observe is not None:
                return self.observe
            return outcome(1, {"endpoint_id": "local-1", "status": "UNOBSERVABLE", "observed": None, "problems": [{"source": "harness", "reason": "this endpoint declares no harness identity source"}]})
        if command[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": "local-1", "url": self.url, "served_model_id": "example-model"}]})
        return super().capture(args, secret=secret, answer_yes=answer_yes, as_json=as_json)


class RemoteWizardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.home = str(self.root / "home")

    def go(self, runner: RemoteRunner, confirmations: dict[str, bool], inputs: dict | None = None) -> tuple[int, str]:
        out = io.StringIO()
        steps = [step for step in steps_module.fleet_steps() if step.name == "qualification"]
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner,
                             answers=sw.Answers(confirmations=confirmations, inputs=INPUTS if inputs is None else inputs), interactive=False)
        return sw.run_wizard(session), out.getvalue()

    @staticmethod
    def of(runner: RemoteRunner, *prefix: str) -> list[list[str]]:
        return [command for command in runner.argv if command[: len(prefix)] == list(prefix)]

    def test_a_yes_records_the_source_with_the_plan_digest_then_runs_with_machine_flags_and_never_a_unit(self) -> None:
        runner = RemoteRunner(home=self.home)
        code, text = self.go(runner, {"qualification": True})
        self.assertIn("already listens for machines", text)
        self.assertIn("reports the service 'model-a'", text)
        self.assertIn("plain HTTP", text)
        applies = [command for command in self.of(runner, "setup", "endpoint", "telemetry") if "--confirm" in command]
        self.assertEqual(1, len(applies))
        self.assertEqual(PLAN_DIGEST, applies[0][applies[0].index("--confirm") + 1])
        self.assertEqual("example-machine", applies[0][applies[0].index("--machine") + 1])
        self.assertEqual("model-a", applies[0][applies[0].index("--service") + 1])
        runs = self.of(runner, "qualification", "run")
        self.assertEqual(1, len(runs), text)
        self.assertEqual("example-machine", runs[0][runs[0].index("--telemetry-machine") + 1])
        self.assertEqual("model-a", runs[0][runs[0].index("--machine-service") + 1])
        self.assertNotIn("--service-unit", runs[0])
        self.assertNotIn("--system-service", runs[0])
        self.assertLess(runner.argv.index(applies[0]), runner.argv.index(runs[0]))      # the source is recorded before the run
        for command in runner.argv:
            self.assertNotIn("--yes", command)
            self.assertNotIn("activate", command)

    def test_declining_writes_nothing_and_runs_nothing(self) -> None:
        runner = RemoteRunner(home=self.home)
        code, text = self.go(runner, {"qualification": False})
        self.assertNotEqual(0, code)
        self.assertEqual([], [command for command in self.of(runner, "setup", "endpoint", "telemetry") if "--confirm" in command])
        self.assertEqual([], self.of(runner, "qualification", "run"))

    def test_bad_ids_are_refused_before_any_command(self) -> None:
        runner = RemoteRunner(home=self.home)
        inputs = {"qualification": {**INPUTS["qualification"], "telemetry_machine": "Example Machine"}}
        code, text = self.go(runner, {"qualification": True}, inputs)
        self.assertNotEqual(0, code)
        self.assertIn("not a usable machine ID", text)
        self.assertEqual([], self.of(runner, "setup", "endpoint", "telemetry"))
        self.assertEqual([], self.of(runner, "qualification", "run"))

    def test_a_refused_plan_or_apply_stops_without_running_qualification(self) -> None:
        for runner in (RemoteRunner(plan_code=1, home=self.home), RemoteRunner(apply_code=1, home=self.home)):
            code, text = self.go(runner, {"qualification": True})
            self.assertNotEqual(0, code)
            self.assertEqual([], self.of(runner, "qualification", "run"))


if __name__ == "__main__":
    unittest.main()
