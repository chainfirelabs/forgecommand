"""M12 follow-ups: ``run`` and ``objective submit`` beside a running controller, the Fleet's max risk at dispatch, and ``status`` with no repository.

(1) While ``serve`` holds the controller lock, ``forgecommand run`` and ``objective submit`` are sent through the running controller's control socket
    (as ``repo add --confirm`` is) instead of being refused; without a socket the refusal stays the plain CONTROLLER_BUSY words.
(2) With an active Fleet, ordinary dispatch of a step does not read the Fleet manifest's ``max_risk``: the capability's own ``max_risk`` (the one
    ``setup setting max_risk`` changes, and the one the confirm-time check reads) decides, so the two agree.
(3) With no repository registered, ``status`` says so and names ``forgecommand repo add`` instead of "not gated".
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

from forgecommand import cli
from forgecommand.contracts import TaskBrief
from forgecommand.environment_contracts import payload_sha256
from forgecommand.intents import IntentError
from forgecommand.run import RunResult
from tests import fast_fixtures
from tests.intent_world import IntentWorld
from tests.test_qualified_dispatch import QualifiedWorld

SRC = str(Path(cli.__file__).resolve().parents[1])
HOLDER = ("import sys\nfrom forgecommand.controller_lock import acquire_controller_lock\n"
          "lock = acquire_controller_lock(sys.argv[1], purpose=sys.argv[2])\nprint('HELD', flush=True)\nsys.stdin.read()\n")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ServeWithSocket(IntentWorld):
    """A controller whose lock another process holds as ``serve``, with an authenticated control socket served by this test's IntentService."""

    def setUp(self) -> None:
        super().setUp()
        from forgecommand.service import BackgroundServer, build_control_socket_server, write_control_socket_record
        self.socket_dir = Path(tempfile.mkdtemp(prefix="fc-sock-", dir=os.environ.get("TMPDIR")))
        self.addCleanup(shutil.rmtree, self.socket_dir, True)
        os.chmod(self.socket_dir, 0o700)
        server = build_control_socket_server(self.socket_dir / "c.sock", database_path=str(self.db.path), safe_settings={}, intents=self.service, state_dir=self.state_dir)
        self.addCleanup(BackgroundServer(server, "test-control-socket").start().stop)
        self.write_record = lambda: write_control_socket_record(self.state_dir, str(self.socket_dir / "c.sock"))

    def hold(self, purpose: str = "serve") -> None:
        child = subprocess.Popen([sys.executable, "-c", HOLDER, str(self.state_dir), purpose], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                 env={**os.environ, "PYTHONPATH": SRC})
        self.assertEqual("HELD", child.stdout.readline().strip())
        self.addCleanup(child.wait, 30)
        self.addCleanup(child.stdin.close)
        self.addCleanup(child.stdout.close)

    def cli_run(self, *words: str) -> tuple[int, dict[str, Any]]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(["--root", str(self.root), "--json", *words])
        text = out.getvalue() or err.getvalue()
        return status, (json.loads(text) if text.strip().startswith("{") else {"raw": text})

    def intent_rows(self, intent_type: str) -> list[Any]:
        return self.db.query("SELECT outcome,principal_id FROM controller_intents WHERE intent_type=?", (intent_type,))

    def brief_file(self) -> Path:
        brief = TaskBrief.legacy(task_id="socket-brief", repository_id="example/forgecommand", objective="exercise the socket route", write_scope=["src/**"], checks=[],
                                 created_at="2026-09-19T00:00:00+00:00")
        path = Path(self.temp.name) / "brief.json"
        path.write_text(json.dumps(brief.to_object()))
        return path


class RunThroughTheControlSocket(ServeWithSocket):
    def test_run_is_submitted_through_the_socket_while_serve_holds_the_lock(self) -> None:
        self.hold("serve")
        self.write_record()
        calls: list[tuple[str, dict[str, Any]]] = []

        ready = object()     # the prepared plan: planning (prepare) and the commit are separate calls, so only the commit runs under the intent execution lock

        def fake_prepare(_service: Any, prompt: str, **kwargs: Any) -> RunResult:
            calls.append((prompt, kwargs))
            return RunResult("PLANNED", {}, ready)  # type: ignore[arg-type]

        def fake_commit(_service: Any, prepared: Any, *_args: Any, **_kwargs: Any) -> RunResult:
            self.assertIs(ready, prepared)
            return RunResult("PLANNED", {"status": "PLANNED", "plan_id": "plan-socket", "tasks": []})
        with patch("forgecommand.run.RunService.run", side_effect=AssertionError("the run is planned by the running controller")), \
                patch("forgecommand.run.RunService.prepare", fake_prepare), patch("forgecommand.run.RunService.commit", fake_commit):
            status, body = self.cli_run("run", "do something", "--repo", "example/forgecommand", "--risk", "LOW")
        self.assertEqual(0, status, body)
        self.assertEqual({"status": "PLANNED", "plan_id": "plan-socket", "tasks": []}, body)
        self.assertEqual(1, len(calls), calls)
        prompt, kwargs = calls[0]
        self.assertEqual("do something", prompt)
        self.assertEqual(("example/forgecommand", "LOW", False, [], []), (kwargs["repository"], kwargs["risk"], kwargs["local_only"], kwargs["scopes"], kwargs["checks"]))
        self.assertEqual(str(Path.cwd()), str(kwargs["cwd"]))
        self.assertEqual(["SUCCEEDED"], [row["outcome"] for row in self.intent_rows("objective.run")])

    def test_a_blocked_run_through_the_socket_keeps_its_body_and_exit_code(self) -> None:
        self.hold("serve")
        self.write_record()
        blocked = {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE", "reason": "the plan names a check the sandbox cannot run"}
        with patch("forgecommand.run.RunService.prepare", lambda _service, _prompt, **_kwargs: RunResult("BLOCKED", dict(blocked))):
            status, body = self.cli_run("run", "do something", "--repo", "example/forgecommand")
        self.assertEqual((1, blocked), (status, body))

    def test_objective_submit_is_submitted_through_the_socket_while_serve_holds_the_lock(self) -> None:
        self.hold("serve")
        self.write_record()
        seen: list[dict[str, Any]] = []

        def fake_submit(_controller: Any, brief: Any, **kwargs: Any) -> dict[str, Any]:
            seen.append({"brief": brief.to_object(), **{key: kwargs.get(key) for key in ("risk_class", "documentation_policy", "priority", "attempt_limit", "plan_spec")}})
            return {"plan_id": "plan-objective", "status": "PLANNED"}
        with patch("forgecommand.controller.Controller.submit_objective", fake_submit):
            brief = self.brief_file()
            status, body = self.cli_run("objective", "submit", "--brief", str(brief), "--risk", "LOW")
        self.assertEqual(0, status, body)
        self.assertEqual({"plan_id": "plan-objective", "status": "PLANNED"}, body)
        self.assertEqual([{"brief": json.loads(brief.read_text()), "risk_class": "LOW", "documentation_policy": "auto", "priority": 100, "attempt_limit": 3, "plan_spec": None}], seen)
        self.assertEqual(["SUCCEEDED"], [row["outcome"] for row in self.intent_rows("objective.submit")])

    def test_without_a_control_socket_run_is_still_refused_in_plain_words(self) -> None:
        self.hold("serve")
        with patch("forgecommand.run.RunService.prepare", side_effect=AssertionError("must not plan")):
            status, body = self.cli_run("run", "do something", "--repo", "example/forgecommand")
        self.assertEqual((1, "CONTROLLER_BUSY"), (status, body["error"]["code"]), body)
        self.assertIn("Nothing was changed", body["error"]["message"])
        self.assertIn("control socket", body["error"]["message"])
        self.assertNotIn("Traceback", json.dumps(body))

    def test_a_refusal_from_the_controller_comes_back_in_its_own_words(self) -> None:
        self.hold("serve")
        self.write_record()
        from forgecommand.errors import ConductorError
        with patch("forgecommand.run.RunService.prepare", side_effect=ConductorError("repository example/missing is not registered")):
            status, body = self.cli_run("run", "do something", "--repo", "example/missing")
        self.assertEqual(1, status, body)
        self.assertIn("repository example/missing is not registered", body["error"]["message"])

    def test_only_the_workstation_may_send_the_run_intents(self) -> None:
        _secret, principal = self.token_principal("automation-one", "automation", "work:submit")
        for intent_type, params in (("objective.run", {"prompt": "do something", "cwd": "/"}), ("objective.submit", {"brief": {}})):
            with self.subTest(intent_type), self.assertRaises(IntentError):
                self.service.submit(principal, self.bound(intent_type, "objective", params))


class FleetMaxRiskAtDispatch(QualifiedWorld):
    """(2) The Fleet manifest says LOW, the model server's own max risk (``setup setting max_risk``) says HIGH: a HIGH step that the confirm-time check passes is dispatched."""

    def fleet_payload(self) -> dict:
        fleet = copy.deepcopy(super().fleet_payload())
        fleet["payload"]["endpoints"][0]["max_risk"] = "LOW"
        fleet["payload_sha256"] = payload_sha256(fleet["payload"])
        return fleet

    def test_a_high_step_passing_the_confirm_check_is_not_held_by_the_fleet_manifest_risk(self) -> None:
        from forgecommand.capabilities import WorkerCapability, risk_shortfall
        self.activate({"expires": self.now + timedelta(days=30)})
        self.assertEqual("LOW", self.manifest.envelope.payload["endpoints"][0]["max_risk"])
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.refresh_capabilities()
        risks = {row["max_risk"] for row in self.controller.db.query("SELECT max_risk FROM worker_capabilities WHERE dispatchable=1")}
        self.assertIn("HIGH", risks)
        rows = self.controller.db.query("SELECT * FROM worker_capabilities WHERE dispatchable=1 AND availability IN ('AVAILABLE','DEGRADED')")
        self.assertIsNone(risk_shortfall([WorkerCapability.from_row(row) for row in rows], ["implementation"], "HIGH"))     # the confirm-time check (WorkPlans._risk_words) passes
        self.controller.add_task(task_id="H", repository_id="example/forgecommand", objective="edit", risk_class="HIGH")
        self.controller.refresh_ready()
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {"result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}}
        self.controller.herdr.start_omp = lambda *args, **kwargs: {"result": {}}
        self.controller.herdr.prompt_agent = lambda *args, **kwargs: {"result": {}}
        receipt = self.controller.dispatch_task("H")
        self.assertEqual("QUALIFIED", self.row(receipt["attempt_id"])["status"])


class StatusWithNoRepository(QualifiedWorld):
    def test_status_says_no_repository_is_registered_yet_and_names_repo_add(self) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("DELETE FROM repositories")
        item = self.operator_item("health:qualification")
        self.assertNotIn("not gated", item["reason"])
        self.assertIn("no repository registered yet", item["reason"].lower())
        self.assertIn("forgecommand repo add", item["next_action"])


if __name__ == "__main__":
    unittest.main()
