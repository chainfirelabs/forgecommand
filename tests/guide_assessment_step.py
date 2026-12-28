"""TEST-ONLY fixture for the guide harness (FC-40.2l2a): leaves a sandbox controller's root with a task whose confirmed plan carries ONE assessment step and whose attempt is verified, with the step in a
chosen state, and keeps a stand-in for the assessment service answering on a fixed loopback port of the sandbox, for the real controller that is started afterwards.

No product command takes a controller to a verified attempt without a model, so this does what ``tests.assessment_world`` does, in process and before the controller starts: the worker is this script (it commits a
file in the attempt's working copy), the controller's own code ingests, verifies and moves it on, and the assessment phase runs against the stand-in.  Nothing here changes product code.

Two modes (``python3 -B -m tests.guide_assessment_step MODE ...``, run by the harness's prestart with ``PYTHONPATH=<checkout>/src:<checkout>``):

* ``serve STATE``: the stand-in service (``tests.fixtures.fake_testsecurity.FakeTestSecurity`` on 127.0.0.1:17591) in the foreground.  ``STATE`` decides how its runs end: ``error`` (a run the service failed) or
  ``running`` (a run that never ends); ``pending`` behaves as ``running``.
* ``build STATE``: build the task against that stand-in and drive the phase until the step stands in ``STATE``; prints ``Task: <task-id>``.

The harness's shell side (``tests.test_guide_commands.assessment_step_fixture``) registers the checkout, the key and the connection with the product's own commands, starts ``serve`` in the background and then runs ``build``.
End states: ``error`` (what retry and waive act on), ``running`` (a step that is submitted and not ended, what stop and cancel act on) and ``pending`` (confirmed, not yet started).
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

PORT = 17591
KEY_VALUE = "example-key-value-0123456789"      # the value the harness's shell stores as the connection's key
STATES = {"error": dict(final_status="failed", polls_to_complete=2), "running": dict(final_status="completed", polls_to_complete=1_000_000), "pending": dict(final_status="completed", polls_to_complete=1_000_000)}


def serve(state: str) -> None:
    from http.server import ThreadingHTTPServer

    from tests.fixtures import fake_testsecurity as fake

    class Fixed(ThreadingHTTPServer):       # the stand-in binds a free port; this one needs the fixed one the guide's connection names
        def __init__(self, address, handler):
            super().__init__(("127.0.0.1", PORT), handler)
    with patch.object(fake, "ThreadingHTTPServer", Fixed):
        server = fake.FakeTestSecurity(keys={KEY_VALUE: list(fake.ALL_SCOPES)}, severity_counts={"HIGH": 1, "LOW": 1}, **STATES[state])
    print(f"stand-in service on {server.port}", flush=True)
    while True:
        time.sleep(3600)


def build(state: str) -> None:
    from forgecommand.assessment_runs import AssessmentRunService, runs_listing
    from forgecommand.controller import Controller
    from forgecommand.runtime.herdr import HerdrRuntime
    from tests import assessment_world as world
    from tests import fast_fixtures
    from tests.test_controller import ControllerTests

    root = Path(os.environ["FORGECOMMAND_ROOT"])
    destination = root / "config" / "deployment-profiles"      # the shipped configuration names no model; the planner's execution policy needs the example profile (the registry and controller settings stay as they are)
    for path in (fast_fixtures.EXAMPLE_CONFIG / "deployment-profiles").glob("*.json"):
        shutil.copyfile(path, destination / path.name)
    path = root / "config" / "controller.json"      # ... and the example's model endpoint settings (a task needs a registered capability to be dispatched), keeping the sandbox's own paths
    body, example = json.loads(path.read_text(encoding="utf-8")), json.loads((fast_fixtures.EXAMPLE_CONFIG / "controller.json").read_text(encoding="utf-8"))
    body.update({key: value for key, value in example.items() if key.startswith("inference_") or key == "worker_limit"})
    path.write_text(json.dumps(body), encoding="utf-8")
    fast_fixtures.assume_qualified_dispatch()      # in this process only: the build reads dispatch as qualified, as the controller tests do (no model is qualified in a scratch root)
    controller = Controller.from_root(root)
    controller.settings = replace(controller.settings, omp_execution_transport="herdr-tui", allow_unchecked_results=True)
    controller.herdr = HerdrRuntime(controller.settings.herdr_session)     # the pane runtime is off in the shipped settings; the world's worker stand-ins replace its calls on this object
    from forgecommand.runtime.omp import parse_pane_launch_files
    controller.omp.launch_files = parse_pane_launch_files(fast_fixtures.neutral_pane_launch_files(controller.omp.configuration_root))      # R21-PANE-NEUTRAL: a pane dispatch needs its listed launch files (made-up ones)
    repository = str(controller.db.query("SELECT repository_id FROM repositories ORDER BY repository_id")[0]["repository_id"])
    world.REPOSITORY = repository

    class Built(world.AssessmentWorld):
        pass
    built = Built()
    built.controller_tests = ControllerTests("test_configuration_sync_is_idempotent_but_persists_real_changes")
    built.controller_tests.controller = controller
    built.controller, built.db, built.clock = controller, controller.db, world.Clock()
    built.service = AssessmentRunService(lambda: controller, poll_seconds=0.0, clock=built.clock, start_thread=lambda call: call())
    controller._assessment_runs = built.service
    with patch("forgecommand.controller.endpoint_healthy", return_value=True):
        receipt = built.submit([{"connection": world.CONNECTION, "profile": world.PROFILE, "target": world.TARGET_ONE}], task_id="guide-change")
        built.verified(receipt)
    want = {"error": "error", "running": "running", "pending": "pending"}[state]
    for _ in range(0 if state == "pending" else 12):
        built.cycle()
        steps = runs_listing(controller, receipt["task_id"])
        if steps and steps[0]["state"] == want:
            break
    steps = runs_listing(controller, receipt["task_id"])
    if not steps or steps[0]["state"] != want:
        raise SystemExit(f"the step did not reach {want}: {steps and steps[0]['state']}")
    print(f"Task: {receipt['task_id']}")


if __name__ == "__main__":
    {"serve": serve, "build": build}[sys.argv[1]](sys.argv[2])
