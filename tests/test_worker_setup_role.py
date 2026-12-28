"""setup's model-host path says it is a model host when it enrolls; the work-machine path and plain enroll send nothing new."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.enrollment import NOT_NEEDED_ON_MODEL_HOST, EnrollmentError
from forgecommand.worker import main as worker_main
from forgecommand.worker import setup as worker_setup
from forgecommand.worker.service_lookup import ServiceFound
from tests.user_unit_world import fake_account
from tests.services_world import fake_system
from forgecommand.worker.selftest import MODE_WORK_MACHINE, run_self_test
from tests.test_worker_setup import CODE, Session
from tests.worker_world import ListenerWorld, good_report


def no_sandbox(config, quick=False, mode=MODE_WORK_MACHINE) -> dict:
    return {**run_self_test(config, quick=True, mode=mode), **{name: dict(NOT_NEEDED_ON_MODEL_HOST) for name in ("sandbox", "network", "read_only_root")}}


class Recorder:
    """Stands in for the controller client: remembers each body posted."""

    bodies: list[dict] = []

    def __init__(self, *_a, **_k) -> None:
        pass

    def post_json(self, _path, body):
        Recorder.bodies.append(body)
        raise worker_main.ControllerUnreachable("recorded only")


class RoleSentTests(ListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        Recorder.bodies = []
        self.root = Path(self.temp.name) / "worker-root"

    def setup_with(self, mode: str, *, self_test) -> tuple[int, str]:
        issued = self.enrollment.create_code("example-machine" if mode == "1" else "other-machine", actor="admin")
        self.root = self.root.parent / f"root-{mode}"
        answers, secrets, out = iter([mode, f"127.0.0.1:{self.port}"]), iter([issued["code"]]), io.StringIO()

        def report(config, *, self_test=None, **_):
            return {**good_report(), "self_test": self_test}
        with patch.object(worker_main, "build_report", report), patch.object(worker_setup, "run_self_test", self_test), contextlib.redirect_stdout(out):
            code = worker_setup.run_setup(argparse.Namespace(root=str(self.root), json=False), enroll=worker_main.enroll_machine, ask=lambda p: "y" if p.startswith(("Is ", "Install ")) else next(answers, ""), ask_secret=lambda _p: next(secrets),
                                          report=lambda _c, _b: (200, {"grants": [Session.GRANT]}), fetch_models=lambda _h, _p: ["example-served"], sleep=lambda _s: None,
                                          lookup=lambda _a, _p: ServiceFound("example-model.service", "system", 4242, "/usr/bin/example-server"), services_target=fake_system(self).target, unit_target=fake_account(self).target)
        return code, out.getvalue()

    def recorded_bodies(self, run) -> list[dict]:
        with patch.object(worker_main, "ControllerClient", Recorder):
            run()
        return Recorder.bodies

    def test_a_model_host_sends_its_role_and_a_work_machine_and_plain_enroll_send_none(self) -> None:
        host = self.recorded_bodies(lambda: self.setup_with("1", self_test=no_sandbox))
        self.assertEqual(["model-host"], [body.get("role") for body in host])
        self.assertEqual({"code", "certificate_request", "report", "role"}, set(host[0]))
        Recorder.bodies = []
        work = self.recorded_bodies(lambda: self.setup_with("2", self_test=lambda config, quick=False, mode=MODE_WORK_MACHINE: run_self_test(config, quick=True, mode=mode)))
        self.assertEqual([{"code", "certificate_request", "report"}], [set(body) for body in work])
        Recorder.bodies = []
        plain = argparse.Namespace(root=str(Path(self.temp.name) / "plain"), json=True, controller=f"127.0.0.1:{self.port}", code=CODE, server_name=None, machine_id=None)
        with patch.object(worker_main, "ControllerClient", Recorder), patch.object(worker_main, "fetch_authority", lambda *_a, **_k: {"authority_pem": ""}), \
                patch.object(worker_main, "WorkerIdentity") as identity, patch.object(worker_main, "build_report", lambda *_a, **_k: {}), contextlib.redirect_stdout(io.StringIO()):
            identity.return_value.make_request.return_value = "request"
            worker_main.enroll_machine(plain)
        self.assertEqual([{"code", "certificate_request", "report"}], [set(body) for body in Recorder.bodies])

    def test_a_model_host_without_a_sandbox_enrolls_quarantined_and_cannot_be_approved(self) -> None:
        code, text = self.setup_with("1", self_test=no_sandbox)
        self.assertEqual(0, code, text)
        self.assertIn("Enrolled as example-machine. This machine is quarantined and is given no work.", text)
        self.assertIn("telemetry grant", text)
        self.assertEqual("QUARANTINED", self.db.query("SELECT state FROM machine_identities")[0]["state"])
        self.assertEqual("model-host", json.loads(self.db.query("SELECT details_json FROM machine_identity_events WHERE event_type='ENROLLED'")[0]["details_json"])["role"])
        with self.assertRaises(EnrollmentError):
            self.enrollment.approve("example-machine", actor="operator", admin=False, trust_zone="restricted", repositories=["acme/app"], concurrency=1)


if __name__ == "__main__":
    unittest.main()
