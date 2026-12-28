"""a model host with no sandbox can enroll only when its request says it is a model host, and can be approved or given work only after a report passes every sandbox check."""
from __future__ import annotations

import json
import unittest

from forgecommand.enrollment import NOT_NEEDED_ON_MODEL_HOST, EnrollmentError, enrolled_role, self_test_refusal
from forgecommand.render import render
from forgecommand.pull_adapter import PullAdapter
from forgecommand.worker.selftest import MODE_MODEL_HOST, MODE_WORK_MACHINE, NOT_NEEDED
from forgecommand.worker_protocol import validate
from forgecommand.worker_service import WorkerService
from tests.worker_world import AuthorityWorld, check, good_report, request_for


def host_report(**sandbox: object) -> dict:
    """A model host's report: the three sandbox checks sent as not needed unless replaced."""
    report = good_report()
    for name in ("sandbox", "network", "read_only_root"):
        report["self_test"][name] = sandbox.get(name, dict(NOT_NEEDED_ON_MODEL_HOST))
    return report


class ModelHostEnrollmentTests(AuthorityWorld):
    def setUp(self) -> None:
        super().setUp()
        self.runtime = self.state / "runtime"
        self.runtime.mkdir()

    def enroll_as(self, role: str | None, report: dict, machine_id: str = "example-machine") -> dict:
        issued = self.enrollment.create_code(machine_id, actor="admin")
        return self.enrollment.enroll(issued["code"], request_for(self.worker_dir(machine_id)), report, role=role)

    def approve(self) -> dict:
        return self.enrollment.approve("example-machine", actor="operator", admin=False, trust_zone="restricted", repositories=["acme/app"], concurrency=1)

    def test_the_strings_match_the_worker(self) -> None:
        self.assertEqual({"ok": False, "detail": NOT_NEEDED}, NOT_NEEDED_ON_MODEL_HOST)
        self.assertEqual(("model-host", "work-machine"), (MODE_MODEL_HOST, MODE_WORK_MACHINE))

    def test_a_model_host_enrolls_quarantined_and_the_role_is_recorded(self) -> None:
        answer = self.enroll_as("model-host", host_report())
        self.assertEqual("QUARANTINED", answer["state"])
        self.assertEqual("QUARANTINED", self.db.query("SELECT state FROM machine_identities")[0]["state"])
        self.assertEqual("model-host", json.loads(self.db.query("SELECT details_json FROM machine_identity_events WHERE event_type='ENROLLED'")[0]["details_json"])["role"])
        self.assertEqual("model-host", json.loads(self.db.query("SELECT details_json FROM audit_events WHERE event_type='MACHINE_ENROLLED'")[0]["details_json"])["role"])
        stored = json.loads(self.db.query("SELECT self_test_json FROM machine_identities")[0]["self_test_json"])
        self.assertEqual(NOT_NEEDED_ON_MODEL_HOST, stored["sandbox"], "stored as sent")

    def test_the_machine_cannot_be_approved_made_ready_or_given_work_until_a_report_passes(self) -> None:
        self.enroll_as("model-host", host_report())
        with self.assertRaises(EnrollmentError) as caught:
            self.approve()
        self.assertIn("without a passing sandbox", str(caught.exception))
        self.assertIn("self-test", str(caught.exception))
        self.assertIn("Nothing was changed", str(caught.exception))
        row = self.db.query("SELECT * FROM machine_identities")[0]
        self.assertEqual((None, "NONE"), (row["approval_json"], row["qualification"]))
        self.assertEqual([], self.db.query("SELECT 1 FROM machine_identity_events WHERE event_type='APPROVAL_RECORDED'"))
        readiness = {item.category: item.outcome for item in PullAdapter(self.db, self.runtime, clock=lambda: self.now).readiness("example-machine")}
        self.assertEqual("NOT_READY", readiness["RUNTIME_ADAPTER"])
        # a report that still says "not needed" (or fails) changes nothing
        self.enrollment.record_report("example-machine", host_report())
        with self.assertRaises(EnrollmentError):
            self.approve()
        # one passing check is not enough
        self.enrollment.record_report("example-machine", host_report(sandbox=check(True, "the sandbox starts")))
        with self.assertRaises(EnrollmentError):
            self.approve()
        self.enrollment.record_report("example-machine", good_report())
        self.assertEqual("PENDING", self.approve()["qualification"])
        self.assertTrue(self.db.query("SELECT 1 FROM machine_identity_events WHERE event_type='APPROVAL_RECORDED'"))

    def test_any_other_shape_is_refused_for_a_model_host(self) -> None:
        for bad in ({"ok": False, "detail": "user namespaces are disabled"}, {"ok": False, "detail": NOT_NEEDED, "extra": 1}, {"ok": False}, {"ok": "true", "detail": ""},
                    {"ok": 0, "detail": NOT_NEEDED}, {"ok": None, "detail": NOT_NEEDED}, "not needed on a model host"):
            for name in ("sandbox", "network", "read_only_root"):
                report = host_report()
                report["self_test"][name] = bad
                refusal = self_test_refusal(report["self_test"], role="model-host")
                self.assertIsNotNone(refusal, (name, bad))
        report = host_report()
        report["self_test"]["sandbox"] = {"ok": False, "detail": "user namespaces are disabled"}
        issued = self.enrollment.create_code("example-machine", actor="admin")
        with self.assertRaisesRegex(EnrollmentError, "user namespaces are disabled"):
            self.enrollment.enroll(issued["code"], request_for(self.worker_dir()), report, role="model-host")
        self.assertEqual([], self.db.query("SELECT * FROM machine_identities"))

    def test_the_not_needed_shape_without_the_role_is_refused(self) -> None:
        for role in (None, "work-machine"):
            self.assertIn("An agent never runs without its sandbox", self_test_refusal(host_report()["self_test"], role=role or "work-machine"))
        self.assertIn("An agent never runs without its sandbox", self_test_refusal(host_report()["self_test"]))
        issued = self.enrollment.create_code("example-machine", actor="admin")
        with self.assertRaises(EnrollmentError):
            self.enrollment.enroll(issued["code"], request_for(self.worker_dir()), host_report())
        self.assertEqual([], self.db.query("SELECT * FROM machine_identities"))

    def test_an_unknown_role_is_refused_by_the_schema_and_by_enroll(self) -> None:
        body = {"code": "x" * 30, "certificate_request": "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n", "report": good_report()}
        validate("enrollRequest", {**body, "role": "model-host"})
        validate("enrollRequest", {**body, "role": "work-machine"})
        for bad in ("agent", "", None, 1, ["model-host"]):
            with self.assertRaises(Exception):
                validate("enrollRequest", {**body, "role": bad})
        issued = self.enrollment.create_code("example-machine", actor="admin")
        with self.assertRaisesRegex(EnrollmentError, "role"):
            self.enrollment.enroll(issued["code"], request_for(self.worker_dir()), good_report(), role="agent")
        self.assertEqual([], self.db.query("SELECT * FROM machine_identities"))

    def test_the_worker_service_passes_the_role_through(self) -> None:
        service = WorkerService(self.db, self.enrollment, self.runtime, clock=lambda: self.now)
        issued = self.enrollment.create_code("example-machine", actor="admin")
        answer = service.enroll({"code": issued["code"], "certificate_request": request_for(self.worker_dir()), "report": host_report(), "role": "model-host"}, "127.0.0.1")
        self.assertEqual("QUARANTINED", answer["state"])
        self.assertEqual("model-host", json.loads(self.db.query("SELECT details_json FROM machine_identity_events WHERE event_type='ENROLLED'")[0]["details_json"])["role"])

    def test_a_work_machine_is_unchanged(self) -> None:
        for role in (None, "work-machine"):
            machine = "example-machine" if role is None else "other-machine"
            self.enroll_as(role, good_report(), machine)
            self.assertEqual("PENDING", self.enrollment.approve(machine, actor="operator", admin=False, trust_zone="restricted", repositories=["acme/app"], concurrency=1)["qualification"])
        self.assertEqual("work-machine", json.loads(self.db.query("SELECT details_json FROM machine_identity_events WHERE event_type='ENROLLED'")[0]["details_json"])["role"])


    def show_text(self, machine: str) -> str:
        return render(("machine", "show"), {"machine_id": machine, "kind": "enrolled", "enrollment": self.enrollment.machine(machine)})

    def test_show_says_a_model_host_needs_no_agent_program_and_a_work_machine_still_fails_it(self) -> None:
        """FC-44m3e: the running worker reports its full self-test, so a model host's agent check arrives as a failure; show reads the enrolled role and words it as not needed."""
        no_agent = {"ok": False, "detail": "no agent program is configured (agent_executable in worker.json)"}
        self.enroll_as("model-host", host_report())
        later = host_report(sandbox={"ok": False, "detail": "the sandbox does not start"})["self_test"]      # (what the running worker's later report stores)
        later["model_runtime"] = dict(no_agent)
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET self_test_json=? WHERE machine_id='example-machine'", (json.dumps(later),))
        self.assertEqual("model-host", self.enrollment.machine("example-machine")["role"])
        text = self.show_text("example-machine")
        self.assertIn("Enrolled as: a model host", text)
        self.assertIn("not needed: model runtime (a model host serves a model and runs no work, so it has no agent program)", text)
        self.assertNotIn("FAILED: model runtime", text)
        self.assertIn("FAILED: sandbox (the sandbox does not start)", text, "a real sandbox failure stays a failure")
        self.assertIn("not needed: network", text, "the model host's own not-needed words")
        stored = json.loads(self.db.query("SELECT self_test_json FROM machine_identities")[0]["self_test_json"])
        self.assertEqual(no_agent, stored["model_runtime"], "only the words change: the stored report is as sent")
        with self.assertRaises(EnrollmentError):
            self.approve()
        work = good_report()
        work["self_test"]["model_runtime"] = dict(no_agent)
        self.enroll_as(None, work, "other-machine")
        self.assertEqual("work-machine", self.enrollment.machine("other-machine")["role"])
        text = self.show_text("other-machine")
        self.assertIn("FAILED: model runtime (no agent program", text)
        self.assertNotIn("Enrolled as: a model host", text)

    def test_the_enrolled_role_fails_closed(self) -> None:
        self.assertEqual("work-machine", enrolled_role([]))
        self.assertEqual("work-machine", enrolled_role([{"details_json": "{}"}]))
        self.assertEqual("model-host", enrolled_role([{"details_json": '{"role": "model-host"}'}]))
        for unreadable in ("not json", "[1]", '{"role": "something-else"}'):
            self.assertEqual("model-host", enrolled_role([{"details_json": unreadable}]), unreadable)

if __name__ == "__main__":
    unittest.main()
