"""after the endpoint is written, setup names the service that runs the model server and asks the person to confirm it."""
from __future__ import annotations

import json
import os
import unittest

from forgecommand.worker import setup as worker_setup
from forgecommand.worker.config import WorkerEndpoint, load_config
from forgecommand.worker.selftest import MODE_MODEL_HOST
from forgecommand.worker.service_lookup import LookupRefused, ServiceFound
from tests.user_unit_world import fake_account
from tests.services_world import fake_system
from tests.test_worker_setup import CODE
from tests.test_worker_setup import GRANT, HostCase

FOUND = ServiceFound("example-model.service", "system", 4242, "/usr/bin/example-server")


class ServiceStepTests(HostCase):
    def setUp(self) -> None:
        super().setUp()
        self.system = fake_system(self)
        self.lookups: list[tuple[str, int]] = []
        self.prompts: list[str] = []
        self.checks: list[tuple[str, str]] = []
        self.asked_all: list[str] = []
        self.check_problem: str | None = None

    def lookup(self, found: ServiceFound | LookupRefused = FOUND):
        def run(address: str, port: int) -> ServiceFound:
            self.lookups.append((address, port))
            if isinstance(found, LookupRefused):
                raise found
            return found
        return run

    def unit_check(self, unit: str, scope: str) -> str | None:
        self.checks.append((unit, scope))
        return self.check_problem

    def go(self, answers, *, lookup=None, resume=False, **kw) -> int:
        self.lookup_fn = lookup or self.lookup()
        return self._run(answers, resume=resume, **kw)

    def _run(self, answers, *, resume=False, report=lambda _c, _b: (200, {"grants": [GRANT]}), **kw) -> int:
        import argparse
        queue = list(answers)

        def ask(prompt: str) -> str:
            if prompt.startswith("Install "):
                return "y"
            if prompt.startswith("Is "):
                self.prompts.append(prompt)
                return self.service_answer
            self.asked_all.append(prompt)
            return queue.pop(0) if queue else ""
        from unittest.mock import patch
        from forgecommand.worker.selftest import MODE_WORK_MACHINE, run_self_test
        args = argparse.Namespace(root=str(self.root), json=False, resume=resume)
        with patch.object(worker_setup, "run_self_test", lambda config, quick=False, mode=MODE_WORK_MACHINE: run_self_test(config, quick=True, mode=mode)):
            return worker_setup.run_setup(args, enroll=self.enroll_stub, ask=ask, ask_secret=lambda _p: CODE, say=self.said.append, report=report, fetch_models=lambda _h, _p: ["example-served"],
                                          sleep=lambda _s: None, lookup=self.lookup_fn, services_target=self.system.target, unit_target=fake_account(self).target, unit_check=self.unit_check, **kw)

    def progress(self) -> dict:
        return json.loads((self.root / worker_setup.PROGRESS_NAME).read_text(encoding="utf-8"))

    def test_yes_records_the_service_and_asks_with_the_answering_address_and_granted_port(self) -> None:
        self.service_answer = "y"
        code = self.go(["1", "192.0.2.1:9443"])
        self.assertEqual(0, code, self.text)
        self.assertEqual([("127.0.0.1", GRANT["port"])], self.lookups)
        self.assertEqual(["Is example-model.service (system service) the one that runs this model server? [y/N] "], self.prompts)
        self.assertIn("/usr/bin/example-server", self.text)
        self.assertEqual({"unit": "example-model.service", "scope": "system"}, self.progress()["service"])
        self.assertEqual("worker-started", self.progress()["step"])
        self.assertEqual(1, len(load_config(self.root).endpoints))

    def test_a_container_is_named_in_the_question_and_recorded_and_resumes(self) -> None:
        self.service_answer = "y"
        found = ServiceFound("example-model.service", "user", 4242, "docker", "example-ctr")
        self.assertEqual(0, self.go(["1", "192.0.2.1:9443"], lookup=self.lookup(found)), self.text)
        self.assertEqual(["Is example-model.service (user service) the one that runs the container example-ctr, the model server? [y/N] "], self.prompts)
        self.assertIn("Docker container example-ctr", self.text)
        self.assertEqual({"unit": "example-model.service", "scope": "user", "container": "example-ctr"}, self.progress()["service"])
        self.assertIsNotNone(worker_setup.read_progress(self.root))
        record = self.progress()
        self.enrolled_root()
        load_config(self.root).with_changes(endpoints=(WorkerEndpoint("example-model", "http://127.0.0.1:8791/v1", "m", "example-served"),)).save()
        worker_setup.write_progress(self.root, step="service-found", mode=MODE_MODEL_HOST, machine_id="example-machine", address="127.0.0.1", service=record["service"])
        self.prompts.clear()
        self.assertEqual(0, self.go([], resume=True), self.text)
        self.assertEqual([], self.prompts)
        self.assertIn("already holds exactly this list", self.text)       # the resume from service-found goes on to the write, which finds the list in place

    TYPED = ["1", "192.0.2.1:9443", "", "", "", "model-server.service", "system", "y"]

    def written_list(self) -> str:
        return str(self.system.target.machines_root)

    def test_not_confirmed_asks_for_the_unit_and_a_typed_unit_that_checks_out_is_written(self) -> None:
        self.service_answer = "n"
        self.assertEqual(0, self.go(self.TYPED), self.text)
        self.assertEqual([("model-server.service", "system")], self.checks)
        self.assertEqual({"unit": "model-server.service", "scope": "system"}, self.progress()["service"])
        self.assertEqual("worker-started", self.progress()["step"])
        self.assertIn("is loaded, running, and not started by a socket unit", self.text)
        self.assertNotIn("To name the service by hand", self.text)
        self.assertNotIn("services_file", self.text)

    def test_a_refusal_asks_for_the_unit_and_a_typed_unit_is_checked_confirmed_and_written(self) -> None:
        from unittest.mock import patch
        with patch.object(worker_setup, "_write_services", wraps=worker_setup._write_services) as writer:
            self.assertEqual(0, self.go(self.TYPED, lookup=self.lookup(LookupRefused("Two programs listen there."))), self.text)
        self.assertEqual([], self.prompts)
        self.assertIn("Two programs listen there.", self.text)
        self.assertEqual(1, writer.call_count)
        self.assertEqual({"unit": "model-server.service", "scope": "system"}, writer.call_args.args[4])
        self.assertEqual([("model-server.service", "system")], self.checks)
        self.assertNotIn("by hand", self.text)

    def test_a_user_scope_is_checked_as_a_user_service(self) -> None:
        self.go(["1", "192.0.2.1:9443", "", "", "", "model-server.service", "user", "n", "", "", "", "", ""], lookup=self.lookup(LookupRefused("x")))
        self.assertEqual([("model-server.service", "user")], self.checks)

    def test_a_failed_check_writes_nothing_says_why_and_allows_a_bounded_retry(self) -> None:
        from unittest.mock import patch
        self.check_problem = "model-server.service is not running (it reports inactive)."
        answers = ["1", "192.0.2.1:9443", "", "", ""] + ["model-server.service", "system"] * worker_setup.MAX_ADDRESS_TRIES
        with patch.object(worker_setup, "_write_services") as writer:
            self.assertEqual(1, self.go(answers, lookup=self.lookup(LookupRefused("Nothing listens."))), self.text)
        writer.assert_not_called()
        self.assertEqual(worker_setup.MAX_ADDRESS_TRIES, len(self.checks))
        self.assertIn("is not running (it reports inactive)", self.text)
        self.assertIn(f"No service was confirmed in {worker_setup.MAX_ADDRESS_TRIES} tries", self.text)
        self.assertEqual("written", self.progress()["step"])
        self.assertNotIn("service", self.progress())
        self.assertIn("setup --resume", self.text)

    def test_a_failed_check_then_a_good_one_is_written(self) -> None:
        problems = iter(["model-server.service is not running (it reports inactive).", None])
        self.unit_check = lambda unit, scope: next(problems)
        self.assertEqual(0, self.go(["1", "192.0.2.1:9443", "", "", "", "model-server.service", "system", "other.service", "system", "y"], lookup=self.lookup(LookupRefused("x"))), self.text)

    def test_a_check_that_passes_but_is_not_confirmed_writes_nothing(self) -> None:
        from unittest.mock import patch
        with patch.object(worker_setup, "_write_services") as writer:
            self.assertEqual(1, self.go(["1", "192.0.2.1:9443", "", "", ""] + ["model-server.service", "system", "n"] * worker_setup.MAX_ADDRESS_TRIES, lookup=self.lookup(LookupRefused("x"))), self.text)
        writer.assert_not_called()
        self.assertIn("Not confirmed, so it was not recorded.", self.text)
        self.assertEqual("written", self.progress()["step"])
        self.assertNotIn("service", self.progress())

    def test_without_a_terminal_it_refuses_plainly_and_names_resume(self) -> None:
        from unittest.mock import patch
        calls = []

        def ask(prompt: str) -> str:
            calls.append(prompt)
            if prompt.startswith("Service name"):
                raise EOFError
            return {"Is ": "n"}.get(prompt[:3], "")
        with patch.object(worker_setup, "_write_services") as writer:
            code = worker_setup._name_service(self.root, "example-machine", "127.0.0.1", "model-server-1", 8791, ask, self.said.append, self.lookup(LookupRefused("x")), "RESUME", self.system.target,
                                              fake_account(self).target, self.unit_check)
        self.assertEqual(1, code)
        writer.assert_not_called()
        self.assertEqual([], self.checks)
        self.assertIn("needs a terminal", self.text)
        self.assertIn("RESUME", self.text)
        self.assertNotIn("by hand", self.text)
        self.assertNotIn("worker.json", self.text)

    def test_resume_from_written_after_a_refusal_reaches_the_ask_and_finishes(self) -> None:
        self.enrolled_root()
        load_config(self.root).with_changes(endpoints=(WorkerEndpoint("example-model", "http://127.0.0.1:8791/v1", "m", "example-served"),)).save()
        worker_setup.write_progress(self.root, step="written", mode=MODE_MODEL_HOST, machine_id="example-machine", address="127.0.0.1")
        self.assertEqual(0, self.go(["", "", "", "model-server.service", "system", "y"], resume=True, lookup=self.lookup(LookupRefused("Nothing listens."))), self.text)
        self.assertIn("Nothing listens.", self.text)
        self.assertEqual([("model-server.service", "system")], self.checks)
        self.assertEqual("worker-started", self.progress()["step"])

    def test_a_services_list_that_already_reads_back_valid_is_accepted_without_asking(self) -> None:
        from forgecommand.worker.services import machine_services_path
        self.service_answer = "y"
        self.assertEqual(0, self.go(["1", "192.0.2.1:9443"]), self.text)      # first run puts the list in place for example-model.service
        self.enrolled_root()
        load_config(self.root).with_changes(endpoints=(WorkerEndpoint("example-model", "http://127.0.0.1:8791/v1", "m", "example-served"),),
                                            services_file=machine_services_path("example-machine")).save()
        worker_setup.write_progress(self.root, step="written", mode=MODE_MODEL_HOST, machine_id="example-machine", address="127.0.0.1")
        self.checks.clear()
        self.said.clear()
        self.assertEqual(0, self.go(["", "", ""], resume=True, lookup=self.lookup(LookupRefused("Nothing listens."))), self.text)
        self.assertEqual([], self.checks)
        self.assertIn("already names example-model.service (system service)", self.text)
        self.assertEqual("worker-started", self.progress()["step"])

    def test_nothing_is_written_outside_the_root(self) -> None:
        before = set(os.listdir(self.root.parent))
        self.assertNotIn(self.root.name, before)
        self.service_answer = "y"
        self.go(["1", "192.0.2.1:9443"])
        self.assertEqual(before | {self.root.name}, set(os.listdir(self.root.parent)))


class ProgressRecordTests(HostCase):
    def write(self, body: object) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        path = self.root / worker_setup.PROGRESS_NAME
        path.write_text(json.dumps(body), encoding="utf-8")
        path.chmod(0o600)

    BASE = {"mode": MODE_MODEL_HOST, "machine_id": "example-machine", "address": "127.0.0.1"}

    def test_an_old_record_without_a_service_stays_valid_and_a_good_one_reads(self) -> None:
        self.write({**self.BASE, "step": "written"})
        self.assertIsNotNone(worker_setup.read_progress(self.root))
        self.write({**self.BASE, "step": "service-found", "service": {"unit": "example-model.service", "scope": "user"}})
        self.assertEqual("user", worker_setup.read_progress(self.root)["service"]["scope"])

    def test_a_service_that_does_not_fit_exactly_is_rejected(self) -> None:
        bad = (({"unit": "example-model.service"}), {"unit": "example-model.service", "scope": "root"}, {"unit": "x", "scope": "system"}, {"unit": "a.service", "scope": "system", "extra": 1},
               "example-model.service", None, {"unit": 5, "scope": "system"})
        for service in bad:
            with self.subTest(service=service):
                self.write({**self.BASE, "step": "service-found", "service": service})
                self.assertIsNone(worker_setup.read_progress(self.root))
        self.write({**self.BASE, "step": "written", "service": {"unit": "a.service", "scope": "system"}})
        self.assertIsNone(worker_setup.read_progress(self.root))
        self.write({**self.BASE, "step": "service-found", "service": {"unit": "a.service", "scope": "system", "container": "example-ctr"}})
        self.assertEqual("example-ctr", worker_setup.read_progress(self.root)["service"]["container"])
        for container in ("", "-x", "a b", "a;b", "x" * 129, 5, None, "../x"):
            with self.subTest(container=container):
                self.write({**self.BASE, "step": "service-found", "service": {"unit": "a.service", "scope": "system", "container": container}})
                self.assertIsNone(worker_setup.read_progress(self.root))
        self.write({**self.BASE, "step": "service-found", "service": {"unit": "a.service", "scope": "system", "container": "c", "extra": 1}})
        self.assertIsNone(worker_setup.read_progress(self.root))
        self.write({**self.BASE, "step": "written", "other": 1})
        self.assertIsNone(worker_setup.read_progress(self.root))


if __name__ == "__main__":
    unittest.main()
