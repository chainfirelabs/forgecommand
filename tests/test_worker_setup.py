"""``forgecommand-worker setup``: mode, address, hidden code, self-test for the mode, enroll; a model host's telemetry grant wait, model server check, endpoint write, resume and repair."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from forgecommand.worker import selftest, setup as worker_setup
from forgecommand.worker.client import ControllerUnreachable
from forgecommand.worker.config import WorkerConfig, load_config
from forgecommand.worker.identity import WorkerIdentity
from forgecommand.worker.service_lookup import ServiceFound
from forgecommand.worker.selftest import MODE_MODEL_HOST, MODE_WORK_MACHINE, NOT_NEEDED, run_self_test, summary_lines
from tests.user_unit_world import STARTED_UNIT, fake_account
from tests.services_world import fake_system, place_services_list
from tests.worker_world import ListenerWorld, good_report

TOKEN, SECRET, FINGERPRINT = "abc123", "s3cr3tvalue0123x", "0123456789abcdef" * 4
CODE = f"fcw1.{TOKEN}.{SECRET}.{FINGERPRINT}"
ADDRESS = "192.0.2.10:9443"


def passing(config: WorkerConfig, *, quick: bool = False, mode: str = MODE_WORK_MACHINE) -> dict:
    return run_self_test(config, quick=True, mode=mode)


class Session:
    """Scripted prompts; a value that is an exception class is raised instead of answered."""

    def __init__(self, root: Path, answers: list, secrets: list) -> None:
        self.root, self.answers, self.secrets, self.said, self.enrolled = root, list(answers), list(secrets), [], []

    GRANT = {"name": "example-model", "model_identity": "example-model-1", "served_model_id": "example-served", "context_capacity": 4096, "max_output_tokens": 512, "port": 8791,
             "expires_at": "2030-01-01T00:00:00+00:00"}

    def _next(self, queue: list):
        if not queue:
            return ""        # (the model host's follow-up prompts take their defaults)
        item = queue.pop(0)
        if isinstance(item, type) and issubclass(item, BaseException):
            raise item()
        return item

    def run(self, **args: object) -> int:
        namespace = argparse.Namespace(root=str(self.root), json=False, **args)

        def enroll(enrolling: argparse.Namespace, **kw: object) -> int:
            self.enrolled.append((enrolling, kw))
            WorkerConfig(root=self.root, controller=enrolling.controller, machine_id="example-machine").save()
            return 0
        with patch.object(worker_setup, "run_self_test", self.self_test):
            return worker_setup.run_setup(namespace, enroll=enroll, ask=lambda p: "y" if p.startswith(("Is ", "Install ")) else self._next(self.answers), ask_secret=lambda _p: self._next(self.secrets), say=self.said.append,
                                          report=lambda _c, _b: (200, {"grants": [self.GRANT]}), fetch_models=lambda _h, _p: ["example-served"], sleep=lambda _s: None,
                                          lookup=lambda _a, _p: ServiceFound("example-model.service", "system", 4242, "/usr/bin/example-server"), services_target=fake_system(self).target, unit_target=fake_account(self).target, pair_check=lambda _a, _p: None)

    self_test = staticmethod(passing)

    @property
    def text(self) -> str:
        return "\n".join(self.said)


class SetupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "root"

    def session(self, answers: list, secrets: list) -> Session:
        return Session(self.root, answers, secrets)

    def test_the_menu_and_the_address_ask_again_on_a_bad_answer(self) -> None:
        s = self.session(["x", "3", "2", "no-port", "host:99999", ADDRESS], [CODE])
        with patch.object(worker_setup, "_work_machine", lambda *_a, **_k: 0):       # (the work machine's own steps are in test_worker_setup_work_machine)
            self.assertEqual(0, s.run())
        self.assertIn("That is not one of the choices", s.text)
        self.assertIn("This machine only serves a model to ForgeCommand", s.text)
        self.assertIn("This machine will also run ForgeCommand's agents", s.text)
        self.assertEqual(2, s.text.count("That does not look like an address"))
        self.assertEqual(ADDRESS, s.enrolled[0][0].controller)

    def test_spaces_and_dashes_are_accepted_and_the_exact_code_is_sent(self) -> None:
        typed = f"fcw1. {TOKEN}.{SECRET}.- " + " ".join(FINGERPRINT[i:i + 8] for i in range(0, 64, 8))
        s = self.session(["1", ADDRESS], [typed])
        self.assertEqual(0, s.run())
        self.assertEqual(CODE, s.enrolled[0][0].code)

    def test_a_code_that_is_not_exactly_right_is_refused_three_times_then_setup_stops(self) -> None:
        bad = [CODE[:-1], CODE + "-0123", CODE[:10] + "\u2010" + CODE[10:], CODE[:-1] + "\uff10", CODE + ".extra"]
        for text in bad:
            with self.subTest(text=text):
                s = self.session(["1", ADDRESS], [text] * 3)
                self.assertEqual(1, s.run())
                self.assertEqual([], s.enrolled)
                self.assertIn("Nothing was enrolled", s.text)
                self.assertNotIn(SECRET, s.text)

    def test_a_bad_code_then_a_good_one_works(self) -> None:
        s = self.session(["1", ADDRESS], [CODE[:-1], CODE])
        self.assertEqual(0, s.run())
        self.assertIn("2 tries left", s.text)

    def test_the_code_is_shown_back_grouped_with_the_secret_masked(self) -> None:
        s = self.session(["1", ADDRESS], [CODE])
        s.run()
        self.assertIn(TOKEN, s.text)
        self.assertIn(" ".join(["01234567", "89abcdef"] * 4), s.text)
        self.assertNotIn(SECRET, s.text)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            Session(Path(self.temp.name) / "second", ["1", ADDRESS], [CODE]).run()
        self.assertNotIn(SECRET, out.getvalue() + err.getvalue())

    def test_a_model_host_passes_without_an_agent_program_and_a_work_machine_does_not(self) -> None:
        config = WorkerConfig(root=self.root)
        host = run_self_test(config, quick=True, mode=MODE_MODEL_HOST)
        self.assertEqual({"ok": False, "detail": NOT_NEEDED}, host["model_runtime"])
        work = run_self_test(config, quick=True)
        self.assertFalse(work["model_runtime"]["ok"])
        self.assertEqual(host["git"], work["git"])
        s = self.session(["1", ADDRESS], [CODE])
        self.assertEqual(0, s.run())
        self.assertNotIn("FAILED", s.text)
        self.assertIn("not needed on a model host", s.text)
        self.assertIn("is quarantined and is given no work", "\n".join(s.enrolled[0][1]["closing"]("example-machine", self.root)))

    def test_a_gating_failure_stops_before_any_enrollment(self) -> None:
        s = self.session(["2", ADDRESS], [CODE])
        s.self_test = staticmethod(lambda config, quick=False, mode=MODE_WORK_MACHINE: {**passing(config, mode=mode), "sandbox": {"ok": False, "detail": "no sandbox"}})
        self.assertEqual(1, s.run())
        self.assertEqual([], s.enrolled)
        self.assertIn("cannot be enrolled", s.text)

    def test_an_enrolled_root_or_an_ssh_root_is_refused_and_unchanged(self) -> None:
        self.root.mkdir()
        (self.root / "worker.json").write_text('{"schema_version": "1.0", "machine_id": "example-machine"}', encoding="utf-8")
        s = self.session(["1", ADDRESS], [CODE])
        before = sorted(p.name for p in self.root.iterdir())
        with self.assertRaises(Exception) as caught:
            s.run()
        self.assertIn("--root", str(caught.exception))
        self.assertIn(str(self.root), str(caught.exception))
        self.assertEqual(before, sorted(p.name for p in self.root.iterdir()))
        (self.root / "worker.json").unlink()
        (self.root / "transport").write_text("ssh\n", encoding="utf-8")
        with self.assertRaises(Exception) as caught:
            self.session(["1", ADDRESS], [CODE]).run()
        self.assertIn("SSH machine", str(caught.exception))
        self.assertEqual(["transport"], sorted(p.name for p in self.root.iterdir()))

    def test_ctrl_c_or_end_of_input_at_each_prompt_gives_exit_130_and_one_plain_line(self) -> None:
        cases = [([KeyboardInterrupt], []), (["1", EOFError], []), (["1", ADDRESS], [KeyboardInterrupt]), (["1", ADDRESS], [EOFError])]
        for answers, secrets in cases:
            with self.subTest(answers=answers, secrets=secrets):
                s = self.session(answers, secrets)
                self.assertEqual(130, s.run())
                self.assertEqual([], s.enrolled)
                tail = [line for line in s.said if line.strip()][-1]
                self.assertIn("Nothing was enrolled; run `forgecommand-worker setup` again.", tail)
                self.assertNotIn("Traceback", s.text)


class EnrollUnchangedTests(ListenerWorld):
    def test_setup_enrolls_through_the_same_function_and_names_the_model_host_next_step(self) -> None:
        from forgecommand.worker import main as worker_main
        root = Path(self.temp.name) / "worker-root"
        issued = self.enrollment.create_code("example-machine", actor="admin")
        out = io.StringIO()
        answers, secrets = iter(["1", f"127.0.0.1:{self.port}"]), iter([issued["code"]])
        with patch.object(worker_main, "build_report", lambda config, **_: good_report()), patch.object(worker_setup, "run_self_test", passing), contextlib.redirect_stdout(out):
            code = worker_setup.run_setup(argparse.Namespace(root=str(root), json=False), enroll=worker_main.enroll_machine, ask=lambda p: "y" if p.startswith(("Is ", "Install ")) else next(answers, ""), ask_secret=lambda _p: next(secrets),
                                           report=lambda _c, _b: (200, {"grants": [Session.GRANT]}), fetch_models=lambda _h, _p: ["example-served"], sleep=lambda _s: None,
                                           lookup=lambda _a, _p: ServiceFound("example-model.service", "system", 4242, "/usr/bin/example-server"), services_target=fake_system(self).target, unit_target=fake_account(self).target)
        self.assertEqual(0, code, out.getvalue())
        self.assertIn("Enrolled as example-machine. This machine is quarantined and is given no work.", out.getvalue())
        self.assertNotIn(issued["code"].split(".")[2], out.getvalue())
        self.assertTrue((root / "identity" / "machine.crt").is_file())


GRANT = dict(Session.GRANT)
MODELS = {"data": [{"id": "example-served"}]}


class FakeModelServer:
    """A local /v1/models server on an OS-assigned port (never a port the product uses)."""

    def __init__(self, body: object) -> None:
        outer = self
        self.paths: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                outer.paths.append(self.path)
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_args: object) -> None:
                return
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class HostCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "root"
        self.said: list[str] = []
        self.reports: list[object] = []
        self.service_answer = "y"

    def enroll_stub(self, enrolling: argparse.Namespace, **_kw: object) -> int:
        WorkerConfig(root=self.root, controller=enrolling.controller, machine_id="example-machine").save()
        return 0

    def run_setup(self, answers: list, *, report, fetch=None, sleep=None, resume: bool = False, enroll=None, pair=None) -> int:
        queue = list(answers)

        def ask(_prompt: str) -> str:
            if _prompt.startswith(("Is ", "Install ")):
                return self.service_answer
            if not queue:
                return ""
            item = queue.pop(0)
            if isinstance(item, type) and issubclass(item, BaseException):
                raise item()
            return item
        args = argparse.Namespace(root=str(self.root), json=False, resume=resume)
        with patch.object(worker_setup, "run_self_test", lambda config, quick=False, mode=MODE_WORK_MACHINE: run_self_test(config, quick=True, mode=mode)):
            return worker_setup.run_setup(args, enroll=enroll or self.enroll_stub, ask=ask, ask_secret=lambda _p: CODE, say=self.said.append, report=report,
                                          fetch_models=fetch or (lambda _h, _p: ["example-served"]), sleep=sleep or (lambda _s: None),
                                          lookup=lambda _a, _p: ServiceFound("example-model.service", "system", 4242, "/usr/bin/example-server"), services_target=self.services_world().target, unit_target=fake_account(self).target,
                                          pair_check=pair or (lambda _a, _p: None))

    def services_world(self):
        """One pretend system root for the whole test, so a test can put a list in it before it runs setup."""
        if getattr(self, "_services_world", None) is None:
            self._services_world = fake_system(self)
        return self._services_world

    @property
    def text(self) -> str:
        return "\n".join(self.said)

    def enrolled_root(self) -> None:
        """An enrolled folder as a finished enrollment leaves it."""
        WorkerConfig(root=self.root, controller=ADDRESS, machine_id="example-machine").save()
        identity = WorkerIdentity(self.root / "identity")
        identity.certificate_path.parent.mkdir(parents=True, exist_ok=True)
        for path in (identity.certificate_path, identity.key_path, identity.authority_path):
            path.write_text("x", encoding="utf-8")


class GrantWaitTests(HostCase):
    def test_no_grant_then_a_grant_writes_the_endpoint_from_the_answering_address(self) -> None:
        server = FakeModelServer(MODELS)
        self.addCleanup(server.stop)
        answers_seen = iter([(200, {}), (200, {"grants": []}), (200, {"grants": [{**GRANT, "port": server.port}]})])
        sleeps: list[float] = []
        code = self.run_setup(["1", ADDRESS], report=lambda _c, _b: next(answers_seen), fetch=worker_setup._fetch_models, sleep=sleeps.append)
        self.assertEqual(0, code, self.text)
        self.assertEqual(2, len(sleeps))
        self.assertIn("step 13", self.text)
        self.assertIn("explicit port and a maximum output token limit", self.text)
        self.assertIn("controller was started before the model server was set up", self.text)      # FC-44m3a: the stale-controller cause, beside the old ones
        self.assertIn("restart the controller service", self.text)
        self.assertIn("forgecommand-worker", self.text)
        self.assertIn("setup --resume", self.text)
        self.assertIn("may differ", self.text)
        endpoint = load_config(self.root).endpoints[0]
        self.assertEqual(f"http://127.0.0.1:{server.port}/v1", endpoint.url)
        self.assertEqual(("example-model", "example-served", 4096, 512), (endpoint.name, endpoint.served_model_id, endpoint.context_capacity, endpoint.max_output_tokens))
        self.assertEqual(["/v1/models"], server.paths)
        record = json.loads((self.root / "setup-progress.json").read_text(encoding="utf-8"))
        self.assertEqual({"step": "worker-started", "mode": MODE_MODEL_HOST, "machine_id": "example-machine", "address": "127.0.0.1", "service": {"unit": "example-model.service", "scope": "system"}, "unit": record["unit"]}, record)
        self.assertEqual(0o600, (self.root / "setup-progress.json").stat().st_mode & 0o777)
        self.assertNotIn("s3cr3tvalue0123x", json.dumps(record))

    def test_a_grant_whose_model_is_not_listed_is_not_written(self) -> None:
        server = FakeModelServer({"data": [{"id": "another-model"}]})
        self.addCleanup(server.stop)
        code = self.run_setup(["1", ADDRESS], report=lambda _c, _b: (200, {"grants": [{**GRANT, "port": server.port}]}), fetch=worker_setup._fetch_models)
        self.assertEqual(1, code)
        self.assertIn("does not list the granted model", self.text)
        self.assertEqual((), load_config(self.root).endpoints)
        self.assertIn("Nothing was written", self.text)

    def test_a_wrong_address_then_a_confirmed_one(self) -> None:
        seen: list[tuple[str, int]] = []

        def fetch(host: str, port: int) -> list[str]:
            seen.append((host, port))
            if host == "127.0.0.1":
                raise OSError("connection refused")
            return ["example-served"]
        code = self.run_setup(["1", ADDRESS, "", "192.0.2.77", ""], report=lambda _c, _b: (200, {"grants": [GRANT]}), fetch=fetch)
        self.assertEqual(0, code, self.text)
        self.assertEqual([("127.0.0.1", 8791), ("192.0.2.77", 8791)], seen)
        self.assertEqual("http://192.0.2.77:8791/v1", load_config(self.root).endpoints[0].url)
        self.assertIn("Nothing usable answered at 127.0.0.1:8791", self.text)

    def test_the_person_can_type_another_address_after_one_answered(self) -> None:
        seen: list[str] = []
        code = self.run_setup(["1", ADDRESS, "", "192.0.2.5", ""], report=lambda _c, _b: (200, {"grants": [GRANT]}), fetch=lambda h, _p: seen.append(h) or ["example-served"])
        self.assertEqual(0, code)
        self.assertEqual(["127.0.0.1", "192.0.2.5"], seen)
        self.assertEqual("http://192.0.2.5:8791/v1", load_config(self.root).endpoints[0].url)

    def test_a_malformed_grant_or_a_refused_report_stops_and_writes_nothing(self) -> None:
        for answer in ((200, {"grants": [{**GRANT, "extra": 1}]}), (403, {}), (401, {})):
            with self.subTest(answer=answer):
                self.said.clear()
                root = Path(self.temp.name) / f"r{answer[0]}{len(answer[1])}"
                self.root = root
                self.assertEqual(1, self.run_setup(["1", ADDRESS], report=lambda _c, _b, a=answer: a))
                self.assertEqual((), load_config(root).endpoints)

    def test_ctrl_c_while_waiting_prints_one_resume_line(self) -> None:
        def sleep(_s: float) -> None:
            raise KeyboardInterrupt
        code = self.run_setup(["1", ADDRESS], report=lambda _c, _b: (200, {}), sleep=sleep)
        self.assertEqual(130, code)
        tail = [line for line in self.said if line.strip()][-1]
        self.assertIn("forgecommand-worker", tail)
        self.assertEqual(1, tail.count("setup --resume"))
        self.assertIn("checks the enrollment first", tail)
        self.assertEqual("enrolled", json.loads((self.root / "setup-progress.json").read_text(encoding="utf-8"))["step"])

    def test_an_unreachable_controller_keeps_waiting(self) -> None:
        calls = iter([ControllerUnreachable("down"), (200, {"grants": [GRANT]})])

        def report(_c: object, _b: object):
            item = next(calls)
            if isinstance(item, Exception):
                raise item
            return item
        self.assertEqual(0, self.run_setup(["1", ADDRESS], report=report))
        self.assertIn("could not be reached", self.text)


class ResumeTests(HostCase):
    def test_resume_checks_enrollment_first_and_skips_the_questions(self) -> None:
        self.enrolled_root()
        worker_setup.write_progress(self.root, step="enrolled", mode=MODE_MODEL_HOST, machine_id="example-machine")
        order: list[str] = []

        def report(_c: object, _b: object):
            order.append("report")
            return 200, {"grants": [GRANT]}
        code = self.run_setup(["", ""], report=report, resume=True, enroll=lambda *_a, **_k: self.fail("enroll must not run again"))
        self.assertEqual(0, code, self.text)
        self.assertEqual(["report"], order)
        self.assertNotIn("What is this machine for", self.text)
        self.assertIn("Checking that the controller still knows this machine first", self.text)
        self.assertEqual(1, len(load_config(self.root).endpoints))

    def test_resume_of_a_finished_setup_does_not_ask_again(self) -> None:
        self.enrolled_root()
        worker_setup.write_progress(self.root, step="worker-started", mode=MODE_MODEL_HOST, machine_id="example-machine", address="127.0.0.1", service={"unit": "example-model.service", "scope": "system"},
                                    unit=STARTED_UNIT)
        config = load_config(self.root)
        from forgecommand.worker.config import WorkerEndpoint
        config.with_changes(endpoints=(WorkerEndpoint("example-model", "http://127.0.0.1:8791/v1", "m", "example-served"),)).save()
        place_services_list(self.services_world(), self.root)      # a finished record is believed only while the list is really in place
        self.assertEqual(0, self.run_setup([], report=lambda _c, _b: (200, {}), resume=True, fetch=lambda *_a: self.fail("no check again")))
        self.assertIn("already done", self.text)

    def test_resume_refuses_when_the_controller_no_longer_accepts_the_machine(self) -> None:
        self.enrolled_root()
        worker_setup.write_progress(self.root, step="enrolled", mode=MODE_MODEL_HOST, machine_id="example-machine")
        self.assertEqual(1, self.run_setup([], report=lambda _c, _b: (403, {}), resume=True))
        self.assertEqual((), load_config(self.root).endpoints)

    def test_a_stale_or_unreadable_record_fails_closed(self) -> None:
        self.enrolled_root()
        for text in ("not json", json.dumps({"step": "written"}), json.dumps({"step": "bogus", "mode": MODE_MODEL_HOST, "machine_id": None, "address": None}), ""):
            with self.subTest(text=text):
                self.said.clear()
                (self.root / "setup-progress.json").write_text(text, encoding="utf-8")
                os.chmod(self.root / "setup-progress.json", 0o600)
                self.assertIsNone(worker_setup.read_progress(self.root))
                self.assertEqual(1, self.run_setup([], report=lambda _c, _b: self.fail("no report"), resume=True))
                self.assertEqual((), load_config(self.root).endpoints)
        worker_setup.write_progress(self.root, step="granted", mode=MODE_MODEL_HOST, machine_id="example-machine")
        os.chmod(self.root / "setup-progress.json", 0o644)
        self.assertIsNone(worker_setup.read_progress(self.root))

    def test_resume_in_an_unenrolled_folder_changes_nothing(self) -> None:
        self.assertEqual(1, self.run_setup([], report=lambda _c, _b: self.fail("no report"), resume=True))
        self.assertIn("nothing to resume", self.text)

    def test_the_resume_line_runs_from_a_new_login_shell(self) -> None:
        installer = Path(self.temp.name) / "install.sh"
        installer.write_text("#!/bin/sh\n")
        args = argparse.Namespace(root=str(self.root))
        with patch.dict(os.environ, {"FORGECOMMAND_INSTALLER": str(installer)}):
            self.assertEqual(f"FORGECOMMAND_WORKER_ROOT={self.root} {installer} --worker", worker_setup.resume_line(args))
            from forgecommand.worker.main import _default_root
            self.assertEqual(f"{installer} --worker", worker_setup.resume_line(argparse.Namespace(root=_default_root())))
        for bad in ("relative/install.sh", str(Path(self.temp.name) / "missing.sh")):
            with patch.dict(os.environ, {"FORGECOMMAND_INSTALLER": bad}), patch.object(worker_setup.sys, "executable", str(Path(self.temp.name) / "bin" / "python")):
                self.assertTrue(worker_setup.resume_line(args).startswith("forgecommand-worker "), bad)
        bin_dir = Path(self.temp.name) / "venvbin"
        bin_dir.mkdir()
        (bin_dir / "forgecommand-worker").write_text("")
        env = {k: v for k, v in os.environ.items() if k != "FORGECOMMAND_INSTALLER"}
        with patch.dict(os.environ, env, clear=True), patch.object(worker_setup.sys, "executable", str(bin_dir / "python")):
            self.assertEqual(f"{bin_dir}/forgecommand-worker --root {self.root} setup --resume", worker_setup.resume_line(args))

    def test_the_resume_line_names_a_folder_that_is_not_the_default(self) -> None:
        self.assertIn(f"--root {self.root}", worker_setup.resume_line(argparse.Namespace(root=str(self.root))))


class RepairTests(HostCase):
    def test_fix_a_a_model_host_without_a_sandbox_proceeds_and_a_work_machine_does_not(self) -> None:
        config = WorkerConfig(root=self.root)
        with patch.object(selftest, "probe_check_sandbox", lambda: (False, "bubblewrap is not installed")), patch.object(selftest, "git_check", lambda: {"ok": True, "detail": "git"}), \
                patch.object(selftest, "agent_check", lambda _c: {"ok": False, "detail": "no agent"}):
            host = run_self_test(config, mode=MODE_MODEL_HOST)
            work = run_self_test(config, mode=MODE_WORK_MACHINE)
        for name in ("sandbox", "network", "read_only_root", "model_runtime"):
            self.assertEqual({"ok": False, "detail": NOT_NEEDED}, host[name])        # never a pass: the controller only counts ok == true
        lines, gating = summary_lines(host, MODE_MODEL_HOST)
        self.assertEqual([], gating)
        self.assertNotIn("FAILED", "\n".join(lines))
        self.assertIn("not needed", "\n".join(lines))
        self.assertEqual(["sandbox", "network", "read_only_root"], summary_lines(work, MODE_WORK_MACHINE)[1])
        self.assertEqual("bubblewrap is not installed", work["sandbox"]["detail"])
        # Through setup: the model host enrolls; the work machine is refused before any enrollment.
        with patch.object(selftest, "probe_check_sandbox", lambda: (False, "no")), patch.object(selftest, "agent_check", lambda _c: {"ok": False, "detail": "no agent"}):
            with patch.object(worker_setup, "run_self_test", run_self_test):
                s = Session(self.root, ["1", ADDRESS], [CODE])
                self.assertEqual(0, s.run(), s.text)
                self.assertEqual(1, len(s.enrolled))
                self.root = Path(self.temp.name) / "work"
                w = Session(self.root, ["2", ADDRESS], [CODE])
                w.self_test = staticmethod(run_self_test)
                self.assertEqual(1, w.run())
                self.assertEqual([], w.enrolled)

    def test_a_passing_check_stays_a_pass_on_a_model_host(self) -> None:
        config = WorkerConfig(root=self.root)
        with patch.object(selftest, "probe_check_sandbox", lambda: (True, "ok")), patch.object(selftest, "probe_worker_network", lambda: type("N", (), {"verified": True, "detail": "n"})()), \
                patch.object(selftest, "read_only_root_check", lambda: {"ok": True, "detail": "ro"}):
            host = run_self_test(config, mode=MODE_MODEL_HOST)
        self.assertTrue(host["sandbox"]["ok"])

    def test_fix_b_ctrl_c_during_the_enroll_call_says_it_may_have_enrolled(self) -> None:
        def interrupted(*_a: object, **_k: object) -> int:
            raise KeyboardInterrupt
        code = self.run_setup(["1", ADDRESS], report=lambda _c, _b: self.fail("no report"), enroll=interrupted)
        self.assertEqual(130, code)
        tail = [line for line in self.said if line.strip()][-1]
        self.assertIn("may be enrolled", tail)
        self.assertIn("setup --resume", tail)
        self.assertNotIn("Nothing was enrolled", self.text)

    def test_fix_b_ctrl_c_before_the_enroll_call_keeps_the_old_wording(self) -> None:
        self.assertEqual(130, self.run_setup(["1", KeyboardInterrupt], report=lambda _c, _b: None))
        self.assertIn("Nothing was enrolled; run `forgecommand-worker setup` again.", self.text)
        self.assertNotIn("may be enrolled", self.text)


if __name__ == "__main__":
    unittest.main()
