"""Stage 15 Part P: the token-authenticated dashboard listener is configured, reported, and issued in plain terms."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Callable
from unittest import mock

from jsonschema import Draft202012Validator

from forgecommand import cli, render, service
from forgecommand.doctor import ReadOnlyDoctorContext, api_listener_diagnostic, run_doctor_read_only
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.verification import CheckStopped
from forgecommand.intents import API_LISTENER_RECORD, api_listener_status, clear_api_listener_record, write_api_listener_record
from forgecommand.workstation_setup import (
    MAX_API_ORIGINS, apply, deployment_profile, inspect, plan, render_user_unit, validate_api_allow_origins, validate_api_listen,
)
from tests import fast_fixtures
from tests.intent_world import IntentWorld
from tests.zone_pin import exact_words, pin_zone

_OMP = {"omp_executable": "/opt/omp/bin/omp", "omp_configuration_root": "/opt/omp/config"}
# The unit for HOME=/home/fixture with the default roots, as rendered by release forgecommand-52ddc8e (before the listener inputs existed).
_LEGACY_UNIT_SHA256 = "f5f5be3827ef5409482aaa31e6f470b2260364f504d6c31a52abcbe44544d445"
_BASE_INPUT_KEYS = {"home", "xdg_config_home", "config_root", "state_root", "repository_roots", "endpoint_file", "launcher_path", "unit_path",
                    "omp_executable", "omp_configuration_root", "git_executable", "uid"}
SCHEMAS = Path(__file__).resolve().parents[1] / "src/forgecommand/schemas"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _inspect(base: str, **extra: object) -> dict:
    return inspect(deployment_profile(), **_OMP, repository_roots=[], env={"HOME": base}, **extra)


def _unit(base: str, **extra: object) -> str:
    inputs = _inspect(base, **extra)["payload"]["inputs"]
    return render_user_unit(deployment_profile(), inputs)


class ListenerInputTests(unittest.TestCase):
    def test_without_the_listener_the_unit_and_inputs_are_exactly_what_they_were(self) -> None:
        inspection = _inspect("/home/fixture")
        self.assertEqual(_BASE_INPUT_KEYS, set(inspection["payload"]["inputs"]))
        unit = render_user_unit(deployment_profile(), inspection["payload"]["inputs"])
        unit = "".join(line for line in unit.splitlines(keepends=True) if not line.startswith("Environment=PATH="))   # the service PATH came later
        later = ("StartLimitIntervalSec=300\n", "StartLimitBurst=5\n", "Restart=on-failure\n", "RestartSec=5\n")      # M10b (6f9bbc11): restart on failure with a start limit
        self.assertTrue(all(line in unit for line in later), unit)
        unit = "".join(line for line in unit.splitlines(keepends=True) if line not in later)
        unit = re.sub(r" --control-socket \S+", "", unit)   # FC-REPO-ADD-LIVE b7 added the control socket flag; nothing else changed
        self.assertEqual(_LEGACY_UNIT_SHA256, hashlib.sha256(unit.encode()).hexdigest())
        self.assertNotIn("--api", unit)
        # None and empty values are "not set", never an empty key that would change a digest.
        same = _inspect("/home/fixture", api_listen=None, api_allow_origins=None)
        self.assertEqual(inspection["payload"]["inputs"], same["payload"]["inputs"])
        self.assertEqual(inspection["payload_sha256"], same["payload_sha256"])

    def test_the_unit_carries_the_listener_and_origins_when_set(self) -> None:
        unit = _unit("/home/fixture", api_listen="127.0.0.1:8766", api_allow_origins=["http://host.example.test", "https://ops.example.internal:8443"])
        exec_line = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
        self.assertTrue(exec_line.endswith("--api-listen 127.0.0.1:8766 --api-allow-origin http://host.example.test --api-allow-origin https://ops.example.internal:8443"), exec_line)
        self.assertIn("--host 127.0.0.1 --port 8765", exec_line)
        self.assertNotIn("api-allow-unspecified", unit)
        v6 = _unit("/home/fixture", api_listen="[::1]:8766")
        self.assertIn("--api-listen [::1]:8766", v6)
        self.assertNotIn("--api-allow-origin", v6)
        # ECO-D-115 S3: the only other difference is the service marker of a unit with a listener
        self.assertEqual(_unit("/home/fixture", api_listen="127.0.0.1:8766").replace(" --api-listen 127.0.0.1:8766", "").replace("Environment=FORGECOMMAND_SERVICE_UNIT=1\n", ""),
                         _unit("/home/fixture"))

    def test_the_listener_changes_the_inspection_digest_only_when_set(self) -> None:
        plain = _inspect("/home/fixture")
        enabled = _inspect("/home/fixture", api_listen="127.0.0.1:8766")
        self.assertNotEqual(plain["payload_sha256"], enabled["payload_sha256"])
        self.assertEqual({"api_listen": "127.0.0.1:8766"}, {k: v for k, v in enabled["payload"]["inputs"].items() if k.startswith("api")})

    def test_a_listener_that_is_not_this_machine_is_refused_with_the_reason(self) -> None:
        for bad in ("0.0.0.0:8766", "[::]:8766", "192.168.100.32:8766", "10.0.0.10:8766", "127.0.0.2:8766", "localhost:8766", "127.0.0.1",
                    "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:8765", "[::1]", "::1:8766", "http://127.0.0.1:8766", "127.0.0.1:8766 --x", "", 8766, None):
            with self.subTest(bad):
                with self.assertRaises(ConfigurationError) as caught:
                    validate_api_listen(bad)
                self.assertIn("loopback", str(caught.exception))
                self.assertIn("127.0.0.1:PORT", str(caught.exception))
        for bad in ("0.0.0.0:8766", "192.168.100.32:8766", "localhost:8766"):
            with self.subTest("inspect " + bad), self.assertRaises(ConfigurationError):
                _inspect("/home/fixture", api_listen=bad)
        self.assertEqual("127.0.0.1:8766", validate_api_listen("127.0.0.1:8766"))
        self.assertEqual("[::1]:9000", validate_api_listen("[::1]:9000"))

    def test_origins_must_be_exact_and_need_the_listener(self) -> None:
        good = ["http://host.example.test", "https://ops.example.internal:8443", "http://192.168.100.32", "http://[fd00::5]:8080"]
        self.assertEqual(good, validate_api_allow_origins(good))
        too_many = [f"http://h{n}.example.internal" for n in range(MAX_API_ORIGINS + 1)]
        for bad in (["*"], ["null"], ["http://x/path"], ["http://x/"], ["ftp://x"], ["http://u@x"], ["http://x?q=1"], ["HTTP://x y"], [""], [5],
                    ["http://a.example", "http://a.example"], "http://a.example", too_many):
            with self.subTest(bad), self.assertRaises(ConfigurationError):
                validate_api_allow_origins(bad)
        with self.assertRaisesRegex(ConfigurationError, "needs api_listen"):
            _inspect("/home/fixture", api_allow_origins=["http://host.example.test"])
        # An empty list is "no origins": the listener alone is valid and adds no origin key.
        self.assertNotIn("api_allow_origins", _inspect("/home/fixture", api_listen="127.0.0.1:8766", api_allow_origins=[])["payload"]["inputs"])

    def test_the_origin_rule_is_the_one_the_listener_enforces(self) -> None:
        for origin in ("http://host.example.test", "https://x:8443", "http://x/y", "http://u@x", "*", "http://-x"):
            try:
                service.validate_allowed_origins([origin]); listener_accepts = True
            except ConductorError:
                listener_accepts = False
            try:
                validate_api_allow_origins([origin]); setup_accepts = True
            except ConfigurationError:
                setup_accepts = False
            self.assertEqual(listener_accepts, setup_accepts, origin)

    def test_a_hand_edited_inspection_cannot_smuggle_a_listener(self) -> None:
        inspection = _inspect("/home/fixture", api_listen="127.0.0.1:8766", api_allow_origins=["http://host.example.test"])
        for change in ({"api_listen": "0.0.0.0:8766"}, {"api_allow_origins": []}, {"api_allow_origins": ["*"]}, {"api_extra": 1}):
            forged = json.loads(json.dumps(inspection))
            forged["payload"]["inputs"].update(change)
            from forgecommand.workstation_setup import envelope, payload_sha256
            forged = envelope("WorkstationSetupInspection", "inspection-" + payload_sha256(forged["payload"])[:24], forged["payload"])
            with self.subTest(change), self.assertRaises(ConfigurationError):
                plan(forged, mode="CLEAN")
        orphan = json.loads(json.dumps(_inspect("/home/fixture")))
        orphan["payload"]["inputs"]["api_allow_origins"] = ["http://host.example.test"]
        orphan = envelope("WorkstationSetupInspection", "inspection-" + payload_sha256(orphan["payload"])[:24], orphan["payload"])
        with self.assertRaises(ConfigurationError):
            plan(orphan, mode="CLEAN")

    def test_the_inspection_schema_accepts_old_and_new_shapes(self) -> None:
        schema = json.loads((SCHEMAS / "workstation-setup-inspection-v1.schema.json").read_text())
        validator = Draft202012Validator(schema["properties"]["payload"]["properties"]["inputs"])
        self.assertEqual([], list(validator.iter_errors(_inspect("/home/fixture")["payload"]["inputs"])))
        self.assertEqual([], list(validator.iter_errors(_inspect("/home/fixture", api_listen="[::1]:8766", api_allow_origins=["http://host.example.test"])["payload"]["inputs"])))
        bad = _inspect("/home/fixture", api_listen="127.0.0.1:8766")["payload"]["inputs"]
        bad["api_listen"] = "192.168.100.32:8766"
        self.assertTrue(list(validator.iter_errors(bad)))
        bad["api_listen"] = "127.0.0.1:8766"; bad["api_extra"] = 1
        self.assertTrue(list(validator.iter_errors(bad)))


class ServiceRepairTests(unittest.TestCase):
    """`setup plan --mode REPAIR --only service` applies a change to the listener inputs, and rolls back."""

    def _inspection(self, base: Path, **extra: object) -> dict:
        return inspect(deployment_profile(), **_OMP, config_root=base / "config", state_root=base / "state", repository_roots=[],
                       launcher_path=base / "bin" / "forgecommand", unit_path=base / ".config/systemd/user/forgecommand-workstation.service",
                       env={"HOME": str(base)}, **extra)

    @staticmethod
    def _go(planned: dict) -> dict:
        return apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])

    def test_enabling_and_removing_the_listener_rewrites_only_the_unit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            self._go(plan(self._inspection(base), mode="CLEAN"))
            unit = base / ".config/systemd/user/forgecommand-workstation.service"
            before = unit.read_text()
            self.assertNotIn("--api-listen", before)
            enabling = plan(self._inspection(base, api_listen="127.0.0.1:8766", api_allow_origins=["http://host.example.test"]), mode="REPAIR", scope="SERVICE")
            self.assertEqual([str(unit)], [item["path"] for item in enabling["payload"]["mutations"]])
            self.assertIn("--api-listen 127.0.0.1:8766 --api-allow-origin http://host.example.test", enabling["payload"]["mutations"][0]["content"])
            record = self._go(enabling)
            self.assertIn("--api-listen 127.0.0.1:8766", unit.read_text())
            # A second plan with the same inputs finds nothing to change.
            again = plan(self._inspection(base, api_listen="127.0.0.1:8766", api_allow_origins=["http://host.example.test"]), mode="REPAIR", scope="SERVICE")
            self.assertEqual([], again["payload"]["mutations"])
            # Removing the inputs restores the original unit byte for byte.
            removing = plan(self._inspection(base), mode="REPAIR", scope="SERVICE")
            self._go(removing)
            self.assertEqual(before, unit.read_text())
            self.assertTrue(record["record"]["payload"]["artifacts"])

    def test_the_apply_reinspection_keeps_the_listener_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            planned = plan(self._inspection(base, api_listen="[::1]:8766"), mode="CLEAN")
            result = self._go(planned)
            self.assertEqual("APPLIED", result["status"])
            self.assertIn("--api-listen [::1]:8766", (base / ".config/systemd/user/forgecommand-workstation.service").read_text())

    def test_import_requires_the_unit_to_match_the_requested_listener(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            self._go(plan(self._inspection(base), mode="CLEAN"))
            self.assertEqual("IMPORT", plan(self._inspection(base), mode="IMPORT")["payload"]["mode"])
            with self.assertRaises(ConfigurationError):
                plan(self._inspection(base, api_listen="127.0.0.1:8766"), mode="IMPORT")

    def test_an_old_plan_without_the_new_fields_still_verifies_and_applies(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            planned = plan(self._inspection(base), mode="CLEAN")
            self.assertEqual(_BASE_INPUT_KEYS, set(planned["payload"]["inspection"]["payload"]["inputs"]))
            self.assertEqual("APPLIED", self._go(planned)["status"])


def _run(*argv: str, env: dict[str, str] | None = None) -> tuple[int, str]:
    out = io.StringIO()
    with mock.patch.dict(os.environ, env or {"FORGECOMMAND_OUTPUT": "plain"}), contextlib.redirect_stdout(out):
        status = cli.main(list(argv))
    return status, out.getvalue()


class SetupCommandTests(unittest.TestCase):
    def test_setup_inspect_takes_the_listener_flags(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            env = {"FORGECOMMAND_OUTPUT": "json", "HOME": temporary, "XDG_CONFIG_HOME": temporary + "/.config"}
            common = ["setup", "inspect", "--omp-executable", "/opt/omp/bin/omp", "--omp-configuration-root", "/opt/omp/config"]
            status, out = _run(*common, "--api-listen", "127.0.0.1:8766", "--api-allow-origin", "http://host.example.test", "--api-allow-origin", "https://ops.example.internal", env=env)
            self.assertEqual(0, status, out)
            inputs = json.loads(out)["payload"]["inputs"]
            self.assertEqual("127.0.0.1:8766", inputs["api_listen"])
            self.assertEqual(["http://host.example.test", "https://ops.example.internal"], inputs["api_allow_origins"])
            status, out = _run(*common, env=env)
            self.assertEqual(0, status); self.assertNotIn("api_listen", json.loads(out)["payload"]["inputs"])
            status, out = _run(*common, "--api-listen", "192.168.100.32:8766", env=env)
            self.assertEqual(1, status)
            self.assertEqual("SETUP_FAILURE", json.loads(out)["error"]["code"])
            self.assertIn("loopback", json.loads(out)["error"]["message"])
            status, out = _run(*common, "--api-allow-origin", "http://host.example.test", env=env)
            self.assertEqual(1, status); self.assertIn("needs api_listen", json.loads(out)["error"]["message"])

    def test_serve_still_takes_the_options_the_unit_passes(self) -> None:
        args = cli.build_parser().parse_args(["serve", "--api-listen", "127.0.0.1:8766", "--api-allow-origin", "http://a.example", "--api-allow-origin", "http://b.example"])
        self.assertEqual("127.0.0.1:8766", args.api_listen)
        self.assertEqual(["http://a.example", "http://b.example"], args.api_allow_origin)


class ListenerRecordTests(IntentWorld):
    def test_record_roundtrip_and_ownership(self) -> None:
        self.assertEqual({"enabled": False, "stale": False}, {k: api_listener_status(self.state_dir)[k] for k in ("enabled", "stale")})
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=("http://host.example.test",), allowed_hosts=())
        path = self.state_dir / API_LISTENER_RECORD
        self.assertEqual(0o600, path.stat().st_mode & 0o777)
        status = api_listener_status(self.state_dir)
        self.assertTrue(status["enabled"]); self.assertEqual("127.0.0.1:8766", status["address"]); self.assertEqual(os.getpid(), status["pid"])
        self.assertEqual(["http://host.example.test"], status["allowed_origins"])
        self.assertNotIn("token", path.read_text().lower())
        clear_api_listener_record(self.state_dir)
        self.assertFalse(path.exists())

    def test_a_dead_or_damaged_record_is_stale_never_enabled(self) -> None:
        path = self.state_dir / API_LISTENER_RECORD
        for text in ('{"pid": 99999999, "address": "127.0.0.1:1", "allowed_origins": [], "allowed_hosts": []}', "not json", '{"pid": "x"}', "[]", "x" * 40_000):
            path.write_text(text)
            with self.subTest(text[:20]):
                status = api_listener_status(self.state_dir)
                self.assertEqual((False, True), (status["enabled"], status["stale"]))
        path.unlink()
        path.symlink_to("/etc/hostname")
        self.assertFalse(api_listener_status(self.state_dir)["enabled"])
        # Another process's record is never removed by this one.
        path.unlink()
        path.write_text(json.dumps({"pid": os.getpid() + 1, "address": "127.0.0.1:1", "allowed_origins": [], "allowed_hosts": []}))
        clear_api_listener_record(self.state_dir)
        self.assertTrue(path.exists())

    def test_serve_records_the_listener_while_it_runs_and_removes_it_after(self) -> None:
        self.token_principal("reader", "human", "read")
        seen: dict[str, object] = {}
        handlers: dict[int, object] = {}

        class Server:
            timeout = 0.0

            def serve_forever(self, poll_interval: float = 0.5) -> None: pass
            def shutdown(self) -> None: pass

            def handle_request(self) -> None:
                seen["status"] = api_listener_status(self.state_dir)
                seen["diagnostic"] = api_listener_diagnostic(self.controller, None)
                handlers[15](15, None)

            def server_close(self) -> None:
                pass

        Server.state_dir, Server.controller = self.state_dir, self.controller
        instance = Server()
        with mock.patch("forgecommand.service.ThreadingHTTPServer", side_effect=lambda address, handler: instance if address == ("127.0.0.1", 0) else service.ThreadingHTTPServer.__new__(service.ThreadingHTTPServer)), \
             mock.patch("forgecommand.service._maintenance_sleep", side_effect=lambda stopping, seconds: instance.handle_request()), \
             mock.patch("forgecommand.service.run_maintenance_cycle"), \
             mock.patch("forgecommand.service.signal.signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)):
            service.serve(self.controller, "127.0.0.1", 0, maintenance_interval_seconds=0.0, api_listen="127.0.0.1:0", api_allowed_origins=("http://host.example.test",))
        status = seen["status"]
        self.assertTrue(status["enabled"])
        self.assertRegex(status["address"], r"^127\.0\.0\.1:\d+$")
        self.assertEqual(["http://host.example.test"], status["allowed_origins"])
        self.assertEqual("HEALTHY", seen["diagnostic"].status)
        self.assertFalse((self.state_dir / API_LISTENER_RECORD).exists())

    def test_serve_ends_its_background_sweeps_before_it_returns(self) -> None:
        """STATE-TEARDOWN-FIX: a projector pass still running when the loop stops is waited for (bounded), so no thread serve() started is alive, or writing under state/, once it returns."""
        handlers: dict[int, object] = {}
        started = threading.Event()

        def slow_pass(projector: object) -> dict[str, int]:
            started.set()
            time.sleep(0.4)
            return {}

        class Server:
            timeout = 0.0

            def serve_forever(self, poll_interval: float = 0.5) -> None: pass
            def shutdown(self) -> None: pass
            def server_close(self) -> None: pass

        def stop_when_started(stopping: object, seconds: float) -> None:
            if started.wait(5):
                handlers[15](15, None)

        before = {thread.name for thread in threading.enumerate()}
        with mock.patch("forgecommand.service.ThreadingHTTPServer", side_effect=lambda address, handler: Server() if address == ("127.0.0.1", 0) else service.ThreadingHTTPServer.__new__(service.ThreadingHTTPServer)), \
             mock.patch("forgecommand.service._maintenance_sleep", side_effect=stop_when_started), \
             mock.patch("forgecommand.service.run_maintenance_cycle"), \
             mock.patch("forgecommand.project_messages.ProjectProjector.run_once", slow_pass), \
             mock.patch("forgecommand.service.signal.signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)):
            service.serve(self.controller, "127.0.0.1", 0, maintenance_interval_seconds=0.0, api_listen="127.0.0.1:0")
        self.assertTrue(started.is_set(), "the projector pass never started, so the test proved nothing")
        left = sorted(thread.name for thread in threading.enumerate() if thread.name not in before and thread.name.startswith("forgecommand-"))
        self.assertEqual([], left)

    def test_serve_ends_the_check_assessment_and_advice_threads_before_it_returns(self) -> None:
        """MAINT-THREADS-STOP: a check job, an assessment pass and an advice request that the maintenance cycle started and that are still running when the loop stops are told to stop and
        waited for (bounded), so no ``check-runs``, ``assessment-runs`` or ``approval-advice`` thread is alive once serve() returns."""
        from forgecommand.approval_advice_service import ApprovalAdviceService
        from forgecommand.assessment_runs import AssessmentRunService
        handlers: dict[int, object] = {}
        running = {name: threading.Event() for name in ("check-runs", "assessment-runs", "approval-advice")}

        def until_stopped(name: str, stopped: Callable[[], bool]) -> None:
            running[name].set()
            deadline = time.monotonic() + 2.0           # (the old serve() never asked: the thread outlived it)
            while not stopped() and time.monotonic() < deadline:
                time.sleep(0.01)

        def checks(worktree: object, commands: object, *, stop: threading.Event, **options: object) -> list:
            until_stopped("check-runs", stop.is_set)
            raise CheckStopped("stopped")

        def flag(service: object) -> Callable[[], bool]:
            return lambda: bool(getattr(getattr(service, "_shutdown", None), "is_set", lambda: False)())

        def assess(service: object, task_id: str) -> None:
            until_stopped("assessment-runs", flag(service))

        def advise(service: object, task_id: str) -> None:
            until_stopped("approval-advice", flag(service))

        cycles: list[int] = []

        def one_cycle(controller: object) -> None:      # (the real phases start these three threads: verification, run_assessments and advise_approvals)
            if cycles:
                return
            cycles.append(1)
            self.controller.check_runs().submit("attempt-1", {"id": "job-1"}, self.state_dir, ["true"])
            self.controller.assessment_runs().run_pending()
            self.controller.approval_advice().advise_pending()

        class Server:
            timeout = 0.0

            def serve_forever(self, poll_interval: float = 0.5) -> None: pass
            def shutdown(self) -> None: pass
            def server_close(self) -> None: pass

        def stop_when_running(stopping: object, seconds: float) -> None:
            if all(event.wait(5) for event in running.values()):
                handlers[15](15, None)

        before = set(threading.enumerate())
        with mock.patch("forgecommand.service.ThreadingHTTPServer", side_effect=lambda address, handler: Server() if address == ("127.0.0.1", 0) else service.ThreadingHTTPServer.__new__(service.ThreadingHTTPServer)), \
             mock.patch("forgecommand.service._maintenance_sleep", side_effect=stop_when_running), \
             mock.patch("forgecommand.service.run_maintenance_cycle", side_effect=one_cycle), \
             mock.patch("forgecommand.controller.run_checks", side_effect=checks), \
             mock.patch.object(AssessmentRunService, "pending", lambda service, limit=50: ["task-1"]), \
             mock.patch.object(AssessmentRunService, "advance_task", assess), \
             mock.patch.object(ApprovalAdviceService, "pending", lambda service, limit=5: ["task-1"]), \
             mock.patch.object(ApprovalAdviceService, "advise", advise), \
             mock.patch("forgecommand.service.signal.signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)):
            service.serve(self.controller, "127.0.0.1", 0, maintenance_interval_seconds=0.0, api_listen="127.0.0.1:0")
            left = sorted(thread.name for thread in threading.enumerate() if thread not in before and thread.name in running)
        self.assertEqual({name: True for name in running}, {name: event.is_set() for name, event in running.items()}, "a thread never started, so the test proved nothing")
        self.assertEqual([], left)
        self.assertFalse(self.controller.check_runs().submit("attempt-2", {"id": "job-2"}, self.state_dir, ["true"]), "nothing is started after shutdown")
        self.assertEqual(0, self.controller.assessment_runs().run_pending())
        self.assertEqual(0, self.controller.approval_advice().advise_pending())

    def test_a_failing_background_stop_is_logged_once_and_shutdown_continues(self) -> None:
        """STATE-TEARDOWN repair: stop_background raising at shutdown is logged once, and serve() still closes the server and reaches the end of its shutdown (after the presentation pump's join)."""
        handlers: dict[int, object] = {}
        closed: list[str] = []

        class Server:
            timeout = 0.0

            def serve_forever(self, poll_interval: float = 0.5) -> None: pass
            def shutdown(self) -> None: pass
            def server_close(self) -> None: closed.append("closed")

        def stop_at_once(stopping: object, seconds: float) -> None:
            handlers[15](15, None)

        real_stop = service.IntentService.stop_background

        def stop_then_raise(intents: object, timeout: float = 3.0) -> list[str]:
            real_stop(intents, timeout)      # (the sweeps are still stopped, so the test leaves nothing writing under state/)
            raise RuntimeError("cannot join thread before it is started")

        with mock.patch("forgecommand.service.ThreadingHTTPServer", side_effect=lambda address, handler: Server() if address == ("127.0.0.1", 0) else service.ThreadingHTTPServer.__new__(service.ThreadingHTTPServer)), \
             mock.patch("forgecommand.service._maintenance_sleep", side_effect=stop_at_once), \
             mock.patch("forgecommand.service.run_maintenance_cycle"), \
             mock.patch("forgecommand.intents.IntentService.stop_background", autospec=True, side_effect=stop_then_raise) as stop_background, \
             mock.patch("forgecommand.service.signal.signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)), \
             self.assertLogs("forgecommand", level="INFO") as logs:
            service.serve(self.controller, "127.0.0.1", 0, maintenance_interval_seconds=0.0, api_listen="127.0.0.1:0")
        self.assertEqual(1, stop_background.call_count)
        self.assertIn("closed", closed)
        failed = [line for line in logs.output if "background sweeps could not be stopped" in line]
        self.assertEqual(1, len(failed), logs.output)
        self.assertTrue(any("controller stopped" in line for line in logs.output), logs.output)


class DoctorListenerTests(IntentWorld):
    def _diagnostic(self):
        return api_listener_diagnostic(self.controller, None)

    def test_disabled_is_healthy_and_says_so(self) -> None:
        item = self._diagnostic()
        self.assertEqual("HEALTHY", item.status)
        self.assertIn("not enabled", item.reason)
        self.assertEqual({"enabled": False, "address": None, "allowed_origins": [], "active_read_tokens": None, "nearest_read_expiry": None}, item.evidence)

    def test_enabled_without_an_active_read_token_is_degraded(self) -> None:
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=("http://host.example.test",), allowed_hosts=())
        self.token_principal("writer", "human", "control:switch")  # a token that cannot read does not count
        item = self._diagnostic()
        self.assertEqual("DEGRADED", item.status)
        self.assertIn("token issue", item.remediation)
        self.assertEqual(0, item.evidence["active_read_tokens"])
        revoked = self.tokens.issue(principal_id="gone", kind="human", scopes=["read"], expires_in_seconds=3600, actor="a")
        self.tokens.revoke(revoked["token_id"], actor="a", reason="r")
        self.assertEqual("DEGRADED", self._diagnostic().status)

    def test_enabled_with_tokens_reports_count_nearest_expiry_and_no_secret(self) -> None:
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=("http://host.example.test", "https://ops.example.internal"), allowed_hosts=())
        soon, _ = self.token_principal("soon", "human", "read", seconds=3600)
        later, _ = self.token_principal("later", "human", "read", seconds=86_400)
        self.token_principal("other", "automation", "read", "task:review", seconds=7200)
        item = self._diagnostic()
        self.assertEqual("HEALTHY", item.status)
        self.assertEqual(3, item.evidence["active_read_tokens"])
        expiries = sorted(row["expires_at"] for row in self.tokens.list())
        self.assertEqual(expiries[0], item.evidence["nearest_read_expiry"])
        self.assertEqual(["http://host.example.test", "https://ops.example.internal"], item.evidence["allowed_origins"])
        self.assertEqual("127.0.0.1:8766", item.evidence["address"])
        blob = json.dumps(item.to_object())
        for secret in (soon, later):
            self.assertNotIn(secret, blob); self.assertNotIn(secret.split(".")[2], blob)
            self.assertNotIn(hashlib.sha256(secret.encode()).hexdigest(), blob)
        # Expired tokens are not counted.
        self.clock.advance(days=-2)
        self.token_principal("expired", "human", "read", seconds=3600)  # issued two days ago: already expired by the real clock
        self.assertEqual(3, self._diagnostic().evidence["active_read_tokens"])

    def test_the_read_only_doctor_includes_the_listener_check(self) -> None:
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=(), allowed_hosts=())
        self.token_principal("reader", "human", "read")
        context = ReadOnlyDoctorContext(self.root)
        item = api_listener_diagnostic(context, context.db_problem)
        self.assertEqual("HEALTHY", item.status, item.reason)
        self.assertEqual(1, item.evidence["active_read_tokens"])
        self.assertTrue(callable(run_doctor_read_only))

    def test_plain_doctor_text_states_the_listener_facts(self) -> None:
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=("http://host.example.test",), allowed_hosts=())
        self.token_principal("reader", "human", "read", seconds=3 * 86400)      # (past tomorrow, so the line below always gives the date, never "Today")
        item = self._diagnostic()
        report = {"status": "HEALTHY", "checks": [item.to_object()]}
        text = render.render(("doctor",), report)
        for line in ("Authenticated listener enabled: yes", "Listener address: 127.0.0.1:8766", "Allowed browser origins: http://host.example.test",
                     "Active read tokens: 1", "Next read token expires: "):
            self.assertIn(line, text)
        self.assertIn(f"Next read token expires: {exact_words(item.evidence['nearest_read_expiry'])}\n", text)
        clear_api_listener_record(self.state_dir)
        text = render.render(("doctor",), {"status": "HEALTHY", "checks": [self._diagnostic().to_object()]})
        self.assertIn("Authenticated listener enabled: no", text)
        self.assertNotIn("Listener address", text)


class TokenIssueOutputTests(unittest.TestCase):
    ISSUED = {"schema_version": "1.0", "token": "fct1." + "ab" * 8 + "." + "cd" * 32, "token_id": "ab" * 8, "principal_id": "dashboard-reader", "principal_kind": "human",
              "scopes": ["read"], "expires_at": "2026-11-06T00:04:09+00:00", "note": "This is the only time the token is shown; it is stored only as a SHA-256 hash."}

    def test_plain_issue_output_explains_the_token(self) -> None:
        pin_zone(self)
        text = render.render(("token", "issue"), self.ISSUED)
        token = self.ISSUED["token"]
        self.assertEqual(1, text.count(f"    {token}\n"))
        self.assertIn("shown only once", text)
        self.assertIn("Issued to: dashboard-reader (human)", text)
        self.assertIn("read: see the dashboard and every status page (it cannot change anything)", text)
        self.assertIn("Expires: 2026-11-05 7:04 PM EST", text)
        self.assertIn('paste the token into the "Access token" box', text)
        self.assertIn(f'curl -H "Authorization: Bearer {token}"', text)
        self.assertIn(f'forgecommand token revoke {"ab" * 8} --reason "no longer needed"', text)
        self.assertIn("What to do next:", text)
        self.assertEqual(2, text.count(token))  # the box line and the curl example only; never repeated elsewhere
        self.assertNotIn("{", text)

    def test_other_scopes_are_named_in_words_and_unknown_ones_survive(self) -> None:
        text = render.render(("token", "issue"), {**self.ISSUED, "scopes": ["read", "task:review", "future:scope"]})
        self.assertIn("task:review: record human review decisions", text)
        self.assertIn("- future:scope", text)

    def test_token_list_and_revoke_are_plain(self) -> None:
        pin_zone(self)
        rows = [{"token_id": "ab" * 8, "principal_id": "a", "principal_kind": "human", "scopes": ["read"], "issued_at": "2026-10-07T00:00:00+00:00",
                 "expires_at": "2026-11-06T00:04:09+00:00", "issued_by": "x", "revoked_at": None, "status": "ACTIVE"},
                {"token_id": "cd" * 8, "principal_id": "b", "principal_kind": "automation", "scopes": ["read", "task:review"], "issued_at": "2026-10-07T00:00:00+00:00",
                 "expires_at": "2026-11-06T00:04:09+00:00", "issued_by": "x", "revoked_at": "2026-10-08T01:02:03+00:00", "status": "REVOKED"}]
        text = render.render(("token", "list"), {"schema_version": "1.0", "tokens": rows})
        self.assertIn("Access tokens: 2 (1 active)", text)
        self.assertIn("a (human), active; allows read; expires 2026-11-05 7:04 PM EST", text)
        self.assertIn("b (automation), revoked; allows read, task:review; revoked 2026-10-07 9:02 PM EDT", text)
        self.assertNotIn("fct1", text)
        done = render.render(("token", "revoke"), {"token_id": "ab" * 8, "principal_id": "a", "status": "REVOKED", "already_revoked": False})
        self.assertIn("is revoked", done); self.assertIn("cannot be undone", done)
        again = render.render(("token", "revoke"), {"token_id": "ab" * 8, "principal_id": "a", "status": "REVOKED", "already_revoked": True})
        self.assertIn("already revoked", again)

    def test_issue_through_the_command_line_prints_plain_text_but_logs_json_without_the_secret(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "controller"
            from forgecommand.controller import Controller
            import shutil
            fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
            Controller.from_root(root)
            status, out = _run("--root", str(root), "token", "issue", "--principal", "dashboard-reader", "--kind", "human", "--scope", "read", "--expires-in", "30d")
            self.assertEqual(0, status, out)
            token = re.search(r"fct1\.[0-9a-f]{16}\.[0-9a-f]{64}", out).group(0)
            self.assertIn("Access token created", out)
            self.assertIn('paste the token into the "Access token" box', out)
            self.assertNotIn('"token"', out)
            log = next((root / ".runtime/logs/cli").glob("cli-*.jsonl")).read_text()
            self.assertNotIn(token, log)
            self.assertNotIn(token.split(".")[2], log)
            entry = json.loads(log.splitlines()[-1])
            self.assertEqual(["token", "issue"], entry["command"])
            self.assertEqual(["dashboard-reader"], [entry["results"][0]["result"]["principal_id"]])
            # JSON mode is unchanged.
            status, out = _run("--root", str(root), "token", "issue", "--principal", "other", "--kind", "automation", "--scope", "read", "--expires-in", "1h",
                               env={"FORGECOMMAND_OUTPUT": "json"})
            self.assertEqual(0, status)
            issued = json.loads(out)
            self.assertEqual({"expires_at", "note", "principal_id", "principal_kind", "scopes", "token", "token_id", "token_link", "token_qr", "token_qr_shows"}, set(issued))   # (Stage 17a.2: the QR code of the token)


if __name__ == "__main__":
    unittest.main()
