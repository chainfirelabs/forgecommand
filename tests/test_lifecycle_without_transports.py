"""SOL-MAX H-01: the controller's lifecycle work runs whether or not the optional control socket or authenticated API is configured.

One transport-neutral IntentService drives the sweeps, the admin sweeps, the loopback emergency paths and the transports.
Every test drives the real controller against a temporary root; the API case binds an ephemeral loopback port only.
"""
from __future__ import annotations

import json
import socket
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock
from unittest.mock import patch

from forgecommand import service
from forgecommand.fleet_requalify import FleetRequalifier
from forgecommand.intents import IntentService
from forgecommand.request_flow import RequestFlow
from forgecommand.work_plans import WorkPlans
from tests import fast_fixtures
from forgecommand.intents import LOOPBACK_RECORD
from tests.intent_world import IntentWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class LifecycleWithoutTransportsTests(IntentWorld):
    def spies(self) -> dict[str, mock.MagicMock]:
        targets = {"work_plans.sweep": (WorkPlans, "sweep"), "requests.sweep": (RequestFlow, "sweep"), "requalifier.sweep": (FleetRequalifier, "sweep"),
                   "run_callbacks": (IntentService, "run_callbacks"), "run_projector": (IntentService, "run_projector"),
                   "recover_jobs": (IntentService, "recover_jobs"), "recover_plans": (IntentService, "recover_plans")}
        spies = {}
        for name, (owner, attribute) in targets.items():
            patcher = patch.object(owner, attribute, autospec=True, return_value=None if attribute != "sweep" else None)
            spies[name] = patcher.start()
            self.addCleanup(patcher.stop)
        return spies

    def serve_ticks(self, ticks: int = 3, on_tick: object = None, **options: object) -> mock.MagicMock:
        handlers: dict[int, object] = {}

        class Server:
            timeout = 0.0
            requests = 0

            def serve_forever(self, poll_interval: float = 0.5) -> None: pass
            def shutdown(self) -> None: pass

            def handle_request(self) -> None:
                Server.requests += 1
                if on_tick is not None:
                    on_tick(Server.requests)
                if Server.requests >= ticks:
                    handlers[15](15, None)

            def server_close(self) -> None: pass

        make_handler = mock.Mock(return_value=object())
        instance = Server()
        with mock.patch("forgecommand.service.ThreadingHTTPServer", return_value=instance), \
             mock.patch("forgecommand.service._maintenance_sleep", side_effect=lambda stopping, seconds: instance.handle_request()), \
             mock.patch("forgecommand.service.make_handler", make_handler), \
             mock.patch("forgecommand.service.WORK_PLAN_SWEEP_SECONDS", 0.0), \
             mock.patch("forgecommand.service.signal.signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)):
            service.serve(self.controller, maintenance_interval_seconds=0.0, **options)
        return make_handler

    def assert_lifecycle_ran(self, spies: dict[str, mock.MagicMock]) -> None:
        for name, spy in spies.items():
            self.assertTrue(spy.called, f"{name} must run with no control socket and no API listener")

    def test_lifecycle_sweeps_run_with_both_transports_absent(self) -> None:
        spies = self.spies()
        make_handler = self.serve_ticks()
        self.assert_lifecycle_ran(spies)
        handler_intents = make_handler.call_args.kwargs["intents"]
        self.assertIsInstance(handler_intents, IntentService)
        self.assertTrue(make_handler.call_args.kwargs["emergency_admin"])
        self.assertIs(handler_intents, spies["run_callbacks"].call_args.args[0], "the loopback handler and the lifecycle sweeps share one service")

    def test_serve_with_the_api_then_without_it_runs_the_lifecycle_both_times_on_one_service(self) -> None:
        self.token_principal("reader", "human", "read")
        spies = self.spies()
        captured: list[object] = []
        real_build = service.build_api_server

        def build(*args: object, **kwargs: object) -> object:
            captured.append(kwargs["intents"])
            return real_build(*args, **kwargs)

        with patch("forgecommand.service.build_api_server", side_effect=build):
            make_handler = self.serve_ticks(api_listen="127.0.0.1:0")
        self.assert_lifecycle_ran(spies)
        self.assertEqual(1, len(captured))
        self.assertIs(captured[0], make_handler.call_args.kwargs["intents"], "the API and the loopback handler share one IntentService")
        self.assertIs(captured[0], spies["run_projector"].call_args.args[0])
        for spy in spies.values():
            spy.reset_mock()
        self.serve_ticks()
        self.assert_lifecycle_ran(spies)

    def test_serve_without_a_token_starts_with_the_listener_off_then_starts_it_when_the_first_token_exists(self) -> None:
        from forgecommand.intents import api_listener_status
        self.spies()
        built: list[object] = []
        real_build = service.build_api_server
        state_dir = self.controller.settings.database.parent
        seen: dict[str, object] = {}

        def build(*args: object, **kwargs: object) -> object:
            server = real_build(*args, **kwargs)
            if server is not None:
                built.append(server)
            return server

        def on_tick(number: int) -> None:
            if number == 2:
                seen["before"] = (len(built), api_listener_status(state_dir))
                self.token_principal("reader", "human", "read")
            if number == 4:
                seen["after"] = (len(built), api_listener_status(state_dir))
                port = built[0].server_address[1]
                with socket.create_connection(("127.0.0.1", port), timeout=5):   # the handler is a stand-in here: the socket accepting is the evidence
                    seen["accepts"] = True

        with patch("forgecommand.service.build_api_server", side_effect=build), patch("forgecommand.service.API_LISTENER_TOKEN_CHECK_SECONDS", 0.0):
            self.serve_ticks(ticks=5, on_tick=on_tick, api_listen="127.0.0.1:0")
        self.assertEqual(0, seen["before"][0], "no socket is bound while no token exists")
        self.assertTrue(seen["before"][1]["enabled"])
        self.assertTrue(seen["before"][1]["waiting_for_token"])
        self.assertEqual(1, seen["after"][0])
        self.assertFalse(seen["after"][1]["waiting_for_token"])
        self.assertTrue(seen["accepts"], "the deferred listener accepts connections once a token exists")
        with self.assertRaises(OSError):
            socket_check = socket.create_connection(built[0].server_address, timeout=2)
            socket_check.close()
        self.assertFalse((state_dir / "api-listener.json").exists(), "the record is cleared at shutdown")

    def test_serve_with_only_a_password_account_starts_the_listener_at_once_and_after_a_restart(self) -> None:
        from forgecommand.accounts import Accounts
        from forgecommand.credentials import Credentials
        from forgecommand.intents import api_listener_status
        Accounts(self.db, clock=self.clock).create("Alex", "admin", actor="test")
        credentials = Credentials(self.db, clock=self.clock)
        credentials._n = 16
        code = credentials.issue_setup_code("Alex", actor="test")["once"]["setup_code"]
        credentials.sign_in_with_setup_code(code, "purple harbor lantern 47", None, remember=False, address="127.0.0.1")
        self.spies()
        for _restart in range(2):       # no access token exists at all: the listener is bound at startup each time
            built: list[object] = []
            real_build = service.build_api_server

            def build(*args: object, **kwargs: object) -> object:
                server = real_build(*args, **kwargs)
                if server is not None:
                    built.append(server)
                return server

            seen: dict[str, object] = {}
            with patch("forgecommand.service.build_api_server", side_effect=build):
                self.serve_ticks(ticks=2, on_tick=lambda number: seen.setdefault("record", api_listener_status(self.controller.settings.database.parent)) if number == 1 else None,
                                 api_listen="127.0.0.1:0")
            self.assertEqual(1, len(built))
            self.assertFalse(seen["record"]["waiting_for_token"])

    def test_serve_without_a_token_still_refuses_a_bad_listen_address(self) -> None:
        from forgecommand.errors import ConductorError
        for bad in ("localhost:8766", "0.0.0.0:8766", "1.2.3.4:99999"):
            with self.subTest(bad), self.assertRaises(ConductorError):
                self.serve_ticks(api_listen=bad)

    def test_a_bind_failure_at_the_deferred_start_is_retried_and_never_stops_serving(self) -> None:
        self.spies()
        real_build = service.build_api_server
        attempts: list[int] = []

        def build(*args: object, **kwargs: object) -> object:
            if self.tokens.sign_in_available().any:
                attempts.append(1)
                if len(attempts) == 1:
                    raise OSError("address in use")
            return real_build(*args, **kwargs)

        def on_tick(number: int) -> None:
            if number == 1:
                self.token_principal("reader", "human", "read")

        with patch("forgecommand.service.build_api_server", side_effect=build), patch("forgecommand.service.API_LISTENER_TOKEN_CHECK_SECONDS", 0.0):
            self.serve_ticks(ticks=5, on_tick=on_tick, api_listen="127.0.0.1:0")
        self.assertGreaterEqual(len(attempts), 2, "the failed bind was tried again on a later cycle")


if __name__ == "__main__":
    unittest.main()


class LoopbackListenerThreadTests(IntentWorld):
    """P6-02: the loopback read listener runs on its own thread; a long maintenance tick never stops it answering."""

    def run_serve(self, *, interval: float = 0.05, cycle: object = None) -> tuple[threading.Thread, dict[int, object], Path]:
        handlers: dict[int, object] = {}
        state_dir = Path(self.controller.settings.database).parent
        with socket.socket() as probe:      # a scratch port: the handler checks the Host header against the configured port, so 0 cannot be used
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]

        def target() -> None:
            with mock.patch("forgecommand.service.run_maintenance_cycle", side_effect=cycle or (lambda controller: None)), \
                    mock.patch("forgecommand.service.signal.signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)):
                service.serve(self.controller, "127.0.0.1", self.port, maintenance_interval_seconds=interval)

        thread = threading.Thread(target=target, name="test-serve", daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not (state_dir / LOOPBACK_RECORD).exists():
            time.sleep(0.02)
        self.assertTrue((state_dir / LOOPBACK_RECORD).exists(), "the loopback record is written once the listener is up")
        while time.monotonic() < deadline and not any(item.name == service.LOOPBACK_LISTENER_THREAD for item in threading.enumerate()):
            time.sleep(0.02)
        return thread, handlers, state_dir

    def stop_serve(self, thread: threading.Thread, handlers: dict[int, object]) -> None:
        handlers[15](15, None)
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive(), "serve returns after the stop signal")

    def get_health(self, state_dir: Path) -> int:
        self.assertEqual(self.port, json.loads((state_dir / LOOPBACK_RECORD).read_text())["port"])
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/health", timeout=3) as response:
            return response.status

    def test_a_read_answers_within_a_second_while_a_tick_holds_the_execution_lock(self) -> None:
        entered, release = threading.Event(), threading.Event()

        def blocking_cycle(controller: object) -> None:
            entered.set()
            release.wait(10)

        thread, handlers, state_dir = self.run_serve(cycle=blocking_cycle)
        try:
            self.assertTrue(entered.wait(10), "a maintenance tick is running and holding the lock")
            started = time.monotonic()
            self.assertEqual(200, self.get_health(state_dir))
            self.assertLess(time.monotonic() - started, 1.0)
        finally:
            release.set()
            self.stop_serve(thread, handlers)

    def test_stop_joins_the_listener_thread_and_clears_the_record(self) -> None:
        thread, handlers, state_dir = self.run_serve()
        self.assertTrue(any(item.name == service.LOOPBACK_LISTENER_THREAD for item in threading.enumerate()))
        self.stop_serve(thread, handlers)
        self.assertFalse(any(item.name == service.LOOPBACK_LISTENER_THREAD for item in threading.enumerate()), "the listener thread has joined")
        self.assertFalse((state_dir / LOOPBACK_RECORD).exists(), "the loopback record is cleared")

    def test_the_maintenance_cycle_keeps_its_interval_without_a_busy_loop(self) -> None:
        calls: list[float] = []
        waits: list[float] = []
        real_sleep = service._maintenance_sleep

        def counting_sleep(stopping: threading.Event, seconds: float) -> None:
            waits.append(seconds)
            real_sleep(stopping, seconds)

        with mock.patch("forgecommand.service._maintenance_sleep", side_effect=counting_sleep):
            thread, handlers, _state = self.run_serve(interval=0.2, cycle=lambda controller: calls.append(time.monotonic()))
            time.sleep(1.0)
            self.stop_serve(thread, handlers)
        self.assertGreaterEqual(len(calls), 3, "the cycle keeps running on its interval")
        self.assertLessEqual(len(calls), 8, "the cycle does not run faster than its interval")
        self.assertLess(len(waits), 40, "the loop waits instead of spinning")
        self.assertTrue(all(wait >= 0.01 for wait in waits))
