"""SOL-MAX H-05 slice h05d2b2: the worker runner keeps the model host's TLS front (certificate, start, serial, end of grant, port change, stop).

The reply to each report comes from the real controller report route (a real ``MachineAuthority`` and a real telemetry grant, see ``tests.test_front_certificate``), and the runner uses a
real ``FrontIdentity``.  The listener itself is the real ``TlsFront`` class with only ``start`` and ``close`` recorded instead of binding 10.42.0.9, which this machine does not own; the
real constructor still checks the certificate, key, authority and layout the runner gives it.

* No ``front_address`` in worker.json: nothing changes (no request, no front, no folder).
* A request is sent only after a reply showed an active grant, and only while a certificate is needed.
* The certificate is kept only when its authority is the enrolled one; a refusal is logged and the old files and the running front stay.
* The front starts on the grant's port with the enrolled authority as the only client anchor and the model server on 127.0.0.1 at the same port; the controller's client serial is set on every
  reply (none known refuses every client); a grant that is gone or has ended, or the runner stopping, closes it; a new port restarts it.
"""
from __future__ import annotations

import copy
import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from forgecommand.errors import ConfigurationError
from forgecommand.machine_ca import MachineAuthority
from forgecommand.worker import runner as runner_module
from forgecommand.worker.client import ControllerUnreachable, Response
from forgecommand.worker.config import WorkerConfig, load_config, validate_front_address
from forgecommand.worker.front_identity import FrontIdentity
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker.tls_front import TlsFront
from tests.test_front_certificate import ADDRESS, MACHINE, PORT, FrontWorld


class Answer:
    status = 200

    def __init__(self, body: dict) -> None:
        self.body = body

    def json(self) -> dict:
        return self.body


class RecordingFront(TlsFront):
    """The real front class: the real constructor checks every argument; ``start`` and ``close`` only record."""
    instances: list["RecordingFront"] = []
    fail_start = False

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.calls: list[str] = []
        self.arguments = (args, kwargs)
        RecordingFront.instances.append(self)

    def start(self):
        if RecordingFront.fail_start:
            raise ConfigurationError("The TLS front could not listen on the address (test).")
        self.calls.append("start")
        return self._bind, self._requested_port

    def close(self) -> None:
        self.calls.append("close")

    def reload_certificate(self, certificate, key) -> None:
        super().reload_certificate(certificate, key)
        self.calls.append("reload")


class RunnerWorld(FrontWorld):
    front_address: str | None = ADDRESS

    def setUp(self) -> None:
        super().setUp()
        RecordingFront.instances = []
        RecordingFront.fail_start = False
        self.grant()
        self.serial = self.authority.inference_client_credentials(MACHINE).serial
        root = self.worker_dir(MACHINE).parent          # (the enrolled identity of FrontWorld.machine(MACHINE) lives under <root>/identity)
        self.config = WorkerConfig(root=root, controller="worker.example.test:9443", machine_id=MACHINE, front_address=self.front_address)
        patcher = mock.patch.object(runner_module, "TlsFront", RecordingFront)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.runner = WorkerRunner(self.config, stop_guard_enabled=True)      # (PX-R9 B4: the guard is off by default; this fixture counts report fields)
        self.runner._self_test = {name: {"ok": True, "detail": "x"} for name in ("sandbox", "network", "read_only_root")}
        self.runner._self_test_at = time.monotonic() + 10_000
        self.sent: list[dict] = []
        self.edit = lambda answer: answer          # a test's change to the controller's real answer
        self.unreachable = False
        outer = self

        class Client:
            def post_json(self_inner, path, body, timeout=None):
                outer.sent.append(copy.deepcopy(body))
                if outer.unreachable:
                    raise ControllerUnreachable("the controller could not be reached (test)")
                return Answer(outer.edit(copy.deepcopy(outer.service.report(outer.who, body))))

        self.runner.client = lambda: Client()  # type: ignore[method-assign]
        self.runner.clock = self.runner_clock
        self.shift = timedelta(0)

    def runner_clock(self) -> datetime:
        return datetime.now(UTC) + self.shift

    def later(self, **delta: int) -> None:
        """This machine's clock and the controller's clock both move on."""
        self.shift += timedelta(**delta)
        self.advance(**delta)

    def report(self) -> dict:
        self.runner.report_once()
        return self.sent[-1]

    @property
    def front(self) -> RecordingFront | None:
        return self.runner._front          # type: ignore[return-value]

    def started(self) -> list[RecordingFront]:
        return [item for item in RecordingFront.instances if "start" in item.calls]

    def files(self) -> dict[str, bytes]:
        directory = self.config.root / "front"
        return {path.name: path.read_bytes() for path in sorted(directory.iterdir())} if directory.is_dir() else {}

    def running(self) -> None:
        """Bring the front up the usual way: one report to show the grant, one that asks for and keeps the certificate."""
        self.report()
        self.report()
        self.assertIsNotNone(self.front)


class RequestAndStartTests(RunnerWorld):
    def test_a_request_goes_only_after_a_reply_showed_the_grant_and_only_while_one_is_needed(self) -> None:
        self.assertNotIn("front_certificate_request", self.report(), "no reply has shown a grant yet")
        self.assertEqual({}, self.files(), "nothing is made before it is wanted")
        second = self.report()
        self.assertEqual(ADDRESS, second["front_certificate_request"]["address"])
        self.assertNotIn("front_certificate_request", self.report(), "a valid certificate is kept: nothing is asked")
        self.assertEqual({"front.key", "front.crt", "front-authority.crt"}, set(self.files()))

    def test_the_front_starts_on_the_grants_port_with_the_enrolled_authority_and_the_loopback_model_server(self) -> None:
        self.running()
        front = self.front
        self.assertEqual(["start"], front.calls)
        self.assertEqual(self.runner.identity.authority_path, Path(front._ca_file))
        self.assertEqual((ADDRESS, "127.0.0.1", PORT, PORT), (front._bind, front._upstream_address, front._requested_port, front.arguments[1]["upstream_port"]))
        self.assertEqual(MACHINE, front.machine_id)
        self.assertEqual(self.serial, front.client_serial)
        self.assertEqual(1, len(self.started()))
        self.report()
        self.assertEqual(1, len(RecordingFront.instances), "later replies do not start another front")

    def test_the_certificate_is_kept_with_the_enrolled_authority_and_checked_against_it(self) -> None:
        with mock.patch.object(FrontIdentity, "store", autospec=True, side_effect=FrontIdentity.store) as store:
            self.running()
        digest = store.call_args.kwargs["authority_sha256"]
        from forgecommand.machine_ca import canonical_pem, fingerprint_of
        self.assertEqual(fingerprint_of(canonical_pem(self.runner.identity.authority_path.read_text())), digest)

    def test_a_start_that_fails_is_tried_again_at_the_next_report(self) -> None:
        RecordingFront.fail_start = True
        with self.assertLogs("forgecommand.worker", "ERROR") as logged:
            self.report()
            self.report()
        self.assertIn("did not start", "".join(logged.output))
        self.assertIsNone(self.front)
        RecordingFront.fail_start = False
        self.report()
        self.assertIsNotNone(self.front)


class CertificateRefusalTests(RunnerWorld):
    def other_authority_pem(self) -> str:
        other = MachineAuthority(Path(self.temp.name) / "other-state")
        other.ensure()
        return other.certificate_pem()

    def test_a_certificate_with_another_authority_is_refused_and_nothing_is_kept_or_started(self) -> None:
        self.report()
        self.edit = lambda answer: {**answer, "front_certificate": {**answer["front_certificate"], "authority_pem": self.other_authority_pem()}} if "front_certificate" in answer else answer
        with self.assertLogs("forgecommand.worker", "ERROR") as logged:
            self.report()
        self.assertIn("authority this machine does not trust", "".join(logged.output))
        self.assertNotIn("front.crt", self.files())
        self.assertIsNone(self.front)
        self.assertEqual([], RecordingFront.instances)

    def test_a_refused_renewal_keeps_the_old_files_and_the_running_front(self) -> None:
        self.running()
        before = self.files()
        self.later(days=21)          # the last third of its life: a new one is asked for
        self.edit = lambda answer: {**answer, "front_certificate": {**answer["front_certificate"], "authority_pem": self.other_authority_pem()}} if "front_certificate" in answer else answer
        with self.assertLogs("forgecommand.worker", "ERROR") as logged:
            sent = self.report()
        self.assertIn("front_certificate_request", sent)
        self.assertIn("stays in use", "".join(logged.output))
        self.assertEqual(before, self.files())
        self.assertEqual(["start"], self.front.calls)
        self.assertEqual(self.serial, self.front.client_serial, "the front still gets the serial")

    def test_the_controllers_own_refusal_is_said_plainly_and_the_loop_goes_on(self) -> None:
        self.report()
        self.edit = lambda answer: {key: value for key, value in answer.items() if key != "front_certificate"} | {"front_certificate_refused": "the address is not the grant's"}
        with self.assertLogs("forgecommand.worker", "INFO") as logged:
            self.report()
            self.report()
        self.assertEqual(1, "".join(logged.output).count("the address is not the grant's"), "the same reason is said once")
        self.assertIsNone(self.front)

    def test_an_unreadable_enrolled_authority_keeps_nothing(self) -> None:
        self.report()
        self.runner.identity.authority_path.unlink()
        with self.assertLogs("forgecommand.worker", "ERROR") as logged:
            self.report()
        self.assertIn("cannot be read", "".join(logged.output))
        self.assertNotIn("front.crt", self.files())


class ServingTests(RunnerWorld):
    def test_the_serial_is_set_on_every_reply_and_an_absent_one_refuses_everyone(self) -> None:
        self.running()
        front = self.front
        self.edit = lambda answer: {**answer, "inference_client_serial": "abc123"}
        self.report()
        self.assertEqual("abc123", front.client_serial)
        self.edit = lambda answer: {key: value for key, value in answer.items() if key != "inference_client_serial"}
        self.report()
        self.assertIsNone(front.client_serial, "no serial told: every client is refused")
        self.edit = lambda answer: {**answer, "inference_client_serial": 7}
        self.report()
        self.assertIsNone(front.client_serial, "an unreadable serial is no serial")
        self.edit = lambda answer: answer
        self.report()
        self.assertEqual(self.serial, front.client_serial)

    def staged_reply(self, staged: str | None = "def456") -> None:
        self.edit = lambda answer: {**answer, "inference_client_serial": "abc123", **({"inference_client_staged_serial": staged} if staged else {})}

    def test_the_front_applies_both_serials_and_the_ack_lists_exactly_those(self) -> None:
        self.running()
        self.staged_reply()
        self.assertNotIn("front_client_serials", self.report())      # (the ack follows the reply that named the staged serial)
        self.assertEqual(("abc123", "def456"), self.front.client_serials)
        self.staged_reply(None)                                          # (the controller stops naming it once it has the ack)
        self.assertEqual(["abc123", "def456"], self.report()["front_client_serials"])
        self.assertNotIn("front_client_serials", self.report(), "one-shot: the ack is not repeated")

    def test_no_ack_without_a_staged_serial_or_without_a_running_front(self) -> None:
        self.running()
        self.staged_reply(None)
        self.report()
        self.assertNotIn("front_client_serials", self.report())
        self.staged_reply()
        self.report()
        self.runner._close_front("test")                               # (the reply armed it, but the front is gone)
        self.assertNotIn("front_client_serials", self.report())

    def test_an_older_controller_that_refuses_unknown_fields_sees_one_refused_report(self) -> None:
        self.running()
        self.staged_reply()
        self.report()
        outer = self
        refused: list[dict] = []

        class Refusing:
            status = 400

            def error(self_inner):
                return "invalid_report", "unknown field"

            def json(self_inner):
                return {}

        class Strict:
            def post_json(self_inner, path, body, timeout=None):
                outer.sent.append(copy.deepcopy(body))
                if "front_client_serials" in body:
                    refused.append(body)
                    return Refusing()
                return Answer(outer.edit(copy.deepcopy(outer.service.report(outer.who, body))))

        self.runner.client = lambda: Strict()  # type: ignore[method-assign]
        self.report()
        self.assertEqual(1, len(refused))
        self.staged_reply(None)                                          # (a controller that no longer names a staged serial)
        self.report()
        self.report()
        self.assertEqual(1, len(refused), "the refused report did not repeat the field")
        self.assertNotIn("front_client_serials", self.sent[-1])

    def test_an_unreachable_controller_leaves_the_front_and_serial_alone(self) -> None:
        self.running()
        self.unreachable = True
        self.report()
        self.assertEqual(["start"], self.front.calls)
        self.assertEqual(self.serial, self.front.client_serial)

    def test_a_reply_without_a_grant_closes_the_front_and_it_returns_with_the_grant(self) -> None:
        self.running()
        front = self.front
        self.edit = lambda answer: {key: value for key, value in answer.items() if key != "grants"}
        self.report()
        self.assertEqual(["start", "close"], front.calls)
        self.assertIsNone(self.front)
        self.assertNotIn("front_certificate_request", self.report(), "no grant: nothing is asked")
        self.edit = lambda answer: answer
        self.report()
        self.assertEqual(2, len(self.started()), "the grant came back with the certificate still valid: a new front starts")

    def test_an_unreadable_grant_closes_the_front(self) -> None:
        self.running()
        self.edit = lambda answer: {**answer, "grants": [{"name": "x"}]}
        with self.assertLogs("forgecommand.worker", "ERROR"):
            self.report()
        self.assertIsNone(self.front)

    def test_a_grant_whose_end_has_passed_closes_the_front_even_when_the_controller_cannot_be_reached(self) -> None:
        self.running()
        front = self.front
        self.shift = timedelta(days=200)          # this machine's clock, past the grant's end
        self.unreachable = True
        self.report()
        self.assertEqual(["start", "close"], front.calls)
        self.assertIsNone(self.front)

    def test_a_reply_with_a_grant_already_ended_does_not_start_one(self) -> None:
        self.report()
        self.shift = timedelta(days=200)
        self.report()
        self.assertIsNone(self.front)
        self.assertEqual([], RecordingFront.instances)

    def test_a_new_port_restarts_the_front_on_it(self) -> None:
        self.running()
        old = self.front

        def edit(answer: dict) -> dict:
            grant = {**answer["grants"][0], "port": 8444}
            return {**answer, "grants": [grant]}

        self.edit = edit
        self.report()
        self.assertEqual(["start", "close"], old.calls)
        new = self.front
        self.assertIsNot(new, old)
        self.assertEqual((8444, 8444), (new._requested_port, new.arguments[1]["upstream_port"]))
        self.assertEqual(self.serial, new.client_serial)

    def test_a_renewed_certificate_is_loaded_into_the_running_front(self) -> None:
        self.running()
        self.later(days=21)
        self.report()
        self.assertEqual(["start", "reload"], self.front.calls)
        self.assertEqual(1, len(RecordingFront.instances))

    def test_stop_closes_the_front_and_it_is_not_started_again(self) -> None:
        self.running()
        front = self.front
        self.runner.stop()
        self.assertEqual(["start", "close"], front.calls)
        self.assertIsNone(self.front)
        self.report()
        self.assertIsNone(self.front, "a stopped runner starts no front")
        self.runner.stop()          # (twice is harmless)
        self.assertEqual(["start", "close"], front.calls)


class Refusal:
    def __init__(self, status: int, code: str) -> None:
        self.status, self.code = status, code

    def error(self) -> tuple[str, str]:
        return self.code, "refused (test)"

    def json(self) -> dict:
        return {}


class RefusalAndSilenceTests(RunnerWorld):
    """FC-CERTWD W1: a refusing or silent controller closes the front; a later 200 with a grant reopens it."""

    def refuse(self, status: int, code: str) -> None:

        class Client:
            def post_json(self_inner, path, body, timeout=None):  # noqa: ARG002
                return Refusal(status, code)

        self.good_client = self.runner.client
        self.runner.client = lambda: Client()  # type: ignore[method-assign]
        self.addCleanup(setattr, self.runner, "client", self.good_client)

    def accept(self) -> None:
        self.runner.client = self.good_client  # type: ignore[method-assign]

    def test_a_report_403_closes_the_front_and_clears_the_grant_and_a_200_reopens_it(self) -> None:
        self.running()
        front = self.front
        self.runner._front_ack_armed = True  # noqa: SLF001
        self.refuse(403, "machine_revoked")
        with self.assertLogs("forgecommand.worker", "ERROR") as logs:
            self.runner.report_once()
        self.assertEqual(["start", "close"], front.calls)
        self.assertIsNone(self.front)
        self.assertIsNone(self.runner._front_grant)  # noqa: SLF001
        self.assertFalse(self.runner._front_ack_armed)  # noqa: SLF001
        self.assertTrue(any("secure front is closed" in line and "machine_revoked" in line for line in logs.output))
        self.accept()
        self.report()
        self.report()
        self.assertEqual(2, len(self.started()), "a 200 reply with a grant starts a new front")
        self.assertIsNotNone(self.front)

    def test_a_200_report_obtained_before_a_poll_refusal_does_not_reopen_the_front(self) -> None:
        """FC-CERTWD W1r2 (Sol R1 S4): the refusal and the stale 200 race on two threads; the older reply must leave the front closed and the grant forgotten."""
        self.running()
        good_client = self.runner.client
        got_answer, release = threading.Event(), threading.Event()
        outer = self

        class SlowClient:
            def post_json(self_inner, path, body, timeout=None):  # noqa: ARG002
                answer = Answer(copy.deepcopy(outer.service.report(outer.who, body)))      # the controller's 200, obtained before the revocation ...
                got_answer.set()
                release.wait(10)                                                            # ... and delivered after it
                return answer

        self.runner.client = lambda: SlowClient()  # type: ignore[method-assign]
        reporter = threading.Thread(target=self.runner.report_once)
        reporter.start()
        self.addCleanup(release.set)
        self.addCleanup(reporter.join, 5)
        self.assertTrue(got_answer.wait(5))
        self.refuse(403, "machine_revoked")                                                 # (the poll thread's view: an identity 403)
        with self.assertLogs("forgecommand.worker", "ERROR"), mock.patch.object(self.runner.stopping, "wait", side_effect=lambda t=None: self.runner.stopping.set() or True):
            self.runner._poll_loop()  # noqa: SLF001
        self.runner.stopping.clear()                                                        # (so the stale reply is not stopped by shutdown instead of by the epoch)
        self.assertIsNone(self.front)
        self.assertIsNone(self.runner._front_grant)  # noqa: SLF001
        before = self.runner._last_report_ok  # noqa: SLF001
        release.set()
        reporter.join(5)
        self.assertFalse(reporter.is_alive())
        self.assertIsNone(self.front, "the stale 200 did not reopen the front")
        self.assertIsNone(self.runner._front_grant, "the stale 200 did not bring the grant back")  # noqa: SLF001
        self.assertEqual(before, self.runner._last_report_ok, "the stale 200 did not count as the controller accepting this machine")  # noqa: SLF001
        self.assertEqual(1, len(self.started()), "no second front was started")
        self.runner.client = good_client  # type: ignore[method-assign]
        self.report()
        self.report()
        self.assertEqual(2, len(self.started()), "a fresh 200 reopens the front")
        self.assertIsNotNone(self.front)

    def test_a_poll_403_closes_the_front(self) -> None:
        self.running()
        self.refuse(403, "machine_revoked")
        with self.assertLogs("forgecommand.worker", "ERROR"), mock.patch.object(self.runner.stopping, "wait", side_effect=lambda t=None: self.runner.stopping.set() or True):
            self.runner._poll_loop()  # noqa: SLF001
        self.assertIsNone(self.front)
        self.assertIsNone(self.runner._front_grant)  # noqa: SLF001

    def test_a_401_certificate_replaced_closes_the_front(self) -> None:
        self.running()
        self.refuse(401, "certificate_replaced")
        with self.assertLogs("forgecommand.worker", "ERROR"):
            self.runner.report_once()
        self.assertIsNone(self.front)

    def test_a_closed_front_does_not_raise_on_the_next_refusal_and_it_is_said_once(self) -> None:
        self.running()
        self.refuse(403, "machine_revoked")
        with self.assertLogs("forgecommand.worker", "ERROR"):
            self.runner.report_once()
        with self.assertLogs("forgecommand.worker", "ERROR") as logs:
            self.runner.report_once()
        self.assertEqual(0, len([line for line in logs.output if "secure front is closed" in line]))

    def test_silence_over_five_minutes_closes_the_front_and_a_200_reopens_it(self) -> None:
        now = [1000.0]
        self.runner._monotonic = lambda: now[0]  # noqa: SLF001
        self.runner._last_report_ok = now[0]  # noqa: SLF001
        self.running()
        front = self.front
        self.unreachable = True
        now[0] += runner_module.FRONT_SILENCE_SECONDS - 1
        self.runner.report_once()
        self.assertIs(front, self.front, "under 300 s: still open")
        now[0] += 2
        self.runner.report_once()
        self.assertIsNone(self.front)
        self.assertEqual(["start", "close"], front.calls)
        self.unreachable = False
        self.report()
        self.report()
        self.assertEqual(2, len(self.started()))
        self.assertIsNotNone(self.front)

    def test_a_200_reply_cannot_land_between_the_silence_decision_and_the_close(self) -> None:
        """FC-CERTWD W1r3 (S3): the silence check decides and closes in one hold of the front lock.  A 200 reply that arrives while the close runs waits for it, so it comes
        after the close (and reopens the front) and is never undone by a close that was decided before it."""
        now = [1000.0]
        self.runner._monotonic = lambda: now[0]  # noqa: SLF001
        self.runner._last_report_ok = now[0]  # noqa: SLF001
        self.running()
        now[0] += runner_module.FRONT_SILENCE_SECONDS + 1
        stale = self.runner._last_report_ok  # noqa: SLF001
        real_close = self.runner._close_front  # noqa: SLF001
        inside_close, reply_finished_during_close = threading.Event(), []
        replier = threading.Thread(target=self.runner.report_once)

        def close_with_a_reply_arriving(why: str) -> None:
            if not inside_close.is_set():
                inside_close.set()
                replier.start()                         # the 200 reply arrives now: the decision to close is already taken
                replier.join(0.3)                       # (a negative wait only: with the fix the reply is blocked on the lock for all of it)
                reply_finished_during_close.append(not replier.is_alive())
            real_close(why)

        self.runner._close_front = close_with_a_reply_arriving  # type: ignore[method-assign]  # noqa: SLF001 - the test injects a reply between the silence decision and the close
        self.addCleanup(setattr, self.runner, "_close_front", real_close)
        front = self.front
        self.runner._front_silence_check()  # noqa: SLF001
        self.assertTrue(inside_close.is_set())
        replier.join(5)
        self.assertFalse(replier.is_alive())
        self.assertEqual([False], reply_finished_during_close, "the reply did not get through while the silence check was closing the front")
        self.assertEqual(["start", "close"], front.calls)
        self.assertGreater(self.runner._last_report_ok, stale)  # noqa: SLF001
        self.report()
        self.assertIsNotNone(self.front, "the fresh 200 is not undone: the front is open again after the close")
        self.assertIsNot(front, self.front)

    def test_silence_counts_from_worker_start_and_refusals_do_not_reset_it(self) -> None:
        now = [50.0]
        self.runner._monotonic = lambda: now[0]  # noqa: SLF001
        self.runner._last_report_ok = now[0]  # noqa: SLF001
        self.running()
        self.refuse(403, "machine_revoked")
        now[0] += runner_module.FRONT_SILENCE_SECONDS + 1
        with self.assertLogs("forgecommand.worker", "ERROR"):
            self.runner.report_once()
        self.assertEqual(now[0] - runner_module.FRONT_SILENCE_SECONDS - 1, self.runner._last_report_ok)  # noqa: SLF001


    # ---- FC-CERTWD r1 (S8): only the identity refusals close at once
    def poll_once(self) -> None:
        with mock.patch.object(self.runner.stopping, "wait", side_effect=lambda t=None: self.runner.stopping.set() or True):
            self.runner._poll_loop()  # noqa: SLF001
        self.runner.stopping.clear()

    def test_the_identity_codes_are_exactly_the_controllers_refusals(self) -> None:
        from forgecommand.worker_routes import REFUSALS
        self.assertEqual({code for _status, code in REFUSALS.values()}, set(runner_module.FRONT_IDENTITY_REFUSALS))
        self.assertEqual(7, len(runner_module.FRONT_IDENTITY_REFUSALS))

    def test_each_identity_code_closes_the_front_at_once_on_the_report_and_the_poll_path(self) -> None:
        for path in ("report", "poll"):
            for code in sorted(runner_module.FRONT_IDENTITY_REFUSALS):
                with self.subTest(path=path, code=code):
                    self.running()
                    self.assertIsNotNone(self.front)
                    self.refuse(401 if code.startswith("certificate_") else 403, code)
                    with self.assertLogs("forgecommand.worker", "ERROR"):
                        self.runner.report_once() if path == "report" else self.poll_once()
                    self.assertIsNone(self.front)
                    self.assertIsNone(self.runner._front_grant)  # noqa: SLF001
                    self.accept()
                    self.runner._front_noted.clear()  # noqa: SLF001

    def test_an_unlisted_403_does_not_close_at_once_counts_as_silence_and_closes_at_300_seconds(self) -> None:
        self.good_client = self.runner.client
        for path in ("report", "poll"):
            for label, answer in (("generic refused", Refusal(403, "refused")), ("unknown code", Refusal(403, "something_new")), ("no code", Refusal(401, "")),
                                  ("proxy page that is not JSON", Response(403, body=b"<html>Forbidden</html>"))):
                with self.subTest(path=path, label=label):
                    now = [1000.0]
                    self.runner._monotonic = lambda: now[0]  # noqa: SLF001
                    self.runner._last_report_ok = now[0]  # noqa: SLF001
                    self.runner._front_noted.clear()  # noqa: SLF001
                    self.running()
                    front = self.front
                    self.assertIsNotNone(front)
                    grant = self.runner._front_grant  # noqa: SLF001

                    class Client:
                        def post_json(self_inner, route, body, timeout=None):  # noqa: ARG002
                            return answer

                    self.runner.client = lambda: Client()  # type: ignore[method-assign]
                    act = self.runner.report_once if path == "report" else self.poll_once
                    with self.assertLogs("forgecommand.worker", "ERROR") as logs:
                        act()
                    self.assertIs(front, self.front, "one unlisted refusal does not close the front")
                    self.assertEqual(grant, self.runner._front_grant)  # noqa: SLF001
                    self.assertEqual(1000.0, self.runner._last_report_ok, "it does not count as an answer")  # noqa: SLF001
                    said = [line for line in logs.output if "stays open for now" in line]
                    self.assertEqual(1, len(said), logs.output)
                    now[0] += runner_module.FRONT_SILENCE_SECONDS - 1
                    act()
                    self.assertIs(front, self.front, "under 300 s of silence: still open")
                    now[0] += 2
                    act()
                    self.assertIsNone(self.front, "300 s without a 200 reply closes it")
                    self.assertEqual(["start", "close"], front.calls)
                    self.accept()

    def test_an_unlisted_refusal_is_said_once_not_at_every_request(self) -> None:
        self.running()
        self.refuse(403, "refused")
        with self.assertLogs("forgecommand.worker", "ERROR") as logs:
            self.runner.report_once()
            self.runner.report_once()
            self.runner.report_once()
        self.assertEqual(1, len([line for line in logs.output if "stays open for now" in line]), logs.output)


class FrontWatchdogTests(RunnerWorld):
    """FC-CERTWD r1 (S2): the 300 s deadline does not depend on the report thread."""

    def test_the_front_watchdog_only_runs_when_a_front_address_is_set(self) -> None:
        self.assertIn("front-watchdog", [name for name, _target in self.runner._loops()])  # noqa: SLF001
        plain = WorkerRunner(WorkerConfig(root=self.config.root, controller="worker.example.test:9443", machine_id=MACHINE))
        self.assertNotIn("front-watchdog", [name for name, _target in plain._loops()])  # noqa: SLF001

    def test_a_report_blocked_for_over_300_seconds_cannot_keep_the_front_open(self) -> None:
        now = [1000.0]
        self.runner._monotonic = lambda: now[0]  # noqa: SLF001
        self.runner._last_report_ok = now[0]  # noqa: SLF001
        self.running()
        front = self.front
        self.assertEqual(1000.0 + runner_module.FRONT_SILENCE_SECONDS, front.accept_until, "the front is given its own deadline")
        self.report()
        self.assertEqual(1000.0 + runner_module.FRONT_SILENCE_SECONDS, front.accept_until, "a 200 reply moves it forward")
        entered, release = threading.Event(), threading.Event()
        class Stuck:
            def post_json(self_inner, route, body, timeout=None):  # noqa: ARG002
                entered.set()
                release.wait(30)
                raise ControllerUnreachable("blocked (test)")

        self.runner.client = lambda: Stuck()  # type: ignore[method-assign]
        blocked = threading.Thread(target=self.runner.report_once, daemon=True)
        blocked.start()
        self.assertTrue(entered.wait(5))
        with mock.patch.object(runner_module, "FRONT_WATCHDOG_SECONDS", 0.02):
            watchdog = threading.Thread(target=self.runner._front_watchdog_loop, daemon=True)  # noqa: SLF001
            watchdog.start()
            time.sleep(0.2)
            self.assertIs(front, self.front, "under 300 s the watchdog leaves it alone")
            now[0] += runner_module.FRONT_SILENCE_SECONDS + 1
            deadline = time.monotonic() + 5
            while self.front is not None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertIsNone(self.front, "the report is still blocked, and the watchdog closed the front")
            self.assertTrue(blocked.is_alive())
            self.assertEqual(["start", "close"], front.calls)
            self.assertIsNone(self.runner._front_grant)  # noqa: SLF001
            self.runner.stopping.set()
            watchdog.join(5)
            self.assertFalse(watchdog.is_alive(), "stopping the runner stops the watchdog")
        release.set()
        blocked.join(5)


class NoFrontConfiguredTests(RunnerWorld):
    front_address = None

    def test_nothing_changes_without_a_front_address(self) -> None:
        sent = [self.report() for _ in range(3)]
        self.assertTrue(all("front_certificate_request" not in item for item in sent))
        self.assertEqual([], RecordingFront.instances)
        self.assertIsNone(self.front)
        self.assertFalse((self.config.root / "front").exists())
        self.runner.stop()


class ConfigTests(unittest.TestCase):
    def test_the_front_address_is_a_literal_private_address_or_absent(self) -> None:
        for good in ("192.168.1.20", "10.42.0.9", "100.64.0.1", "fd00::10"):
            self.assertEqual(good, validate_front_address(good))
        for bad in ("example.test", "0.0.0.0", "::", "8.8.8.8", "169.254.1.1", "100.128.0.1", "127.0.0.2", "224.0.0.1", "fe80::1%eth0", "", 5, None, "192.0.2.10/24"):
            with self.assertRaises(ConfigurationError, msg=repr(bad)):
                validate_front_address(bad)

    def test_it_survives_save_and_load_and_absent_means_no_front(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            config = WorkerConfig(root=Path(temp), controller="worker.example.test:9443", machine_id="example-machine")
            config.save()
            self.assertNotIn("front_address", config.path.read_text())
            self.assertIsNone(load_config(temp).front_address)
            config.with_changes(front_address="192.168.1.20").save()
            self.assertEqual("192.168.1.20", load_config(temp).front_address)
            config.with_changes(front_address="example.test").save()
            with self.assertRaisesRegex(ConfigurationError, "front_address"):
                load_config(temp)


if __name__ == "__main__":
    unittest.main()
