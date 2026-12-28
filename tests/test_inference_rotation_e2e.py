"""SOL-MAX H-05 R2c2: the end-to-end proof of the inference-client rotation.

A real controller report route (``WorkerService.report`` over a real ``MachineAuthority`` and a real telemetry grant), the real worker runner, and a real ``TlsFront`` listening on
127.0.0.1 (an ephemeral port; the only difference from the model host is the bind address, which this machine does not own) stand together.  A client thread connects continuously with the
certificate the controller currently holds for the host and must get its bytes echoed by the model server stand-in behind the front.

* The CLI path (``renew_inference_client``) and the lazy path (the clock moves past the renew threshold) each rotate once: no ``wrong_serial`` refusal across the cutover; the old
  certificate passes during the 120 s grace and is refused after it (the front's own clock moves).
* An older worker (it never acknowledges): the staged certificate waits and is not activated; the controller activates it when the active one expires (D6).
* A false acknowledgment switches only as the contract says; nothing wider is trusted (the front holds at most active + staged + one previous serial; an unknown serial is refused).
* S1: after a reply arms the acknowledgment, a report endpoint that refuses unknown fields sees exactly one refused report; the next one is accepted.
"""
from __future__ import annotations

import copy
import shutil
import socket
import ssl
import threading
import time
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from forgecommand.worker import runner as runner_module
from forgecommand.worker.tls_front import CLIENT_SERIAL_GRACE_SECONDS, TlsFront
from tests.test_front_certificate import MACHINE
from tests.test_inference_client_certificate import write_pair
from tests.test_worker_front_runner import Answer, RunnerWorld

WAIT = 10.0          # no wait in this file is longer than this
PING = b"ping"


class Upstream:
    """The model server stand-in: echoes what it is sent, on 127.0.0.1 at an ephemeral port."""

    def __init__(self) -> None:
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.listener.settimeout(0.05)
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def loop(self) -> None:
        while not self.stop.is_set():
            try:
                connection, _ = self.listener.accept()
            except OSError:
                continue
            with connection:
                connection.settimeout(2.0)
                try:
                    connection.sendall(connection.recv(64))
                except OSError:
                    pass

    def close(self) -> None:
        self.stop.set()
        self.thread.join(WAIT)
        self.listener.close()


def connect(port: int, authority_pem: Path, pair: Path) -> bool:
    """One client connection with the certificate file ``pair`` (certificate and key in one PEM): True when the model server's echo came back through the front."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = False          # (the front's address is the model host's own private address; the chain to the authority is what is checked)
    context.load_verify_locations(cafile=str(authority_pem))
    context.load_cert_chain(str(pair), str(pair))
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as raw, context.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
            tls.settimeout(3.0)
            tls.sendall(PING)
            return tls.recv(16) == PING
    except (OSError, ssl.SSLError):
        return False


class ContinuousClient(threading.Thread):
    """Connects over and over with the certificate the controller holds now (as the controller does for each request).  Bounded: it ends at ``stop`` or after ``limit`` rounds."""

    def __init__(self, world: "RotationE2E", limit: int = 4000) -> None:
        super().__init__(daemon=True)
        self.world, self.limit = world, limit
        self.stop_now = threading.Event()
        self.hold = threading.Event()          # set: no new connection starts
        self.idle = threading.Event()
        self.idle.set()
        self.good = 0
        self.bad: list[str] = []

    def run(self) -> None:
        world = self.world
        for _ in range(self.limit):
            if self.stop_now.is_set():
                return
            if self.hold.is_set():
                self.idle.set()
                time.sleep(0.005)
                continue
            self.idle.clear()
            credentials = world.authority.inference_client_credentials(MACHINE)
            if connect(world.front.port, world.authority.certificate_path, credentials.certificate):
                self.good += 1
            else:
                self.bad.append(credentials.serial)
            self.idle.set()
            time.sleep(0.002)

    def progress(self, rounds: int = 5) -> None:
        """Wait (bounded) until ``rounds`` more connections have gone through."""
        target = self.good + rounds
        deadline = time.monotonic() + WAIT
        while self.good < target and time.monotonic() < deadline and not self.bad:
            time.sleep(0.01)
        if self.good < target and not self.bad:
            raise AssertionError("the continuous client made no progress")

    def paused(self):
        client = self

        class Pause:
            def __enter__(self_inner) -> None:
                client.hold.set()
                if not client.idle.wait(WAIT):
                    raise AssertionError("the client did not pause")

            def __exit__(self_inner, *exc: object) -> None:
                client.hold.clear()

        return Pause()


class LoopbackFront(TlsFront):
    """The real front class and the real listener, bound to 127.0.0.1 at an ephemeral port, passing to the stand-in model server; its clock is the test's."""
    upstream_port = 0
    clock_now = [0.0]

    def __init__(self, _bind, _port, certificate, key, machine_id, *, ca_file, **_rest) -> None:
        super().__init__("127.0.0.1", 0, certificate, key, machine_id, ca_file=ca_file, upstream_port=LoopbackFront.upstream_port, clock=lambda: LoopbackFront.clock_now[0])


class RotationE2E(RunnerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.upstream = Upstream()
        self.addCleanup(self.upstream.close)
        LoopbackFront.upstream_port = self.upstream.port
        LoopbackFront.clock_now[0] = 1000.0
        patcher = mock.patch.object(runner_module, "TlsFront", LoopbackFront)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tamper = lambda body: body          # a test's change to the report before the controller sees it
        self.endpoint = lambda body: Answer(self.service.report(self.who, body))          # the controller's report route (a test may put another endpoint in front of it)
        self.last_reply: dict = {}
        outer = self

        class Client:
            def post_json(self_inner, _path, body, timeout=None):  # noqa: ARG002
                body = outer.tamper(copy.deepcopy(body))
                outer.sent.append(copy.deepcopy(body))
                answer = outer.endpoint(body)
                if answer.status == 200:
                    outer.last_reply = copy.deepcopy(answer.json())
                return answer

        self.runner.client = lambda: Client()  # type: ignore[method-assign]
        self.scratch = Path(self.temp.name) / "old-pairs"
        self.scratch.mkdir()
        self.running()
        self.client = ContinuousClient(self)
        self.addCleanup(self.finish)
        self.client.start()
        self.client.progress()

    def report(self) -> dict:          # type: ignore[override]
        """One report through the runner; returns the controller's reply (the body it sent is ``self.sent[-1]``)."""
        self.runner.report_once()
        return self.last_reply

    def finish(self) -> None:
        self.client.stop_now.set()
        self.client.join(WAIT)
        if self.front is not None:
            self.front.close()

    def keep(self, name: str) -> Path:
        """A copy of the certificate file the controller holds now (to try an old certificate later)."""
        target = self.scratch / name
        shutil.copyfile(self.authority.inference_client_credentials(MACHINE).certificate, target)
        target.chmod(0o600)
        return target

    def probe(self, pair: Path) -> bool:
        return connect(self.front.port, self.authority.certificate_path, pair)

    def refused(self) -> int:
        return self.front.stats().get("refused:wrong_serial", 0)

    def cutover(self) -> None:
        """Two reports: the first tells the front the staged serial (and arms the acknowledgment), the second carries the acknowledgment and gets the activation."""
        self.report()
        self.client.progress()
        self.report()
        self.client.progress()

    def activated_events(self) -> list[dict]:
        rows = self.db.query("SELECT reason,details_json FROM machine_identity_events WHERE machine_id=? AND json_extract(details_json,'$.event')='INFERENCE_CLIENT_ACTIVATED' ORDER BY event_id", (MACHINE,))
        return [dict(row) for row in rows]

    def plant_active(self, before: timedelta, after: timedelta) -> str:
        """Put an active certificate dated relative to the controller's clock now (the system's own dates cannot make a certificate old).  The client is held while the plant is made and
        the front is told its serial by one report, so the plant itself is no refusal.  Returns its serial."""
        with self.client.paused():
            path = self.authority.inference_client_credentials(MACHINE).certificate
            serial = format(write_pair(self.authority, path, MACHINE, self.now + before, self.now + after), "x")
            self.assertEqual(serial, self.authority.inference_client_serial(MACHINE))
            self.report()
            self.assertEqual((serial,), self.front.client_serials)
        return serial

    def grace_over(self) -> None:
        LoopbackFront.clock_now[0] += CLIENT_SERIAL_GRACE_SECONDS + 1


class TestRotation(RotationE2E):
    def rotate_and_prove(self, old: str, stage) -> str:
        old_pair = self.keep(f"old-{old}.pem")
        staged = stage()
        self.assertEqual(old, self.authority.inference_client_serial(MACHINE), "staging leaves the active certificate in use")
        self.report()
        self.assertEqual((old, staged), self.front.client_serials)
        self.assertNotIn("front_client_serials", self.sent[-1])
        self.client.progress()
        self.report()
        self.assertEqual(sorted([old, staged]), self.sent[-1]["front_client_serials"], "the acknowledgment lists exactly what the front applied")
        self.assertEqual(staged, self.authority.inference_client_serial(MACHINE))
        self.assertEqual((staged,), self.front.client_serials)
        self.client.progress()
        self.assertTrue(self.probe(old_pair), "the old certificate passes inside the grace")
        self.grace_over()
        before = self.refused()
        self.assertFalse(self.probe(old_pair), "the old certificate is refused after the grace")
        self.assertEqual(before + 1, self.refused())
        self.client.progress()
        return staged

    def test_a_cli_renewal_and_a_lazy_renewal_each_cut_over_without_a_refusal(self) -> None:
        first = self.rotate_and_prove(self.serial, lambda: self.authority.renew_inference_client(MACHINE).serial)
        self.assertEqual(1, len(self.activated_events()))
        # (the system's dates make every real certificate 30 days from now, so the active one is planted 19 days old; two days later 9 of its 30 are left, under a third, which is when the
        # lazy path stages on the next use)
        aged = self.plant_active(-timedelta(days=19), timedelta(days=11))
        self.advance(days=2)
        def lazily() -> str:
            self.authority.inference_client_credentials(MACHINE)
            staged = self.authority.inference_client_staged_serial(MACHINE)
            self.assertIsNotNone(staged)
            self.authority.inference_client_credentials(MACHINE)
            self.assertEqual(staged, self.authority.inference_client_staged_serial(MACHINE), "a second use stages nothing more")
            return staged
        second = self.rotate_and_prove(aged, lazily)
        self.assertNotIn(second, (first, self.serial, aged))
        self.assertEqual(2, len(self.activated_events()))
        self.client.stop_now.set()
        self.client.join(WAIT)
        self.assertEqual([], self.client.bad, "no client connection was refused at any point of either cutover")
        self.assertEqual(2, self.refused(), "the only wrong-serial refusals are the two old-certificate probes")
        self.assertNotIn("refused:no_serial_known", self.front.stats())


class TestOlderWorker(RotationE2E):
    def test_without_an_acknowledgment_the_staged_certificate_waits_and_is_activated_at_expiry(self) -> None:
        def older(body: dict) -> dict:
            body.pop("front_client_serials", None)
            return body
        self.tamper = older
        # (the active certificate is planted 29 days old, so it ends tomorrow on the controller's clock; the staged renewal is a real, fresh one)
        self.plant_active(-timedelta(days=29), timedelta(days=1))
        active = self.authority.inference_client_credentials(MACHINE)          # (lazy path: the aged active certificate stages a renewal on its first use)
        staged_serial = self.authority.inference_client_staged_serial(MACHINE)
        self.assertIsNotNone(staged_serial)
        staged = SimpleNamespace(serial=staged_serial)
        for _ in range(3):
            self.report()
            self.assertNotIn("front_client_serials", self.sent[-1])
            self.assertEqual(staged.serial, self.authority.inference_client_staged_serial(MACHINE))
            self.client.progress()
        self.assertEqual(active.serial, self.authority.inference_client_serial(MACHINE), "no acknowledgment: no activation")
        self.assertEqual([], self.activated_events())
        self.assertEqual((active.serial, staged.serial), self.front.client_serials)
        self.now = active.not_after + timedelta(seconds=1)          # the active certificate has expired on the controller's clock; the staged one has not
        self.assertEqual(staged.serial, self.authority.inference_client_credentials(MACHINE).serial, "D6: the staged certificate takes over")
        self.client.progress()
        self.report()
        self.assertEqual((staged.serial,), self.front.client_serials)
        events = self.activated_events()
        self.assertEqual(["active certificate unusable"], [event["reason"] for event in events])
        self.client.progress()
        self.client.stop_now.set()
        self.client.join(WAIT)
        self.assertEqual([], self.client.bad)
        self.assertEqual(0, self.refused())


class TestFalseAcknowledgment(RotationE2E):
    def test_a_false_acknowledgment_switches_only_as_the_contract_says_and_trusts_nothing_wider(self) -> None:
        old_pair = self.keep("a.pem")
        staged = self.authority.renew_inference_client(MACHINE)
        # (a) the ack names a serial that is not the staged one: nothing switches; the reply still names the staged serial
        self.tamper = lambda body: {**body, "front_client_serials": [self.serial, "deadbeef"]}
        answer = self.report()
        self.assertEqual(self.serial, self.authority.inference_client_serial(MACHINE))
        self.assertEqual(staged.serial, answer["inference_client_staged_serial"])
        self.assertEqual([], self.activated_events())
        self.assertEqual((self.serial, staged.serial), self.front.client_serials)
        self.client.progress()
        # (b) the ack names the staged serial before the front ever learned it: the controller switches (its stated risk is an outage for this host, so the client is held while the
        # reply is applied); the reply names the new active serial and nothing staged, so the front holds the new serial and the old one in grace, and nothing else
        self.front.set_client_serials(self.serial, None)          # (the front has not been told about the staged certificate)
        with self.client.paused():
            self.tamper = lambda body: {**body, "front_client_serials": [staged.serial]}
            answer = self.report()
        self.assertEqual(staged.serial, answer["inference_client_serial"])
        self.assertNotIn("inference_client_staged_serial", answer)
        self.assertEqual(staged.serial, self.authority.inference_client_serial(MACHINE))
        self.assertEqual((staged.serial,), self.front.client_serials)
        self.assertEqual(1, len(self.activated_events()))
        self.client.progress()
        self.assertTrue(self.probe(old_pair), "one previous serial stays inside the grace")
        # (c) a certificate the front was never told about is refused, and an acknowledgment naming it cannot widen anything on the front
        third = self.authority.renew_inference_client(MACHINE)
        before = self.refused()
        self.assertFalse(self.probe(third.path), "an unknown serial is refused")
        self.assertEqual(before + 1, self.refused())
        self.tamper = lambda body: {**body, "front_client_serials": [self.serial, staged.serial]}
        self.report()
        self.assertEqual(staged.serial, self.authority.inference_client_serial(MACHINE), "an acknowledgment that does not name the staged serial switches nothing")
        self.assertLessEqual(len(self.front.client_serials), 2)
        self.assertEqual(1, len(self.activated_events()))
        # (d) after the grace the old serial is gone for good
        self.grace_over()
        self.report()
        self.assertFalse(self.probe(old_pair))
        self.assertLessEqual(len(self.front.client_serials), 2)
        # (e) no telemetry grant: an acknowledgment changes nothing
        self.client.stop_now.set()
        self.client.join(WAIT)
        self.assertEqual([], self.client.bad)
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        self.tamper = lambda body: {**body, "front_client_serials": [third.serial]}
        self.report()
        self.assertEqual(staged.serial, self.authority.inference_client_serial(MACHINE))
        self.assertEqual(1, len(self.activated_events()))


class TestOneShotAcknowledgment(RotationE2E):
    def test_an_older_controller_refuses_the_acknowledgment_exactly_once(self) -> None:
        self.client.stop_now.set()
        self.client.join(WAIT)
        self.authority.renew_inference_client(MACHINE)
        refused: list[dict] = []
        old_controller = {"on": False}
        real = self.endpoint

        class Refused(Answer):
            status = 400

        def endpoint(body: dict) -> Answer:
            if not old_controller["on"]:
                return real(body)
            if "front_client_serials" in body:          # (an older controller's schema refuses unknown report fields)
                refused.append(body)
                return Refused({})
            answer = real(body)
            reply = answer.json()
            reply.pop("inference_client_staged_serial", None)          # (and an older controller never names a staged serial)
            return Answer(reply)

        self.endpoint = endpoint
        self.report()          # the new controller's reply names the staged serial: the acknowledgment is armed
        self.assertIn("inference_client_staged_serial", self.last_reply)
        self.assertNotIn("front_client_serials", self.sent[-1])
        old_controller["on"] = True
        self.report()          # carries the acknowledgment: refused
        self.assertEqual(1, len(refused))
        for _ in range(3):
            self.report()          # plain and accepted
            self.assertNotIn("front_client_serials", self.sent[-1])
        self.assertEqual(1, len(refused), "a refused report never repeats the field")
        self.assertEqual(self.serial, self.authority.inference_client_serial(MACHINE))
        self.assertEqual((self.serial,), self.front.client_serials)
        self.assertEqual([], self.activated_events())


if __name__ == "__main__":
    unittest.main()
