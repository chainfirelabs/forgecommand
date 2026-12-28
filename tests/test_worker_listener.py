"""Stage 18a: the real worker listener on 127.0.0.1 with real OpenSSL certificates: what it refuses, what it allows, and the protocol bodies over the wire."""
from __future__ import annotations

import hashlib
import io
import json
import socket
import ssl
import subprocess
import threading
import time
import types
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

from forgecommand.machine_ca import fingerprint_of
from forgecommand.worker.client import ControllerUnreachable
from forgecommand.worker.identity import WorkerIdentity
from forgecommand import worker_routes
from forgecommand.enrollment import MachineRefused
from forgecommand.worker_listener import MAX_KNOWN_ADDRESSES_PER_CERTIFICATE, MAX_KNOWN_STAMPS, ENROLL_FAILURES_PER_WINDOW, ENROLL_WINDOW_SECONDS, WorkerListener, _Server, _Tracker, _candidate_key, _throttle_key, make_handler, parse_worker_listen
from forgecommand.worker_protocol import CANDIDATE_HANDSHAKE_SECONDS, MAX_CANDIDATES, AUTHORITY_PATH, ENROLL_PATH, NEXT_PATH, REDEEM_PATH, REPORT_PATH, UNAUTHENTICATED_PATHS, MAX_JSON_BODY_BYTES
from tests.pod_world import PodListenerWorld
from tests.worker_world import ListenerWorld, good_report


class AuthorityAndEnrollTests(ListenerWorld):
    def test_the_running_listener_gives_the_addresses_a_machine_enrolls_with(self) -> None:
        port = self.listener.port                       # (P10-03: the Admin page's enrollment command is filled from these; the bound port, not the 0 asked for)
        self.assertNotEqual(0, port)
        self.assertEqual((f"worker.example.test:{port}", f"127.0.0.1:{port}"), self.listener.reachable_addresses({}))

    def test_the_authority_certificate_needs_no_client_certificate_and_matches_the_code(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        answer = self.client(verify=False).get_json(AUTHORITY_PATH)
        self.assertEqual(200, answer.status)
        body = answer.json()
        self.assertEqual(issued["authority_fingerprint"], body["fingerprint_sha256"])
        self.assertEqual(body["fingerprint_sha256"], fingerprint_of(body["authority_pem"]))

    def test_enrollment_over_the_wire_ends_quarantined_and_the_code_works_once(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        identity = WorkerIdentity(self.worker_dir())
        request = identity.make_request()
        body = {"code": issued["code"], "certificate_request": request, "report": good_report()}
        answer = self.client(verify=False).post_json(ENROLL_PATH, body)
        self.assertEqual(200, answer.status, answer.body)
        data = answer.json()
        self.assertEqual(("example-machine", "QUARANTINED"), (data["machine_id"], data["state"]))
        identity.store_authority(data["authority_pem"], issued["authority_fingerprint"])
        identity.store_certificate(data["certificate_pem"])
        again = self.client(verify=False).post_json(ENROLL_PATH, body)
        self.assertEqual(409, again.status)
        self.assertIn("already been used", again.json()["error"]["message"])

    def test_repeated_wrong_codes_make_an_address_wait(self) -> None:
        self.enrollment.create_code("example-machine", actor="admin")
        identity = WorkerIdentity(self.worker_dir())
        request = identity.make_request()
        statuses = []
        for _ in range(12):
            answer = self.client(verify=False).post_json(ENROLL_PATH, {"code": "fcw1.abcdef." + "a" * 16 + "." + "b" * 64, "certificate_request": request, "report": good_report()})
            statuses.append(answer.status)
        self.assertEqual(409, statuses[0])
        self.assertEqual(429, statuses[-1])
        self.assertIn("Wait", self.client(verify=False).post_json(ENROLL_PATH, {"code": "x" * 30, "certificate_request": request, "report": good_report()}).json()["error"]["message"])

    def test_a_machine_without_a_sandbox_is_refused_over_the_wire_with_the_reason(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        identity = WorkerIdentity(self.worker_dir())
        report = good_report()
        report["self_test"]["sandbox"] = {"ok": False, "detail": "user namespaces are disabled"}
        answer = self.client(verify=False).post_json(ENROLL_PATH, {"code": issued["code"], "certificate_request": identity.make_request(), "report": report})
        self.assertEqual(409, answer.status)
        self.assertIn("user namespaces are disabled", answer.json()["error"]["message"])


class CertificateFreeRouteTests(ListenerWorld):
    def test_the_routes_served_without_a_certificate_are_exactly_the_named_set(self) -> None:
        """S7 of the outside review: a request with no client certificate is answered 401 ``certificate_required`` on every route except the ones ``UNAUTHENTICATED_PATHS`` names."""
        self.assertEqual({("GET", AUTHORITY_PATH), ("POST", ENROLL_PATH), ("POST", REDEEM_PATH)}, set(UNAUTHENTICATED_PATHS))
        probes = [("GET", AUTHORITY_PATH), ("POST", ENROLL_PATH), ("POST", REDEEM_PATH), ("GET", ENROLL_PATH), ("GET", REDEEM_PATH), ("POST", AUTHORITY_PATH),
                  ("POST", "/worker/v1/renew"), ("POST", REPORT_PATH), ("POST", NEXT_PATH), ("GET", "/worker/v1/jobs/job-1/inputs/packet"), ("POST", "/worker/v1/jobs/job-1/report"),
                  ("POST", "/worker/v1/jobs/job-1/finish"), ("GET", "/worker/v1/anything-else")]
        client = self.client(verify=False)
        served = set()
        for method, path in probes:
            answer = client.get_json(path) if method == "GET" else client.post_json(path, {})
            if (answer.status, answer.json().get("error", {}).get("code")) != (401, "certificate_required"):
                served.add((method, path))
        self.assertEqual(set(UNAUTHENTICATED_PATHS), served)


class RefusalTests(ListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.answer, self.identity = self.enroll()

    def test_job_routes_need_a_certificate(self) -> None:
        for method, path in (("POST", NEXT_PATH), ("POST", REPORT_PATH), ("GET", "/worker/v1/jobs/job-1/inputs/packet"), ("POST", "/worker/v1/jobs/job-1/heartbeat"), ("PUT", "/worker/v1/jobs/job-1/artifacts/packet")):
            answer = self.client().request(method, path, json_body={"free_slots": 1} if method == "POST" else None)
            self.assertEqual((401, "certificate_required"), (answer.status, answer.json()["error"]["code"]), path)

    def test_a_certificate_from_another_authority_does_not_get_in(self) -> None:
        other_state = Path(self.temp.name) / "other-state"
        other_state.mkdir()
        from forgecommand.machine_ca import MachineAuthority
        from forgecommand.enrollment import Enrollment
        from forgecommand.database import Database
        other_db = Database(other_state / "controller.sqlite3")
        other_db.migrate()
        other = Enrollment(other_db, MachineAuthority(other_state))
        issued = other.create_code("example-machine", actor="admin")
        stranger = WorkerIdentity(Path(self.temp.name) / "stranger" / "identity")
        answer = other.enroll(issued["code"], stranger.make_request(), good_report())
        stranger.store_authority(answer["authority_pem"], issued["authority_fingerprint"])
        stranger.store_certificate(answer["certificate_pem"])
        # the listener's authority is the only one it trusts: the stranger's own authority certificate is not the listener's, so it can neither check the listener nor be checked by it
        client = self.ControllerClient("127.0.0.1", self.port, authority_path=self.authority.certificate_path, certificate_path=stranger.certificate_path, key_path=stranger.key_path, server_name="127.0.0.1")
        with self.assertRaises(ControllerUnreachable):
            client.post_json(NEXT_PATH, {"free_slots": 1})

    def test_an_unknown_certificate_from_the_right_authority_is_refused_by_the_database(self) -> None:
        # a certificate the authority signed but the controller never recorded
        signed = self.authority.sign_client(self.identity.make_request(renewal=True), "example-machine")
        self.identity.store_certificate(signed.pem, renewed=True)
        answer = self.client(self.identity).post_json(NEXT_PATH, {"free_slots": 1})
        self.assertEqual((401, "certificate_unknown"), (answer.status, answer.json()["error"]["code"]))

    def test_a_revoked_machine_is_refused_on_its_next_request(self) -> None:
        client = self.client(self.identity)
        self.assertEqual(200, client.post_json(REPORT_PATH, good_report()).status)
        self.enrollment.revoke("example-machine", actor="admin", reason="gone")
        answer = client.post_json(REPORT_PATH, good_report())
        self.assertEqual((403, "machine_revoked"), (answer.status, answer.json()["error"]["code"]))

    def test_a_refused_machine_is_refused(self) -> None:
        self.enrollment.refuse("example-machine", actor="operator", reason="not ours")
        answer = self.client(self.identity).post_json(NEXT_PATH, {"free_slots": 1})
        self.assertEqual((403, "machine_refused"), (answer.status, answer.json()["error"]["code"]))

    def test_an_expired_certificate_is_refused_on_the_controllers_clock(self) -> None:
        self.advance(days=31)
        answer = self.client(self.identity).post_json(NEXT_PATH, {"free_slots": 1})
        self.assertEqual((401, "certificate_expired"), (answer.status, answer.json()["error"]["code"]))

    def test_a_certificate_that_really_ended_reaches_the_expired_refusal_not_a_failed_handshake(self) -> None:
        """P5-06: OpenSSL's own time check is off, so the database's plain refusal is what the machine sees."""
        import time
        from forgecommand.worker_listener import X509_V_FLAG_NO_CHECK_TIME
        self.assertTrue(self.listener.context.verify_flags & X509_V_FLAG_NO_CHECK_TIME)
        signed = self.authority.sign_client(self.identity.make_request(renewal=True), "example-machine", lifetime_days=0)
        with self.db.transaction() as connection:
            self.enrollment._insert_certificate(connection, "example-machine", signed, issued_by="renewal", when=self.enrollment.now().isoformat(timespec="seconds"))
        self.identity.store_certificate(signed.pem, renewed=True)
        time.sleep(1.5)
        answer = self.client(self.identity).post_json(NEXT_PATH, {"free_slots": 1})
        self.assertEqual((401, "certificate_expired"), (answer.status, answer.json()["error"]["code"]))

    def test_an_oversized_json_body_is_refused(self) -> None:
        answer = self.client(self.identity).request("POST", REPORT_PATH, body=b'{"x": "' + b"a" * (MAX_JSON_BODY_BYTES + 10) + b'"}')
        self.assertEqual((413, "too_large"), (answer.status, answer.json()["error"]["code"]))

    def test_a_body_that_is_not_the_protocols_is_refused_in_plain_words(self) -> None:
        answer = self.client(self.identity).post_json(REPORT_PATH, {"facts": {}})
        self.assertEqual(400, answer.status)
        self.assertIn("not valid", answer.json()["error"]["message"])
        self.assertEqual(404, self.client(self.identity).get_json("/worker/v1/nothing").status)

    def test_a_quarantined_machine_gets_no_job(self) -> None:
        self.offer_job(kind="MACHINE_TEST")
        answer = self.client(self.identity).post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 0})
        self.assertEqual(200, answer.status)
        self.assertIsNone(answer.json()["job"])
        self.assertEqual("QUARANTINED", answer.json()["state"])
        self.assertEqual("OFFERED", self.db.query("SELECT state FROM worker_jobs")[0]["state"])


class ConnectionLimitTests(ListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.answer, self.identity = self.enroll()

    def test_long_requests_are_limited_by_the_machines_concurrency_and_short_ones_always_have_room(self) -> None:
        """S-T1: a wait for work or a transfer can never keep a heartbeat out."""
        results: list[int] = []

        def poll() -> None:
            results.append(self.client(self.identity).post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 3}, timeout=20).status)

        threads = [threading.Thread(target=poll) for _ in range(4)]       # a machine whose concurrency is 1 may hold 2 + 2 x 1 long requests
        for item in threads:
            item.start()
        time.sleep(1.0)
        fifth = self.client(self.identity).post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 0})
        self.assertEqual((503, "too_many_connections"), (fifth.status, fifth.json()["error"]["code"]))
        self.assertEqual("2", fifth.headers.get("retry-after"))
        report = self.client(self.identity).post_json(REPORT_PATH, good_report())
        self.assertEqual(200, report.status, "a short request is admitted although every long slot is taken")
        for item in threads:
            item.join(timeout=20)
        self.assertEqual([200, 200, 200, 200], results)
        self.assertEqual(200, self.client(self.identity).post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 0}).status, "the slots are free again")

    def hold_unauthenticated(self, source: str, count: int, identity: WorkerIdentity | None = None) -> list:
        """Connections from one address that finish the handshake and send nothing (with a machine's certificate when one is given: it chains, the database has not judged it)."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        if identity is not None:
            context.load_cert_chain(str(identity.certificate_path), str(identity.key_path))
        held = []
        for _ in range(count):
            raw = socket.socket()
            raw.settimeout(5)
            raw.bind((source, 0))
            raw.connect(("127.0.0.1", self.port))
            held.append(context.wrap_socket(raw, server_hostname="127.0.0.1"))
        return held

    def refused(self, source: str, identity: WorkerIdentity | None = None) -> bool:
        try:
            held = self.hold_unauthenticated(source, 1, identity)
        except (OSError, ssl.SSLError):
            return True
        try:
            held[0].sendall(b"GET /worker/v1/ca HTTP/1.0\r\n\r\n")
            return not held[0].recv(10)
        except (OSError, ssl.SSLError):
            return True
        finally:
            held[0].close()

    def test_one_address_cannot_hold_more_than_four_unauthenticated_connections(self) -> None:
        """S-T2: half-open handshakes from one address are limited, and do not hold other addresses or machines up."""
        held = self.hold_unauthenticated("127.0.0.7", 4)
        try:
            time.sleep(0.3)
            self.assertTrue(self.refused("127.0.0.7"), "the fifth unauthenticated connection from one address is turned away")
            self.assertFalse(self.refused("127.0.0.8"), "another address is served")
            self.assertEqual(200, self.client(self.identity).post_json(REPORT_PATH, good_report()).status, "a machine with a certificate is not held up by them")
        finally:
            for item in held:
                item.close()
        time.sleep(0.5)
        self.assertFalse(self.refused("127.0.0.7"), "the address is served again when its connections are gone")

    def test_unauthenticated_connections_together_leave_a_reserved_share_for_known_machines(self) -> None:
        self.assertEqual(200, self.client(self.identity).post_json(REPORT_PATH, good_report()).status)     # this address has now shown a valid certificate
        held = []
        try:
            for source in ("127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"):
                held += self.hold_unauthenticated(source, 4)
            time.sleep(0.3)
            self.assertTrue(self.refused("127.0.0.6"), "all unauthenticated connections together are limited to half of the 32")
            self.assertEqual(200, self.client(self.identity).post_json(REPORT_PATH, good_report()).status, "the reserved share is still there for the machine")
        finally:
            for item in held:
                item.close()

    # ---- FC-37.7a: the reserved share is earned by a certificate the database accepted on a request, not by one that chains at the handshake
    def counts(self) -> dict:
        limits = self.listener.limits
        with limits["lock"]:
            return {"total": limits["total"], "unauth": limits["unauth"], "by_source": dict(limits["unauth_by_source"]), "known": dict(limits["known"]), "long": dict(limits["long"]), "short": dict(limits["short"])}

    def wait_until(self, condition, what: str, seconds: float = 10.0) -> None:
        deadline = time.monotonic() + seconds
        while not condition():
            if time.monotonic() > deadline:
                self.fail(f"gave up waiting for {what}: {self.counts()}")
            time.sleep(0.02)

    def wait_idle(self) -> None:
        """Every connection is finished and nothing is counted: no count was left behind, and none went below zero."""
        self.wait_until(lambda: (lambda c: (c["total"], c["unauth"], c["by_source"]) == (0, 0, {}))(self.counts()), "every connection to finish")

    def handshakes(self):
        """Returns ``wait(n)``: block until the listener has finished the TLS handshake of n connections (so 'before any request' is a state the test has seen, not a guess)."""
        handler = self.listener.server.RequestHandlerClass
        original = handler.setup
        finished: list[object] = []
        condition = threading.Condition()

        def setup(instance) -> None:
            original(instance)
            with condition:
                finished.append(instance)
                condition.notify_all()

        handler.setup = setup
        self.addCleanup(setattr, handler, "setup", original)

        def wait(count: int) -> None:
            with condition:
                self.assertTrue(condition.wait_for(lambda: len(finished) >= count, timeout=10.0), f"only {len(finished)} handshakes finished")
        return wait

    @staticmethod
    def fingerprint(identity: WorkerIdentity) -> str:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(identity.certificate_path.read_text(encoding="ascii"))).hexdigest()

    @staticmethod
    def send_request(connection, path: str, body: dict) -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8")
        connection.sendall(f"POST {path} HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\n\r\n".encode("ascii") + data)
        chunks = []
        try:
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        except (OSError, ssl.SSLError):
            pass
        head, _, payload = b"".join(chunks).partition(b"\r\n\r\n")
        return int(head.split(b" ", 2)[1]), json.loads(payload)

    def unknown_identity(self) -> WorkerIdentity:
        """A certificate the right authority signed and the controller never recorded: it chains, and the database does not know it."""
        identity = WorkerIdentity(self.worker_dir("unknown"))
        identity.store_authority(self.authority.certificate_pem(), self.authority.fingerprint())
        identity.store_certificate(self.authority.sign_client(identity.make_request(), "example-machine").pem)
        return identity

    def revoked_identity(self) -> WorkerIdentity:
        self.enrollment.revoke("example-machine", actor="admin", reason="gone")
        return self.identity

    def assert_dead_certificate_takes_no_reserved_share(self, identity: WorkerIdentity, expected: tuple[int, str]) -> None:
        wait = self.handshakes()
        held = self.hold_unauthenticated("127.0.0.7", 4, identity)
        try:
            wait(4)
            self.assertEqual({"total": 4, "unauth": 4, "by_source": {"127.0.0.7": 4}, "known": {}}, {key: value for key, value in self.counts().items() if key in ("total", "unauth", "by_source", "known")},
                             "after the handshake a certificate that only chains counts exactly as none")
            self.assertTrue(self.refused("127.0.0.7", identity), "the fifth from that address is turned away")
            self.assertFalse(self.refused("127.0.0.8"), "another address is served")
            self.assertEqual({}, self.counts()["known"])
        finally:
            for item in held:
                item.close()
        self.wait_idle()
        # a request answered with a refusal does not make the address known either, and the same limit still holds
        answer = self.client(identity).post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 0})
        self.assertEqual(expected, (answer.status, answer.json()["error"]["code"]))
        self.wait_idle()
        self.assertEqual({}, self.counts()["known"], "a refused request earns no share")
        held = self.hold_unauthenticated("127.0.0.7", 4, identity)
        try:
            self.assertTrue(self.refused("127.0.0.7", identity), "a certificate that was refused still cannot exceed 4 from an address")
        finally:
            for item in held:
                item.close()
        self.wait_idle()

    def test_a_revoked_certificate_that_still_chains_takes_no_reserved_share(self) -> None:
        self.assert_dead_certificate_takes_no_reserved_share(self.revoked_identity(), (403, "machine_revoked"))

    def test_a_certificate_from_the_right_authority_that_the_controller_never_recorded_takes_no_reserved_share(self) -> None:
        self.assert_dead_certificate_takes_no_reserved_share(self.unknown_identity(), (401, "certificate_unknown"))

    def test_a_current_certificate_counts_as_unauthenticated_until_its_first_accepted_request(self) -> None:
        wait = self.handshakes()
        before = self.db.query("SELECT last_contact_at FROM machine_identities WHERE machine_id='example-machine'")[0]["last_contact_at"]
        self.advance(seconds=30)     # (so that an accepted request would certainly write a new contact time)
        held = self.hold_unauthenticated("127.0.0.9", 1, self.identity)
        try:
            wait(1)
            state = self.counts()
            self.assertEqual((1, 1, {"127.0.0.9": 1}, {}), (state["total"], state["unauth"], state["by_source"], state["known"]), "before any request it counts as unauthenticated")
            self.assertEqual(before, self.db.query("SELECT last_contact_at FROM machine_identities WHERE machine_id='example-machine'")[0]["last_contact_at"], "the handshake is not contact")
            status, _ = self.send_request(held[0], NEXT_PATH, {"free_slots": 0, "wait_seconds": 0})
            self.assertEqual(200, status)
            state = self.counts()
            self.assertEqual(0, state["unauth"], "the accepted request took it out of the unauthenticated counts")
            self.assertEqual({"127.0.0.9"}, set(state["known"]))
            (certificate, expires), = state["known"]["127.0.0.9"].items()
            self.assertEqual(self.fingerprint(self.identity), certificate)
            self.assertTrue(time.monotonic() < expires <= time.monotonic() + 600)
            self.assertNotEqual(before, self.db.query("SELECT last_contact_at FROM machine_identities WHERE machine_id='example-machine'")[0]["last_contact_at"])
        finally:
            for item in held:
                item.close()
        self.wait_idle()

    def test_a_machine_answered_too_many_connections_has_still_been_accepted(self) -> None:
        results: list[int] = []

        def poll() -> None:
            results.append(self.client(self.identity).post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 3}, timeout=20).status)

        threads = [threading.Thread(target=poll) for _ in range(4)]
        for item in threads:
            item.start()
        try:
            self.wait_until(lambda: sum(self.counts()["long"].values()) == 4, "four long requests to be held")
            held = self.hold_unauthenticated("127.0.0.12", 1, self.identity)
            try:
                status, body = self.send_request(held[0], NEXT_PATH, {"free_slots": 1, "wait_seconds": 0})
                self.assertEqual((503, "too_many_connections"), (status, body["error"]["code"]))
                state = self.counts()
                self.assertEqual(self.fingerprint(self.identity), next(iter(state["known"]["127.0.0.12"])))
                self.assertNotIn("127.0.0.12", state["by_source"])
            finally:
                held[0].close()
        finally:
            for item in threads:
                item.join(timeout=20)
        self.assertEqual([200, 200, 200, 200], results)
        self.wait_idle()
        self.assertEqual({"long": {}, "short": {}}, {key: self.counts()[key] for key in ("long", "short")})

    def test_a_revoked_known_machine_loses_its_share_on_its_next_request(self) -> None:
        self.assertEqual(200, self.client(self.identity).post_json(REPORT_PATH, good_report()).status)
        self.assertEqual({self.fingerprint(self.identity)}, set(self.counts()["known"]["127.0.0.1"]))
        self.enrollment.revoke("example-machine", actor="admin", reason="gone")
        self.assertIn("127.0.0.1", self.counts()["known"], "the listener hears nothing of a revocation until a request arrives (the accepted residual)")
        answer = self.client(self.identity).post_json(REPORT_PATH, good_report())
        self.assertEqual((403, "machine_revoked"), (answer.status, answer.json()["error"]["code"]))
        self.assertEqual({}, self.counts()["known"])
        self.wait_idle()

    def test_a_dead_certificate_cannot_clear_a_healthy_machines_share_at_the_same_address(self) -> None:
        second, second_identity = self.enroll("other-machine", name="second")
        self.assertEqual(200, self.client(second_identity).post_json(REPORT_PATH, good_report()).status)
        stamp = dict(self.counts()["known"]["127.0.0.1"])
        self.assertEqual({self.fingerprint(second_identity)}, set(stamp))
        for dead in (self.unknown_identity(), self.revoked_identity()):
            answer = self.client(dead).post_json(REPORT_PATH, good_report())
            self.assertIn(answer.status, (401, 403))
            self.assertEqual({"127.0.0.1": stamp}, self.counts()["known"], "the healthy machine's stamp survived")
        self.wait_idle()

    def test_a_revoked_machine_after_a_healthy_one_at_one_address_removes_only_its_own_stamp(self) -> None:
        """S2 of the outside review, in its order: healthy B accepted, then A accepted, then A revoked and refused: B's share survives (an address holds one stamp per certificate)."""
        _, second_identity = self.enroll("other-machine", name="second")
        self.assertEqual(200, self.client(second_identity).post_json(REPORT_PATH, good_report()).status)
        self.assertEqual(200, self.client(self.identity).post_json(REPORT_PATH, good_report()).status)
        mine, theirs = self.fingerprint(self.identity), self.fingerprint(second_identity)
        self.assertEqual({mine, theirs}, set(self.counts()["known"]["127.0.0.1"]))
        self.enrollment.revoke("example-machine", actor="admin", reason="gone")
        self.assertEqual(403, self.client(self.identity).post_json(REPORT_PATH, good_report()).status)
        self.assertEqual({theirs}, set(self.counts()["known"]["127.0.0.1"]), "B's share survived A's refusal")
        self.wait_idle()

    def test_a_machine_revoked_during_a_long_poll_loses_its_stamp_when_the_wait_ends(self) -> None:
        self.assertEqual(200, self.client(self.identity).post_json(REPORT_PATH, good_report()).status)
        outcome: list = []
        waiter = threading.Thread(target=lambda: outcome.append(self.client(self.identity).post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 20}).status))
        waiter.start()
        self.wait_until(lambda: self.counts()["long"], "the wait for work to begin")
        self.enrollment.revoke("example-machine", actor="admin", reason="gone")
        waiter.join(timeout=15)
        self.assertEqual([403], outcome)
        self.assertEqual({}, self.counts()["known"], "the refusal in the wait took the stamp")
        self.wait_idle()

    def test_the_prune_and_the_known_check_read_a_stamp_with_its_certificate(self) -> None:
        limits = self.listener.limits
        server = self.listener.server
        now = time.monotonic()
        with limits["lock"]:
            limits["unauth_by_source"].update({"127.0.0.20": 4, "127.0.0.21": 4})
            limits["known"]["127.0.0.20"] = {"a" * 64: now - 1.0}       # ended
            limits["known"]["127.0.0.21"] = {"b" * 64: now + 300.0}     # current
            limits["known"].update({f"192.0.2.{index % 250}.{index}": {"c" * 64: now - 1.0} for index in range(1100)})
        self.assertFalse(server.verify_request(None, ("127.0.0.20", 1)), "an ended stamp is not known: four is the limit")
        self.assertTrue(server.verify_request(None, ("127.0.0.21", 1)), "a current stamp lifts the limit to sixteen")
        self.assertEqual(1102, len(self.counts()["known"]), "accepting a connection only reads the stamps: bounding them happens when one is made")
        with limits["lock"]:
            limits["total"] = limits["unauth"] = 0
            limits["unauth_by_source"].clear()


class JobCertificateShareTests(PodListenerWorld):
    def test_a_job_certificate_is_promoted_on_its_first_accepted_request(self) -> None:
        self.add_cluster()
        identity, _ = self.redeemed("mt-pod-1", name="first")
        with self.listener.limits["lock"]:
            self.assertEqual({}, self.listener.limits["known"], "redeeming a token carries no certificate")
        answer = self.client(identity).post_json("/worker/v1/jobs/mt-pod-1/report", self.report_body())
        self.assertEqual(200, answer.status, answer.body)
        with self.listener.limits["lock"]:
            known = dict(self.listener.limits["known"])
        self.assertEqual({"127.0.0.1"}, set(known))
        self.assertEqual({hashlib.sha256(ssl.PEM_cert_to_DER_cert(identity.certificate_path.read_text(encoding="ascii"))).hexdigest()}, set(known["127.0.0.1"]))


class JobRouteTests(ListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.answer, self.identity = self.enroll()
        self.http = self.client(self.identity)

    def test_an_approved_machine_gets_its_oldest_step_and_a_machine_awaiting_its_test_gets_the_test(self) -> None:
        # approval pending: only the test job is offered
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PENDING' WHERE machine_id='example-machine'", (json.dumps({"trust_zone": "restricted", "repositories": ["acme/app"], "concurrency": 1, "network_zone": "private-lan"}),))
        self.offer_job(kind="MACHINE_TEST", job_id="mt-1")
        answer = self.http.post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 0})
        job = answer.json()["job"]
        self.assertEqual(("mt-1", "MACHINE_TEST", "local-model", 15, 120), (job["job_id"], job["kind"], job["endpoint"], job["heartbeat_seconds"], job["lease_seconds"]))
        self.assertEqual([{"name": "packet", "sha256": hashlib.sha256(b'{"packet": true}').hexdigest(), "bytes": 16}], job["inputs"])
        self.assertEqual("GRANTED", self.db.query("SELECT state FROM worker_jobs")[0]["state"])
        # a worker that did not keep the grant is handed the same job again
        again = self.http.post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 0}).json()["job"]
        self.assertEqual("mt-1", again["job_id"])
        # one that holds it is not
        self.assertIsNone(self.http.post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 0, "holding": ["mt-1"]}).json()["job"])

    def test_inputs_come_with_their_sha256_and_only_to_the_machine_that_holds_the_job(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PENDING' WHERE machine_id='example-machine'", (json.dumps({"trust_zone": "restricted"}),))
        self.offer_job(kind="MACHINE_TEST", job_id="mt-1")
        self.assertEqual(409, self.http.get_json("/worker/v1/jobs/mt-1/inputs/packet").status, "not handed out yet")
        self.http.post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 0})
        target = Path(self.temp.name) / "packet.in"
        self.http.download("/worker/v1/jobs/mt-1/inputs/packet", target, expected_sha256=hashlib.sha256(b'{"packet": true}').hexdigest(), expected_bytes=16, max_bytes=100)
        self.assertEqual(b'{"packet": true}', target.read_bytes())
        with self.assertRaises(ControllerUnreachable):
            self.http.download("/worker/v1/jobs/mt-1/inputs/packet", Path(self.temp.name) / "wrong", expected_sha256="0" * 64, expected_bytes=16, max_bytes=100)
        self.assertFalse((Path(self.temp.name) / "wrong").exists(), "nothing partial is left behind")
        self.assertEqual(404, self.http.get_json("/worker/v1/jobs/other-job/inputs/packet").status)

    def test_accept_heartbeat_and_commands(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PENDING' WHERE machine_id='example-machine'", (json.dumps({"trust_zone": "restricted"}),))
        self.offer_job(kind="MACHINE_TEST", job_id="mt-1")
        self.http.post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 0})
        accepted = self.http.post_json("/worker/v1/jobs/mt-1/accept", {"inputs_verified": True})
        self.assertEqual(("active", 120), (accepted.json()["lease"], accepted.json()["lease_seconds"]))
        expected = self.now.replace(microsecond=0)
        row = self.db.query("SELECT * FROM worker_jobs")[0]
        self.assertEqual("ACCEPTED", row["state"])
        self.advance(seconds=10)
        beat = self.http.post_json("/worker/v1/jobs/mt-1/heartbeat", {"state": "running"}).json()
        self.assertEqual("active", beat["lease"])
        self.assertEqual([], beat["commands"])
        lease = self.db.query("SELECT lease_expires_at FROM worker_jobs")[0][0]
        from datetime import timedelta
        self.assertEqual((expected + timedelta(seconds=10 + 120)).isoformat(timespec="seconds"), lease, "the controller's clock plus 120 seconds")
        # a cancel comes back with the next heartbeat, and is delivered until acknowledged
        from forgecommand.pull_adapter import PullAdapter
        PullAdapter(self.db, self.runtime).request_stop("example-machine", runner_id="runner-mt-1", dispatch_id="mt-1")
        beat = self.http.post_json("/worker/v1/jobs/mt-1/heartbeat", {"state": "running"}).json()
        self.assertEqual(["cancel"], [item["command"] for item in beat["commands"]])
        beat = self.http.post_json("/worker/v1/jobs/mt-1/heartbeat", {"state": "stopping"}).json()
        self.assertEqual(["cancel"], [item["command"] for item in beat["commands"]])
        beat = self.http.post_json("/worker/v1/jobs/mt-1/heartbeat", {"state": "stopping", "acknowledged": ["cancel"]}).json()
        self.assertEqual([], beat["commands"])

    def test_a_job_that_is_not_this_machines_is_not_found(self) -> None:
        self.offer_job(kind="MACHINE_TEST", job_id="mt-1", machine_id="example-machine")
        second, second_identity = self.enroll("other-machine", name="second")
        answer = self.client(second_identity).post_json("/worker/v1/jobs/mt-1/heartbeat", {"state": "running"})
        self.assertEqual((404, "unknown_job"), (answer.status, answer.json()["error"]["code"]))

    def test_uploads_are_checked_against_their_declared_digest_and_are_idempotent(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PENDING' WHERE machine_id='example-machine'", (json.dumps({"trust_zone": "restricted"}),))
        self.offer_job(kind="MACHINE_TEST", job_id="mt-1")
        self.http.post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 0})
        self.http.post_json("/worker/v1/jobs/mt-1/accept", {"inputs_verified": True})
        data = b"x" * 5000
        source = Path(self.temp.name) / "upload"
        source.write_bytes(data)
        wrong = self.http.upload("/worker/v1/jobs/mt-1/artifacts/packet", source, sha256="0" * 64)
        self.assertEqual((400, "digest_mismatch"), (wrong.status, wrong.json()["error"]["code"]))
        self.assertEqual([], self.db.query("SELECT * FROM worker_job_artifacts"))
        good = self.http.upload("/worker/v1/jobs/mt-1/artifacts/packet", source, sha256=hashlib.sha256(data).hexdigest())
        self.assertEqual((200, False), (good.status, good.json()["idempotent"]))
        again = self.http.upload("/worker/v1/jobs/mt-1/artifacts/packet", source, sha256=hashlib.sha256(data).hexdigest())
        self.assertEqual((200, True), (again.status, again.json()["idempotent"]))
        source.write_bytes(b"y" * 10)
        conflict = self.http.upload("/worker/v1/jobs/mt-1/artifacts/packet", source, sha256=hashlib.sha256(b"y" * 10).hexdigest())
        self.assertEqual((409, "already_delivered"), (conflict.status, conflict.json()["error"]["code"]))
        self.assertEqual(404, self.http.upload("/worker/v1/jobs/mt-1/artifacts/other", source, sha256=hashlib.sha256(b"y" * 10).hexdigest()).status)
        stored = Path(self.runtime / "worker-staging" / "mt-1" / "artifacts" / "packet")
        self.assertEqual(data, stored.read_bytes())
        self.assertEqual(0o600, stored.stat().st_mode & 0o777)
        self.assertEqual([], [item.name for item in stored.parent.iterdir() if item.name.endswith(".partial")], "no partial file is left behind")


class ThrottleKeyTests(unittest.TestCase):
    """Decisions 4 to 8 of FC-37.7: before a certificate is shown, an IPv4 address is counted by itself and an IPv6 address by its /64 (no wire: only loopback exists on the wire)."""

    @staticmethod
    def fresh_limits() -> dict:
        return {"lock": threading.Lock(), "total": 0, "long": {}, "short": {}, "unauth": 0, "unauth_by_source": {}, "known": {}}

    def admit(self, limits: dict, address: str) -> bool:
        return _Server.verify_request(types.SimpleNamespace(limits=limits), None, (address, 1))

    def handler_for(self, limits: dict, address: str):
        """A handler for ``address`` whose connection is a stub (the handshake does nothing), so ``setup`` and ``finish`` run as on the wire."""
        handler_class = make_handler(mock.MagicMock(), mock.MagicMock(), mock.MagicMock(), limits, _Tracker(), threading.Event(), threading.BoundedSemaphore(1))
        connection = mock.MagicMock()
        connection.makefile.side_effect = lambda *args, **kwargs: io.BytesIO()
        connection.getpeercert.return_value = None
        handler = handler_class.__new__(handler_class)
        handler.request, handler.client_address, handler.server = connection, (address, 1), mock.MagicMock()
        return handler

    # ---- FC-37.7r: known stamps are per certificate, bounded when made, and removed by every refusal
    def promoted(self, limits: dict, address: str, certificate: str):
        self.assertTrue(self.admit(limits, address))
        handler = self.handler_for(limits, address)
        handler.setup()
        handler._certificate = certificate
        handler._became_authenticated()
        handler.finish()      # (the connection ends; its stamp stays)

    def test_one_certificate_holds_at_most_four_addresses_whatever_it_connects_from(self) -> None:
        limits = self.fresh_limits()
        for index in range(1100):
            self.promoted(limits, f"2001:db8:{index:x}::1", "a" * 64)
        stamped = [address for address, stamps in limits["known"].items() if "a" * 64 in stamps]
        self.assertLessEqual(len(stamped), MAX_KNOWN_ADDRESSES_PER_CERTIFICATE)
        self.assertIn(f"2001:db8:{1099:x}::1", stamped, "the newest stamp is kept")

    def test_a_certificate_stamped_again_at_the_same_address_takes_no_extra_place(self) -> None:
        limits = self.fresh_limits()
        for _ in range(10):
            self.promoted(limits, "192.0.2.1", "a" * 64)
        for index in range(2, 5):
            self.promoted(limits, f"192.0.2.{index}", "a" * 64)
        self.assertEqual(4, len(limits["known"]))

    def test_the_table_holds_at_most_the_bound_and_drops_ended_stamps_first(self) -> None:
        limits = self.fresh_limits()
        for index in range(MAX_KNOWN_STAMPS + 300):
            self.promoted(limits, f"2001:db8:{index:x}::1", f"{index:064x}")
        self.assertLessEqual(sum(len(stamps) for stamps in limits["known"].values()), MAX_KNOWN_STAMPS)
        self.assertIn(f"2001:db8:{MAX_KNOWN_STAMPS + 299:x}::1", limits["known"], "the newest stamp is kept")
        limits = self.fresh_limits()
        now = time.monotonic()
        limits["known"].update({f"198.51.100.{index}": {f"{index:064x}": now - 1.0 if index < 1000 else now + 300.0} for index in range(MAX_KNOWN_STAMPS)})
        self.promoted(limits, "192.0.2.1", "f" * 64)
        self.assertEqual(MAX_KNOWN_STAMPS - 1000 + 1, len(limits["known"]), "every ended stamp went and every current one stayed")

    def stubbed(self, refusing: bool = True):
        """A handler (stub connection) promoted at one address whose records refuse the certificate from now on; its routes object is a mock, so a transfer can be driven directly."""
        limits = self.fresh_limits()
        enrollment = mock.MagicMock()
        with mock.patch.object(worker_routes, "WorkerRoutes") as routes_class:
            handler_class = make_handler(mock.MagicMock(), enrollment, mock.MagicMock(), limits, _Tracker(), threading.Event(), threading.BoundedSemaphore(1))
        routes = routes_class.return_value
        self.assertTrue(self.admit(limits, "192.0.2.5"))
        connection = mock.MagicMock()
        connection.makefile.side_effect = lambda *args, **kwargs: io.BytesIO()
        connection.getpeercert.return_value = b"certificate"
        handler = handler_class.__new__(handler_class)
        handler.request, handler.client_address, handler.server = connection, ("192.0.2.5", 1), mock.MagicMock()
        handler.setup()
        handler.wfile = io.BytesIO()
        handler.request_version, handler.requestline, handler.command = "HTTP/1.0", "x", "GET"
        handler._became_authenticated()
        self.assertEqual({"192.0.2.5"}, set(limits["known"]))
        enrollment.authenticate.side_effect = MachineRefused("revoked", "This machine was revoked.")
        return handler, limits, routes

    def test_a_revocation_seen_in_a_long_poll_an_input_transfer_or_an_upload_takes_the_stamp(self) -> None:
        route = worker_routes.Route("input", "GET", "/worker/v1/jobs/job-1/inputs/packet", "job-1", "packet")
        machine = {"machine_id": "example-machine"}
        with self.subTest(step="long poll"):
            handler, limits, routes = self.stubbed()
            routes.long_poll.side_effect = lambda machine, body, again: again()
            handler._body = lambda: {}
            handler._long_poll(machine)
            self.assertEqual({}, limits["known"])
        with self.subTest(step="input transfer"):
            handler, limits, routes = self.stubbed()
            def emit(machine, route, sink, again):      # (FC-PX-11: the listener's transfer is routes.emit_input with the TLS sink; the routes object is a mock, so its chunk loop is played here)
                sink.begin(3 << 20, "0" * 64)
                again()
            routes.emit_input.side_effect = emit
            handler._send_input(machine, route)
            self.assertTrue(handler.close_connection)
            self.assertEqual({}, limits["known"])
        for step, size in (("upload, mid-transfer", 4 << 20), ("upload, at the end", 100)):
            with self.subTest(step=step):
                handler, limits, routes = self.stubbed()
                handler.headers = {"Content-Length": str(size), "X-Content-SHA256": "0" * 64}
                handler.rfile = io.BytesIO(b"x" * size)
                with self.assertRaises(MachineRefused):
                    handler._receive_artifact(machine, route)
                self.assertEqual({}, limits["known"])

    def test_the_key_of_each_kind_of_address(self) -> None:
        for address, key in (("192.0.2.7", "192.0.2.7"),
                             ("192.0.2.8", "192.0.2.8"),
                             ("::ffff:192.0.2.7", "192.0.2.7"),
                             ("2001:db8:1:2::5", "2001:db8:1:2::/64"),
                             ("2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::/64"),
                             ("2001:db8:1:3::5", "2001:db8:1:3::/64"),
                             ("fe80::1%eth0", "fe80::/64"),
                             ("fe80::1%2", "fe80::/64"),
                             ("192.0.2.7%eth0", "192.0.2.7"),
                             ("?", "?"),
                             ("", ""),
                             ("not an address", "not an address"),
                             ("2001:db8::/64", "2001:db8::/64")):
            with self.subTest(address=address):
                self.assertEqual(key, _throttle_key(address))

    def test_a_networks_fifth_unauthenticated_connection_is_refused_and_another_network_is_served(self) -> None:
        limits = self.fresh_limits()
        for index in range(4):
            self.assertTrue(self.admit(limits, f"2001:db8:1:2::{index + 1}"), "four different addresses of one /64 are admitted")
        self.assertFalse(self.admit(limits, "2001:db8:1:2:ffff::9"), "the fifth address of that /64 is refused")
        self.assertFalse(self.admit(limits, "2001:db8:1:2::1"), "so is the first address again")
        self.assertTrue(self.admit(limits, "2001:db8:1:3::1"), "another /64 is served")
        self.assertEqual({"2001:db8:1:2::/64": 4, "2001:db8:1:3::/64": 1}, limits["unauth_by_source"])

    def test_a_known_address_gets_sixteen_on_its_networks_count_and_a_stranger_in_it_still_gets_four(self) -> None:
        limits = self.fresh_limits()
        limits["known"]["2001:db8:1:2::77"] = {"a" * 64: time.monotonic() + 300.0}
        for index in range(4):
            self.assertTrue(self.admit(limits, f"2001:db8:1:2::{index + 1}"))
        self.assertFalse(self.admit(limits, "2001:db8:1:2::50"), "a stranger in the /64 is held to four")
        for _ in range(12):
            self.assertTrue(self.admit(limits, "2001:db8:1:2::77"), "the known exact address reaches sixteen on the same count")
        self.assertEqual(16, limits["unauth_by_source"]["2001:db8:1:2::/64"])
        self.assertFalse(self.admit(limits, "2001:db8:1:2::77"), "the seventeenth is refused")
        self.assertFalse(self.admit(limits, "2001:db8:1:2::50"), "and a stranger is still refused")
        self.assertEqual(16, limits["unauth_by_source"]["2001:db8:1:2::/64"], "the refusals counted nothing")

    def test_a_neighbour_of_a_known_address_does_not_become_known(self) -> None:
        limits = self.fresh_limits()
        limits["known"]["2001:db8:1:2::77"] = {"a" * 64: time.monotonic() + 300.0}
        for _ in range(4):
            self.assertTrue(self.admit(limits, "2001:db8:1:2::77"))
        self.assertFalse(self.admit(limits, "2001:db8:1:2::78"), "known is the exact address: its neighbour has four, and the /64 already holds them")
        self.assertEqual({"2001:db8:1:2::77"}, set(limits["known"]))

    def test_a_connections_decrements_use_the_key_its_increment_used(self) -> None:
        """Through the handler path (``setup`` and ``finish`` on a stub connection), because a direct call cannot reach the decrement in ``finish`` and in ``_became_authenticated``."""
        for address in ("2001:db8:1:2::5", "::ffff:192.0.2.9", "fe80::1%eth0", "192.0.2.9", "?"):
            with self.subTest(address=address, how="finishes unauthenticated"):
                limits = self.fresh_limits()
                self.assertTrue(self.admit(limits, address))
                handler = self.handler_for(limits, address)
                handler.setup()
                self.assertEqual({_throttle_key(address): 1}, limits["unauth_by_source"])
                handler.finish()
                self.assertEqual({}, limits["unauth_by_source"], "the count returned to nothing, so the key did not leak")
                self.assertEqual((0, 0), (limits["total"], limits["unauth"]))
            with self.subTest(address=address, how="is promoted, then finishes"):
                limits = self.fresh_limits()
                self.assertTrue(self.admit(limits, address))
                handler = self.handler_for(limits, address)
                handler.setup()
                handler._certificate = "a" * 64
                handler._became_authenticated()
                self.assertEqual({}, limits["unauth_by_source"], "promotion released the network's count")
                self.assertEqual({address}, set(limits["known"]), "and made the exact address known")
                handler.finish()
                self.assertEqual({}, limits["unauth_by_source"])
                self.assertEqual((0, 0), (limits["total"], limits["unauth"]))

    def test_two_connections_of_one_network_release_one_count_each(self) -> None:
        limits = self.fresh_limits()
        handlers = []
        for address in ("2001:db8:1:2::1", "2001:db8:1:2::2"):
            self.assertTrue(self.admit(limits, address))
            handler = self.handler_for(limits, address)
            handler.setup()
            handlers.append(handler)
        self.assertEqual({"2001:db8:1:2::/64": 2}, limits["unauth_by_source"])
        handlers[0].finish()
        self.assertEqual({"2001:db8:1:2::/64": 1}, limits["unauth_by_source"])
        handlers[1].finish()
        self.assertEqual({}, limits["unauth_by_source"])


class TrackerKeyTests(unittest.TestCase):
    def test_neighbours_in_a_slash_64_share_a_wait_and_another_network_does_not(self) -> None:
        tracker = _Tracker(clock=lambda: 100.0)
        for index in range(ENROLL_FAILURES_PER_WINDOW):
            tracker.failed(_throttle_key(f"2001:db8:1:2::{index + 1}"))
        self.assertGreater(tracker.wait_seconds(_throttle_key("2001:db8:1:2:9::9")), 0, "an address that never failed waits with its neighbours")
        self.assertEqual(0, tracker.wait_seconds(_throttle_key("2001:db8:1:3::1")), "another /64 does not")
        self.assertEqual(0, tracker.wait_seconds(_throttle_key("192.0.2.1")))

    def test_ipv4_addresses_of_one_site_do_not_share_a_wait(self) -> None:
        tracker = _Tracker(clock=lambda: 100.0)
        for _ in range(ENROLL_FAILURES_PER_WINDOW):
            tracker.failed(_throttle_key("192.0.2.1"))
        self.assertGreater(tracker.wait_seconds(_throttle_key("192.0.2.1")), 0)
        self.assertEqual(0, tracker.wait_seconds(_throttle_key("192.0.2.2")))

    def test_at_the_bound_the_longest_quiet_key_goes_and_a_key_that_failed_again_stays(self) -> None:
        now = [0.0]
        tracker = _Tracker(clock=lambda: now[0])
        for index in range(4096):
            now[0] += 0.001
            tracker.failed(f"192.0.2.{index // 256}.{index % 256}")
        self.assertEqual(4096, len(tracker._failures))
        now[0] += 0.001
        tracker.failed("192.0.2.0.0")                    # the oldest key fails again: it is now the newest
        for new in ("198.51.100.1", "198.51.100.2"):
            now[0] += 0.001
            tracker.failed(new)
        self.assertEqual(4096, len(tracker._failures), "dropped one at a time, never everyone")
        self.assertIn("192.0.2.0.0", tracker._failures, "it failed recently, so it stays")
        self.assertNotIn("192.0.2.0.1", tracker._failures, "the longest-quiet key went first")
        self.assertNotIn("192.0.2.0.2", tracker._failures, "then the next")
        self.assertIn("192.0.2.0.3", tracker._failures)
        self.assertIn("198.51.100.2", tracker._failures)

    def test_a_key_that_fails_at_the_bound_keeps_its_count(self) -> None:
        now = [0.0]
        tracker = _Tracker(clock=lambda: now[0], failures_per_window=2)
        tracker.failed("2001:db8::/64")
        for index in range(4100):
            tracker.failed(f"192.0.2.{index // 256}.{index % 256}")
            now[0] += 0.0001
            if index % 1000 == 0:
                tracker.failed("2001:db8::/64")
        self.assertGreater(tracker.wait_seconds("2001:db8::/64"), 0, "a key that keeps failing is never reset by a flood of others")

    def test_reading_a_wait_adds_no_key_and_moves_none(self) -> None:
        tracker = _Tracker(clock=lambda: 1.0)
        tracker.failed("192.0.2.1")
        tracker.failed("192.0.2.2")
        for _ in range(5000):
            self.assertEqual(0, tracker.wait_seconds("198.51.100.1"))
        self.assertEqual(0, tracker.wait_seconds("192.0.2.1"))
        self.assertEqual(["192.0.2.1", "192.0.2.2"], list(tracker._failures), "nothing was added and the order did not change")

    def test_a_key_whose_failures_have_aged_out_is_removed_when_it_is_read(self) -> None:
        now = [0.0]
        tracker = _Tracker(clock=lambda: now[0])
        tracker.failed("192.0.2.1")
        now[0] += ENROLL_WINDOW_SECONDS + 1
        self.assertEqual(0, tracker.wait_seconds("192.0.2.1"))
        self.assertEqual({}, dict(tracker._failures))


class ThrottleWordsTests(PodListenerWorld):
    def try_to_enroll(self):
        identity = self.pod_identity("enroller")
        client = self.ControllerClient("127.0.0.1", self.port, authority_path=identity.authority_path, server_name="127.0.0.1")
        return client.post_json("/worker/v1/enroll", {"code": "x" * 40, "certificate_request": identity.make_request(), "report": good_report()})

    def test_the_enrollment_wait_says_network_and_keeps_its_code(self) -> None:
        answers = [self.try_to_enroll() for _ in range(ENROLL_FAILURES_PER_WINDOW + 2)]
        waiting = [answer for answer in answers if answer.status == 429]
        self.assertTrue(waiting, "the failures made the network wait")
        code, message = waiting[0].error()[:2]
        self.assertEqual("too_many_attempts", code)
        self.assertIn("from this network.", message)
        self.assertNotIn("this address", message)

    def test_the_redeem_wait_says_network_and_keeps_its_code(self) -> None:
        for _ in range(60):
            self.redeem("x" * 43)
        answer, _ = self.redeem("x" * 43)
        self.assertEqual(429, answer.status)
        code, message = answer.error()[:2]
        self.assertEqual("too_many_attempts", code)
        self.assertIn("from this network.", message)
        self.assertNotIn("this address", message)


class ListenAddressTests(unittest.TestCase):
    def test_the_address_is_literal_and_every_interface_needs_an_opt_in(self) -> None:
        self.assertEqual(("127.0.0.1", 9443), parse_worker_listen("127.0.0.1:9443"))
        self.assertEqual(("2001:db8::10", 9443), parse_worker_listen("[2001:db8::10]:9443"))
        for bad in ("worker.example.test:9443", "9443", "127.0.0.1:99999", "127.0.0.1:x"):
            with self.assertRaises(Exception):
                parse_worker_listen(bad)
        with self.assertRaisesRegex(Exception, "every network interface"):
            parse_worker_listen("0.0.0.0:9443")
        self.assertEqual(("0.0.0.0", 9443), parse_worker_listen("0.0.0.0:9443", allow_unspecified=True))

    def test_the_listener_refuses_to_start_without_a_name_the_certificate_can_carry(self) -> None:
        import tempfile
        from forgecommand.database import Database
        from forgecommand.enrollment import Enrollment
        from forgecommand.machine_ca import MachineAuthority
        from forgecommand.worker_service import WorkerService
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            db = Database(state / "controller.sqlite3")
            db.migrate()
            authority = MachineAuthority(state)
            enrollment = Enrollment(db, authority)
            service = WorkerService(db, enrollment, state / "runtime")
            with self.assertRaisesRegex(Exception, "name or address"):
                WorkerListener(service, enrollment, authority, listen="0.0.0.0:0", names=[], allow_unspecified=True)

    def test_the_listener_is_off_unless_asked_for(self) -> None:
        import inspect
        from forgecommand import cli
        parser = cli.build_parser()
        args = parser.parse_args(["serve"])
        self.assertIsNone(args.worker_listen)
        self.assertEqual([], args.worker_name)


if __name__ == "__main__":
    unittest.main()


class CandidateSlotTests(PodListenerWorld):
    """FC-37.7c: a current machine that is not ``known`` reaches the reserved share through a vetted candidate slot (D-194)."""
    hold_unauthenticated = ConnectionLimitTests.hold_unauthenticated
    send_request = staticmethod(ConnectionLimitTests.send_request)
    fingerprint = staticmethod(ConnectionLimitTests.fingerprint)
    wait_until = ConnectionLimitTests.wait_until

    def setUp(self) -> None:
        super().setUp()
        self.answer, self.identity = self.enroll()

    def counts(self) -> dict:
        limits = self.listener.limits
        with limits["lock"]:
            return {"total": limits["total"], "unauth": limits["unauth"], "by_source": dict(limits["unauth_by_source"]), "known": dict(limits["known"]), "candidates": limits["candidates"],
                    "networks": dict(limits["candidate_networks"]), "long": dict(limits["long"]), "short": dict(limits["short"])}

    def wait_candidates_free(self) -> None:
        self.wait_until(lambda: self.counts()["candidates"] == 0 and not self.counts()["networks"], "the candidate slots to be released")

    def stalled_sixteen(self) -> list:
        held = []
        for source in ("127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"):
            held += self.hold_unauthenticated(source, 4)
        self.wait_until(lambda: self.counts()["unauth"] == 16, "sixteen unauthenticated connections")
        return held

    def answered(self, source: str, identity: WorkerIdentity | None) -> int | None:
        """The status a request from ``source`` is answered with, or None when the listener closed the connection without answering."""
        try:
            held = self.hold_unauthenticated(source, 1, identity)
        except (OSError, ssl.SSLError):
            return None
        try:
            return self.send_request(held[0], NEXT_PATH, {"free_slots": 0, "wait_seconds": 0})[0]
        except (OSError, ssl.SSLError, ValueError, IndexError):
            return None
        finally:
            held[0].close()

    def tables(self) -> list:
        return [[tuple(row) for row in self.db.query(f"SELECT * FROM {name} ORDER BY 1,2")] for name in ("machine_certificates", "machine_identities", "worker_jobs")]

    def test_a_current_machine_is_answered_after_a_restart_with_sixteen_stalled_connections_from_four_networks(self) -> None:
        """Sol's check: ``known`` is empty (a fresh listener), 16 stalled connections from 4 networks, and the machine's request from a fifth network and from one of the four is answered."""
        held = self.stalled_sixteen()
        try:
            self.assertEqual({}, self.counts()["known"])
            self.assertEqual(200, self.answered("127.0.0.6", self.identity), "from a fifth network")
            self.wait_candidates_free()
            self.assertEqual(200, self.answered("127.0.0.2", self.identity), "from one of the four full networks")
            self.wait_candidates_free()
            self.assertEqual(16, self.counts()["unauth"], "the stalled connections are untouched")
        finally:
            for item in held:
                item.close()

    def dead_candidate_case(self, dead: WorkerIdentity, restore=None) -> None:
        """A dead certificate as a candidate: closed before any request, no write, its network barred, its next candidate refused while another network's is admitted."""
        _, other = self.enroll("other-machine", name="other")
        before = self.tables()
        held = self.stalled_sixteen()
        try:
            self.assertIsNone(self.answered("127.0.0.6", dead), "closed before any request is answered")
            self.wait_candidates_free()
            self.assertEqual(before, self.tables(), "vetting a candidate writes nothing")
            self.assertGreater(self.listener.limits["candidate_bar"].wait_seconds("127.0.0.6"), 0, "its network is barred")
            if restore:
                restore()       # (the clock that killed the certificate goes back, so the other machine's certificate is current again)
            self.assertIsNone(self.answered("127.0.0.6", other), "a good certificate from the barred network gets no candidate slot")
            self.assertEqual(200, self.answered("127.0.0.7", other), "another network's candidate is admitted")
            self.assertEqual(0, self.listener.limits["candidate_bar"].wait_seconds("127.0.0.7"), "a promoted candidate bars nothing")
        finally:
            for item in held:
                item.close()
        self.wait_candidates_free()

    def test_a_revoked_certificate_as_a_candidate(self) -> None:
        self.enrollment.revoke("example-machine", actor="admin", reason="gone")
        self.dead_candidate_case(self.identity)

    def test_a_superseded_certificate_as_a_candidate(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_certificates SET state='SUPERSEDED' WHERE machine_id='example-machine'")
        self.dead_candidate_case(self.identity)

    def test_an_expired_certificate_as_a_candidate(self) -> None:
        self.advance(days=3650)      # (certificate rows are immutable; the controller's clock passes the end of the certificate)
        self.dead_candidate_case(self.identity, restore=lambda: self.advance(days=-3650))

    def test_a_certificate_the_controller_never_issued_as_a_candidate(self) -> None:
        stranger = WorkerIdentity(self.worker_dir("stranger"))
        stranger.store_authority(self.authority.certificate_pem(), self.authority.fingerprint())
        stranger.store_certificate(self.authority.sign_client(stranger.make_request(), "stranger").pem)
        self.dead_candidate_case(stranger)

    def test_a_job_certificate_whose_lease_ended_as_a_candidate_is_closed_and_not_revoked(self) -> None:
        self.add_cluster()
        pod, _ = self.redeemed("mt-pod-1", name="pod")
        self.advance(seconds=3600)
        self.dead_candidate_case(pod)
        self.assertEqual("CURRENT", self.db.query("SELECT state FROM machine_certificates WHERE job_id='mt-pod-1'")[0]["state"], "revoking stays with authenticate")

    def test_a_candidate_with_no_certificate_is_closed_with_no_database_query(self) -> None:
        held = self.stalled_sixteen()
        try:
            with mock.patch.object(self.db, "query", wraps=self.db.query) as query, mock.patch.object(self.enrollment, "standing", wraps=self.enrollment.standing) as standing:
                self.assertIsNone(self.answered("127.0.0.6", None))
                self.wait_candidates_free()
                self.assertEqual(0, query.call_count)
                self.assertEqual(0, standing.call_count)
            self.assertGreater(self.listener.limits["candidate_bar"].wait_seconds("127.0.0.6"), 0)
        finally:
            for item in held:
                item.close()

    def test_a_stalled_candidate_handshake_closes_at_three_seconds_and_bars_its_network(self) -> None:
        held = self.stalled_sixteen()
        try:
            raw = socket.socket()
            raw.settimeout(10)
            raw.bind(("127.0.0.6", 0))
            raw.connect(("127.0.0.1", self.port))
            started = time.monotonic()
            self.wait_until(lambda: self.counts()["candidates"] == 1, "the candidate to be admitted")
            try:
                self.assertEqual(b"", raw.recv(10), "the listener closes the stalled candidate")
            except OSError:
                pass
            elapsed = time.monotonic() - started
            raw.close()
            self.assertGreaterEqual(elapsed, CANDIDATE_HANDSHAKE_SECONDS - 0.5)
            self.assertLess(elapsed, CANDIDATE_HANDSHAKE_SECONDS + 3.0)
            self.wait_candidates_free()
            self.assertGreater(self.listener.limits["candidate_bar"].wait_seconds("127.0.0.6"), 0)
        finally:
            for item in held:
                item.close()

    def test_a_candidates_promotion_leaves_the_unauthenticated_counts_untouched_and_frees_its_slot(self) -> None:
        held = self.stalled_sixteen()
        try:
            before = self.counts()
            candidate = self.hold_unauthenticated("127.0.0.6", 1, self.identity)
            self.wait_until(lambda: self.counts()["candidates"] == 1, "the candidate to be admitted")
            state = self.counts()
            self.assertEqual((before["total"] + 1, before["unauth"], before["by_source"], {"127.0.0.6": 1}), (state["total"], state["unauth"], state["by_source"], state["networks"]),
                             "a candidate counts in total and candidates only")
            self.assertEqual(200, self.send_request(candidate[0], NEXT_PATH, {"free_slots": 0, "wait_seconds": 0})[0])
            candidate[0].close()
            self.wait_candidates_free()
            state = self.counts()
            self.assertEqual((16, before["by_source"]), (state["unauth"], state["by_source"]))
            self.assertEqual({"127.0.0.6"}, set(state["known"]), "promotion stamps known")
            self.assertEqual(0, self.listener.limits["candidate_bar"].wait_seconds("127.0.0.6"))
        finally:
            for item in held:
                item.close()

    def test_standing_and_authenticate_agree_on_every_refusal_reason(self) -> None:
        """One table: the same certificate state, judged by both, gives the same reason (or both accept); ``standing`` writes nothing."""
        self.add_cluster()

        def sql(statement: str, *arguments):
            def apply(sha: str, machine: str) -> None:
                with self.db.transaction() as connection:
                    connection.execute(statement, tuple(machine if argument == "<machine>" else argument for argument in arguments))
            return apply

        cases = {
            "accepted": None,
            "machine_refused": sql("UPDATE machine_identities SET state='REFUSED' WHERE machine_id=?", "<machine>"),
            "revoked machine": sql("UPDATE machine_identities SET state='REVOKED' WHERE machine_id=?", "<machine>"),
            "revoked certificate": sql("UPDATE machine_certificates SET state='REVOKED' WHERE machine_id=?", "<machine>"),
            "superseded": sql("UPDATE machine_certificates SET state='SUPERSEDED' WHERE machine_id=?", "<machine>"),
        }
        for index, (name, mutate) in enumerate(cases.items()):
            with self.subTest(case=name):
                machine = f"table-machine-{index}"
                _, identity = self.enroll(machine, name=f"table-{index}")
                sha = self.fingerprint(identity)
                if mutate:
                    mutate(sha, machine)
                self.assert_same(sha)
        with self.subTest(case="not_yet_valid"):
            _, identity = self.enroll("table-early", name="table-early")
            self.now -= timedelta(days=1)       # (the controller's clock is a day before the certificate's start)
            self.assert_same(self.fingerprint(identity))
            self.now += timedelta(days=1)
        with self.subTest(case="expired"):
            _, identity = self.enroll("table-late", name="table-late")
            self.advance(days=3650)
            self.assert_same(self.fingerprint(identity))
            self.advance(days=-3650)
        with self.subTest(case="no certificate"):
            self.assert_same(None)
        with self.subTest(case="unknown certificate"):
            self.assert_same("0" * 64)
        for name, wait in (("job live", 0), ("job lapsed", 3600)):
            with self.subTest(case=name):
                pod, _ = self.redeemed(f"mt-pod-{wait}", name=f"pod-{wait}")
                self.advance(seconds=wait)
                self.assert_same(self.fingerprint(pod))

    def reason(self, call, sha):
        try:
            call(sha)
        except MachineRefused as refusal:
            return refusal.reason
        return "accepted"

    def assert_same(self, sha) -> None:
        before = self.tables()
        standing = self.reason(self.enrollment.standing, sha)
        self.assertEqual(before, self.tables(), "standing wrote nothing")
        authenticate = self.reason(self.enrollment.authenticate, sha)
        self.assertEqual(authenticate, standing)

    def test_at_most_four_candidates_and_one_per_candidate_network(self) -> None:
        limits = {"lock": threading.Lock(), "total": 0, "long": {}, "short": {}, "unauth": 16, "unauth_by_source": {}, "known": {}, "candidates": 0, "candidate_networks": {},
                  "candidate_bar": _Tracker(failures_per_window=1)}

        def admit(address: str) -> bool:
            return _Server.verify_request(types.SimpleNamespace(limits=limits), types.SimpleNamespace(), (address, 1))

        self.assertEqual(4, MAX_CANDIDATES)
        self.assertTrue(admit("192.0.2.1"))
        self.assertFalse(admit("192.0.2.1"), "one per network")
        self.assertTrue(admit("192.0.2.2"))
        self.assertTrue(admit("2001:db8:1:2::1"))
        self.assertFalse(admit("2001:db8:1:3::1"), "a /64 of the same /48 is the same candidate network")
        self.assertFalse(admit("2001:db8:1:ffff:aaaa::9"), "so is any address of that /48")
        self.assertTrue(admit("2001:db8:2::1"), "another /48 is a network of its own")
        self.assertFalse(admit("192.0.2.3"), "four candidates in all")
        self.assertEqual((4, 4, 16, {}), (limits["candidates"], limits["total"], limits["unauth"], limits["unauth_by_source"]), "candidates count in total and candidates only")
        self.assertEqual("2001:db8:1::/48", _candidate_key("2001:db8:1:2::1"))
        self.assertEqual("192.0.2.7", _candidate_key("::ffff:192.0.2.7"))
        self.assertEqual("2001:db8:1::/48", _candidate_key("2001:db8:1:2::1%eth0"))

    def test_a_barred_network_gets_no_candidate_and_a_full_total_gets_none_either(self) -> None:
        limits = {"lock": threading.Lock(), "total": 0, "long": {}, "short": {}, "unauth": 16, "unauth_by_source": {}, "known": {}, "candidates": 0, "candidate_networks": {},
                  "candidate_bar": _Tracker(failures_per_window=1)}

        def admit(address: str) -> bool:
            return _Server.verify_request(types.SimpleNamespace(limits=limits), types.SimpleNamespace(), (address, 1))

        limits["candidate_bar"].failed("192.0.2.1")
        self.assertFalse(admit("192.0.2.1"))
        self.assertTrue(admit("192.0.2.2"))
        limits["total"] = 32
        self.assertFalse(admit("192.0.2.9"), "no candidate past the 32")
        self.assertFalse(_Server.verify_request(types.SimpleNamespace(limits={k: v for k, v in limits.items() if k not in ("candidate_bar", "candidates", "candidate_networks")}), types.SimpleNamespace(), ("192.0.2.5", 1)),
                         "unknown state fails closed")
