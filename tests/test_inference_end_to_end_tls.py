"""SOL-MAX H-05: the whole inference path of an isolated worker, from the bridge the controller describes to the model host's real TLS front.

``OMPACPLaunch.inference_bridge`` describes the bridge from a bound, declared-private policy with a machine-mode ``tls`` entry; the supervisor's ``forwarder_policy`` rebuilds the policy and
the grant seam from it; ``InferenceForwarder`` speaks verified TLS upstream; a real ``TlsFront`` receives that and passes it to a fake model server.  Nothing in the chain is replaced
except the address: the front is declared at 10.42.0.9 (off host, so the policy does not treat it as local) and the connection is redirected to the front's real listener on
127.0.0.2, while the fake model server sits on 127.0.0.1 at the same port (contract B3).  Every refusal is shown to have passed nothing on: neither the front nor the model server
sees a byte, and the model server sees no connection.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import shutil
import socket
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.serialization import Encoding

from forgecommand import inference_policy
from forgecommand.errors import PolicyBlocked
from forgecommand.inference_policy import InferenceNetworkPolicy
from forgecommand.machine_ca import inference_client_uri, machine_uri
from forgecommand.runtime.acp import OMPACPLaunch
from forgecommand.runtime.acp_supervisor import forwarder_policy
from forgecommand.runtime.inference_relay import InferenceForwarder
from forgecommand.worker import tls_front
from forgecommand.worker.tls_front import TlsFront
from tests import test_worker_tls_front as front_tests
from tests.test_inference_tls import Authority, Leaf
from tests.test_worker_tls_front import FRONT_ADDRESS, REQUEST, RESPONSE, FakeModelServer, wait_for

DECLARED = "10.42.0.9"           # the address the policy declares; it is off host, unlike the loopback address the front really listens on
MACHINE = "example-model-host"
OTHER = "other-model-host"
GRANT_ID = "grant-1"


def setUpModule() -> None:
    front_tests.setUpModule()    # skips the file when a second loopback address cannot be bound here


def serial_of(leaf: Leaf) -> str:
    return format(leaf.certificate.serial_number, "x")


class IsolatedBridgeToTlsFront(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="fc-e2e-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.state = self.directory / "state"
        (self.state / "machine-ca").mkdir(parents=True)
        self.authority = Authority("Example Machine CA")
        authority_file = self.state / "machine-ca" / "authority.crt"
        authority_file.write_bytes(self.authority.certificate.public_bytes(Encoding.PEM))
        authority_file.chmod(0o644)
        self.controller = self.authority.issue("controller", uris=(inference_client_uri(MACHINE),), usage="client")
        self.controller_files = self.controller.write(self.directory, "controller")
        self.other_machine = self.authority.issue("controller", uris=(inference_client_uri(OTHER),), usage="client")
        self.other_files = self.other_machine.write(self.directory, "other")

        self.model = FakeModelServer()
        self.addCleanup(self.model.close)
        self.port = self.model.port
        self.front_leaf = self.authority.issue("front", ips=(DECLARED,), uris=(machine_uri(MACHINE),), usage="server")
        certificate, key = self.front_leaf.write(self.directory, "front")
        self.front = TlsFront(FRONT_ADDRESS, self.port, certificate, key, MACHINE, ca_file=authority_file, handshake_seconds=3.0, connect_seconds=2.0, idle_seconds=5.0)
        self.addCleanup(self.front.close)
        self.front.start()
        self.front.set_client_serial(serial_of(self.controller))
        self.record_front()

        self.url = f"https://{DECLARED}:{self.port}/v1"
        self.routed: list[tuple[str, int]] = []
        real = socket.create_connection

        def redirect(address, timeout=None, *arguments, **keywords):
            if address == (front_tests.UPSTREAM_ADDRESS, self.port):     # the front's own connection to the model server (the patch is process-wide) passes through
                return real(address, timeout) if timeout is not None else real(address)
            self.routed.append(address)
            if address != (DECLARED, self.port):
                raise OSError(f"{address} is not routed in this test")
            return real((FRONT_ADDRESS, self.port), timeout) if timeout is not None else real((FRONT_ADDRESS, self.port))

        patcher = patch.object(inference_policy.socket, "create_connection", redirect)
        patcher.start()
        self.addCleanup(patcher.stop)

    # ---- what the controller records and holds
    def record_front(self) -> None:
        """What the machine authority records when it signs a front certificate: the grant, the address and port, and the digest of the certificate."""
        path = self.state / "machine-ca" / "inference-fronts" / f"{MACHINE}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        der = self.front_leaf.certificate.public_bytes(Encoding.DER)
        kept = {"sha256": hashlib.sha256(der).hexdigest(), "serial": "01", "public_key_sha256": "0" * 64, "not_after": "2030-01-01T00:00:00Z",
                "certificate_pem": self.front_leaf.certificate.public_bytes(Encoding.PEM).decode()}
        path.write_text(json.dumps({"grant_id": GRANT_ID, "address": DECLARED, "port": self.port, "certificates": [kept]}))
        path.chmod(0o600)

    def grant(self, *, ended: bool = False, expires: datetime.timedelta = datetime.timedelta(days=30)) -> None:
        """The one grant row in the controller's database, written fresh: active, withdrawn (``ended``) or expired (a negative ``expires``)."""
        path = self.state / "controller.sqlite3"
        path.unlink(missing_ok=True)
        stamp = lambda moment: moment.astimezone(datetime.timezone.utc).isoformat(timespec="seconds")  # noqa: E731
        now = datetime.datetime.now(datetime.timezone.utc)
        connection = sqlite3.connect(path)
        connection.execute("CREATE TABLE machine_telemetry_grants (grant_id TEXT PRIMARY KEY, machine_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, "
                           "granted_at TEXT NOT NULL, expires_at TEXT NOT NULL, ended_at TEXT)")
        connection.execute("INSERT INTO machine_telemetry_grants VALUES(?,?,?,?,?,?)",
                           (GRANT_ID, MACHINE, "front", stamp(now - datetime.timedelta(days=60)), stamp(now + expires), stamp(now) if ended else None))
        connection.commit()
        connection.close()

    def policy(self, client_files: tuple[str, str] | None = None, *, scheme_port: int | None = None) -> InferenceNetworkPolicy:
        files = client_files or self.controller_files
        entry = {"address": DECLARED, "port": scheme_port or self.port, "mode": "machine", "machine_id": MACHINE, "client_certificate": files[0], "client_key": files[1]}
        policy = InferenceNetworkPolicy.from_body({"private_targets": ["10.42.0.0/16"], "tls": [entry]}).bound_to(self.state)
        self.assertFalse(policy.plain_http_acknowledged)           # no acknowledgement, no plain-HTTP permission
        return policy

    def bridge(self, policy: InferenceNetworkPolicy | None = None) -> dict:
        return OMPACPLaunch.inference_bridge(self.url, self.directory / "f.sock", policy or self.policy(), {"front": self.url})

    # ---- the supervisor's side of the bridge, then a request from inside the sandbox
    def send(self, forward: dict, *, tls: bool = True) -> bytes:
        """Round-trip a request through the forwarder the supervisor would build from this bridge (read back from its configuration file)."""
        forward = json.loads(json.dumps(forward))
        answer = b""
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "f.sock")
            with InferenceForwarder(socket_path=path, upstream_host=forward["upstream_host"], upstream_port=forward["upstream_port"], policy=forwarder_policy(forward), tls=tls):
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.settimeout(8)
                try:
                    client.connect(path)
                    client.sendall(REQUEST)
                    client.shutdown(socket.SHUT_WR)
                    while chunk := client.recv(65536):
                        answer += chunk
                except OSError:                                     # a refused connection closes the relay's side without an answer
                    pass
                finally:
                    client.close()
        return answer

    def assert_nothing_reached_the_host(self) -> None:
        self.assertEqual({}, {key: value for key, value in self.front.stats().items() if key in ("accepted", "forwarded") and value})
        self.assertTrue(self.model.seen_nothing(), "the model server must see no connection and no byte")

    # ---- cases
    def test_a_request_and_its_response_cross_the_whole_path_intact_under_an_active_grant(self) -> None:
        self.grant()
        forward = self.bridge()
        self.assertEqual({"socket_path", "upstream_host", "upstream_port", "network_policy", "state_root", "endpoint_urls", "tls"}, set(forward))
        self.assertEqual((DECLARED, self.port), (forward["upstream_host"], forward["upstream_port"]))
        self.assertEqual(self.port, self.front.port)               # the front and the model server share the port on different addresses (B3)
        self.assertEqual(self.port, self.front.upstream_port)
        self.assertEqual(RESPONSE, self.send(forward))
        self.assertEqual(REQUEST, self.model.received)
        self.assertEqual(1, self.model.connections)
        self.assertEqual(1, self.front.stats()["forwarded"])
        self.assertEqual([(DECLARED, self.port)], self.routed)
        self.assertTrue(wait_for(lambda: self.front.live_connections == 0))

    def test_a_withdrawn_or_expired_grant_is_refused_and_neither_the_front_nor_the_model_server_sees_a_byte(self) -> None:
        for label, changes in (("withdrawn", {"ended": True}), ("expired", {"expires": -datetime.timedelta(minutes=1)})):
            with self.subTest(label):
                self.grant(**changes)
                answer = self.send(self.bridge())
                self.assertFalse(answer.startswith(b"HTTP/1.1 200"), answer)
                self.assertEqual(b"", answer)
                self.assertEqual([], self.routed, "the grant is checked before any connection is opened")
                self.assert_nothing_reached_the_host()

    def test_no_grant_row_at_all_is_refused_before_connecting(self) -> None:
        self.assertEqual(b"", self.send(self.bridge()))
        self.assertEqual([], self.routed)
        self.assert_nothing_reached_the_host()

    def test_a_half_set_client_certificate_names_the_guided_steps_not_the_configuration_file(self) -> None:
        entry = {"address": DECLARED, "port": self.port, "mode": "machine", "machine_id": MACHINE, "client_certificate": self.controller_files[0]}
        policy = InferenceNetworkPolicy.from_body({"private_targets": ["10.42.0.0/16"], "tls": [entry]}).bound_to(self.state)
        with self.assertRaises(inference_policy.InferenceTargetRefused) as caught:
            inference_policy.tls_context(policy, policy.tls[0])
        message = str(caught.exception)
        self.assertIn("forgecommand setup endpoint tls model-server-1 --client-certificate /etc/forgecommand/client.crt --client-key /etc/forgecommand/client.key --plan", message)
        self.assertIn("forgecommand setup endpoint tls model-server-1 --clear-client-certificate --plan", message)
        self.assertNotIn("No guided command", message)
        self.assertNotIn("controller.json", message)

    def test_another_machines_client_certificate_is_refused_by_the_front(self) -> None:
        self.grant()
        self.front.set_client_serial(serial_of(self.other_machine))   # even with its own serial named current, the identity belongs to another machine
        answer = self.send(self.bridge(self.policy(self.other_files)))
        self.assertEqual(b"", answer)
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused:" + tls_front.WRONG_IDENTITY, 0) == 1), self.front.stats())
        self.assertEqual(0, self.front.stats().get("forwarded", 0))
        self.assertTrue(self.model.seen_nothing(), "the model server must see no connection and no byte in a refusal")

    def test_plain_http_to_the_off_host_address_is_refused(self) -> None:
        self.grant()
        policy = self.policy()
        plain_url = f"http://{DECLARED}:{self.port}/v1"
        with self.assertRaises(PolicyBlocked):                      # the bridge itself will not describe a clear-text route to a declared TLS address
            OMPACPLaunch.inference_bridge(plain_url, self.directory / "f.sock", policy, {"front": plain_url})
        forward = self.bridge(policy)
        forward.pop("tls")                                          # even a hand-edited bridge asking for clear text is refused when the forwarder connects
        self.assertEqual(b"", self.send(forward, tls=False))
        self.assertEqual([], self.routed)
        self.assert_nothing_reached_the_host()


if __name__ == "__main__":
    unittest.main()
