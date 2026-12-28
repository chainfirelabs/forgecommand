"""SOL-MAX H-05 slice h05i4: a pod's agent reaches a cluster's TLS model server only through a verified handshake.

The pod's own steps are driven for real: a redeem reply is built as the controller builds it (``inference_network_policy`` and ``inference_trust`` from the cluster's configuration), the pod
stores the trust and builds its worker configuration (``pod._config_from``), and that configuration's ``policy()`` goes to the relay the sandboxed agent's requests use.  Real TLS servers on
127.0.0.1 (ephemeral ports) stand in for the model server at the private address 10.42.0.9; the connection is redirected the same way ``test_inference_tls`` does.  Every refusal is
shown to have passed on no request byte: the servers record every byte they can read, and a marker only the request carries must never appear.
"""
from __future__ import annotations

import copy
import os
import shutil
import socket
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from cryptography.hazmat.primitives.serialization import Encoding

from forgecommand import inference_policy
from forgecommand.kube_config import EXAMPLE, ClusterConfig, parse_config
from forgecommand.runtime.inference_relay import BridgeError, InferenceForwarder
from forgecommand.worker.pod import PodEnvironment, _config_from, write_inference_trust
from tests.test_inference_tls import MARKER, Authority, Leaf, Server

ADDRESS = "10.42.0.9"           # a private address that is not this host, so the policy does not treat it as local
PORT = 8443
REAL_CONNECT = socket.create_connection      # taken before any patch: the redirect below is process-wide
IMAGE = "registry.example.test/forgecommand-worker@sha256:" + "b" * 64


def pem_of(leaf: Leaf) -> str:
    return leaf.certificate.public_bytes(Encoding.PEM).decode()


def pin_of(leaf: Leaf) -> dict[str, str]:
    """A cluster endpoint's ``tls`` setting that pins this very certificate."""
    return {"pin_sha256": leaf.digest, "certificate_pem": pem_of(leaf)}


def anchor_of(authority: Authority) -> dict[str, str]:
    """A cluster endpoint's ``tls`` setting that trusts this authority."""
    return {"ca_pem_sha256": authority.digest, "certificate_pem": pem_of(authority)}


def cluster_config(tls: dict[str, str], *, controller_port: int = 9443) -> ClusterConfig:
    body = copy.deepcopy(EXAMPLE)
    endpoint = {**body["model_endpoints"][0], "address": ADDRESS, "port": PORT, "tls": tls}
    body.update(image=IMAGE, insecure_network=False, model_endpoints=[endpoint], controller={"address": "127.0.0.1", "port": controller_port, "server_name": "worker.example.test"})
    return parse_config(body)


def redeem_reply(config: ClusterConfig) -> dict[str, Any]:
    """The parts of the controller's redeem reply that carry the model servers and their trust (the shape of ``WorkerService.redeem``)."""
    return {"endpoints": [item.public() | {"url": item.url} for item in config.endpoints], "inference_network_policy": config.inference_policy(), "inference_trust": config.trust_material()}


class TlsWorld(unittest.TestCase):
    """Real TLS servers at ``ADDRESS:PORT`` (one at a time), reached through a redirect that exists only for that address."""

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="fc-pod-tls-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.servers: list[Server] = []
        self.target: Server | None = None
        self.unrouted: list[tuple[str, int]] = []

    def serve(self, leaf: Leaf | None = None, **options: Any) -> Server:
        server = Server(self.directory, leaf, **options)
        self.servers.append(server)
        self.addCleanup(server.close)
        self.target = server
        return server

    def connector(self, address: tuple[str, int], timeout: float | None = None, *arguments: Any, **keywords: Any) -> socket.socket:
        """The seam: only the declared model server's address is routed (to the local stand-in); any other address is refused."""
        if address != (ADDRESS, PORT) or self.target is None:
            self.unrouted.append(address)
            raise OSError(f"{address} is not routed in this test")
        return REAL_CONNECT(("127.0.0.1", self.target.port), timeout) if timeout is not None else REAL_CONNECT(("127.0.0.1", self.target.port))

    def assert_nothing_sent(self, server: Server) -> None:
        server.settle()
        self.assertEqual(0, server.served)
        for chunk in server.received:
            self.assertNotIn(MARKER, chunk, "a request byte reached the server")
            self.assertNotIn(b"POST ", chunk)
            self.assertNotIn(b"GET ", chunk)
            self.assertNotIn(b"HTTP/1", chunk)


class PodRelayVerifiesTlsTests(TlsWorld):
    """What the pod does with a redeem reply, then what its relay does with the resulting policy."""

    def policy(self, tls: dict[str, str]) -> inference_policy.InferenceNetworkPolicy:
        reply = redeem_reply(cluster_config(tls))
        root = self.directory / "pod"
        env = PodEnvironment(token="t", host="127.0.0.1", port=1, server_name="worker.example.test", fingerprint="f" * 64, job="job-1", isolation="sandbox", agent="/opt/agent/bin/agent",
                             root=root, canaries=(), pod_name="pod-1", pod_uid="uid-1")
        config = _config_from(env, reply)
        config.root.mkdir(parents=True, mode=0o700, exist_ok=True)
        write_inference_trust(config.root, reply["inference_trust"])
        policy = config.policy()
        assert policy is not None
        return policy

    def request(self, policy: inference_policy.InferenceNetworkPolicy) -> bytes:
        raw = (b"POST /v1/chat HTTP/1.1\r\nHost: model\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " + str(len(MARKER) + 14).encode()
               + b"\r\n\r\n" + b'{"prompt": "' + MARKER + b'"}')

        def redirect(address, timeout=None, *arguments, **keywords):
            return self.connector(address, timeout)

        with patch.object(inference_policy.socket, "create_connection", redirect), tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "f.sock")
            try:
                forwarder = InferenceForwarder(socket_path=path, upstream_host=ADDRESS, upstream_port=PORT, policy=policy)
            except BridgeError as exc:
                raise OSError(str(exc)) from exc
            with forwarder:
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.settimeout(6)
                try:
                    client.connect(path)
                    client.sendall(raw)
                    client.shutdown(socket.SHUT_WR)
                    answer = b""
                    while True:
                        chunk = client.recv(65536)
                        if not chunk:
                            break
                        answer += chunk
                finally:
                    client.close()
        if not answer.startswith(b"HTTP/1.1 200"):
            raise OSError("the relay closed without an answer")
        return answer.partition(b"\r\n\r\n")[2]

    def check_refused(self, tls: dict[str, str], server: Server) -> None:
        policy = self.policy(tls)
        with self.assertRaises(OSError):
            self.request(policy)
        self.assert_nothing_sent(server)

    def test_the_certificate_the_cluster_pins_passes_a_real_request_and_reply(self) -> None:
        leaf = Authority("Example Model CA").issue("model", ips=(ADDRESS,))
        server = self.serve(leaf)
        self.assertIn(b'"ok"', self.request(self.policy(pin_of(leaf))))
        server.settle()
        self.assertEqual(1, server.served)
        self.assertTrue(any(MARKER in chunk for chunk in server.received))

    def test_a_certificate_from_the_authority_the_cluster_trusts_passes(self) -> None:
        authority = Authority("Example Model CA")
        server = self.serve(authority.issue("model", ips=(ADDRESS,)))
        self.assertIn(b'"ok"', self.request(self.policy(anchor_of(authority))))
        server.settle()
        self.assertEqual(1, server.served)

    def test_a_different_certificate_from_the_one_pinned_is_refused_with_no_request_byte(self) -> None:
        authority = Authority("Example Model CA")
        self.check_refused(pin_of(authority.issue("model", ips=(ADDRESS,))), self.serve(authority.issue("model", ips=(ADDRESS,))))

    def test_a_certificate_for_another_address_is_refused_with_no_request_byte(self) -> None:
        leaf = Authority("Example Model CA").issue("model", ips=("10.42.0.77",))
        self.check_refused(pin_of(leaf), self.serve(leaf))

    def test_plain_http_on_the_https_port_is_refused_with_no_request_byte(self) -> None:
        leaf = Authority("Example Model CA").issue("model", ips=(ADDRESS,))
        server = self.serve(plain=True)
        self.check_refused(pin_of(leaf), server)
        self.assertGreaterEqual(server.connections, 1, "it was tried once over TLS and never in clear text")

    def test_an_authority_trusted_only_by_the_process_default_store_is_refused_with_no_request_byte(self) -> None:
        injected = Authority("Injected CA")
        server = self.serve(injected.issue("model", ips=(ADDRESS,)))
        certificate_file = self.directory / "injected.pem"
        certificate_file.write_text(pem_of(injected))
        policy = self.policy(anchor_of(Authority("Pinned Elsewhere")))
        with patch.dict(os.environ, {"SSL_CERT_FILE": str(certificate_file), "SSL_CERT_DIR": str(self.directory / "none")}):
            with self.assertRaises(OSError):
                self.request(policy)
        self.assert_nothing_sent(server)


if __name__ == "__main__":
    unittest.main()
