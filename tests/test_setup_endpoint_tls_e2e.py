"""ECO-D-071 part 2: ``setup endpoint tls --machine`` end to end, against a real machine authority and a real model-host front.

Nothing here is replaced except addresses and one seam: a real ``MachineAuthority`` and ``Enrollment`` (OpenSSL, a real controller database), a real telemetry grant, a real ``WorkerService`` signing the
front certificate, a real ``TlsFront`` serving TLS 1.3 with that certificate in front of a tiny model server that answers the model list, and the controller's own client certificate.  The model host's
front really listens on 127.0.0.2 (the same port as its model server on 127.0.0.1, contract B3); the policy declares it at 10.42.0.9 (off host, so the policy treats it as a remote machine) and the
connection to that address is redirected to the front's listener, as ``tests/test_inference_end_to_end_tls.py`` does.  The model-list fetch runs in this process (the same ``_fetch_catalog`` the
controller's seam runs, in a child process) so that redirect applies.  No controller listens on any port.

* plain http endpoint -> ``--plan`` -> ``--confirm`` -> the model list is read through the front with the controller's own client certificate, by the policy the controller loads;
* the real first-time order: plain http, nothing recorded -> ``--front`` plan and confirm (no network contact) -> the machine's next report gets its front certificate from ``WorkerService`` -> the model list is read through the front;
* the grant is revoked or runs out -> the next read is refused by the policy's grant check, and neither the front nor the model server sees a connection.
"""
from __future__ import annotations

import datetime
import shutil
import http.server
import json
import socket
import threading
import unittest
import urllib.error
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization

from forgecommand import endpoints, inference_policy, service as controller_service, ssh_machines
from forgecommand import model_change as mc
from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.phase_faults import PHASE_FAULT_EVENT
from forgecommand.database import Database
from forgecommand.enrollment import Enrollment
from forgecommand.machine_ca import MachineAuthority, fingerprint_of
from forgecommand.worker.identity import WorkerIdentity
from forgecommand.worker.tls_front import TlsFront
from forgecommand.worker_service import WorkerService
from tests import test_worker_tls_front as front_tests
from tests.test_front_certificate import ip_name, make_key, make_request, uri_name
from tests.test_setup_endpoint import World
from tests.test_worker_tls_front import FRONT_ADDRESS, UPSTREAM_ADDRESS, wait_for
from tests.worker_world import OPENSSL, good_report

MACHINE = "example-model-host"
ENDPOINT = "model-server-1"
DECLARED = "10.42.0.9"       # the address the controller records for the front; off host, unlike the loopback address the front listens on
MODEL = "example-model"


def setUpModule() -> None:
    front_tests.setUpModule()    # skips the file when a second loopback address cannot be bound here


class ModelServer:
    """A tiny model server on 127.0.0.1 that answers ``GET /v1/models`` and counts what reaches it."""

    def __init__(self) -> None:
        owner = self
        self.paths: list[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                owner.paths.append(self.path)
                body = json.dumps({"data": [{"id": MODEL}]}).encode()
                self.send_response(200 if self.path.rstrip("/").endswith("/models") else 404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        http.server.ThreadingHTTPServer.allow_reuse_address = True
        self.server = http.server.ThreadingHTTPServer((UPSTREAM_ADDRESS, 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Harness(World):
    def setUp(self) -> None:
        super().setUp()
        if OPENSSL is None:
            self.skipTest("the OpenSSL command-line tool is not installed")
        self.state = Path(Settings.from_root(self.root).database).parent
        self.state.mkdir(parents=True, exist_ok=True)
        self.model = ModelServer()
        self.addCleanup(self.model.close)
        self.port = self.model.port

        # the controller: a real database, machine authority and enrollment; the model host is enrolled and given a real telemetry grant for the endpoint
        self.db = Database(self.state / "controller.sqlite3")
        self.db.migrate()
        self.authority = MachineAuthority(self.state)
        self.enrollment = Enrollment(self.db, self.authority)
        issued = self.enrollment.create_code(MACHINE, actor="admin")
        identity = WorkerIdentity(self.root / "worker" / "identity")
        answer = self.enrollment.enroll(issued["code"], identity.make_request(), good_report())
        self.machine = self.enrollment.authenticate(fingerprint_of(answer["certificate_pem"]))

        # the endpoint is first configured the way a front can be signed for it (https at a literal address, a machine-mode tls entry); that is when the controller records the front
        self.lan(ENDPOINT)
        plain = self.body()
        front_config = json.loads(json.dumps(plain))
        for item in front_config["inference_endpoints"]["endpoints"]:
            item["url"] = f"https://{DECLARED}:{self.port}/v1"
        front_config["inference_network_policy"] = {"private_targets": [DECLARED], "tls": [{"address": DECLARED, "port": self.port, "mode": "machine", "machine_id": MACHINE}]}
        self.write(front_config)
        self.grant = self.enrollment.grant_telemetry(MACHINE, endpoint_id=ENDPOINT, actor="admin", admin=True, reason="serve the model through the machine's own front", days=120)
        self.authority.inference_client_credentials(MACHINE)           # the controller's own client certificate, issued on first use
        service = WorkerService(self.db, self.enrollment, self.state / "runtime", settings=Settings.from_root(self.root))
        key = make_key()
        report = good_report()
        report["front_certificate_request"] = {"certificate_request": make_request(key, names=(ip_name(DECLARED), uri_name(MACHINE))), "address": DECLARED}
        reply = service.report(self.machine, report)
        self.assertIn("front_certificate", reply, reply)
        folder = self.root / "front"
        folder.mkdir(mode=0o700)
        certificate, key_file = folder / "front.crt", folder / "front.key"
        certificate.write_text(reply["front_certificate"]["certificate_pem"])
        key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        key_file.chmod(0o600)
        self.front = TlsFront(FRONT_ADDRESS, self.port, certificate, key_file, MACHINE, ca_file=self.authority.certificate_path, handshake_seconds=3.0, connect_seconds=2.0, idle_seconds=5.0)
        self.addCleanup(self.front.close)
        self.front.start()
        self.front.set_client_serial(reply["inference_client_serial"])

        # the endpoint the person has now: plain http (the front was signed under an earlier configuration), which is what the verb moves
        self.write(plain)
        self.assertTrue(self.url().startswith("http://"))
        self.routed: list[tuple[str, int]] = []
        real = socket.create_connection

        def redirect(address, timeout=None, *arguments, **keywords):
            if address == (UPSTREAM_ADDRESS, self.port):         # the front's own connection to its model server passes through
                return real(address, timeout) if timeout is not None else real(address)
            self.routed.append(address)
            if address != (DECLARED, self.port):
                raise OSError(f"{address} is not routed in this test")
            return real((FRONT_ADDRESS, self.port), timeout) if timeout is not None else real((FRONT_ADDRESS, self.port))

        patcher = patch.object(inference_policy.socket, "create_connection", redirect)
        patcher.start()
        self.addCleanup(patcher.stop)

    # ---- helpers
    def url(self) -> str:
        return next(item["url"] for item in self.body()["inference_endpoints"]["endpoints"] if item["endpoint_id"] == ENDPOINT)

    def seams(self) -> mc.Seams:
        return mc.Seams(fetch=endpoints._fetch_catalog)  # noqa: SLF001 - the real fetch, in this process so the address redirect applies

    def tls(self, *words: str) -> tuple[int, dict]:
        return self.run_cli("setup", "endpoint", "tls", *words, fake=self.seams())

    def move(self) -> dict:
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, "--plan")
        self.assertEqual(4, status, plan)
        self.assertTrue(self.url().startswith("http://"), "a plan changes nothing")
        status, done = self.tls(ENDPOINT, "--machine", MACHINE, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        return done

    def read_model_list(self, clock: Callable[[], datetime.datetime] | None = None) -> list[str]:
        """What the controller does when it reads this endpoint: the policy and the URL as it loads them from the configuration file.  ``clock`` moves the grant check's clock (a grant cannot be edited, only ended)."""
        settings = Settings.from_root(self.root)
        policy = settings.inference_network_policy
        assert policy is not None
        if clock is not None:
            policy = policy.with_grant_check(inference_policy.active_grant_check(self.state / "controller.sqlite3", settings.endpoint_urls(), clock=clock))
        body = endpoints._fetch_catalog(endpoints._catalog_url(settings.endpoint(ENDPOINT).url), 5.0, 1 << 20, policy)  # noqa: SLF001 - test drives the real worker internals
        return endpoints._model_ids(body)  # noqa: SLF001 - test drives the real worker internals

    def assert_nothing_reached_the_host(self, accepted: int, served: int) -> None:
        self.assertEqual(accepted, self.front.stats().get("accepted", 0))
        self.assertEqual(served, len(self.model.paths))


class EndToEnd(Harness):
    # ---- cases
    def test_a_plain_http_endpoint_is_moved_to_the_front_and_the_model_list_is_read_through_it(self) -> None:
        done = self.move()
        self.assertEqual(f"https://{DECLARED}:{self.port}/v1", done["url_after"])
        self.assertEqual(f"https://{DECLARED}:{self.port}/v1", self.url())
        entry = self.body()["inference_network_policy"]["tls"]
        self.assertEqual([{"address": DECLARED, "port": self.port, "mode": "machine", "machine_id": MACHINE}], entry)    # no explicit client certificate: the controller's own is used
        served = len(self.model.paths)                         # (the move's own check read the list once through the front)
        self.assertGreaterEqual(served, 1)
        self.assertEqual([MODEL], self.read_model_list())
        self.assertEqual(served + 1, len(self.model.paths))
        self.assertEqual("/v1/models", self.model.paths[-1])
        self.assertTrue(self.routed and set(self.routed) == {(DECLARED, self.port)})
        stats = self.front.stats()
        self.assertEqual(served + 1, stats["forwarded"], stats)
        self.assertEqual({}, {name: count for name, count in stats.items() if name.startswith("refused")}, stats)
        self.assertTrue(wait_for(lambda: self.front.live_connections == 0))

    def test_a_revoked_grant_stops_the_controller_using_the_front(self) -> None:
        self.move()
        self.assertEqual([MODEL], self.read_model_list())
        accepted, served = self.front.stats().get("accepted", 0), len(self.model.paths)
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done with this model host")
        with self.assertRaises(urllib.error.URLError) as caught:           # (the opener wraps the policy's refusal)
            self.read_model_list()
        self.assertIn("has expired or been ended", str(caught.exception))
        self.assert_nothing_reached_the_host(accepted, served)

    def test_an_expired_grant_stops_the_controller_using_the_front(self) -> None:
        self.move()
        self.assertEqual([MODEL], self.read_model_list())
        accepted, served = self.front.stats().get("accepted", 0), len(self.model.paths)
        later = lambda: datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=121)  # noqa: E731  (the grant was made for 120 days)
        with self.assertRaises(urllib.error.URLError) as caught:
            self.read_model_list(later)
        self.assertIn("has expired or been ended", str(caught.exception))
        self.assert_nothing_reached_the_host(accepted, served)

    def test_without_the_move_a_plain_endpoint_never_touches_the_front(self) -> None:
        self.assertEqual(0, self.front.stats().get("accepted", 0))
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, "--plan")
        self.assertEqual(4, status, plan)
        self.assertTrue(self.url().startswith("http://"))


class FirstTime(Harness):
    """The bootstrap order on a fresh install: no front record, so nothing could be signed before the endpoint was moved."""

    def setUp(self) -> None:
        super().setUp()
        (self.state / "machine-ca" / "inference-fronts" / f"{MACHINE}.json").unlink()      # as on a fresh install: the controller has not signed a front yet
        self.assertIsNone(MachineAuthority(self.state).front_certificate_digests(MACHINE))

    def test_the_first_time_order_through_the_real_report_path(self) -> None:
        served, accepted = len(self.model.paths), self.front.stats().get("accepted", 0)
        # the worker service is built as the controller builds it, before the verb runs: it holds a provider of the controller's CURRENT settings, not a snapshot
        current = {"settings": Settings.from_root(self.root)}
        service = WorkerService(self.db, self.enrollment, self.state / "runtime", settings=lambda: current["settings"])
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"{DECLARED}:{self.port}", "--plan")
        self.assertEqual(4, status, plan)
        self.assertFalse(plan["live_check"])
        status, done = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"{DECLARED}:{self.port}", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual((served, accepted), (len(self.model.paths), self.front.stats().get("accepted", 0)), "neither the plan nor the confirm touched the host")
        self.assertEqual(f"https://{DECLARED}:{self.port}/v1", self.url())
        self.assertEqual([{"address": DECLARED, "port": self.port, "mode": "machine", "machine_id": MACHINE}], self.body()["inference_network_policy"]["tls"])
        self.assertIsNone(MachineAuthority(self.state).front_certificate_digests(MACHINE))
        # the controller reloads that configuration (no restart of the worker service); the machine's next report is signed by the same service, which records the front
        report = good_report()
        report["front_certificate_request"] = {"certificate_request": make_request(make_key(), names=(ip_name(DECLARED), uri_name(MACHINE))), "address": DECLARED}
        self.assertNotIn("front_certificate", service.report(self.machine, report), "before the reload the service still sees the plain http endpoint")
        current["settings"] = Settings.from_root(self.root)
        report = good_report()
        key = make_key()
        report["front_certificate_request"] = {"certificate_request": make_request(key, names=(ip_name(DECLARED), uri_name(MACHINE))), "address": DECLARED}
        reply = service.report(self.machine, report)
        self.assertIn("front_certificate", reply, reply)
        self.front.close()       # the model host installs the certificate it was just given and restarts its front on the same port
        folder = self.root / "front-2"
        folder.mkdir(mode=0o700)
        certificate, key_file = folder / "front.crt", folder / "front.key"
        certificate.write_text(reply["front_certificate"]["certificate_pem"])
        key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        key_file.chmod(0o600)
        self.front = TlsFront(FRONT_ADDRESS, self.port, certificate, key_file, MACHINE, ca_file=self.authority.certificate_path, handshake_seconds=3.0, connect_seconds=2.0, idle_seconds=5.0)
        self.addCleanup(self.front.close)
        self.front.start()
        self.front.set_client_serial(reply["inference_client_serial"])
        recorded = MachineAuthority(self.state).front_certificate_digests(MACHINE)
        assert recorded is not None
        self.assertEqual((self.grant["grant_id"], DECLARED, self.port), (recorded[0], recorded[1], recorded[2]))
        # the front (already serving the certificate its model host fetched) now carries the controller's model-list read
        self.assertEqual([MODEL], self.read_model_list())
        self.assertEqual(served + 1, len(self.model.paths))
        self.assertEqual({}, {name: count for name, count in self.front.stats().items() if name.startswith("refused")})

    def test_a_front_that_is_not_the_one_the_controller_signs_gets_no_certificate(self) -> None:
        self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"10.42.0.55:{self.port}", "--plan")
        service = WorkerService(self.db, self.enrollment, self.state / "runtime", settings=Settings.from_root(self.root))
        report = good_report()
        report["front_certificate_request"] = {"certificate_request": make_request(make_key(), names=(ip_name(DECLARED), uri_name(MACHINE))), "address": DECLARED}
        self.assertNotIn("front_certificate", service.report(self.machine, report), "a plan changes nothing, so the plain http endpoint gets no certificate")

    def test_a_plain_settings_object_is_still_accepted_and_a_provider_is_read_once_per_report(self) -> None:
        calls: list[int] = []
        settings = Settings.from_root(self.root)

        def provider() -> Settings:
            calls.append(1)
            return settings
        report = good_report()
        WorkerService(self.db, self.enrollment, self.state / "runtime", settings=provider).report(self.machine, report)
        self.assertEqual(1, len(calls), "one snapshot per report")
        self.assertIs(settings, WorkerService(self.db, self.enrollment, self.state / "runtime", settings=settings).settings)


class ControllerReload(Harness):
    """ECO-D-071 Sol S4: no restart.  A real ``Controller`` (built as the service builds it) runs its own dispatch cycle; the verb writes the configuration; the controller's own reload
    (``_refresh_dispatch_configuration``, reached through the public ``dispatch_ready`` the service cycle calls, no worker active) publishes it; the machine's report through the
    ``WorkerService`` the controller's SSH-machine code builds (``settings=lambda: controller.settings``) then gets its first front certificate.  Nothing replaces a settings object by hand."""

    def setUp(self) -> None:
        super().setUp()
        (self.state / "machine-ca" / "inference-fronts" / f"{MACHINE}.json").unlink()      # first time: no front recorded
        shipped = Path(__file__).resolve().parents[1] / "config"
        for item in shipped.iterdir():
            if item.name != "controller.json" and not (self.root / "config" / item.name).exists():
                (shutil.copytree if item.is_dir() else shutil.copy)(item, self.root / "config" / item.name)
        self.controller = Controller.from_root(self.root)
        self.service = ssh_machines._check_service(self.controller)  # noqa: SLF001 - test drives the real worker internals

    def report_with_request(self) -> dict:
        report = good_report()
        report["front_certificate_request"] = {"certificate_request": make_request(make_key(), names=(ip_name(DECLARED), uri_name(MACHINE))), "address": DECLARED}
        return self.service.report(self.machine, report)

    def tick(self) -> None:
        controller_service.run_maintenance_cycle(self.controller)         # the service's own scheduling tick: every phase isolated, dispatch_ready among them

    def faults(self) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type=?", (PHASE_FAULT_EVENT,))]

    def test_the_running_controller_reloads_the_configuration_by_itself_and_a_bad_file_keeps_the_last_good_settings(self) -> None:
        self.tick()                                                       # an ordinary cycle before the change
        self.assertNotIn("front_certificate", self.report_with_request(), "plain http endpoint: no front certificate")
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"{DECLARED}:{self.port}", "--plan")
        self.assertEqual(4, status, plan)
        status, done = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"{DECLARED}:{self.port}", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertNotIn("restart it", " ".join(done["next"]))
        self.assertNotIn("front_certificate", self.report_with_request(), "before the controller's own reload it still holds the old settings")
        self.tick()                                                       # no lease is active, so the controller's own full reload publishes the new configuration
        self.assertEqual(f"https://{DECLARED}:{self.port}/v1", self.controller.settings.endpoint(ENDPOINT).url)
        self.assertIn("front_certificate", self.report_with_request(), "the machine's next report gets its first front certificate without a restart")
        self.assertEqual([], [f for f in self.faults() if f["phase"] == "maintenance.dispatch_ready"])
        # a configuration that does not load: the tick refuses it (recorded once as a phase fault), nothing is published, and reports keep using the last good settings
        good = self.config.read_bytes()
        self.config.write_text("{ this is not json")
        try:
            self.tick()
            self.assertEqual(f"https://{DECLARED}:{self.port}/v1", self.controller.settings.endpoint(ENDPOINT).url)
            self.assertIn("front_certificate", self.report_with_request(), "reports still use the last good settings")
            recorded = [f for f in self.faults() if f["phase"] == "maintenance.dispatch_ready"]
            self.assertEqual(1, len(recorded), recorded)
            self.tick()
            self.assertEqual(1, len([f for f in self.faults() if f["phase"] == "maintenance.dispatch_ready"]), "a persistent fault leaves one row")
        finally:
            self.config.write_bytes(good)
        self.tick()
        self.assertIn("front_certificate", self.report_with_request())


if __name__ == "__main__":
    unittest.main()
