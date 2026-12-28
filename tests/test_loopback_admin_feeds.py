"""P1-02: the listener with no sign-in refuses the administrators' feeds once accounts are in use, and serves what the Status page reads either way."""
from __future__ import annotations

import http.client
import json
import socket
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from forgecommand import visibility
from forgecommand.intents import clear_api_listener_record, write_api_listener_record
from forgecommand.service import BackgroundServer, make_handler
from tests import fast_fixtures
from tests.account_world import LevelWorld
from tests.test_account_visibility import BeforeAccountsTests

ADMIN_FEEDS = ("/api/v1/tasks", "/api/v1/audit-events", "/api/v1/events", "/api/v1/objectives", "/api/v1/attempts", "/api/v1/jobs", "/api/v1/blockers", "/api/v1/environments",
               "/api/v1/publications", "/api/v1/dependencies", "/api/v1/retry-decisions")
STATUS_FEEDS = ("/api/v1/dashboard", "/api/v1/timeline", "/api/v1/capacity", "/api/v1/fleet", "/api/v1/status")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class _Loopback:
    def start(self, world, *, emergency: bool = False) -> int:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(str(world.db.path), host="127.0.0.1", port=port,
                                                                       intents=world.service if emergency else None, emergency_admin=emergency))
        world.addCleanup(BackgroundServer(server, "test-loopback-admin-feeds").start().stop)
        self.port = port
        return port

    def page(self, path: str) -> str:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request("GET", path, headers={"Host": f"127.0.0.1:{self.port}"})
            response = connection.getresponse()
            return response.read().decode("utf-8")
        finally:
            connection.close()

    def asking(self, path: str, accept: str | None) -> tuple[int, str, str]:
        headers = {"Host": f"127.0.0.1:{self.port}"}
        if accept is not None:
            headers["Accept"] = accept
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            return response.status, response.getheader("Content-Type") or "", response.read().decode("utf-8")
        finally:
            connection.close()

    def get(self, path: str) -> tuple[int, dict]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request("GET", path, headers={"Host": f"127.0.0.1:{self.port}"})
            response = connection.getresponse()
            return response.status, json.loads(response.read() or b"{}")
        finally:
            connection.close()


class AccountsInUseTests(LevelWorld):
    def test_admin_feeds_need_the_signed_in_listener_once_accounts_exist(self) -> None:
        for emergency in (False, True):
            lo = _Loopback()
            lo.start(self, emergency=emergency)
            for path in (*ADMIN_FEEDS, f"/api/v1/tasks/{self.tasks[0]}", "/api/v1/tasks/nothing"):
                with self.subTest(path=path, emergency=emergency):
                    status, body = lo.get(path)
                    self.assertEqual(403, status, body)
                    self.assertIn("forgecommand serve --api-listen", body["message"])      # no listener recorded: how to start one
                    self.assertNotIn(self.tasks[0], json.dumps(body))
            for path in STATUS_FEEDS:
                with self.subTest(path=path, emergency=emergency):
                    self.assertEqual(200, lo.get(path)[0], path)

    def test_a_signed_in_administrator_still_reads_the_feeds(self) -> None:
        self.assertEqual(200, self.read("root-phone", "/api/v1/tasks")[0])

    def test_failing_to_read_whether_accounts_exist_refuses(self) -> None:
        lo = _Loopback()
        lo.start(self)
        with patch("forgecommand.queries.read_only_connection", side_effect=OSError("unreadable")):
            self.assertEqual(403, lo.get("/api/v1/tasks")[0])

    def test_the_words_are_plain(self) -> None:
        self.assertIn("no sign-in", visibility.LOOPBACK_ADMIN_ONLY_WORDS)
        self.assertIn("no sign-in", visibility.loopback_admin_only_words("https://forge.example.test"))

    def _record_listener(self, **fields) -> None:
        state = Path(self.db.path).parent
        write_api_listener_record(state, address=fields.get("address", "127.0.0.1:8443"), allowed_origins=fields.get("origins", ()), allowed_hosts=())
        self.addCleanup(clear_api_listener_record, state)

    def test_the_refusal_names_the_signed_in_address_when_the_controller_has_one(self) -> None:
        self._record_listener(address="192.0.2.10:8443")
        lo = _Loopback()
        lo.start(self)
        status, body = lo.get("/api/v1/tasks")
        self.assertEqual(403, status)
        self.assertIn("Sign in as an administrator at http://192.0.2.10:8443 to read it", body["message"])
        self.assertNotIn("--api-listen", body["message"])

    def test_a_declared_origin_is_the_address_named(self) -> None:
        self._record_listener(address="192.0.2.10:8443", origins=("https://forge.example.test",))
        lo = _Loopback()
        lo.start(self)
        self.assertIn("at https://forge.example.test to read it", lo.get("/api/v1/events")[1]["message"])

    def test_a_listener_on_every_interface_has_no_single_address_so_the_refusal_says_how_to_start_one(self) -> None:
        self._record_listener(address="0.0.0.0:8443")
        lo = _Loopback()
        lo.start(self)
        self.assertIn("forgecommand serve --api-listen", lo.get("/api/v1/tasks")[1]["message"])

    def test_the_statement_pages_name_the_address_or_say_how_to_start_one(self) -> None:
        lo = _Loopback()
        lo.start(self)
        paths = ("/work", "/account", "/docs", "/skills", "/admin", "/environments")
        for path in paths:
            with self.subTest(path=path, known=False):
                text = lo.page(path)
                self.assertIn("forgecommand setup api-listener --plan", text)
                self.assertNotIn("web_tls", text)
                self.assertNotIn("It is <", text)
        self._record_listener(address="192.0.2.10:8443", origins=('https://forge.example.test/"x<y',))
        for path in paths:
            with self.subTest(path=path, known=True):      # the address is a link, escaped in the href and in the text
                text = lo.page(path)
                self.assertIn('It is <a href="https://forge.example.test/&quot;x&lt;y"><code>https://forge.example.test/&quot;x&lt;y</code></a>; sign in there', text)
                self.assertNotIn("--api-listen", text)

    def test_review_on_the_listener_with_no_sign_in_is_a_page_for_a_browser_and_json_for_a_script(self) -> None:      # UX-11
        lo = _Loopback()
        lo.start(self)
        paths = ("/review", "/review/rq-0000000000000000")
        for path in paths:
            with self.subTest(path=path, known=False):
                status, kind, text = lo.asking(path, "text/html,application/xhtml+xml")
                self.assertEqual(200, status)
                self.assertTrue(kind.startswith("text/html"), kind)
                self.assertIn("Review needs sign-in", text)
                self.assertIn("read-only view on the machine", text)
                self.assertIn("forgecommand setup api-listener --plan", text)
                self.assertNotIn("It is <a", text)
            for accept in (None, "application/json", "*/*"):
                with self.subTest(path=path, accept=accept):
                    status, kind, text = lo.asking(path, accept)
                    self.assertEqual(404, status)
                    self.assertEqual("not_found", json.loads(text)["error"])
        self._record_listener(address="192.0.2.10:8443", origins=("https://forge.example.test",))
        for path in paths:
            with self.subTest(path=path, known=True):
                text = lo.asking(path, "text/html")[2]
                self.assertIn('<a href="https://forge.example.test"><code>https://forge.example.test</code></a>', text)
                self.assertNotIn("--api-listen", text)
        status, kind, text = lo.asking("/api/v1/review", "text/html")
        self.assertNotIn("Review needs sign-in", text)
        self.assertEqual(404, lo.get("/api/v1/requests/rq-0000000000000000")[0])


class NoAccountsTests(BeforeAccountsTests):
    def test_with_no_accounts_the_loopback_listener_serves_the_feeds_as_before(self) -> None:
        lo = _Loopback()
        lo.start(self)
        for path in (*ADMIN_FEEDS, f"/api/v1/tasks/{self.tasks[0]}", *STATUS_FEEDS):
            with self.subTest(path=path):
                self.assertEqual(200, lo.get(path)[0], path)
