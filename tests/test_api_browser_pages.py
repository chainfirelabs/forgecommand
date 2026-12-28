"""R45-API-BROWSER-PAGE:a browser that opens an API address with no credential gets a short page with status 401, not the raw JSON refusal.

Credentials travel in a header only, so a browser typing an API address sends none.  The page keeps the 401 and the WWW-Authenticate header.  A script (Accept application/json,
Accept */* alone, no Accept), every method other than GET and HEAD, a request that carries a credential (right or wrong) and an address outside /api/v1/ still get the JSON answer,
byte for byte.  Who may read what does not change.
"""
from __future__ import annotations

import http.client
import json
import socket
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from forgecommand import service
from forgecommand.service import EMERGENCY_SESSION_HEADER, BackgroundServer, make_handler
from tests import fast_fixtures
from tests.account_world import SharingWorld

HTML = "text/html; charset=utf-8"
JSON = "application/json; charset=utf-8"
BROWSER = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
READS = ("/api/v1/tasks", "/api/v1/events", "/api/v1/environments", "/api/v1/status", "/api/v1/health-summary", "/api/v1/docs", "/api/v1/intents", "/api/v1/no-such-thing")
SKIPPED = {"date", "server", "content-type", "content-length"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ApiBrowserPageTests(SharingWorld):
    def setUp(self) -> None:
        super().setUp()
        self.set_up_accounts()

    def raw(self, method: str, path: str, port: int | None = None, body: bytes | None = None, **headers: str) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", port or self.port, timeout=10)
        try:
            connection.request(method, path, body=body, headers=headers)
            answer = connection.getresponse()
            return answer.status, {name.lower(): value for name, value in answer.getheaders()}, answer.read()
        finally:
            connection.close()

    def loopback(self, *, emergency: bool) -> int:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            free = probe.getsockname()[1]
        kwargs = {"intents": self.service, "emergency_admin": True} if emergency else {}
        server = ThreadingHTTPServer(("127.0.0.1", free), make_handler(str(self.db.path), host="127.0.0.1", port=free, **kwargs))
        self.addCleanup(BackgroundServer(server, "api-browser-loopback").start().stop)
        return free

    def test_a_browser_with_no_sign_in_gets_the_page_at_every_api_address(self) -> None:
        for path in READS:
            with self.subTest(path):
                status, headers, body = self.raw("GET", path, Accept=BROWSER)
                self.assertEqual((401, HTML), (status, headers["content-type"]))
                self.assertEqual("Bearer", headers["www-authenticate"])
                self.assertEqual("no-store", headers["cache-control"])
                self.assertEqual(service.API_NEEDS_SIGN_IN_PAGE, body)
                self.assertEqual(str(len(body)), headers["content-length"])

    def test_the_page_sends_the_same_headers_as_the_json_refusal(self) -> None:
        _s, page, _b = self.raw("GET", "/api/v1/tasks", Accept=BROWSER)
        _s, script, _b = self.raw("GET", "/api/v1/tasks", Accept="application/json")
        self.assertEqual({k: v for k, v in script.items() if k not in SKIPPED}, {k: v for k, v in page.items() if k not in SKIPPED})
        self.assertIn("content-security-policy", page)

    def test_head_gets_the_page_headers_and_no_body(self) -> None:
        status, headers, body = self.raw("HEAD", "/api/v1/tasks", Accept=BROWSER)
        self.assertEqual((401, HTML, b"", "Bearer"), (status, headers["content-type"], body, headers["www-authenticate"]))
        self.assertEqual(str(len(service.API_NEEDS_SIGN_IN_PAGE)), headers["content-length"])

    def test_scripts_still_get_the_json_401_byte_for_byte(self) -> None:
        _s, _h, expected = self.raw("GET", "/api/v1/tasks", Accept="application/json")
        self.assertEqual("unauthenticated", json.loads(expected)["error"])
        for path in ("/api/v1/tasks", "/api/v1/no-such-thing"):
            for name, accept in (("json", {"Accept": "application/json"}), ("any", {"Accept": "*/*"}), ("none", {})):
                with self.subTest(path=path, accept=name):
                    status, headers, body = self.raw("GET", path, **accept)
                    self.assertEqual((401, JSON, expected, "Bearer"), (status, headers["content-type"], body, headers["www-authenticate"]))

    def test_an_address_outside_api_v1_keeps_the_json_401(self) -> None:
        status, headers, _body = self.raw("GET", "/api/nothing", Accept=BROWSER)
        self.assertEqual((401, JSON), (status, headers["content-type"]))

    def test_a_post_is_never_answered_with_the_page(self) -> None:
        status, headers, body = self.raw("POST", "/api/v1/intents", body=b"{}", Accept=BROWSER, **{"Content-Type": "application/json"})
        self.assertEqual((401, JSON), (status, headers["content-type"]), body)

    def test_a_request_that_carries_a_credential_is_unchanged(self) -> None:
        status, headers, body = self.raw("GET", "/api/v1/tasks", Accept=BROWSER, Authorization="Bearer " + self.people["root-phone"])
        self.assertEqual((200, JSON), (status, headers["content-type"]))
        self.assertTrue(json.loads(body)["data"])
        for name, sent in (("wrong token", {"Authorization": "Bearer fct1.example-not-a-token"}), ("emergency header", {EMERGENCY_SESSION_HEADER: "example-not-a-session"})):
            with self.subTest(name):
                status, headers, body = self.raw("GET", "/api/v1/tasks", Accept=BROWSER, **sent)
                self.assertEqual((401, JSON), (status, headers["content-type"]), body)
                self.assertEqual("unauthenticated", json.loads(body)["error"])

    def test_the_page_carries_nothing_from_the_request(self) -> None:
        status, _headers, body = self.raw("GET", "/api/v1/tasks?limit=5", Accept=BROWSER, Cookie="session=example-cookie-value", **{"User-Agent": "example-agent/1.0"})
        self.assertEqual(401, status)
        self.assertEqual(service.API_NEEDS_SIGN_IN_PAGE, body)
        text = body.decode("utf-8")
        for echoed in ("example-cookie-value", "/api/v1/tasks", "limit=5", "example-agent", "127.0.0.1", str(self.port), "Traceback"):
            self.assertNotIn(echoed, text)

    def test_the_page_says_what_to_do_and_links_to_the_dashboard_and_sign_in(self) -> None:
        text = service.API_NEEDS_SIGN_IN_PAGE.decode("utf-8")
        self.assertIn("scripts", text)
        self.assertIn('href="/dashboard"', text)
        self.assertIn("Open the Work page", text)
        self.assertIn('href="/sign-in"', text)
        self.assertNotIn("<script", text.split("</head>", 1)[1])

    def test_the_page_without_sign_in_has_no_sign_in_link(self) -> None:
        text = service.API_NO_SIGN_IN_PAGE.decode("utf-8")
        self.assertIn('href="/dashboard"', text)
        self.assertNotIn("/sign-in", text)

    def test_a_listener_with_no_sign_in_never_links_to_sign_in(self) -> None:
        port = self.loopback(emergency=True)
        status, headers, body = self.raw("GET", "/api/v1/admin/overview", port, Accept=BROWSER)
        self.assertEqual((401, HTML), (status, headers["content-type"]), body)
        self.assertEqual(service.API_NO_SIGN_IN_PAGE, body)
        status, headers, body = self.raw("GET", "/api/v1/admin/overview", port, Accept="application/json")
        self.assertEqual((401, JSON), (status, headers["content-type"]), body)

    def test_reads_on_a_listener_with_no_sign_in_are_unchanged(self) -> None:
        port = self.loopback(emergency=False)
        for path in ("/api/v1/tasks", "/api/v1/status"):
            with self.subTest(path):
                status, headers, _body = self.raw("GET", path, port, Accept=BROWSER)
                script_status, _h, _b = self.raw("GET", path, port, Accept="application/json")
                self.assertEqual((script_status, JSON), (status, headers["content-type"]))
                self.assertNotEqual(401, status)

    def test_the_page_is_packaged(self) -> None:
        self.assertIn('"templates/api-needs-sign-in.html"', (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8"))

    def test_both_variants_put_the_links_in_a_buttons_row(self) -> None:
        # R46: the link row is a buttons row with an id, like the administrator refusal page, in both variants
        self.assertIn('<p id="api-links" class="buttons statement-actions"><a class="button-link" href="/dashboard">Open the Work page</a> <a href="/sign-in">Go to the sign-in page</a></p>',
                      service.API_NEEDS_SIGN_IN_PAGE.decode("utf-8"))
        self.assertIn('<p id="api-links" class="buttons statement-actions"><a class="button-link" href="/dashboard">Open the Work page</a></p>', service.API_NO_SIGN_IN_PAGE.decode("utf-8"))
        self.assertEqual(1, service.API_NEEDS_SIGN_IN_PAGE.count(b"/sign-in"))
        self.assertNotIn(b"/sign-in", service.API_NO_SIGN_IN_PAGE)

    def test_the_link_rows_share_the_refusal_links_rule(self) -> None:
        css = (Path(service.__file__).resolve().parent / "templates" / "dashboard.css").read_text(encoding="utf-8")
        self.assertIn("#refusal-links,#api-links,#api-missing-links{align-items:center}", css)


MARKER = "zq-marker-lantern-7731"
NOT_FOUND_JSON = {"schema_version": "1.0", "error": "not_found", "message": "The requested resource is unavailable."}


class ApiNotFoundPageTests(SharingWorld):
    """R46: on a listener with no sign-in, a browser that opens an /api/v1/ address nothing serves gets a fixed 404 page; every script, every other method and a request
    that carries a credential keep the JSON 404, and the listener with sign-in is unchanged."""

    raw = ApiBrowserPageTests.raw
    loopback = ApiBrowserPageTests.loopback

    def setUp(self) -> None:
        super().setUp()
        self.set_up_accounts()

    def test_a_browser_gets_the_404_page_on_a_listener_with_no_sign_in(self) -> None:
        for emergency in (False, True):
            port = self.loopback(emergency=emergency)
            with self.subTest(emergency=emergency):
                status, headers, body = self.raw("GET", "/api/v1/no-such-thing", port, Accept=BROWSER)
                self.assertEqual((404, HTML), (status, headers["content-type"]), body)
                self.assertEqual(service.API_NOT_FOUND_PAGE, body)
                self.assertEqual(str(len(body)), headers["content-length"])
                self.assertEqual("no-store", headers["cache-control"])
                self.assertNotIn("www-authenticate", headers)

    def test_head_gets_the_404_page_headers_and_no_body(self) -> None:
        port = self.loopback(emergency=False)
        status, headers, body = self.raw("HEAD", "/api/v1/no-such-thing", port, Accept=BROWSER)
        self.assertEqual((404, HTML, b""), (status, headers["content-type"], body))
        self.assertEqual(str(len(service.API_NOT_FOUND_PAGE)), headers["content-length"])

    def test_scripts_keep_the_json_404_byte_for_byte(self) -> None:
        port = self.loopback(emergency=False)
        _s, _h, expected = self.raw("GET", "/api/v1/no-such-thing", port, Accept="application/json")
        self.assertEqual(NOT_FOUND_JSON, json.loads(expected))
        for name, accept in (("json", {"Accept": "application/json"}), ("any", {"Accept": "*/*"}), ("none", {})):
            with self.subTest(accept=name):
                status, headers, body = self.raw("GET", "/api/v1/no-such-thing", port, **accept)
                self.assertEqual((404, JSON, expected), (status, headers["content-type"], body))
        for method in ("POST", "DELETE", "PUT"):
            with self.subTest(method=method):
                status, headers, body = self.raw(method, "/api/v1/no-such-thing", port, body=b"{}", Accept=BROWSER, **{"Content-Type": "application/json"})
                self.assertNotEqual(HTML, headers.get("content-type"), (status, body))
                self.assertNotEqual(service.API_NOT_FOUND_PAGE, body)

    def test_a_request_that_carries_a_credential_keeps_the_json_404(self) -> None:
        port = self.loopback(emergency=True)
        _s, _h, expected = self.raw("GET", "/api/v1/no-such-thing", port, Accept="application/json")
        for name, sent in (("token", {"Authorization": "Bearer fct1.example-not-a-token"}), ("emergency header", {EMERGENCY_SESSION_HEADER: "example-not-a-session"})):
            with self.subTest(name):
                status, headers, body = self.raw("GET", "/api/v1/no-such-thing", port, Accept=BROWSER, **sent)
                self.assertEqual((404, JSON, expected), (status, headers["content-type"], body))

    def test_the_listener_with_sign_in_is_unchanged(self) -> None:
        status, headers, body = self.raw("GET", "/api/v1/no-such-thing", Accept=BROWSER, Authorization="Bearer " + self.people["root-phone"])
        self.assertEqual((404, JSON), (status, headers["content-type"]), body)
        self.assertEqual(NOT_FOUND_JSON, json.loads(body))
        status, headers, body = self.raw("GET", "/api/v1/no-such-thing", Accept=BROWSER)
        self.assertEqual((401, HTML, service.API_NEEDS_SIGN_IN_PAGE), (status, headers["content-type"], body))

    def test_the_404_page_carries_nothing_from_the_request(self) -> None:
        port = self.loopback(emergency=False)
        status, _headers, body = self.raw("GET", f"/api/v1/{MARKER}?note={MARKER}", port, Accept=BROWSER, Cookie=f"session={MARKER}", **{"User-Agent": f"{MARKER}/1.0"})
        self.assertEqual(404, status)
        self.assertEqual(service.API_NOT_FOUND_PAGE, body)
        text = body.decode("utf-8")
        for echoed in (MARKER, "/api/v1/", "note=", "127.0.0.1", str(port), "Traceback"):
            self.assertNotIn(echoed, text)

    def test_the_404_page_sends_the_same_security_headers_as_the_401_page(self) -> None:
        port = self.loopback(emergency=True)
        _s, missing, _b = self.raw("GET", "/api/v1/no-such-thing", port, Accept=BROWSER)
        status, refused, _b = self.raw("GET", "/api/v1/admin/overview", port, Accept=BROWSER)
        self.assertEqual(401, status)
        self.assertEqual({k: v for k, v in refused.items() if k not in SKIPPED | {"www-authenticate"}}, {k: v for k, v in missing.items() if k not in SKIPPED})
        self.assertIn("content-security-policy", missing)
        _s, script, _b = self.raw("GET", "/api/v1/no-such-thing", port, Accept="application/json")
        self.assertEqual({k: v for k, v in script.items() if k not in SKIPPED}, {k: v for k, v in missing.items() if k not in SKIPPED})

    def test_the_404_page_words_and_frame(self) -> None:
        text = service.API_NOT_FOUND_PAGE.decode("utf-8")
        sign_in = service.API_NO_SIGN_IN_PAGE.decode("utf-8")
        self.assertIn("<title>ForgeCommand: No such address</title>", text)
        self.assertIn("<h1>Nothing at this address</h1>", text)
        self.assertIn('<h2 id="api-missing-heading">This controller does not serve this address</h2>', text)
        self.assertIn('<p id="api-missing-statement">The address may be mistyped or out of date, so there is nothing to show here. Opening it changed nothing.</p>', text)
        self.assertIn('<p id="api-missing-how">Your requests, plans and results are on the Work page.</p>', text)
        self.assertIn('<p id="api-missing-links" class="buttons statement-actions"><a class="button-link" href="/dashboard">Open the Work page</a></p>', text)
        self.assertIn('<a class="skip-link" href="#main">Skip to the statement</a>', text)
        self.assertNotIn("sign-in", text)
        self.assertNotIn("did not send", text)
        self.assertNotIn("<script", text.split("</head>", 1)[1])
        head, title_rest = text.split("<title>", 1)
        self.assertTrue(sign_in.startswith(head))
        self.assertIn(title_rest.split("</title>", 1)[1].split("<h1>", 1)[0], sign_in)
        self.assertIn(text.split("</section>", 1)[1], sign_in)

    def test_the_404_page_is_packaged(self) -> None:
        self.assertIn('"templates/api-not-found.html"', (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
