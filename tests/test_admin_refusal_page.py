"""R61-ADMIN-REFUSAL-PAGE: a signed-in reader who is not an administrator and opens an administrators' feed in a browser gets a readable page with status 403.

Who may read what does not change.  A script (Accept application/json, Accept */* alone, no Accept) and every method other than GET and HEAD still get the JSON 403 with
error "forbidden", byte for byte.
"""
from __future__ import annotations

import http.client
import json
import unittest
from pathlib import Path

from forgecommand import service, visibility
from tests import fast_fixtures
from tests.account_world import SharingWorld

HTML = "text/html; charset=utf-8"
BROWSER = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
JSON_REFUSAL = json.dumps({"schema_version": "1.0", "error": "forbidden", "message": visibility.ADMIN_ONLY_WORDS}, sort_keys=True).encode()
FEEDS = ("/api/v1/tasks", "/api/v1/events", "/api/v1/environments", "/api/v1/events/no-such-part")      # the read sites: two in service.py, the head of an unserved path, and the intents reader
SKIPPED = {"date", "server", "content-type", "content-length"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AdminRefusalPageTests(SharingWorld):
    def setUp(self) -> None:
        super().setUp()
        self.set_up_accounts()

    def raw(self, method: str, path: str, device: str | None, body: bytes | None = None, **headers: str) -> tuple[int, dict[str, str], bytes]:
        sent = dict(headers)
        if device is not None:
            sent["Authorization"] = "Bearer " + self.people[device]
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request(method, path, body=body, headers=sent)
            answer = connection.getresponse()
            return answer.status, {name.lower(): value for name, value in answer.getheaders()}, answer.read()
        finally:
            connection.close()

    def test_a_browser_that_is_not_an_administrator_gets_the_page(self) -> None:
        for path in FEEDS:
            with self.subTest(path):
                status, headers, body = self.raw("GET", path, "dana-phone", Accept=BROWSER)
                self.assertEqual(403, status)
                self.assertEqual(HTML, headers["content-type"])
                self.assertEqual("no-store", headers["cache-control"])
                self.assertEqual(service.ADMIN_REFUSAL_PAGE, body)
                self.assertEqual(str(len(body)), headers["content-length"])

    def test_the_page_sends_the_same_security_headers_as_the_json_refusal(self) -> None:
        _s, page, _b = self.raw("GET", "/api/v1/tasks", "dana-phone", Accept=BROWSER)
        _s, script, _b = self.raw("GET", "/api/v1/tasks", "dana-phone", Accept="application/json")
        self.assertEqual({k: v for k, v in script.items() if k not in SKIPPED}, {k: v for k, v in page.items() if k not in SKIPPED})
        self.assertIn("content-security-policy", page)

    def test_head_gets_the_page_headers_and_no_body(self) -> None:
        status, headers, body = self.raw("HEAD", "/api/v1/tasks", "dana-phone", Accept=BROWSER)
        self.assertEqual((403, HTML, b""), (status, headers["content-type"], body))
        self.assertEqual(str(len(service.ADMIN_REFUSAL_PAGE)), headers["content-length"])

    def test_scripts_still_get_the_json_refusal_byte_for_byte(self) -> None:
        for path in FEEDS:
            for name, accept in (("json", {"Accept": "application/json"}), ("any", {"Accept": "*/*"}), ("none", {})):
                with self.subTest(path=path, accept=name):
                    status, headers, body = self.raw("GET", path, "dana-phone", **accept)
                    self.assertEqual((403, "application/json; charset=utf-8", JSON_REFUSAL), (status, headers["content-type"], body))

    def test_a_post_is_never_answered_with_the_page(self) -> None:
        status, headers, body = self.raw("POST", "/api/v1/tasks", "dana-phone", b"{}", Accept=BROWSER, **{"Content-Type": "application/json"})
        self.assertEqual("application/json; charset=utf-8", headers["content-type"], (status, body))
        self.assertEqual("forbidden" if status == 403 else json.loads(body)["error"], json.loads(body)["error"])

    def test_an_administrator_still_reads_the_feed(self) -> None:
        for accept in (BROWSER, "application/json"):
            with self.subTest(accept):
                status, headers, body = self.raw("GET", "/api/v1/tasks", "root-phone", Accept=accept)
                self.assertEqual((200, "application/json; charset=utf-8"), (status, headers["content-type"]))
                self.assertTrue(json.loads(body)["data"])

    def test_no_sign_in_gets_the_401_page_never_the_refusal_page(self) -> None:      # (R45: the 401 page of tests/test_api_browser_pages.py; a script still gets the JSON 401)
        status, headers, body = self.raw("GET", "/api/v1/tasks", None, Accept=BROWSER)
        self.assertEqual((401, "text/html; charset=utf-8", service.API_NEEDS_SIGN_IN_PAGE), (status, headers["content-type"], body))
        status, headers, _body = self.raw("GET", "/api/v1/tasks", None, Accept="application/json")
        self.assertEqual((401, "application/json; charset=utf-8"), (status, headers["content-type"]))

    def test_the_page_carries_nothing_from_the_request(self) -> None:
        status, headers, body = self.raw("GET", "/api/v1/tasks?limit=5", "dana-phone", Accept=BROWSER, Cookie="session=example-cookie-value")
        self.assertEqual(403, status)
        text = body.decode("utf-8")
        for secret in (self.people["dana-phone"], "example-cookie-value", "/api/v1/tasks", "limit=5", "Traceback", "Dana"):
            self.assertNotIn(secret, text)
        self.assertNotIn("set-cookie", headers)

    def test_the_page_says_what_to_do_and_links_back(self) -> None:
        text = service.ADMIN_REFUSAL_PAGE.decode("utf-8")
        self.assertIn("administrator", text)
        self.assertIn('href="/work"', text)
        self.assertEqual(1, text.count("Go to Work"))
        self.assertEqual(1, text.count('class="button-link"'))
        self.assertNotIn('href="/dashboard"', text)
        self.assertNotIn("<script", text.split("</head>", 1)[1])

    def test_the_page_is_packaged(self) -> None:
        self.assertIn('"templates/admin-refusal.html"', (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
