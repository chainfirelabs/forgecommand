"""The signed-in listener's refusals and headers (Fable 1.0.0 review, authentication batch): requests the standard library rejects still carry the security
headers and a JSON body, every answer carries the cross-origin isolation headers, a plain listener on every interface with no allowed names answers only for
address literals and localhost, and refusals say what was wrong (the methods served, a Host problem, a framing problem)."""

from __future__ import annotations

import http.client
import json
import socket

from forgecommand.intents import IntentInvalid
from forgecommand.service import make_handler
from tests.test_intent_transports import TransportWorld, call
from tests.test_m6_auth_listener import _fake_request, _host_check


def _raw(port: int, data: bytes) -> tuple[int, dict[str, str], bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
        connection.sendall(data)
        received = b""
        while chunk := connection.recv(65536):
            received += chunk
    head, _sep, body = received.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        name, _colon, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return int(lines[0].split(" ", 2)[1]), headers, body


class StdlibRefusalTests(TransportWorld):
    def test_a_request_the_standard_library_rejects_is_json_with_the_security_headers(self) -> None:
        self.token_principal("reader", "human", "read")
        port = self.api()
        cases = {"unknown method": f"FOO / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode(), "bad syntax": b"GARBAGE\r\n\r\n",
                 "long request line": b"GET /" + b"a" * 70_000 + b" HTTP/1.1\r\n\r\n", "bad version": b"GET /<script>alert(1)</script> HTTP/9.9\r\n\r\n"}
        for label, data in cases.items():
            with self.subTest(label):
                status, headers, body = _raw(port, data)
                self.assertGreaterEqual(status, 400)
                self.assertIn("content-security-policy", headers)
                self.assertEqual("nosniff", headers.get("x-content-type-options"))
                self.assertEqual("DENY", headers.get("x-frame-options"))
                self.assertEqual("no-store", headers.get("cache-control"))
                self.assertTrue(headers.get("content-type", "").startswith("application/json"), headers)
                answer = json.loads(body.decode())
                self.assertEqual("invalid_request", answer["error"])
                self.assertNotIn(b"<", body)


class IsolationHeaderTests(TransportWorld):
    def test_every_answer_carries_the_cross_origin_isolation_headers(self) -> None:
        self.token_principal("reader", "human", "read")
        port = self.api()
        status, headers, _body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/session")
        self.assertEqual(401, status)
        self.assertEqual("same-origin", headers.get("cross-origin-opener-policy"))
        self.assertEqual("same-origin", headers.get("cross-origin-resource-policy"))
        self.assertNotIn("strict-transport-security", headers)      # (never on a plain listener)


class AnyHostTests(TransportWorld):
    def test_a_plain_listener_on_every_interface_with_no_allowed_names_answers_only_for_address_literals_and_localhost(self) -> None:
        handler = make_handler(str(self.db.path), check_host=True, boundary="private-network", host="0.0.0.0", port=8766)  # noqa: S104 - the case under test
        for accepted in ("192.0.2.5:8766", "[2001:db8::5]:8766", "localhost:8766"):
            with self.subTest(accepted):
                _host_check(handler, _fake_request(handler, accepted, ("0.0.0.0", 8766)))  # noqa: S104
        with self.assertRaises(IntentInvalid) as refused:
            _host_check(handler, _fake_request(handler, "rebound.example.test:8766", ("0.0.0.0", 8766)))  # noqa: S104
        self.assertIn("--api-allow-host", str(refused.exception))


class RefusalCodeTests(TransportWorld):
    def test_a_method_refusal_names_the_methods_this_listener_serves(self) -> None:
        self.token_principal("reader", "human", "read")
        port = self.api()
        status, headers, _body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "PUT", "/api/v1/intents")
        self.assertEqual(405, status)
        self.assertEqual("GET, HEAD, POST", headers.get("allow"))

    def test_a_host_refusal_and_a_framing_refusal_have_their_own_codes(self) -> None:
        self.token_principal("reader", "human", "read")
        port = self.api()
        status, _headers, body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/session", headers={"Host": "elsewhere.example.test:1"})
        self.assertEqual((400, "invalid_host"), (status, body["error"]))
        status, _headers, body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "POST", "/api/v1/sign-in", headers={"Content-Type": "text/plain"}, body="x")
        self.assertEqual((400, "invalid_request"), (status, body["error"]))

    def test_a_page_that_fails_the_host_check_is_a_page_that_says_which_address_to_use(self) -> None:
        self.token_principal("reader", "human", "read")
        port = self.api()
        status, headers, body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/work", headers={"Host": "elsewhere.example.test:1", "Accept": "text/html"})
        self.assertEqual(400, status)
        self.assertTrue(headers.get("content-type", "").startswith("text/html"), headers)
        self.assertIn("content-security-policy", headers)
        self.assertIn(f"127.0.0.1:{port}".encode(), body)
        self.assertNotIn(b"elsewhere.example.test", body)       # (the received name is never echoed into a page)
