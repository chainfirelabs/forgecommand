"""FC-20.5b: the options added to the one strict client for the controller's own probe of a tool server.  Every option is off unless a caller passes it, and a caller that passes none sees what it
always saw (the hosted API, key store and identity-provider tests cover that); here is what the options do.

* ``plain_http``: an ``http`` address is refused unless the caller says it may be reached without TLS.
* ``pinned``: the connection goes to the checked addresses and the name is never looked up; a pinned entry that is not an address is refused.
* ``keep_headers``: more answer headers are kept (bounded).
* ``event_until``: a ``text/event-stream`` answer is read event by event up to the first event the caller takes; an event is at most 64 KiB, the stream at most ``max_bytes``, the time is
  bounded, comments and other fields are ignored, and an answer that is not an event stream is read as before.
"""
from __future__ import annotations

import ssl
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest.mock import patch

from forgecommand import https_client as http
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Local:
    """A plain-http server on 127.0.0.1 with a few canned answers (``route`` -> a function that writes the answer)."""

    def __init__(self) -> None:
        self.hits: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *args: Any) -> None:     # noqa: D401 - quiet
                return

            def do_GET(self) -> None:       # noqa: N802
                outer.hits.append(self.path)
                getattr(outer, "route_" + self.path.strip("/").split("?")[0].replace("-", "_"))(self)

        class Quiet(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request: Any, client_address: Any) -> None:       # noqa: D401
                return

        self.server = Quiet(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=0.02), daemon=True)
        self.thread.start()

    @property
    def port(self) -> int:
        return self.server.server_address[1]

    def url(self, path: str = "/plain", host: str = "127.0.0.1") -> str:
        return f"http://{host}:{self.port}{path}"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    # ---- the answers
    @staticmethod
    def _head(handler: BaseHTTPRequestHandler, content_type: str, extra: dict[str, str] | None = None, length: int | None = None) -> None:
        handler.send_response(200)
        handler.send_header("Content-Type", content_type)
        for name, value in (extra or {}).items():
            handler.send_header(name, value)
        if length is not None:
            handler.send_header("Content-Length", str(length))
        handler.end_headers()

    def route_plain(self, handler: BaseHTTPRequestHandler) -> None:
        self._head(handler, "application/json", {"Mcp-Session-Id": "abc-123", "X-Other": "no"}, 2)
        handler.wfile.write(b"{}")

    def route_longheader(self, handler: BaseHTTPRequestHandler) -> None:
        self._head(handler, "application/json", {"Mcp-Session-Id": "s" * 2000}, 2)
        handler.wfile.write(b"{}")

    def route_events(self, handler: BaseHTTPRequestHandler) -> None:
        self._head(handler, "text/event-stream")
        handler.wfile.write(b": a comment\r\n\r\nid: 7\r\nretry: 100\r\nevent: message\r\ndata: first\r\n\r\ndata: second-part-a\r\ndata: second-part-b\r\n\r\ndata: third\r\n\r\n")

    def route_events_then_junk(self, handler: BaseHTTPRequestHandler) -> None:
        self._head(handler, "text/event-stream")
        try:
            handler.wfile.write(b"data: wanted\n\n")
            handler.wfile.flush()
            for _ in range(64):         # (about 2 MiB that a client that read on would refuse)
                handler.wfile.write(b"data: " + b"x" * 30000 + b"\n\n")
        except OSError:
            pass

    def route_big_event(self, handler: BaseHTTPRequestHandler) -> None:
        self._head(handler, "text/event-stream")
        handler.wfile.write(b"data: " + b"x" * (70 * 1024) + b"\n\n")

    def route_big_event_in_lines(self, handler: BaseHTTPRequestHandler) -> None:
        self._head(handler, "text/event-stream")
        handler.wfile.write(b"".join(b"data: " + b"y" * 1000 + b"\n" for _ in range(80)) + b"\n")

    def route_many_small(self, handler: BaseHTTPRequestHandler) -> None:
        self._head(handler, "text/event-stream")
        try:
            for _ in range(2000):
                handler.wfile.write(b"data: no\n\n")
        except OSError:
            pass

    def route_ends(self, handler: BaseHTTPRequestHandler) -> None:
        self._head(handler, "text/event-stream")
        handler.wfile.write(b"data: nothing wanted\n\ndata: unfinished event with no blank line")

    def route_trickle(self, handler: BaseHTTPRequestHandler) -> None:
        self._head(handler, "text/event-stream")
        try:
            for _ in range(30):
                handler.wfile.write(b": still here\n")
                handler.wfile.flush()
                time.sleep(0.2)
        except OSError:
            pass

    def route_json_not_stream(self, handler: BaseHTTPRequestHandler) -> None:
        self._head(handler, "application/json", None, 11)
        handler.wfile.write(b'{"a": "b"}\n')

    def route_status(self, handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(403)
        handler.send_header("Content-Type", "text/event-stream")
        handler.send_header("Content-Length", "20")
        handler.end_headers()
        handler.wfile.write(b"data: secret-body\n\n")

    def _slow_error(self, handler: BaseHTTPRequestHandler, status: int) -> None:
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", "100000")
        handler.end_headers()
        try:
            for _ in range(80):          # (one byte every 0.1 s: a body that never arrives in time)
                handler.wfile.write(b" ")
                handler.wfile.flush()
                time.sleep(0.1)
        except OSError:
            pass

    def route_slow_409(self, handler: BaseHTTPRequestHandler) -> None:
        self._slow_error(handler, 409)

    def route_slow_422(self, handler: BaseHTTPRequestHandler) -> None:
        self._slow_error(handler, 422)

    def route_moved(self, handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(302)
        handler.send_header("Location", "/plain")
        handler.send_header("Content-Length", "0")
        handler.end_headers()


class ClientCase(unittest.TestCase):
    def setUp(self) -> None:
        self.server = Local()
        self.addCleanup(self.server.stop)
        self.context = ssl.create_default_context()

    def get(self, path: str = "/plain", **kwargs: Any) -> http.Response:
        kwargs.setdefault("plain_http", True)
        kwargs.setdefault("allowed_host", "127.0.0.1")
        kwargs.setdefault("total_seconds", 10.0)
        host = kwargs.pop("host", "127.0.0.1")
        return http.request(self.server.url(path, host), context=self.context, **kwargs)


class PlainHttpTests(ClientCase):
    def test_http_is_refused_unless_the_caller_says_it_may_be_reached_without_tls(self) -> None:
        with self.assertRaises(http.HttpsFailure) as caught:
            http.request(self.server.url(), allowed_host="127.0.0.1", context=self.context, total_seconds=5.0)
        self.assertEqual(http.ADDRESS, caught.exception.kind)
        self.assertEqual([], self.server.hits)                      # (nothing was sent)
        with self.assertRaises(http.HttpsFailure):
            http.checked_url("http://127.0.0.1:9/")
        self.assertEqual("http", http.checked_url("http://127.0.0.1:9/", plain_http=True).scheme)

    def test_with_the_option_an_http_answer_is_read_and_the_other_rules_still_hold(self) -> None:
        response = self.get()
        self.assertEqual((200, b"{}"), (response.status, response.body))
        with self.assertRaises(http.HttpsFailure) as caught:
            self.get(allowed_host="another.example.test")
        self.assertEqual(http.ADDRESS, caught.exception.kind)
        with self.assertRaises(http.HttpsFailure) as caught:
            self.get("/moved")
        self.assertEqual(http.REDIRECT, caught.exception.kind)
        self.assertEqual(["/plain", "/moved"], self.server.hits)      # (the redirect was not followed)
        for bad in ("ftp://127.0.0.1/x", "http://user:pw@127.0.0.1/x", "http://127.0.0.1/x#frag"):
            with self.subTest(bad), self.assertRaises(http.HttpsFailure):
                http.request(bad, allowed_host="127.0.0.1", context=self.context, total_seconds=5.0, plain_http=True)


class PinnedTests(ClientCase):
    def test_the_connection_goes_to_the_pinned_address_and_the_name_is_never_looked_up(self) -> None:
        with patch.object(http, "_resolve", side_effect=AssertionError("the name must not be looked up")):
            response = self.get(host="pinned.example.test", allowed_host="pinned.example.test", pinned=["127.0.0.1"])
        self.assertEqual(200, response.status)

    def test_without_pinning_the_name_is_looked_up_as_before(self) -> None:
        looked_up = []

        def lookup(host: str, port: int, timeout: float) -> list:
            looked_up.append(host)
            import socket
            return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", port))]
        with patch.object(http, "_resolve", lookup):
            self.assertEqual(200, self.get(host="named.example.test", allowed_host="named.example.test").status)
        self.assertEqual(["named.example.test"], looked_up)

    def test_each_pinned_address_is_tried_in_order_and_an_ipv6_one_is_accepted(self) -> None:
        self.assertEqual(200, self.get(pinned=["::1", "127.0.0.1"]).status)          # (nothing listens on ::1 here: the next one is used)

    def test_a_pinned_entry_that_is_not_an_address_is_refused_before_anything_is_sent(self) -> None:
        for bad in (["not-an-address"], ["127.0.0.1", "example.test"], ["127.0.0.1/8"]):
            with self.subTest(bad), self.assertRaises(http.HttpsFailure) as caught:
                self.get(pinned=bad)
            self.assertEqual(http.ADDRESS, caught.exception.kind)
        self.assertEqual([], self.server.hits)

    def test_no_pinned_address_that_answers_is_unreachable(self) -> None:
        with self.assertRaises(http.HttpsFailure) as caught:
            http.request(f"http://127.0.0.1:{self.server.port + 1}/x", allowed_host="127.0.0.1", context=self.context, total_seconds=5.0, plain_http=True, pinned=["127.0.0.1"])
        self.assertEqual(http.UNREACHABLE, caught.exception.kind)


class KeepHeaderTests(ClientCase):
    def test_a_named_header_is_kept_and_others_are_not(self) -> None:
        response = self.get(keep_headers=("mcp-session-id", "x-missing"))
        self.assertEqual({"mcp-session-id": "abc-123", "content-type": "application/json"}, dict(response.headers))
        self.assertEqual({"content-type": "application/json"}, dict(self.get().headers))             # (without the option, as before)

    def test_a_header_value_over_the_bound_is_dropped(self) -> None:
        self.assertNotIn("mcp-session-id", self.get("/longheader", keep_headers=("Mcp-Session-Id",)).headers)


class EventTests(ClientCase):
    @staticmethod
    def wants(text: bytes):
        return lambda payload: payload == text

    def test_the_first_accepted_event_is_the_body_and_comments_other_fields_and_crlf_are_handled(self) -> None:
        self.assertEqual(b"first", self.get("/events", event_until=lambda payload: True).body)
        self.assertEqual(b"second-part-a\nsecond-part-b", self.get("/events", event_until=self.wants(b"second-part-a\nsecond-part-b")).body)
        self.assertEqual(b"third", self.get("/events", event_until=self.wants(b"third")).body)

    def test_a_stream_that_ends_without_an_accepted_event_has_an_empty_body_and_a_last_event_with_no_blank_line_is_judged_when_the_stream_ends(self) -> None:
        self.assertEqual(b"", self.get("/ends", event_until=self.wants(b"nothing at all")).body)
        self.assertEqual(b"nothing wanted", self.get("/ends", event_until=self.wants(b"nothing wanted")).body)
        self.assertEqual(b"unfinished event with no blank line", self.get("/ends", event_until=self.wants(b"unfinished event with no blank line")).body)      # (judged like any other: a cut-off one is not JSON)

    def test_a_test_that_raises_is_a_no(self) -> None:
        def raises(payload: bytes) -> bool:
            raise ValueError("untrusted data")
        self.assertEqual(b"", self.get("/events", event_until=raises).body)

    def test_reading_stops_at_the_accepted_event_so_what_follows_is_never_needed(self) -> None:
        self.assertEqual(b"wanted", self.get("/events-then-junk", event_until=self.wants(b"wanted"), max_bytes=200_000).body)

    def test_an_event_over_the_bound_is_too_large_in_one_line_or_many(self) -> None:
        for path in ("/big-event", "/big-event-in-lines"):
            with self.subTest(path), self.assertRaises(http.HttpsFailure) as caught:
                self.get(path, event_until=lambda payload: False)
            self.assertEqual(http.TOO_LARGE, caught.exception.kind)
        self.assertEqual(64 * 1024, http.MAX_EVENT_BYTES)
        with self.assertRaises(http.HttpsFailure):
            self.get("/big-event", event_until=lambda payload: False, max_event_bytes=1024)

    def test_a_stream_over_the_total_bound_is_too_large(self) -> None:
        with self.assertRaises(http.HttpsFailure) as caught:
            self.get("/many-small", event_until=lambda payload: False, max_bytes=4096)
        self.assertEqual(http.TOO_LARGE, caught.exception.kind)

    def test_a_slow_stream_is_stopped_by_the_deadline(self) -> None:
        started = time.monotonic()
        with self.assertRaises(http.HttpsFailure) as caught:
            self.get("/trickle", event_until=lambda payload: False, total_seconds=1.0)
        self.assertEqual(http.TIMEOUT, caught.exception.kind)
        self.assertLess(time.monotonic() - started, 4.0)

    def test_an_answer_that_is_not_an_event_stream_is_read_whole_as_before(self) -> None:
        self.assertEqual(b'{"a": "b"}\n', self.get("/json-not-stream", event_until=lambda payload: True).body)
        raw = self.get("/events").body                                          # (without the option, an event stream is just a body)
        self.assertTrue(raw.startswith(b": a comment") and raw.endswith(b"data: third\r\n\r\n"))

    def test_the_body_of_an_error_status_is_never_read(self) -> None:
        response = self.get("/status", event_until=lambda payload: True)
        self.assertEqual((403, b""), (response.status, response.body))


class AbandonedErrorBodyTests(ClientCase):
    """FC-27.3: a status whose body is only a hint keeps its status when the body does not arrive in time; every other status keeps today's behaviour; the deadline still bounds the call."""

    def timed(self, path: str, **kwargs: Any) -> tuple[Any, float]:
        started = time.monotonic()
        try:
            return self.get(path, error_body_bytes=16384, total_seconds=1.5, **kwargs), time.monotonic() - started
        except http.HttpsFailure as exc:
            return exc.kind, time.monotonic() - started

    def test_a_slow_body_of_a_listed_status_gives_the_status_with_an_empty_body_within_the_deadline(self) -> None:
        response, took = self.timed("/slow-409", abandon_error_body=(409,))
        self.assertEqual((409, b""), (response.status, response.body))
        self.assertLess(took, 4.0)

    def test_without_the_option_or_for_another_status_a_slow_body_is_still_a_timeout(self) -> None:
        for path, extra in (("/slow-409", {}), ("/slow-409", {"abandon_error_body": (422,)}), ("/slow-422", {"abandon_error_body": (409,)})):
            with self.subTest(path=path, extra=extra):
                outcome, took = self.timed(path, **extra)
                self.assertEqual(http.TIMEOUT, outcome)
                self.assertLess(took, 4.0)

    def test_a_body_that_arrives_in_time_is_still_returned_whole(self) -> None:
        self.assertEqual((403, b""), (lambda r: (r.status, r.body))(self.get("/status", abandon_error_body=(403,))))          # (no error_body_bytes: never read)
        response = self.get("/status", error_body_bytes=64, abandon_error_body=(403,))
        self.assertEqual((403, b"data: secret-body\n\n"), (response.status, response.body))


if __name__ == "__main__":
    unittest.main()
