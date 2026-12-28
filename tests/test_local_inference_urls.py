"""P9-02 / P9-03: local model adapters build one /v1/chat/completions URL and never use an HTTP proxy for loopback calls."""
from __future__ import annotations

import http.server
import os
import threading
import types
import unittest
from unittest import mock

from forgecommand import agent_tools
from forgecommand.inference_policy import api_root
from forgecommand.job_routes import checked_opener
from forgecommand.network import endpoint_healthy
from forgecommand.structured_agents import LocalReviewAdapter, LocalStructuredAdapter


def _server(paths: list[str]) -> http.server.ThreadingHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        def _reply(self) -> None:
            paths.append(self.path)
            body = b'{"data": [{"id": "m"}], "choices": []}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            self._reply()

        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self._reply()

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class _Review:
    def canonical_bytes(self) -> bytes:
        return b"{}"


def _call_all(url: str) -> None:
    options = checked_opener(types.SimpleNamespace(inference_network_policy=None))
    kwargs = {"base_url": url, "model": "model-server-1", "model_identity": "model-server-1", **options}
    calls = (
        lambda: LocalStructuredAdapter(**kwargs).steer({}),
        lambda: LocalReviewAdapter(**kwargs).review(_Review()),
        lambda: agent_tools.LocalAdviceAdapter(**kwargs).advise({}),
    )
    for call in calls:
        try:
            call()
        except Exception:  # noqa: BLE001 - the reply is not a valid plan, review or advice; only the request path matters here
            pass


class ApiRootTests(unittest.TestCase):
    def test_strips_one_trailing_v1(self) -> None:
        self.assertEqual(api_root("http://127.0.0.1:1/v1"), "http://127.0.0.1:1")
        self.assertEqual(api_root("http://127.0.0.1:1/v1/"), "http://127.0.0.1:1")
        self.assertEqual(api_root("http://127.0.0.1:1"), "http://127.0.0.1:1")
        self.assertEqual(api_root("http://127.0.0.1:1/"), "http://127.0.0.1:1")
        self.assertEqual(api_root("http://127.0.0.1:1/v1/v1"), "http://127.0.0.1:1/v1")
        self.assertEqual(api_root(api_root("http://127.0.0.1:1/v1")), "http://127.0.0.1:1")


class LocalUrlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.paths: list[str] = []
        self.server = _server(self.paths)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]

    def test_v1_endpoint_requests_chat_completions_once(self) -> None:
        for suffix in ("/v1", "/v1/", ""):
            self.paths.clear()
            _call_all(f"http://127.0.0.1:{self.port}{suffix}")
            self.assertEqual(self.paths, ["/v1/chat/completions"] * 3, suffix)

    def test_proxy_environment_is_not_used(self) -> None:
        proxy_hits: list[str] = []
        proxy = _server(proxy_hits)
        self.addCleanup(proxy.server_close)
        self.addCleanup(proxy.shutdown)
        url = f"http://127.0.0.1:{proxy.server_address[1]}"
        env = {key: value for key, value in os.environ.items() if key.lower() not in {"no_proxy", "http_proxy", "https_proxy"}}
        env.update({"HTTP_PROXY": url, "http_proxy": url})
        with mock.patch.dict(os.environ, env, clear=True):
            _call_all(f"http://127.0.0.1:{self.port}/v1")
            self.assertTrue(endpoint_healthy(f"http://127.0.0.1:{self.port}/v1"))
        self.assertEqual(proxy_hits, [])
        self.assertEqual(self.paths, ["/v1/chat/completions"] * 3 + ["/v1/models"])


if __name__ == "__main__":
    unittest.main()
