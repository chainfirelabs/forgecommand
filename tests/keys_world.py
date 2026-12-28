"""Shared fixtures for the Stage 17b.2 tests (no tests of its own): local HTTPS servers with a test certificate authority that stand in for the three hosted APIs and for a key store
(OpenBao/Vault-compatible: AppRole login, token renewal, KV version 2), a fake credentials directory, and a world with a throwaway controller database.

Nothing here reaches the network: every server listens on 127.0.0.1 and presents a certificate for ``localhost`` made at test time by the ``openssl`` command (without it the tests that need
TLS are skipped).  Names are neutral: hosts are ``localhost``, keys are ``hosted-one`` and so on, models are ``model-one``.
"""
from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
import ssl
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from forgecommand.database import Database
from forgecommand.key_store import KeyStore
from tests.oidc_world import certificates

SEEDED = "sk-test-SEEDED-0123456789abcdef"       # a key value seeded into tests: it must never appear anywhere
SEEDED_NEW = "sk-test-SEEDED-NEWVALUE-fedcba98"
ROLE_ID = "role-id-0001-seeded"
SECRET_ID = "secret-id-0002-seeded"


class FakeHttps:
    """A TLS server on 127.0.0.1.  ``respond(handler, method, path, headers, body)`` returns ``(status, json value or bytes, extra headers)``."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.delay = 0.0                      # seconds to wait before answering (to test the time limits)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:  # noqa: D401 - quiet
                return

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                headers = {name.lower(): value for name, value in self.headers.items()}
                outer.requests.append({"method": method, "path": self.path, "headers": headers, "body": body})
                status, value, extra = outer.respond(method, self.path, headers, body)
                if outer.delay:
                    time.sleep(outer.delay)
                data = value if isinstance(value, bytes) else json.dumps(value).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for name, item in extra.items():
                    self.send_header(name, item)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802
                self._handle("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle("POST")

            def do_PUT(self) -> None:  # noqa: N802
                self._handle("PUT")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        certs = certificates()
        context.load_cert_chain(certs["server.pem"], certs["server.key"])
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def respond(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, Any, dict[str, str]]:
        return 404, {"error": "not found"}, {}

    @property
    def port(self) -> int:
        return self.server.server_address[1]

    @property
    def root(self) -> str:
        return f"https://localhost:{self.port}"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def client_context(self) -> ssl.SSLContext:
        """The TLS settings a client of this server uses: only the test certificate authority is trusted."""
        return ssl.create_default_context(cafile=certificates()["ca.pem"])

    def wrong_authority_context(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=certificates()["other-ca.pem"])


API_PATHS = {"openai-chat": ("/chat/completions", "/models"), "anthropic-messages": ("/v1/messages", "/v1/models"),
             "google-gemini": ("/v1beta/models/{model}:generateContent", "/v1beta/models")}
API_BASE = {"openai-chat": "/v1", "anthropic-messages": "", "google-gemini": ""}
API_KEY_HEADER = {"openai-chat": "authorization", "anthropic-messages": "x-api-key", "google-gemini": "x-goog-api-key"}


class FakeProvider(FakeHttps):
    """One hosted API (``api``) that accepts one key.  ``reply(system, user)`` returns the model's words; ``queue`` lets a test script the next statuses (for example 429 or 401)."""

    def __init__(self, api: str, *, key: str = SEEDED, models: tuple[str, ...] = ("model-one",), reply: Callable[[str | None, str], str] | None = None) -> None:
        self.api, self.key, self.models = api, key, tuple(models)
        self.reply = reply or (lambda system, user: "{}")
        self.queue: list[tuple] = []        # (status, extra headers) or (status, extra headers, body) for the next requests
        self.accepted: list[str] = []                              # keys the server accepts besides ``key``
        super().__init__()

    @property
    def base_url(self) -> str:
        return self.root + API_BASE[self.api]

    def _accepts(self, headers: dict[str, str]) -> bool:
        sent = headers.get(API_KEY_HEADER[self.api], "")
        sent = sent.removeprefix("Bearer ")
        return sent == self.key or sent in self.accepted

    def respond(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, Any, dict[str, str]]:
        if self.queue:
            status, extra, *body = self.queue.pop(0)
            return status, (body[0] if body else {"error": {"message": "scripted " + str(status) + " " + self.key}}), extra     # (the error body repeats the key: the controller must never echo it)
        if not self._accepts(headers):
            return 401, {"error": {"message": "invalid key " + headers.get(API_KEY_HEADER[self.api], "")}}, {}
        chat, listing = API_PATHS[self.api]
        route = urllib.parse.urlsplit(path).path
        if method == "GET" and route == API_BASE[self.api] + listing:
            if self.api == "google-gemini":
                return 200, {"models": [{"name": "models/" + name} for name in self.models]}, {}
            return 200, {"data": [{"id": name} for name in self.models]}, {}
        if method == "POST":
            if self.api == "google-gemini":
                matched = route.startswith("/v1beta/models/") and route.endswith(":generateContent")
            else:
                matched = route == API_BASE[self.api] + chat
            if matched:
                sent = json.loads(body.decode("utf-8")) if body else {}
                system, user = self._texts(sent)
                return 200, self._answer(self.reply(system, user)), {}
        return 404, {"error": "unknown route"}, {}

    def _texts(self, sent: dict[str, Any]) -> tuple[str | None, str]:
        if self.api == "openai-chat":
            messages = sent["messages"]
            system = next((item["content"] for item in messages if item["role"] == "system"), None)
            return system, next(item["content"] for item in messages if item["role"] == "user")
        if self.api == "anthropic-messages":
            return sent.get("system"), sent["messages"][0]["content"]
        system = sent.get("systemInstruction", {}).get("parts", [{}])[0].get("text")
        return system, sent["contents"][0]["parts"][0]["text"]

    def _answer(self, text: str) -> dict[str, Any]:
        if self.api == "openai-chat":
            return {"choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}]}
        if self.api == "anthropic-messages":
            return {"type": "message", "content": [{"type": "text", "text": text}], "stop_reason": "end_turn"}
        return {"candidates": [{"content": {"parts": [{"text": text}], "role": "model"}, "finishReason": "STOP"}]}

    def sent_keys(self) -> list[str]:
        """Every key value the server was sent, in order."""
        out = []
        for item in self.requests:
            value = item["headers"].get(API_KEY_HEADER[self.api], "")
            out.append(value.removeprefix("Bearer "))
        return out


class FakeOpenBao(FakeHttps):
    """An AppRole + KV version 2 key store.  Tokens last ``lease`` seconds (a fake clock decides what the client believes); ``allow_write`` is the store's policy for writing."""

    def __init__(self, *, role_id: str = ROLE_ID, secret_id: str = SECRET_ID, lease: int = 3600, renewable: bool = True) -> None:
        self.role_id, self.secret_id, self.lease, self.renewable = role_id, secret_id, lease, renewable
        self.tokens: dict[str, int] = {}                                    # token -> number of renewals
        self.kv: dict[tuple[str, str], list[dict[str, Any]]] = {}           # (mount, path) -> versions (each a dict of fields)
        self.allow_write = True
        self.allow_renew = True
        self.logins = 0
        self.lookups = 0
        self.deny: set[str] = set()                                         # secret paths the policy does not allow this role to read
        self.renewals = 0
        self._counter = 0
        super().__init__()

    def put(self, mount: str, path: str, **fields: str) -> int:
        self.kv.setdefault((mount, path), []).append(dict(fields))
        return len(self.kv[(mount, path)])

    def revoke_all(self) -> None:
        self.tokens.clear()

    def respond(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, Any, dict[str, str]]:
        parts = urllib.parse.urlsplit(path)
        route, query = parts.path, urllib.parse.parse_qs(parts.query)
        sent = json.loads(body.decode("utf-8")) if body else {}
        if method == "POST" and route == "/v1/auth/approle/login":
            if sent.get("role_id") != self.role_id or sent.get("secret_id") != self.secret_id:
                return 400, {"errors": ["invalid role or secret ID " + str(sent.get("secret_id"))]}, {}
            self._counter += 1
            self.logins += 1
            token = f"hvs.token-{self._counter}"
            self.tokens[token] = 0
            return 200, {"auth": {"client_token": token, "lease_duration": self.lease, "renewable": self.renewable}}, {}
        token = headers.get("x-vault-token", "")
        if token not in self.tokens:
            return 403, {"errors": ["permission denied"]}, {}
        if method == "GET" and route == "/v1/auth/token/lookup-self":
            self.lookups += 1
            return 200, {"data": {"id": "hidden", "policies": ["default"]}}, {}
        if method == "POST" and route == "/v1/auth/token/renew-self":
            if not self.allow_renew:
                return 403, {"errors": ["permission denied"]}, {}
            self.renewals += 1
            self.tokens[token] += 1
            return 200, {"auth": {"client_token": token, "lease_duration": self.lease, "renewable": True}}, {}
        pieces = route.split("/")           # ['', 'v1', mount, kind, *path]
        if len(pieces) < 5 or pieces[1] != "v1":
            return 404, {"errors": []}, {}
        mount, kind, secret_path = pieces[2], pieces[3], "/".join(pieces[4:])
        versions = self.kv.get((mount, secret_path))
        if secret_path in self.deny:
            return 403, {"errors": ["permission denied"]}, {}
        if method == "GET" and kind == "metadata":
            if not versions:
                return 404, {"errors": []}, {}
            return 200, {"data": {"current_version": len(versions), "oldest_version": 1}}, {}
        if method == "GET" and kind == "data":
            if not versions:
                return 404, {"errors": []}, {}
            number = int(query["version"][0]) if "version" in query else len(versions)
            if not 1 <= number <= len(versions):
                return 404, {"errors": []}, {}
            return 200, {"data": {"data": versions[number - 1], "metadata": {"version": number, "destroyed": False, "deletion_time": ""}}}, {}
        if method in {"POST", "PUT"} and kind == "data":
            if not self.allow_write:
                return 403, {"errors": ["permission denied"]}, {}
            cas = (sent.get("options") or {}).get("cas")
            current = len(versions or [])
            if cas is not None and cas != current:
                return 400, {"errors": ["check-and-set parameter did not match the current version"]}, {}
            self.kv.setdefault((mount, secret_path), []).append(dict(sent.get("data") or {}))
            return 200, {"data": {"version": len(self.kv[(mount, secret_path)])}}, {}
        return 404, {"errors": []}, {}


class KeyWorld(unittest.TestCase):
    """A throwaway controller database and state directory, a fake credentials directory, and a key store over them."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "state"
        self.state.mkdir(mode=0o700)
        self.db = Database(self.state / "controller.sqlite3")
        self.db.migrate()
        self.credentials = Path(self.temp.name) / "credentials"
        self.credentials.mkdir(mode=0o700)
        self.environ = {"CREDENTIALS_DIRECTORY": str(self.credentials)}
        self.servers: list[FakeHttps] = []
        self.now = [datetime(2026, 10, 12, 12, 0, tzinfo=UTC)]
        self.addCleanup(self.stop_servers)

    def stop_servers(self) -> None:
        for server in self.servers:
            server.stop()

    def serve(self, server: FakeHttps) -> FakeHttps:
        self.servers.append(server)
        return server

    def clock(self) -> Any:
        return self.now[0]

    def advance(self, **delta: float) -> None:
        self.now[0] = self.now[0] + timedelta(**delta)

    def credential(self, name: str, value: str, mode: int = 0o400) -> Path:
        path = self.credentials / f"forgecommand-key-{name}"
        if path.exists() or path.is_symlink():
            path.unlink()
        path.write_text(value + "\n")
        os.chmod(path, mode)
        return path

    def keystore(self, **kwargs: Any) -> KeyStore:
        return KeyStore(self.db, clock=self.clock, state_dir=self.state, environ=kwargs.pop("environ", self.environ), **kwargs)


def ALLOW() -> None:  # noqa: N802 - the cloud decision a test passes to a hosted runner built by hand: cloud is on
    return None
