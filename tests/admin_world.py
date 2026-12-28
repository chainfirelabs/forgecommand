"""Shared fixtures for the Stage 17a.2 tests (no tests of its own): an administrator with three devices, an operator, a read-only device and a stranger."""
from __future__ import annotations

import json
import os
import socket
import urllib.parse
from http.server import ThreadingHTTPServer
from typing import Any

from forgecommand import accounts as acc
from forgecommand import step_up as step_up_module
from forgecommand.intents import write_api_listener_record
from forgecommand.service import BackgroundServer, make_handler
from tests.account_world import SharingWorld
from tests.test_dashboard_actions import ACTION_SCOPES
from tests.test_intent_transports import call
import http.client

SECRET_MARKERS = ("fct1.",)


class AdminWorld(SharingWorld):
    """Alex is an administrator (a phone and a laptop with full tokens, and a reader that can only read); team-reviewer is an operator; team-admin is a second administrator
    who has no device yet; ``stray-phone`` belongs to nobody.  The service's idle clock is ``self.mono``, which a test moves by hand."""

    def setUp(self) -> None:
        super().setUp()
        self.service.emergency._n = 16   # a fast scrypt for tests; the stored parameters are what verification uses
        self.dashboard_origin = "https://forge.example.test"   # the one address the (pretend) listener was started for: the only one a QR sign-in link may name
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=(self.dashboard_origin,), allowed_hosts=())
        for device, scopes in (("alex-phone", ACTION_SCOPES), ("alex-laptop", ACTION_SCOPES), ("alex-reader", ("read",)), ("team-phone", ACTION_SCOPES), ("stray-phone", ACTION_SCOPES)):
            self.people[device], _ = self.token_principal(device, "human", *scopes)
        for name, role in (("Alex", "admin"), ("team-reviewer", "operator")):
            self.accounts.create(name, role, actor="test")
        for device, name in (("alex-phone", "Alex"), ("alex-laptop", "Alex"), ("alex-reader", "Alex"), ("team-phone", "team-reviewer")):
            self.accounts.attach(device, name, actor="test")

    # ---- HTTP, as the admin page sends it
    def preview(self, device: str, intent: str, target: str, params: dict[str, Any] | None = None) -> tuple[int, dict]:
        query = f"/api/v1/admin/preview?type={intent}&target={urllib.parse.quote(target)}&params={urllib.parse.quote(json.dumps(params or {}))}"
        status, _headers, body = self.get(query, self.people[device])
        return status, body

    def preview_by_post(self, device: str | None, intent: str | None, target: str | None, params: Any = None, *, body: Any = None, content_type: str | None = "application/json") -> tuple[int, dict]:
        """POSTM2-P12-08d: the same preview, asked by POST with the params in the body (``body`` replaces the whole JSON body; ``device`` None sends no credential)."""
        payload = body if body is not None else {key: value for key, value in (("intent_type", intent), ("target", target), ("params", params)) if value is not None}
        headers = dict(self.bearer(self.people[device])) if device is not None else {}
        if content_type is not None:
            headers["Content-Type"] = content_type
        status, _headers, reply = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", "/api/v1/admin/preview",
                                       headers=headers, body=payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode("utf-8"))      # (as the page's JSON.stringify: non-ASCII text goes as UTF-8)
        return status, reply  # type: ignore[return-value]

    def overview(self, device: str) -> tuple[int, dict]:
        status, _headers, body = self.get("/api/v1/admin/overview", self.people[device])
        return status, body

    def start_session(self, device: str = "alex-phone") -> tuple[int, dict]:
        status, _headers, reading = self.get("/api/v1/intents/precondition?type=admin.session.start&target=session", self.people[device])
        if status != 200:
            return status, reading   # refused already when the page asks what starting would do
        envelope = self.service.new_envelope("admin.session.start", "session", self.session_proof(device), idempotency_key="ui-" + os.urandom(8).hex(), precondition_digest=reading["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def session_proof(self, device: str) -> dict[str, str]:
        """M6-AUTH (ECO-D-188 A): starting a session needs a step-up proof.  These fixtures' accounts mostly have no password, so the proof the step-up would return is issued here
        directly, for this device's session and account (tests/test_m6_auth_session_step_up.py earns one over HTTP with a password and checks the refusals)."""
        try:
            principal = self.service.authenticate("Bearer " + self.people[device])
        except Exception:  # noqa: BLE001 - a credential the controller refuses: the request below is refused as before
            return {}
        account = acc.account_of_principal(self.db, principal.principal_id)
        if account is None or not principal.token_id:
            return {}
        proof, _record = self.service.step_ups.issue(session=str(principal.token_id), account_id=str(account["account_id"]), purpose=step_up_module.ADMIN_SESSION,
                                                     target=step_up_module.ADMIN_SESSION_TARGET, method="password")
        return {"step_up": proof}

    def change(self, device: str, intent: str, target: str, params: dict[str, Any] | None = None, *, key: str | None = None) -> tuple[int, dict]:
        """Preview, then send the change bound to that preview's digest: exactly the page's two steps."""
        status, shown = self.preview(device, intent, target, params)
        self.assertEqual(200, status, shown)
        envelope = self.service.new_envelope(intent, target, params or {}, idempotency_key=key or "ui-" + os.urandom(8).hex(), precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def must(self, device: str, intent: str, target: str, params: dict[str, Any] | None = None) -> dict:
        status, body = self.change(device, intent, target, params)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return body

    def account_id(self, name: str) -> str:
        return str(self.db.query("SELECT account_id FROM accounts WHERE name=?", (name,))[0][0])

    def token_id(self, device: str) -> str:
        return str(self.db.query("SELECT token_id FROM operator_tokens WHERE principal_id=? ORDER BY issued_at DESC,rowid DESC LIMIT 1", (device,))[0][0])

    def everything_recorded(self) -> str:
        """Every row the controller keeps about intents, audits and tokens, as one string, for the "no secret anywhere" checks."""
        parts: list[str] = []
        for table in ("audit_events", "controller_intents", "operator_token_events", "emergency_admin", "operator_tokens", "accounts"):
            parts.append(json.dumps([dict(row) for row in self.db.query(f"SELECT * FROM {table}")], default=str))
        return "\n".join(parts)

    # ---- the loopback listener with the emergency paths
    def loopback(self, *, emergency: bool = True) -> int:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(str(self.db.path), host="127.0.0.1", port=port, intents=self.service, emergency_admin=emergency))
        self.addCleanup(BackgroundServer(server, "test-loopback").start().stop)
        return port

    def lo(self, port: int, method: str, path: str, body: Any = None, *, headers: dict[str, str] | None = None, host: str | None = None) -> tuple[int, dict, Any]:
        merged = dict(headers or {})
        merged.setdefault("Host", host or f"127.0.0.1:{port}")
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.auto_open = True
        return call(connection, method, path, headers=merged, body=body)
