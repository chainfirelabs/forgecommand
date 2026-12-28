"""Shared fixtures for the Stage 17a.4 tests (no tests of its own): the Stage 17a.2 people (Alex the administrator, team-reviewer an operator) with a cheap password cost, and the
helpers that sign in over HTTP, use a session credential like a device token, and look for secrets in everything the controller keeps."""
from __future__ import annotations

import json
import os
import re
from typing import Any

from forgecommand import credentials as cred
from tests.admin_world import AdminWorld
from tests.test_intent_transports import call
import http.client

GOOD = "purple harbor lantern 47"
OTHER = "tidal river copper window"
THIRD = "quiet maple orbit stamp"
SIGN_IN = "/api/v1/sign-in"
SIGN_OUT = "/api/v1/sign-out"
FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
SECRET_TABLES = ("audit_events", "controller_intents", "operator_token_events", "emergency_admin", "operator_tokens", "accounts", "password_credentials", "setup_codes", "authenticators",
                 "password_sessions", "operator_principals", "account_devices")


class PasswordWorld(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.service.credentials._n = 16   # a fast scrypt for tests; the stored parameters are what verification uses
        self.sessions: dict[str, dict] = {}

    # ---- signing in over HTTP, as the page does
    def post_json(self, path: str, body: Any, **headers: str) -> tuple[int, dict, Any]:
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", path, headers=headers, body=body)

    def sign_in(self, name: str, password: str, *, code: str | None = None, remember: bool = False, ip: str | None = None, agent: str = FIREFOX) -> tuple[int, dict, Any]:
        body: dict[str, Any] = {"name": name, "password": password, "remember": remember}
        if code is not None:
            body["code"] = code
        headers = {"User-Agent": agent}
        if ip:
            headers["X-Forwarded-For"] = ip
        return self.post_json(SIGN_IN, body, **headers)

    def setup_code(self, name: str, *, origin: str | None = None) -> str:
        return self.service.credentials.issue_setup_code(name, actor="test", origin=origin)["once"]["setup_code"]

    def sign_up(self, name: str = "Alex", password: str = GOOD, *, remember: bool = False, ip: str | None = None, agent: str = FIREFOX, code: str | None = None) -> dict:
        """First password by setup code over HTTP; returns the response body (which holds the session credential)."""
        body: dict[str, Any] = {"setup_code": self.setup_code(name), "password": password, "remember": remember}
        if code is not None:
            body["code"] = code
        headers = {"User-Agent": agent}
        if ip:
            headers["X-Forwarded-For"] = ip
        status, _h, answer = self.post_json(SIGN_IN, body, **headers)
        self.assertEqual(200, status, answer)
        self.sessions[name] = answer
        return answer

    def log_in(self, name: str = "Alex", password: str = GOOD, **kwargs: Any) -> dict:
        status, _h, answer = self.sign_in(name, password, **kwargs)
        self.assertEqual(200, status, answer)
        return answer

    def session_id(self, answer: dict) -> str:
        return answer["session"].split(".")[1]

    def principal_of(self, answer: dict) -> str:
        return "session:" + self.session_id(answer)

    def use(self, answer: dict) -> str:
        """The name a session is known by in ``self.people`` so the Stage 17a.1 and 17a.2 helpers (``get``, ``change``, ``ask``) work with it."""
        name = "session-" + self.session_id(answer)
        self.people[name] = answer["session"]
        return name

    # ---- looking for secrets
    def everything_recorded(self) -> str:
        parts = []
        for table in SECRET_TABLES:
            parts.append(json.dumps([dict(row) for row in self.db.query(f"SELECT * FROM {table}")], default=str))
        return "\n".join(parts)

    def assert_no_secret(self, *secrets: str) -> None:
        recorded = self.everything_recorded()
        for secret in secrets:
            for form in {secret, secret.lower(), secret.upper(), secret.replace("-", ""), secret.split(".")[-1]}:
                self.assertNotIn(form, recorded, form[:12] + "...")

    def audit_details(self, event_type: str) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.audit(event_type)]

    def current_code(self, seed: bytes, offset: int = 0) -> str:
        return cred.totp_code(seed, cred.totp_step(self.clock()) + offset)

    def enrol(self, name: str, password: str) -> bytes:
        """Turn an authenticator on for ``name`` (who already has ``password``) and return its seed; the next code is valid one 30-second step later."""
        account_id = self.account_id(name)
        self.service.credentials.authenticator_begin(account_id, password, actor="test")
        row = dict(self.db.query("SELECT * FROM authenticators WHERE account_id=?", (account_id,))[0])
        seed = cred.decrypt_seed(self.service.credentials.key_file.load(), row, account_id)
        self.service.credentials.authenticator_confirm(account_id, self.current_code(seed), actor="test")
        return seed
