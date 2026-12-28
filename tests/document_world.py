"""Helpers shared by the Stage 17c tests (D-036): upload and download over HTTP, two accounts, a document-aware request world.

Kept out of the test modules so that importing them never makes a test runner collect another module's tests.
"""
from __future__ import annotations

import http.client
import json
from urllib.parse import quote

from tests.test_dashboard_actions import ACTION_SCOPES


class DocumentMixin:
    """Mixed into a request world (``RequestWorld`` or a subclass of it)."""

    def upload(self, name: str, data: bytes, token: str | None = None, content_type: str | None = "text/markdown", **headers: str) -> tuple[int, dict, dict]:
        merged = {**self.bearer(token if token is not None else self.phone), "X-ForgeCommand-Document-Name": quote(name)}   # type: ignore[attr-defined]
        if content_type is not None:
            merged["Content-Type"] = content_type
        merged.update(headers)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)   # type: ignore[attr-defined]
        connection.request("POST", "/api/v1/documents", body=data, headers=merged)
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        try:
            body = json.loads(raw)
        except ValueError:
            body = {"raw": raw}
        return response.status, {key.lower(): value for key, value in response.getheaders()}, body

    def uploaded(self, name: str, data: bytes, token: str | None = None, content_type: str | None = None) -> dict:
        status, _headers, body = self.upload(name, data, token, content_type)
        self.assertEqual(200, status, body)   # type: ignore[attr-defined]
        return body

    def download(self, document_id: str, token: str | None = None) -> tuple[int, dict, bytes | dict]:
        return self.get(f"/api/v1/documents/{document_id}", token)   # type: ignore[attr-defined]

    def make_people(self) -> dict[str, str]:
        """Alex (admin) and Sam (operator who owns nothing), each with a phone."""
        tokens = {}
        for device in ("alex-phone", "sam-phone"):
            tokens[device], _ = self.token_principal(device, "human", *ACTION_SCOPES)   # type: ignore[attr-defined]
        accounts = self.service.accounts   # type: ignore[attr-defined]
        accounts.create("Alex", "admin", actor="test")
        accounts.create("Sam", "operator", actor="test")
        for device, name in (("alex-phone", "Alex"), ("sam-phone", "Sam")):
            accounts.attach(device, name, actor="test")
        return tokens

    def audit_rows(self, event_type: str) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))]   # type: ignore[attr-defined]
