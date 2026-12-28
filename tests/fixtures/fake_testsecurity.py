"""A stand-in for a security-assessment service's API (no tests of its own; FC-27.1).  Standard library only.

It listens on 127.0.0.1 only (``tls=True`` presents the test certificate for ``localhost``, made by the ``openssl`` command as in ``tests.oidc_world``) and serves the shapes of the service's
OpenAPI snapshot for the six calls the controller makes, plus the unauthenticated health route the controller reads the API version from:

====  ===============================  ==================  ==============================================================
GET   ``/v1/health``                   (no key)            ``{"status": "healthy", "version": "2.1.0"}``
GET   ``/v1/targets/``                 ``targets:read``    a list of targets (version 3.x hides archived ones unless ``?include_archived=true``)
GET   ``/v1/targets/{id}``             ``targets:read``    one target (FC-27.3; the controller does not call it), ``404`` for an unknown id
GET   ``/v1/tools/``                   ``tools:read``      a list of tools
POST  ``/v1/test-runs/``               ``runs:write``      creates a run (``201``); honours ``Idempotency-Key``
GET   ``/v1/test-runs/{id}``           ``runs:read``       the run; each read moves it on: pending, then running, then completed
GET   ``/v1/test-runs/{id}/report``    ``reports:read``    the unified report, ``schema_version`` 1.1, with ``image_digest`` for each tool
POST  ``/v1/test-runs/{id}/cancel``    ``runs:write``      FC-37.15e: stops a run (``200`` with the run, status ``cancelled``); ``400`` ``Cannot cancel test run with status: X`` when it has ended; ``404`` unknown;
                                                           ``403`` when the key's user is not a tester or administrator (``cancel_role_refused``).  Measured against the service's source, not its OpenAPI file.
====  ===============================  ==================  ==============================================================

* **Paths.**  The routes are served under ``/api`` (``/api/v1/targets/`` and so on): the service's own routes are ``/v1/...``, and the prefix is what a proxy in front of it strips, so a connection's
  address ends in ``/api``.  A path without the prefix is ``404``.
* **Keys.**  ``keys`` maps a key value (sent as ``X-API-Key``) to its scopes (a list, or ``None`` for a key with no scopes, which has every right).  A missing or unknown key is ``401``; a key
  without the scope is ``403`` ``This API key lacks the "runs:write" scope.``
* **Idempotency.**  The same caller key, ``Idempotency-Key`` and body replays the original run (``201``, the same id, the status as it is now); the same key with a different body is ``409``
  ``Idempotency-Key reused with a different request.``; a refused request records nothing.  A body without ``target_id`` and ``tool_configs`` is ``422``; an unknown target is ``404``.
* **Versions** (FC-27.3).  ``version`` defaults to ``"2.1.0"``; pass ``version="3.0.0"`` for the service as ECO-D-017 describes it.  A target made with ``target(..., archived=True)`` (or marked with
  ``archive(id)`` and ``restore(id)``) shows ``archived_at`` and ``archived_by``; from major 3 the list hides it unless ``?include_archived=true`` is given, and a run on it (at any version) is
  ``409`` ``{"detail": "Target is archived"}``; a replay of an earlier idempotent run is answered before that check.
* **Faults** (``fault``, changeable at any time): ``"slow"`` (an answer after ``slow_seconds``), ``"5xx"`` (every keyed route answers 500), ``"wrong_version"`` (health says ``5.0.0``, a major the controller does not accept),
  ``"oversize_report"`` (a report over 1 MiB), ``"bad_schema"`` (a report with ``schema_version`` 2.0), ``"missing_target"`` (the first target is left out of the target list),
  ``"invalid_config"`` (a run is refused ``400`` with a reason built from field names), ``"html"`` (a web page, not JSON), ``"bad_json"``, ``"redirect"``.
* Every request it sees is kept in ``requests`` (method, path, lower-case headers, the decoded JSON body), so a test can say what was sent, and that nothing was.  ``runs`` holds the runs it created.
"""
from __future__ import annotations

import hashlib
import json
import ssl
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

KEY = "ts-test-FAKEKEY-0123456789abcdef"      # a key value the tests seed: it must never appear anywhere but in the request header
ALL_SCOPES = ["runs:write", "runs:read", "reports:read", "targets:read", "tools:read"]
TARGET_ONE = "11111111-1111-4111-8111-111111111111"
TARGET_TWO = "22222222-2222-4222-8222-222222222222"
TARGET_THREE = "33333333-3333-4333-8333-333333333333"
TOOL_ONE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TOOL_TWO = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
IMAGE_DIGEST = "sha256:" + hashlib.sha256(b"example scanner image").hexdigest()
ARCHIVED_AT = "2026-10-20T08:00:00"
OTHER_DIGEST = "sha256:" + hashlib.sha256(b"another scanner image").hexdigest()


def target(identifier: str, name: str, kind: str = "website", archived: bool = False) -> dict[str, Any]:
    return {"id": identifier, "name": name, "target_type": kind, "location": "https://service.example.test/", "url_scheme": "https", "metadata_json": None, "owner_id": TARGET_ONE,
            "created_at": "2026-10-01T00:00:00", "updated_at": "2026-10-01T00:00:00", "test_runs_count": 0, "ignored_new_field": "kept by the service, ignored by the controller",
            **({"archived_at": ARCHIVED_AT, "archived_by": TARGET_ONE} if archived else {})}


def tool(identifier: str, name: str, kind: str) -> dict[str, Any]:
    return {"id": identifier, "name": name, "tool_type": kind, "description": "An example scanner.", "tool_endpoint": None, "config_schema": {"type": "object", "properties": {}},
            "target_types": ["website"], "priority": 1, "is_active": True, "created_at": "2026-10-01T00:00:00"}


class FakeTestSecurity:
    def __init__(self, *, keys: dict[str, list[str] | None] | None = None, targets: list[dict[str, Any]] | None = None, tools: list[dict[str, Any]] | None = None, fault: str | None = None,
                 version: str = "2.1.0", tls: bool = False, polls_to_complete: int = 2, slow_seconds: float = 5.0, redirect_to: str = "",
                 severity_counts: dict[str, int] | None = None, final_status: str = "completed", conflict_body: bytes | None = None, slow_error_status: int | None = None) -> None:
        self.keys: dict[str, list[str] | None] = dict(keys) if keys is not None else {KEY: list(ALL_SCOPES)}
        self.targets = list(targets if targets is not None else [target(TARGET_ONE, "Example site"), target(TARGET_TWO, "Example image", "docker_image"), target(TARGET_THREE, "Example repository", "repository")])
        self.tools = list(tools if tools is not None else [tool(TOOL_ONE, "Example scanner", "example-one"), tool(TOOL_TWO, "Second scanner", "example-two")])
        self.fault, self.version, self.tls, self.polls_to_complete, self.slow_seconds, self.redirect_to = fault, version, tls, polls_to_complete, slow_seconds, redirect_to
        self.severity_counts = dict(severity_counts) if severity_counts is not None else None      # FC-27.2: the report's severity counts (default: one high and one low finding)
        self.final_status = final_status                                                          # FC-27.2: what a run ends as once it has been read enough times ("completed", "failed" or "cancelled")
        self.conflict_body = conflict_body                                                        # FC-27.3: when set, a run is refused 409 with exactly these bytes (to try other texts than the archived one)
        self.slow_error_status = slow_error_status                                                # FC-27.3: an answer with this status promises a long body and sends it a byte at a time
        self.cancel_role_refused = False                                                          # FC-37.15e: the key's user is not a tester or an administrator, so a stop is refused 403
        self.cancel_answer: dict[str, Any] | None = None                                          # FC-37.15r1: fields that replace those of a stop's answer (another run's id, another status)
        self.requests: list[dict[str, Any]] = []
        self.runs: dict[str, dict[str, Any]] = {}
        self.idempotency: dict[tuple[str, str], tuple[str, str]] = {}
        self.release = threading.Event()
        self.before_answer: Any = None       # called with the number of requests seen so far, BEFORE the answer is sent (the client cannot make its next request until this has returned: no timing window)
        self.after_request: Any = None       # called with the number of requests seen so far, after each answer
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *args: Any) -> None:     # noqa: D401 - quiet
                return

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw.decode("utf-8")) if raw else None
                except ValueError:
                    body = None
                headers = {name.lower(): value for name, value in self.headers.items()}
                with outer._lock:
                    outer.requests.append({"method": method, "path": self.path, "headers": headers, "body": body, "raw": raw})
                if outer.before_answer is not None:
                    outer.before_answer(len(outer.requests))
                outer._route(self, method, self.path, headers, body)
                if outer.after_request is not None:
                    outer.after_request(len(outer.requests))

            def do_GET(self) -> None:       # noqa: N802
                self._handle("GET")

            def do_POST(self) -> None:      # noqa: N802
                self._handle("POST")

        class Quiet(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request: Any, client_address: Any) -> None:       # noqa: D401 - a client that stopped reading is not an error worth a traceback
                return

        self.server = Quiet(("127.0.0.1", 0), Handler)
        if tls:
            from tests.oidc_world import certificates
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            certs = certificates()
            context.load_cert_chain(certs["server.pem"], certs["server.key"])
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=0.02), daemon=True)
        self.thread.start()

    # ---- addresses and what was seen
    @property
    def port(self) -> int:
        return self.server.server_address[1]

    def url(self, host: str = "127.0.0.1", path: str = "/api") -> str:
        """The base address a connection names (it ends in ``/api``)."""
        return f"{'https' if self.tls else 'http'}://{host}:{self.port}{path}"

    def stop(self) -> None:
        self.release.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def paths(self) -> list[str]:
        """The ``METHOD path`` of every request seen, in order."""
        return [f"{item['method']} {item['path']}" for item in self.requests]

    def keys_seen(self) -> list[str | None]:
        return [item["headers"].get("x-api-key") for item in self.requests]

    def keyed_requests(self) -> list[dict[str, Any]]:
        return [item for item in self.requests if item["path"] != "/api/v1/health"]

    # ---- answering
    def _send(self, handler: BaseHTTPRequestHandler, status: int, payload: Any, content_type: str = "application/json") -> None:
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        if status == self.slow_error_status:
            handler.send_response(status)
            handler.send_header("Content-Type", content_type)
            handler.send_header("Content-Length", "100000")
            handler.end_headers()
            try:
                for _ in range(300):
                    handler.wfile.write(b" ")
                    handler.wfile.flush()
                    if self.release.wait(0.1):
                        break
            except OSError:
                pass
            return
        handler.send_response(status)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(data)))
        handler.end_headers()
        try:
            handler.wfile.write(data)
        except OSError:
            pass            # (the client stopped reading, as it does for an answer that is too large)

    def _authorize(self, handler: BaseHTTPRequestHandler, headers: dict[str, str], scope: str) -> str | None:
        """The caller's key value, or ``None`` after answering 401 or 403."""
        key = headers.get("x-api-key")
        if key is None or key not in self.keys:
            self._send(handler, 401, {"detail": "Could not validate credentials"})
            return None
        scopes = self.keys[key]
        if scopes is not None and scope not in scopes:
            self._send(handler, 403, {"detail": f'This API key lacks the "{scope}" scope.'})
            return None
        return key

    def _route(self, handler: BaseHTTPRequestHandler, method: str, raw_path: str, headers: dict[str, str], body: Any) -> None:
        path, _, _query = raw_path.partition("?")
        if not path.startswith("/api/"):             # (the controller's base address ends in /api, the prefix a proxy in front of the service strips; anything else is not served)
            self._send(handler, 404, {"detail": "Not Found"})
            return
        path = path[len("/api"):]
        fault = self.fault or ""
        if fault == "slow":
            self.release.wait(self.slow_seconds)
        if fault == "redirect":
            handler.send_response(302)
            handler.send_header("Location", self.redirect_to or "http://127.0.0.1:9/elsewhere")
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        if fault == "html":
            self._send(handler, 200, b"<html><body>Welcome to a web page</body></html>", "text/html")
            return
        if fault == "bad_json":
            self._send(handler, 200, b"{not json")
            return
        if path == "/v1/health" and method == "GET":
            self._send(handler, 200, {"status": "healthy", "version": "5.0.0" if fault == "wrong_version" else self.version, "unknown_field": True})
            return
        if fault == "5xx":
            self._send(handler, 500, {"detail": "Internal Server Error SECRET-LOOKING-DETAIL"})
            return
        if path == "/v1/targets/" and method == "GET":
            if self._authorize(handler, headers, "targets:read") is not None:
                listed = self.targets[1:] if fault == "missing_target" else self.targets
                if self.version.startswith("3.") and "include_archived=true" not in _query.split("&"):          # (from major 3 an archived target is hidden unless asked for)
                    listed = [item for item in listed if item.get("archived_at") is None]
                self._send(handler, 200, listed)
            return
        by_id = path.strip("/").split("/")
        if len(by_id) == 3 and by_id[:2] == ["v1", "targets"] and method == "GET":
            if self._authorize(handler, headers, "targets:read") is not None:
                found = next((item for item in self.targets if item["id"] == by_id[2]), None)
                self._send(handler, 200 if found is not None else 404, found if found is not None else {"detail": "Target not found"})
            return
        if path == "/v1/tools/" and method == "GET":
            if self._authorize(handler, headers, "tools:read") is not None:
                self._send(handler, 200, self.tools)
            return
        if path == "/v1/test-runs/" and method == "POST":
            self._create(handler, headers, body)
            return
        parts = path.strip("/").split("/")
        if len(parts) == 4 and parts[:2] == ["v1", "test-runs"] and parts[3] == "cancel" and method == "POST":
            if self._authorize(handler, headers, "runs:write") is not None:
                self._cancel(handler, parts[2])
            return
        if len(parts) >= 3 and parts[:2] == ["v1", "test-runs"] and method == "GET":
            if len(parts) == 3:
                if self._authorize(handler, headers, "runs:read") is not None:
                    self._status(handler, parts[2])
            elif len(parts) == 4 and parts[3] == "report":
                if self._authorize(handler, headers, "reports:read") is not None:
                    self._report(handler, parts[2])
            else:
                self._send(handler, 404, {"detail": "Not Found"})
            return
        self._send(handler, 404, {"detail": "Not Found"})

    # ---- runs
    def _create(self, handler: BaseHTTPRequestHandler, headers: dict[str, str], body: Any) -> None:
        key = self._authorize(handler, headers, "runs:write")
        if key is None:
            return
        idem = headers.get("idempotency-key")
        if idem is not None and not (1 <= len(idem) <= 255 and all(33 <= ord(char) <= 126 for char in idem)):
            self._send(handler, 400, {"detail": "Idempotency-Key must be 1 to 255 printable ASCII characters."})
            return
        digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        with self._lock:
            known = self.idempotency.get((key, idem)) if idem is not None else None
            if known is not None:
                if known[0] != digest:
                    self._send(handler, 409, {"detail": "Idempotency-Key reused with a different request."})
                    return
                self._send(handler, 201, self._run_view(self.runs[known[1]]))
                return
            if not isinstance(body, dict) or not isinstance(body.get("target_id"), str) or not isinstance(body.get("tool_configs"), list):
                self._send(handler, 422, {"detail": [{"loc": ["body", "tool_configs"], "msg": "Field required", "type": "missing", "input": "SECRET-LOOKING-INPUT"}]})
                return
            if self.conflict_body is not None:
                self._send(handler, 409, self.conflict_body)
                return
            if self.fault == "invalid_config":
                self._send(handler, 400, {"detail": "Invalid config for tool 'Example scanner' (example-one): ports: has characters or a format that is not allowed; unknown key bogus; "
                                                    "scan_timeout_minutes: must be greater than 0; a: 1; b: 2; c: 3; d: 4"})
                return
            found = next((item for item in self.targets if item["id"] == body["target_id"]), None)
            if found is None:
                self._send(handler, 404, {"detail": "Target not found"})
                return
            if found.get("archived_at") is not None:
                self._send(handler, 409, {"detail": "Target is archived"})
                return
            run_id = str(uuid.uuid4())
            self.runs[run_id] = {"id": run_id, "target_id": body["target_id"], "tool_configs": body["tool_configs"], "polls": 0}
            if idem is not None:
                self.idempotency[(key, idem)] = (digest, run_id)
            self._send(handler, 201, self._run_view(self.runs[run_id]))

    def _state(self, run: dict[str, Any]) -> str:
        """pending until the first read, running until ``polls_to_complete`` reads have been made, then completed (or cancelled, once a stop has been asked)."""
        if run.get("cancelled"):
            return "cancelled"
        if run["polls"] == 0:
            return "pending"
        return "running" if run["polls"] < self.polls_to_complete else self.final_status

    def _run_view(self, run: dict[str, Any]) -> dict[str, Any]:
        status = self._state(run)
        return {"id": run["id"], "owner_id": TARGET_ONE, "target_id": run["target_id"], "status": status, "tool_configs": run["tool_configs"], "s3_artifact_path": None,
                "started_at": None if status == "pending" else "2026-10-21T12:00:00", "completed_at": "2026-10-21T12:01:00" if status == "completed" else None,
                "created_at": "2026-10-21T11:59:00", "error_message": None, "callback_status": None, "callback_attempts": None, "callback_last_error": None, "callback_delivered_at": None}

    def _cancel(self, handler: BaseHTTPRequestHandler, run_id: str) -> None:
        with self._lock:
            run = self.runs.get(run_id)
            if run is None:
                self._send(handler, 404, {"detail": "Test run not found"})
                return
            if self.cancel_role_refused:
                self._send(handler, 403, {"detail": "Only a tester or an administrator may cancel a run SECRET-LOOKING-DETAIL"})
                return
            status = self._state(run)
            if status in ("completed", "failed", "cancelled"):
                self._send(handler, 400, {"detail": f"Cannot cancel test run with status: {status} SECRET-LOOKING-DETAIL"})
                return
            run["cancelled"] = True
            self._send(handler, 200, {**self._run_view(run), "target": next((item for item in self.targets if item["id"] == run["target_id"]), None), "tool_results": [], **(self.cancel_answer or {})})

    def _status(self, handler: BaseHTTPRequestHandler, run_id: str) -> None:
        with self._lock:
            run = self.runs.get(run_id)
            if run is None:
                self._send(handler, 404, {"detail": "Test run not found"})
                return
            run["polls"] += 1
            self._send(handler, 200, {**self._run_view(run), "target": next((item for item in self.targets if item["id"] == run["target_id"]), None), "tool_results": []})

    def _report(self, handler: BaseHTTPRequestHandler, run_id: str) -> None:
        with self._lock:
            run = self.runs.get(run_id)
            if run is None:
                self._send(handler, 404, {"detail": "Test run not found"})
                return
            status = self._state(run)
            found = next((item for item in self.targets if item["id"] == run["target_id"]), self.targets[0])
        tools = [{"tool_id": TOOL_ONE, "tool_type": "example-one", "tool_name": "Example scanner", "status": status, "success": status == "completed", "started_at": None, "completed_at": None,
                  "duration_seconds": 12.5, "tool_identity": {"tool_version": "1.2.3", "image_ref": "registry.example.test/scanners/example-one:1.2.3", "image_digest": IMAGE_DIGEST, "ruleset_identity": None},
                  "config": {}, "summary": {"runtime": "runc"}, "findings": [{"id": "f1", "severity": "HIGH"}, {"id": "f2", "severity": "LOW"}], "error": None, "raw_output": "RAW-OUTPUT"},
                 {"tool_id": TOOL_TWO, "tool_type": "example-two", "tool_name": "Second scanner", "status": status, "success": status == "completed", "started_at": None, "completed_at": None,
                  "duration_seconds": 3.0, "tool_identity": {"tool_version": "0.9", "image_ref": None, "image_digest": OTHER_DIGEST, "ruleset_identity": "rules-2026-10"},
                  "config": {}, "summary": None, "findings": [], "error": None}]
        report: dict[str, Any] = {"schema_version": "2.0" if self.fault == "bad_schema" else "1.1", "report_type": "testsecurity_unified_results", "generated_at": "2026-10-21T12:02:00Z",
                                  "test_run": {"id": run_id, "status": status, "started_at": "2026-10-21T12:00:00Z", "completed_at": "2026-10-21T12:01:00Z" if status == "completed" else None,
                                               "duration_seconds": 60, "error_message": None},
                                  "target": {"id": found["id"], "name": found["name"], "target_type": found["target_type"], "location": found["location"], "metadata": None},
                                  "tools": tools, "totals": {"tools_total": 2, "tools_succeeded": 2 if status == "completed" else 0, "tools_failed": 0, "findings_total": 2,
                                                             "findings_by_severity": ({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 1, "INFO": 0, "OTHER": 0} if self.severity_counts is None
                                                                                      else {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "OTHER": 0, **self.severity_counts})}, "s3_artifact_path": None}
        if self.fault == "oversize_report":
            report["tools"][0]["raw_output"] = "x" * (1024 * 1024 + 4096)
        self._send(handler, 200, report)

    def archive(self, target_id: str) -> None:
        """Mark a target archived at once (a test that wants one to change in the middle)."""
        with self._lock:
            next(item for item in self.targets if item["id"] == target_id).update(archived_at=ARCHIVED_AT, archived_by=TARGET_ONE)

    def restore(self, target_id: str) -> None:
        """Make an archived target active again."""
        with self._lock:
            for name in ("archived_at", "archived_by"):
                next(item for item in self.targets if item["id"] == target_id).pop(name, None)

    def finish(self, run_id: str) -> None:
        """Move a run on to completed at once (a test that does not want to poll)."""
        with self._lock:
            self.runs[run_id]["polls"] = self.polls_to_complete
