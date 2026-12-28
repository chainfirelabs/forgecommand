"""The job contract v1 suite (FC-21.3, D-061): one set of tests that the fixture server and the real service both pass.

``JobContractSuite`` is a mixin, not a test case, so nothing here is collected by itself.  A harness mixes it into a ``unittest.TestCase`` and supplies what the suite cannot do over HTTP:

* ``base_url`` -- ``http://127.0.0.1:PORT`` of the server under test;
* ``token_a`` and ``token_b`` -- two automation principals with ``read`` and ``job:submit``; only ``token_a`` has a plan template in force (``template_id``, highest risk MEDIUM);
* ``token_read_only`` and ``token_submit_only`` -- tokens that hold one scope each;
* ``revoked_template_id()`` -- the id of a template that was revoked;
* ``begin(status)`` -- prepare the world so that the next submit starts in ``status`` where only that can do it (``QUEUED``, ``PLANNING``, ``NEEDS_HUMAN``) and return the objective to send;
* ``drive(job_id, status, stopping=False)`` -- bring a job to ``status`` as the controller's own records would; ``settle(job_id)`` ends the stopping of a cancelled job;
* ``produce(job_id, files)`` -- (errata 1) give the job's task a verified candidate commit that holds ``files``: a list of ``{"path", "change": ADDED|MODIFIED|DELETED, "type": file|symlink|submodule
  (default file), "data": new bytes, "old": the bytes before (for MODIFIED and DELETED)}``; returns ``{"commit": the candidate's commit id}``;
* ``provoke_rate_limit()`` and ``end_rate_limit()`` -- (errata 1) make the next ``job.submit`` of ``token_a`` answer 429, and let it through again;
* (addendum 1, the completion callback) ``callback_secrets()`` -- the signing secrets in force for ``token_a``, newest first (two, as during a rotation); ``allow_callback_http(on)`` -- turn plain http for
  callbacks on or off (the receivers of this suite are on 127.0.0.1); ``deliver_callbacks()`` -- make the controller notice what changed and send what is due now (the fixture does this by itself, the real
  service when its serving loop would); ``callback_time_passes(seconds)`` -- let the retry delay pass (the real service's clock; nothing for the fixture, whose delay is short);
  ``end_callbacks()`` and ``restore_callbacks()`` -- take the callback registration of ``token_a`` away, and give it back (as the administrator's ``principal callback disable`` and ``enable`` do).

Errata 1 (D-065) adds the produced files (B1), the key-retention rule (B2) and who produced the work (B3) to this shared suite.  What only the fixture promises (a state file that survives a restart, and
injected faults, B4) is in ``FixtureOnlyContractSuite`` at the end of this file, which only the fixture's test module mixes in.

Everything else is HTTP: the suite sends and reads exactly what ``docs/contracts/job-contract-v1.md`` says, and asserts only what a client can observe.  The routes, intents, statuses, errors and limits
come from ``schemas/job-contract-v1.json``, the machine-readable index, so the suite, the fixture and the document cannot drift apart.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import json
import re
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import quote, urlsplit

import jsonschema

from tests.fixtures import job_callback_verify as verifier

SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
INDEX = json.loads((SCHEMAS / "job-contract-v1.json").read_text(encoding="utf-8"))
STATUS_SCHEMA = json.loads((SCHEMAS / "job-status-v1.schema.json").read_text(encoding="utf-8"))
RESULT_SCHEMA = json.loads((SCHEMAS / "job-result-v1.schema.json").read_text(encoding="utf-8"))
STATUSES = [item["status"] for item in INDEX["statuses"]]
FINAL = {item["status"] for item in INDEX["statuses"] if item["final"]}
ERRORS = {(item["http"], item["code"]) for item in INDEX["errors"]}
LIMITS = INDEX["limits"]
UNSEEN = "job-ffffffffffffffff"
CONTRACT = "/api/v1/external-jobs/contract"
JOB = "/api/v1/external-jobs/"
REFUSAL_KEYS = {"schema_version", "error", "message"}
ANSWER_KEYS = {"schema_version", "intent_id", "intent_type", "target", "outcome", "idempotent_replay"}
SECRET_FILE = b"api_key = 'AKIAABCDEFGHIJKLMNOP'\npassword=hunter2hunter2\n"


class Reply(NamedTuple):
    status: int
    headers: dict[str, str]
    body: dict[str, Any]


class Raw(NamedTuple):
    """A reply whose body is bytes (the file fetch answers the file itself)."""
    status: int
    headers: dict[str, str]
    data: bytes

    def reply(self) -> Reply:
        """The same answer read as JSON (a refusal of the fetch route is a JSON body)."""
        return Reply(self.status, self.headers, json.loads(self.data) if self.data else {})


FETCH_LIMIT = LIMITS["result"]["file_fetch_bytes_max"]
HASH_LIMIT = LIMITS["result"]["file_hash_bytes_max"]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class CallbackReceiver:
    """A receiver of callbacks on 127.0.0.1 for the tests of addendum 1: it records every delivery (headers in lower case, the raw body and when it came) and answers each with the next status of
    ``answers`` (204 when none is left).  Stdlib only; stopped by the test that made it."""

    QUERY_SECRET = "query-secret-9876"      # (the callback_url carries it; no read, answer or log may repeat it)

    def __init__(self) -> None:
        self.deliveries: list[dict[str, Any]] = []
        self.answers: list[int] = []
        self.lock = threading.Lock()
        receiver = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:      # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                with receiver.lock:
                    receiver.deliveries.append({"path": self.path, "headers": {key.lower(): value for key, value in self.headers.items()}, "body": body, "at": time.time()})
                    status = receiver.answers.pop(0) if receiver.answers else 204
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: Any) -> None:
                pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/hooks/forge?token={self.QUERY_SECRET}"

    def wait_for(self, count: int, timeout: float = 20.0) -> bool:
        """Until at least ``count`` deliveries arrived (True) or the time ran out (False)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                if len(self.deliveries) >= count:
                    return True
            time.sleep(0.05)
        return False

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class ContractClient:
    """What the tests use to talk to a server (no tests of its own): the wire, envelopes, submitting, reading, and the shapes of a refusal.  ``base_url`` and the tokens come from the harness."""

    # ================================================================================== the wire
    def call(self, method: str, path: str, token: str | None = None, *, body: bytes | None = None, headers: dict[str, str] | None = None) -> Reply:
        raw = self.call_raw(method, path, token, body=body, headers=headers)
        return Reply(raw.status, raw.headers, json.loads(raw.data) if raw.data else {})

    def call_raw(self, method: str, path: str, token: str | None = None, *, body: bytes | None = None, headers: dict[str, str] | None = None) -> Raw:
        parts = urlsplit(self.base_url)
        connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=20)
        merged = dict(headers or {})
        if token:
            merged["Authorization"] = "Bearer " + token
        if body is not None:
            merged["Content-Length"] = str(len(body))
        try:
            connection.request(method, path, body=body, headers=merged)
            response = connection.getresponse()
            return Raw(response.status, {key.lower(): value for key, value in response.getheaders()}, response.read())
        finally:
            connection.close()

    def get(self, path: str, token: str | None = None) -> Reply:
        return self.call("GET", path, token)

    def envelope(self, intent_type: str, target: str, params: dict[str, Any], key: str | None = None, *, issued_ago: int = 0, lifetime: int = 300) -> dict[str, Any]:
        issued = datetime.now(UTC) - timedelta(seconds=issued_ago)
        return {"schema_version": "1.0", "intent_type": intent_type, "target": target, "params": params, "idempotency_key": key or "k-" + uuid.uuid4().hex,
                "issued_at": issued.isoformat(timespec="seconds"), "expires_at": (issued + timedelta(seconds=lifetime)).isoformat(timespec="seconds")}

    def send(self, envelope: Any, token: str | None = None, *, content_type: str = "application/json") -> Reply:
        data = envelope if isinstance(envelope, bytes) else json.dumps(envelope).encode()
        return self.call("POST", "/api/v1/intents", token or self.token_a, body=data, headers={"Content-Type": content_type})

    def submit_params(self, **over: Any) -> dict[str, Any]:
        params: dict[str, Any] = {"template_id": self.template_id, "objective": "Update the install guide.", "risk": "LOW"}
        params.update(over)
        return {key: value for key, value in params.items() if value is not ...}

    def submit(self, token: str | None = None, key: str | None = None, **over: Any) -> Reply:
        return self.send(self.envelope("job.submit", "new", self.submit_params(**over), key), token)

    def new_job(self, status: str | None = None, token: str | None = None, **over: Any) -> str:
        """Submit a job (reaching ``status`` if given) and return its id."""
        if status is not None:
            over.setdefault("objective", self.begin(status))
        reply = self.submit(token, **over)
        self.assertEqual((200, "SUCCEEDED"), (reply.status, reply.body.get("outcome")), reply.body)
        job_id = reply.body["result"]["job_id"]
        if status is not None:
            self.drive(job_id, status)
        return job_id

    def cancel(self, job_id: str, token: str | None = None, **params: Any) -> Reply:
        return self.send(self.envelope("job.cancel", job_id, params), token)

    def job(self, job_id: str, token: str | None = None) -> dict[str, Any]:
        reply = self.get(JOB + job_id, token or self.token_a)
        self.assertEqual(200, reply.status, reply.body)
        jsonschema.validate(reply.body, STATUS_SCHEMA)
        return reply.body["job"]

    def result(self, job_id: str, token: str | None = None) -> dict[str, Any]:
        reply = self.get(JOB + job_id + "/result", token or self.token_a)
        self.assertEqual(200, reply.status, reply.body)
        jsonschema.validate(reply.body, RESULT_SCHEMA)
        return reply.body

    def upload(self, token: str | None = None, data: bytes = b"# Notes\nplain text\n", name: str = "notes.md") -> Reply:
        return self.call("POST", "/api/v1/documents", token or self.token_a, body=data, headers={"Content-Type": "text/markdown", "X-ForgeCommand-Document-Name": name})

    def assertRefusal(self, reply: Reply, status: int, code: str) -> None:  # noqa: N802 - named like unittest's assertions, as its callers expect
        """A refusal of the first shape: the HTTP status, exactly ``schema_version``, ``error`` and ``message``, and a pair the index lists."""
        self.assertEqual((status, code), (reply.status, reply.body.get("error")), reply.body)
        self.assertEqual(REFUSAL_KEYS, set(reply.body), reply.body)
        self.assertEqual("1.0", reply.body["schema_version"])
        self.assertTrue(isinstance(reply.body["message"], str) and reply.body["message"], reply.body)
        self.assertIn((status, code), ERRORS)

    def assertJobRefused(self, reply: Reply, words: str | None = None) -> None:  # noqa: N802 - named like unittest's assertions, as its callers expect
        """A refusal of the second shape: HTTP 422 and an intent answer whose outcome is FAILED."""
        self.assertEqual((422, "FAILED"), (reply.status, reply.body.get("outcome")), reply.body)
        self.assertEqual(ANSWER_KEYS | {"error"}, set(reply.body), reply.body)
        self.assertEqual({"message", "type"}, set(reply.body["error"]))
        self.assertIn((422, reply.body["error"]["type"]), ERRORS)                                   # (the type is a name from the index: JobRefused, DocumentRefused or InternalError)
        if words:
            self.assertIn(words, reply.body["error"]["message"])



class JobContractSuite(ContractClient):
    """The tests.  Mix into a ``unittest.TestCase`` that provides the harness described in the module docstring."""

    # ================================================================================== 1. versions
    def test_the_contract_read_lists_the_supported_versions(self) -> None:
        reply = self.get(CONTRACT, self.token_a)
        self.assertEqual(200, reply.status, reply.body)
        self.assertEqual({"schema_version": "1.0", "supported_contract_versions": INDEX["supported_contract_versions"], "current": INDEX["contract_version"], "features": INDEX["features"]}, reply.body)
        self.assertIn("completion-callback", reply.body["features"])      # (addendum 1: the feature is advertised, so a client reads this before it sends callback_url)

    def test_the_contract_read_needs_a_token_with_the_read_scope(self) -> None:
        self.assertRefusal(self.get(CONTRACT), 401, "unauthenticated")
        self.assertRefusal(self.get(CONTRACT, "not-a-token-" + uuid.uuid4().hex), 401, "unauthenticated")
        self.assertRefusal(self.get(CONTRACT, self.token_submit_only), 403, "forbidden")
        self.assertEqual(200, self.get(CONTRACT, self.token_read_only).status)

    def test_the_contract_read_takes_only_a_supported_version_as_its_option(self) -> None:
        self.assertEqual(200, self.get(CONTRACT + "?contract_version=1", self.token_a).status)
        self.assertRefusal(self.get(CONTRACT + "?contract_version=2", self.token_a), 400, "unsupported_contract_version")
        self.assertRefusal(self.get(CONTRACT + "?other=1", self.token_a), 400, "invalid_request")

    def test_both_job_reads_accept_version_1_and_refuse_anything_else_before_looking_at_the_job(self) -> None:
        job_id = self.new_job()
        for suffix in ("", "/result"):
            with self.subTest(route=suffix or "job"):
                self.assertEqual(200, self.get(f"{JOB}{job_id}{suffix}?contract_version=1", self.token_a).status)
                for bad in ("2", "", "1.0", "01"):
                    reply = self.get(f"{JOB}{job_id}{suffix}?contract_version={bad}", self.token_a)
                    self.assertRefusal(reply, 400, "unsupported_contract_version")
                    self.assertIn("1", reply.body["message"])                           # the message names the supported versions
                self.assertRefusal(self.get(f"{JOB}{UNSEEN}{suffix}?contract_version=2", self.token_a), 400, "unsupported_contract_version")    # (even for a job that does not exist)
                self.assertRefusal(self.get(f"{JOB}{job_id}{suffix}?contract_version=1&contract_version=1", self.token_a), 400, "invalid_request")

    def test_a_read_without_a_version_answers_with_the_current_one(self) -> None:
        job_id = self.new_job()
        self.assertEqual(INDEX["contract_version"], self.get(JOB + job_id, self.token_a).body["contract_version"])
        self.assertEqual(INDEX["contract_version"], self.get(JOB + job_id + "/result", self.token_a).body["contract_version"])

    def test_submit_accepts_version_1_and_refuses_any_other_version_creating_nothing(self) -> None:
        for bad in ("2", "", "1.0", 1, None, ["1"], True):
            with self.subTest(contract_version=bad):
                key = "k-" + uuid.uuid4().hex
                reply = self.submit(key=key, contract_version=bad, risk="HIGH")                     # (risk HIGH too: the version is refused first, so the answer is not about the risk)
                self.assertRefusal(reply, 400, "invalid_intent")
                self.assertIn("contract version", reply.body["message"])
                self.assertEqual(200, self.submit(key=key).status)                                  # the key was not used up: nothing was created or stored
        self.assertEqual(200, self.submit(contract_version="1").status)

    def test_cancel_accepts_version_1_and_refuses_any_other_version_changing_nothing(self) -> None:
        job_id = self.new_job()
        for bad in ("2", "", 1, None):
            with self.subTest(contract_version=bad):
                self.assertRefusal(self.cancel(job_id, contract_version=bad), 400, "invalid_intent")
        self.assertNotEqual("CANCELLED", self.job(job_id)["status"])
        reply = self.cancel(job_id, contract_version="1")
        self.assertEqual((200, "SUCCEEDED"), (reply.status, reply.body["outcome"]), reply.body)

    # ================================================================================== 2. submit and idempotency
    def test_a_submit_answers_with_the_job_and_the_job_can_be_read(self) -> None:
        reply = self.submit(correlation_id="ref-1")
        self.assertEqual((200, "SUCCEEDED", False), (reply.status, reply.body["outcome"], reply.body["idempotent_replay"]), reply.body)
        self.assertEqual(ANSWER_KEYS | {"result"}, set(reply.body))
        result = reply.body["result"]
        self.assertEqual({"job_id", "message", "request_id", "status"}, set(result))
        self.assertRegex(result["job_id"], r"^job-[0-9a-f]{16}$")
        self.assertRegex(result["request_id"], r"^rq-[0-9a-f]{16}$")
        self.assertIn(result["status"], STATUSES)
        self.assertRegex(reply.body["intent_id"], r"^intent-[0-9a-f]{32}$")
        shown = self.job(result["job_id"])
        self.assertEqual((result["job_id"], result["request_id"], "ref-1", self.template_id, "LOW"), (shown["job_id"], shown["request_id"], shown["correlation_id"], shown["template_id"], shown["risk"]))
        self.assertEqual("ref-1", self.result(result["job_id"])["correlation_id"])

    def test_a_job_without_a_correlation_id_reads_null(self) -> None:
        job_id = self.new_job()
        self.assertIsNone(self.job(job_id)["correlation_id"])
        self.assertIsNone(self.result(job_id)["correlation_id"])

    def test_the_same_key_and_the_same_request_is_the_same_job(self) -> None:
        key = "k-" + uuid.uuid4().hex
        first = self.submit(key=key)
        second = self.submit(key=key)
        self.assertEqual((200, True), (second.status, second.body["idempotent_replay"]), second.body)
        self.assertEqual(first.body["result"]["job_id"], second.body["result"]["job_id"])
        self.assertEqual(first.body["intent_id"], second.body["intent_id"])
        later = self.send(self.envelope("job.submit", "new", self.submit_params(), key, issued_ago=30))      # (a fresh envelope: new issued_at and expires_at, same key and params)
        self.assertEqual((200, True, first.body["result"]["job_id"]), (later.status, later.body["idempotent_replay"], later.body["result"]["job_id"]))

    def test_the_same_key_with_another_request_is_a_conflict_and_changes_nothing(self) -> None:
        key = "k-" + uuid.uuid4().hex
        first = self.submit(key=key)
        self.assertRefusal(self.submit(key=key, objective="Something else."), 409, "conflict")
        self.assertRefusal(self.submit(key=key, risk="MEDIUM"), 409, "conflict")
        again = self.submit(key=key)
        self.assertEqual(first.body["result"]["job_id"], again.body["result"]["job_id"])

    def test_naming_the_default_version_is_a_different_request_for_the_same_key(self) -> None:
        key = "k-" + uuid.uuid4().hex
        self.assertEqual(200, self.submit(key=key).status)
        self.assertRefusal(self.submit(key=key, contract_version="1"), 409, "conflict")             # (params are compared as sent: a retry MUST send exactly what the first attempt sent)

    def test_a_new_key_is_a_new_job_even_with_the_same_correlation_id(self) -> None:
        one, two = self.new_job(correlation_id="ref-same"), self.new_job(correlation_id="ref-same")
        self.assertNotEqual(one, two)

    def test_keys_are_kept_per_principal(self) -> None:
        key = "k-" + uuid.uuid4().hex
        self.assertEqual(200, self.submit(key=key).status)
        self.assertJobRefused(self.submit(token=self.token_b, key=key))                              # (token_b has no template: refused, and not mistaken for token_a's stored answer)

    def test_an_envelope_that_expired_is_refused_and_nothing_is_created(self) -> None:
        key = "k-" + uuid.uuid4().hex
        self.assertRefusal(self.send(self.envelope("job.submit", "new", self.submit_params(), key, issued_ago=900, lifetime=300)), 410, "expired")
        self.assertEqual(200, self.submit(key=key).status)

    # ================================================================================== 3. refusals before anything is created
    def test_an_unknown_template_is_refused_with_nothing_started(self) -> None:
        reply = self.submit(template_id="pt-" + "0" * 16)
        self.assertJobRefused(reply)
        self.assertRegex(reply.body["error"]["message"], r"(?i)nothing was (started|sent)")

    def test_a_risk_above_the_templates_ceiling_is_refused(self) -> None:
        for risk in ("HIGH", "CRITICAL"):
            with self.subTest(risk=risk):
                self.assertJobRefused(self.submit(risk=risk), "MEDIUM")

    def test_a_revoked_template_is_refused(self) -> None:
        self.assertJobRefused(self.submit(template_id=self.revoked_template_id()))

    def test_another_principals_template_is_refused(self) -> None:
        self.assertJobRefused(self.submit(token=self.token_b))

    def test_a_refused_job_stays_refused_for_the_same_key(self) -> None:
        key = "k-" + uuid.uuid4().hex
        self.assertJobRefused(self.submit(key=key, risk="HIGH"))
        replay = self.submit(key=key, risk="HIGH")
        self.assertJobRefused(replay)
        self.assertTrue(replay.body["idempotent_replay"])
        self.assertEqual(200, self.submit(key="k-" + uuid.uuid4().hex).status)                       # (a new key is how a client tries again, after the cause is fixed)

    def test_invalid_parameters_are_refused_before_anything_else(self) -> None:
        long_text = "x" * (LIMITS["objective_max"] + 1)
        bad = {"missing objective": {"objective": ...}, "empty objective": {"objective": "   "}, "objective too long": {"objective": long_text}, "missing risk": {"risk": ...}, "bad risk": {"risk": "SEVERE"},
               "lower-case risk": {"risk": "low"}, "missing template": {"template_id": ...}, "bad template": {"template_id": "template-1"}, "unknown parameter": {"repository": "example-project"},
               "bad correlation id": {"correlation_id": "has space"}, "long correlation id": {"correlation_id": "c" * 129}, "bad document id": {"document_ids": ["x"]},
               "repeated document id": {"document_ids": ["doc-" + "a" * 16, "doc-" + "a" * 16]}, "too many documents": {"document_ids": [f"doc-{number:016x}" for number in range(LIMITS["document_ids_max"] + 1)]},
               "objective that is not text": {"objective": 5}, "secret in objective": {"objective": "Use password = hunter2hunter2 to log in"}}
        for name, over in bad.items():
            with self.subTest(name):
                self.assertRefusal(self.submit(**over), 400, "invalid_intent")

    def test_a_bad_target_or_intent_type_is_refused(self) -> None:
        self.assertRefusal(self.send(self.envelope("job.submit", "job-0123456789abcdef", self.submit_params())), 400, "invalid_intent")
        self.assertRefusal(self.send(self.envelope("job.cancel", "new", {})), 400, "invalid_intent")
        self.assertRefusal(self.send(self.envelope("job.list", "new", {})), 400, "invalid_intent")

    def test_a_bad_envelope_is_refused(self) -> None:
        good = self.envelope("job.submit", "new", self.submit_params())
        cases = {"missing key": {k: v for k, v in good.items() if k != "idempotency_key"}, "extra field": {**good, "extra": 1}, "wrong schema_version": {**good, "schema_version": "2.0"},
                 "bad key": {**good, "idempotency_key": "has space"}, "params not an object": {**good, "params": []}, "naive time": {**good, "issued_at": "2026-10-20T09:00:00"},
                 "too long a life": self.envelope("job.submit", "new", self.submit_params(), lifetime=601), "issued in the future": {**self.envelope("job.submit", "new", self.submit_params(), issued_ago=-300, lifetime=300)},
                 "bad digest": {**good, "precondition_digest": "abc"}}
        for name, envelope in cases.items():
            with self.subTest(name):
                self.assertRefusal(self.send(envelope), 400, "invalid_intent")
        self.assertRefusal(self.send(b"not json"), 400, "invalid_intent")
        self.assertRefusal(self.send(good, content_type="text/plain"), 400, "invalid_intent")
        self.assertRefusal(self.send([1, 2]), 400, "invalid_intent")

    def test_a_body_over_the_limit_is_refused(self) -> None:
        padded = self.envelope("job.submit", "new", self.submit_params())
        padded["padding"] = "x" * (LIMITS["intent_body_bytes"] + 100)
        self.assertRefusal(self.send(padded), 413, "too_large")

    # ================================================================================== 4. authentication and scopes
    def test_a_request_without_a_valid_token_is_unauthenticated(self) -> None:
        envelope = self.envelope("job.submit", "new", self.submit_params())
        for token in (None, "wrong-" + uuid.uuid4().hex):
            with self.subTest(token=bool(token)):
                self.assertRefusal(self.call("POST", "/api/v1/intents", token, body=json.dumps(envelope).encode(), headers={"Content-Type": "application/json"}), 401, "unauthenticated")
                self.assertRefusal(self.get(JOB + UNSEEN, token), 401, "unauthenticated")
                self.assertRefusal(self.get(JOB + UNSEEN + "/result", token), 401, "unauthenticated")
                self.assertRefusal(self.call("POST", "/api/v1/documents", token, body=b"text", headers={"X-ForgeCommand-Document-Name": "a.md"}), 401, "unauthenticated")

    def test_a_token_needs_the_scope_of_the_route(self) -> None:
        envelope = self.envelope("job.submit", "new", self.submit_params())
        self.assertRefusal(self.send(envelope, self.token_read_only), 403, "forbidden")
        job_id = self.new_job()
        self.assertRefusal(self.get(JOB + job_id, self.token_submit_only), 403, "forbidden")
        self.assertRefusal(self.get(JOB + job_id + "/result", self.token_submit_only), 403, "forbidden")
        self.assertEqual(404, self.get(JOB + job_id, self.token_read_only).status)                  # (a reader that is not the job's principal: not found)

    # ================================================================================== 5. every status
    def reach_and_check(self, status: str) -> None:
        job_id = self.new_job(status)
        shown, packet = self.job(job_id), self.result(job_id)
        self.assertEqual(status, shown["status"])
        self.assertEqual(status, packet["status"])
        self.assertEqual((job_id, INDEX["contract_version"]), (shown["job_id"], packet["contract_version"]))
        self.assertEqual(status in FINAL, packet["final"], f"final of {status}")                    # (a cancelled job with no task still stopping is final)
        if status == "NEEDS_HUMAN":
            self.assertTrue(shown["reason"])
        if status == "UNKNOWN":
            self.assertFalse(packet["final"])                                                       # UNKNOWN is never success and never final
        if status == "CANCELLED":
            self.assertIsNotNone(packet["preserved"])
        if status in {"QUEUED", "PLANNING"}:
            self.assertEqual([], shown["tasks"])
        self.assertEqual(self.job(job_id)["status"], status)                                        # a read changes nothing

    def test_the_index_names_the_nine_statuses_and_only_three_are_final(self) -> None:
        self.assertEqual(["QUEUED", "PLANNING", "NEEDS_HUMAN", "RUNNING", "BLOCKED", "UNKNOWN", "SUCCEEDED", "FAILED", "CANCELLED"], STATUSES)
        self.assertEqual({"SUCCEEDED", "FAILED", "CANCELLED"}, FINAL)

    def test_a_succeeded_job_is_final_and_its_result_is_complete(self) -> None:
        job_id = self.new_job("SUCCEEDED")
        packet = self.result(job_id)
        self.assertEqual((True, "SUCCEEDED"), (packet["final"], packet["status"]))
        for artifact in packet["artifacts"]:
            self.assertTrue(artifact["sha256"] is None or re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"]))
        self.assertTrue(all(item["outcome"] in {"PASSED", "FAILED", "NOT_RUN", "UNKNOWN"} for item in packet["checks"]))

    def test_a_job_that_is_not_final_has_a_partial_result(self) -> None:
        for status in ("RUNNING", "NEEDS_HUMAN", "BLOCKED", "UNKNOWN"):
            with self.subTest(status=status):
                self.assertFalse(self.result(self.new_job(status))["final"])

    def test_a_held_plan_says_what_a_person_must_decide(self) -> None:
        job_id = self.new_job("NEEDS_HUMAN")
        shown = self.job(job_id)
        self.assertEqual("NEEDS_HUMAN", shown["status"])
        self.assertTrue(shown["needs"] and all(isinstance(item, str) and item for item in shown["needs"]), shown)
        self.assertFalse(self.result(job_id)["final"])

    # ================================================================================== 6. cancel
    def test_cancel_before_the_plan_is_confirmed(self) -> None:
        job_id = self.new_job("QUEUED")
        reply = self.cancel(job_id, reason="Not needed any more.")
        self.assertEqual((200, "SUCCEEDED"), (reply.status, reply.body["outcome"]), reply.body)
        self.assertEqual(("before_confirm", False), (reply.body["result"]["stage"], reply.body["result"]["already_cancelled"]))
        self.assertEqual({"already_cancelled", "cancelled_tasks", "job_id", "message", "not_cancelled_tasks", "stage"}, set(reply.body["result"]))
        self.assertEqual("CANCELLED", self.job(job_id)["status"])
        packet = self.result(job_id)
        self.assertEqual((True, "CANCELLED"), (packet["final"], packet["status"]))
        self.assertIsNotNone(packet["preserved"])
        self.assertIn("CANCEL_REQUESTED", [item["kind"] for item in packet["decisions"]])

    def test_cancel_after_the_plan_is_confirmed(self) -> None:
        job_id = self.new_job("RUNNING")
        reply = self.cancel(job_id)
        self.assertEqual((200, "SUCCEEDED"), (reply.status, reply.body["outcome"]), reply.body)
        self.assertEqual(("after_confirm", False), (reply.body["result"]["stage"], reply.body["result"]["already_cancelled"]))
        self.assertIsInstance(reply.body["result"]["cancelled_tasks"], list)
        self.assertEqual("CANCELLED", self.job(job_id)["status"])
        packet = self.result(job_id)
        self.assertIsNotNone(packet["preserved"])
        self.assertEqual({"tasks", "attempts", "commits"}, set(packet["preserved"]))
        self.assertIn("CANCEL_REQUESTED", [item["kind"] for item in packet["decisions"]])

    def test_a_second_cancel_changes_nothing_and_says_so(self) -> None:
        job_id = self.new_job("QUEUED")
        self.assertEqual(200, self.cancel(job_id).status)
        again = self.cancel(job_id)
        self.assertEqual((200, "SUCCEEDED", True), (again.status, again.body["outcome"], again.body["result"]["already_cancelled"]), again.body)
        self.assertEqual({"already_cancelled", "job_id", "message"}, set(again.body["result"]))
        self.assertEqual("CANCELLED", self.job(job_id)["status"])

    def test_cancelling_the_same_request_again_replays_the_stored_answer(self) -> None:
        job_id = self.new_job("QUEUED")
        envelope = self.envelope("job.cancel", job_id, {"reason": "again"})
        first, second = self.send(envelope), self.send(envelope)
        self.assertEqual((200, False, True), (second.status, first.body["idempotent_replay"], second.body["idempotent_replay"]))
        self.assertEqual(first.body["result"], second.body["result"])

    def test_cancelling_a_job_that_is_already_final_leaves_its_status(self) -> None:
        job_id = self.new_job("SUCCEEDED")
        reply = self.cancel(job_id)
        self.assertEqual((200, "SUCCEEDED"), (reply.status, reply.body["outcome"]), reply.body)
        self.assertEqual("SUCCEEDED", self.job(job_id)["status"])
        self.assertEqual([], reply.body["result"].get("cancelled_tasks", []))

    def test_cancelling_a_final_job_is_recorded_changes_no_task_and_preserves_what_exists(self) -> None:
        for final in ("SUCCEEDED", "FAILED"):
            with self.subTest(status=final):
                job_id = self.new_job(final)
                self.assertIsNone(self.result(job_id)["preserved"])
                reply = self.cancel(job_id)
                self.assertEqual((200, "SUCCEEDED"), (reply.status, reply.body["outcome"]), reply.body)
                answer = reply.body["result"]
                self.assertEqual((False, "after_confirm", [], []), (answer["already_cancelled"], answer["stage"], answer["cancelled_tasks"], answer["not_cancelled_tasks"]))
                self.assertEqual(final, self.job(job_id)["status"])
                packet = self.result(job_id)
                self.assertEqual((final, True), (packet["status"], packet["final"]))
                self.assertEqual({"tasks", "attempts", "commits"}, set(packet["preserved"]))
                self.assertIn("CANCEL_REQUESTED", [item["kind"] for item in packet["decisions"]])
                again = self.cancel(job_id)
                self.assertEqual(True, again.body["result"]["already_cancelled"])
                self.assertEqual(final, self.job(job_id)["status"])

    def test_only_the_jobs_own_principal_may_cancel_it(self) -> None:
        job_id = self.new_job("RUNNING")
        self.assertJobRefused(self.cancel(job_id, self.token_b), "not known to you")
        self.assertEqual("RUNNING", self.job(job_id)["status"])

    def test_cancelling_an_unknown_job_is_refused(self) -> None:
        self.assertJobRefused(self.cancel(UNSEEN), "not known to you")
        self.assertRefusal(self.cancel("job-not-an-id"), 400, "invalid_intent")

    def test_a_cancelled_job_is_final_only_once_no_task_is_still_stopping(self) -> None:
        job_id = self.new_job("RUNNING")
        self.drive(job_id, "CANCELLED", stopping=True)
        self.assertEqual("CANCELLED", self.job(job_id)["status"])
        self.assertFalse(self.result(job_id)["final"])
        self.settle(job_id)
        self.assertEqual((True, "CANCELLED"), (self.result(job_id)["final"], self.result(job_id)["status"]))

    # ================================================================================== 7. access
    def test_another_principal_gets_not_found_on_both_reads(self) -> None:
        job_id = self.new_job()
        for suffix in ("", "/result"):
            with self.subTest(route=suffix or "job"):
                self.assertRefusal(self.get(JOB + job_id + suffix, self.token_b), 404, "not_found")
                self.assertEqual(200, self.get(JOB + job_id + suffix, self.token_a).status)

    def test_a_job_that_is_not_yours_reads_exactly_like_one_that_does_not_exist(self) -> None:
        job_id = self.new_job()
        for suffix in ("", "/result"):
            with self.subTest(route=suffix or "job"):
                foreign, unknown = self.get(JOB + job_id + suffix, self.token_b), self.get(JOB + UNSEEN + suffix, self.token_b)
                self.assertEqual((foreign.status, foreign.body), (unknown.status, unknown.body))

    def test_a_path_that_is_not_a_job_route_is_not_found(self) -> None:
        for path in (JOB + "job-xyz", JOB + "job-0123456789abcde", JOB + "JOB-0123456789ABCDEF", JOB + UNSEEN + "/results", JOB + UNSEEN + "/result/extra", "/api/v1/external-jobs"):
            with self.subTest(path=path):
                self.assertRefusal(self.get(path, self.token_a), 404, "not_found")

    def test_a_job_read_takes_no_other_option(self) -> None:
        job_id = self.new_job()
        self.assertRefusal(self.get(f"{JOB}{job_id}?limit=5", self.token_a), 400, "invalid_request")
        self.assertRefusal(self.get(f"{JOB}{job_id}/result?contract_version=1&x=1", self.token_a), 400, "invalid_request")

    # ================================================================================== 8. documents
    def test_a_document_is_uploaded_and_attached_to_a_job(self) -> None:
        uploaded = self.upload()
        self.assertEqual(200, uploaded.status, uploaded.body)
        self.assertEqual({"digest", "document_id", "media_type", "name", "scan", "size"}, set(uploaded.body))
        self.assertEqual({"findings", "needs_confirmation", "status", "summary"}, set(uploaded.body["scan"]))
        self.assertEqual(("clean", "notes.md"), (uploaded.body["scan"]["status"], uploaded.body["name"]))
        self.assertRegex(uploaded.body["document_id"], r"^doc-[0-9a-f]{16}$")
        self.assertRegex(uploaded.body["digest"], r"^[0-9a-f]{64}$")
        document_id = uploaded.body["document_id"]
        job_id = self.new_job(document_ids=[document_id])
        self.assertEqual([document_id], self.job(job_id)["document_ids"])
        artifacts = [item for item in self.result(job_id)["artifacts"] if item["kind"] == "document"]
        self.assertEqual([{"kind": "document", "ref": document_id, "sha256": uploaded.body["digest"]}], artifacts)     # the digest is the one recorded at upload

    def test_a_document_can_be_attached_once(self) -> None:
        document_id = self.upload().body["document_id"]
        self.new_job(document_ids=[document_id])
        self.assertJobRefused(self.submit(document_ids=[document_id]))

    def test_a_document_that_does_not_exist_is_refused_and_nothing_is_started(self) -> None:
        self.assertJobRefused(self.submit(document_ids=["doc-" + "e" * 16]))

    def test_a_document_with_secret_findings_is_refused_for_a_job(self) -> None:
        uploaded = self.upload(data=SECRET_FILE, name="keys.md")
        self.assertEqual((200, "findings"), (uploaded.status, uploaded.body["scan"]["status"]), uploaded.body)
        self.assertTrue(uploaded.body["scan"]["findings"])
        reply = self.submit(document_ids=[uploaded.body["document_id"]])
        self.assertJobRefused(reply)
        self.assertNotIn("hunter2", json.dumps(reply.body))                                         # the secret is never repeated back

    def test_an_upload_needs_the_scope_and_a_template_in_force(self) -> None:
        self.assertRefusal(self.upload(self.token_b), 403, "forbidden")                             # (no template in force for this principal)
        self.assertRefusal(self.upload(self.token_read_only), 403, "forbidden")
        self.assertRefusal(self.call("POST", "/api/v1/documents", None, body=b"text", headers={"X-ForgeCommand-Document-Name": "a.md"}), 401, "unauthenticated")

    def test_an_empty_upload_is_refused(self) -> None:
        self.assertRefusal(self.upload(data=b""), 400, "invalid_intent")

    # ================================================================================== 9. the shape of what comes back
    def test_every_error_body_is_one_of_the_two_documented_shapes(self) -> None:
        refusals = [(self.get(CONTRACT), 401, "unauthenticated"), (self.get(CONTRACT, self.token_submit_only), 403, "forbidden"), (self.get(JOB + UNSEEN, self.token_a), 404, "not_found"),
                    (self.get(JOB + UNSEEN + "?contract_version=9", self.token_a), 400, "unsupported_contract_version"), (self.get(JOB + UNSEEN + "?x=1", self.token_a), 400, "invalid_request"),
                    (self.submit(risk="bad"), 400, "invalid_intent"), (self.send(self.envelope("job.submit", "new", self.submit_params(), issued_ago=900)), 410, "expired")]
        for reply, status, code in refusals:
            with self.subTest(status=status, code=code):
                self.assertRefusal(reply, status, code)
        key = "k-" + uuid.uuid4().hex
        self.submit(key=key)
        self.assertRefusal(self.submit(key=key, objective="different"), 409, "conflict")
        self.assertJobRefused(self.submit(risk="CRITICAL"))

    def test_the_index_and_the_answers_agree_about_statuses_and_routes(self) -> None:
        self.assertEqual(["1"], INDEX["supported_contract_versions"])
        paths = {item["path"] for item in INDEX["routes"]}
        self.assertEqual({CONTRACT, "/api/v1/external-jobs/{job_id}", "/api/v1/external-jobs/{job_id}/result", "/api/v1/external-jobs/{job_id}/files", "/api/v1/intents", "/api/v1/documents"}, paths)      # (errata 1 added the files route)
        job_id = self.new_job()
        for route in INDEX["routes"]:
            if route["method"] == "GET" and "{job_id}" in route["path"] and route["id"] != "files":      # (the files route answers bytes, not a schema: it has its own tests; any other route without a schema must be looked at, not skipped)
                reply = self.get(route["path"].replace("{job_id}", job_id), self.token_a)
                self.assertEqual(200, reply.status)
                jsonschema.validate(reply.body, {"job-status-v1": STATUS_SCHEMA, "job-result-v1": RESULT_SCHEMA}[route["response_schema"]])

    # ================================================================================== 10. the files a job produced (errata 1, request B1)
    def sample_files(self) -> list[dict[str, Any]]:
        """Three changes in one job: a file added (its name has a space in it, to prove the fetch link is encoded), one modified, one deleted."""
        return [{"path": "docs/new guide.md", "change": "ADDED", "data": b"# New guide\nA file the job added.\n"},
                {"path": "docs/guide.md", "change": "MODIFIED", "old": b"old text\n", "data": b"new text\nwith two lines\n"},
                {"path": "docs/old.md", "change": "DELETED", "old": b"going away\n"}]

    def files_job(self, files: list[dict[str, Any]] | None = None, token: str | None = None) -> tuple[str, str, dict[str, Any]]:
        """A succeeded job whose task produced ``files``: ``(job id, candidate commit, its result)``."""
        # Every job has its own tasks even when two share one objective in one second (FC-21.5, D-066).
        job_id = self.new_job("SUCCEEDED", token, objective=self.begin("SUCCEEDED"))
        commit = self.produce(job_id, files if files is not None else self.sample_files())["commit"]
        return job_id, commit, self.result(job_id, token)

    @staticmethod
    def file_artifacts(packet: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {item["ref"]: item for item in packet["artifacts"] if item["kind"] == "file"}

    def fetch(self, job_id: str, commit: str, path: str, token: str | None = None, *, extra: str = "") -> Raw:
        return self.call_raw("GET", f"{JOB}{job_id}/files?commit={commit}&path={quote(path, safe='')}{extra}", token or self.token_a)

    def test_a_job_lists_the_files_it_produced_with_their_size_digest_and_kind_of_change(self) -> None:
        files = self.sample_files()
        job_id, commit, packet = self.files_job(files)
        self.assertEqual({"docs/new guide.md": "ADDED", "docs/guide.md": "MODIFIED", "docs/old.md": "DELETED"}, {item["path"]: item["change"] for item in packet["files_changed"]})
        listed = self.file_artifacts(packet)
        self.assertEqual({"docs/new guide.md", "docs/guide.md"}, set(listed))      # (a deleted file has no bytes, so it has no file artifact)
        task_ids = {item["task_id"] for item in self.job(job_id)["tasks"]}
        for entry in files[:2]:
            artifact = listed[entry["path"]]
            with self.subTest(path=entry["path"]):
                self.assertEqual(("file", "file", commit, len(entry["data"]), sha256(entry["data"])), (artifact["kind"], artifact["type"], artifact["commit"], artifact["size"], artifact["sha256"]))
                self.assertIn(artifact["task_id"], task_ids)
                self.assertEqual(f"{JOB}{job_id}/files?commit={commit}&path={quote(entry['path'], safe='/')}", artifact["fetch"])      # (a relative link to this controller's own route)

    def test_a_file_is_fetched_byte_for_byte_and_the_hash_header_is_the_digest_of_the_body(self) -> None:
        files = self.sample_files()
        job_id, commit, packet = self.files_job(files)
        for entry, artifact in zip(files[:2], (self.file_artifacts(packet)[item["path"]] for item in files[:2])):
            with self.subTest(path=entry["path"]):
                raw = self.call_raw("GET", artifact["fetch"], self.token_a)
                self.assertEqual(200, raw.status)
                self.assertEqual(entry["data"], raw.data)
                self.assertEqual(artifact["sha256"], sha256(raw.data))
                self.assertEqual(sha256(raw.data), raw.headers["x-content-sha256"])
                self.assertEqual(str(len(raw.data)), raw.headers["content-length"])
                self.assertEqual("application/octet-stream", raw.headers["content-type"].split(";")[0])
                self.assertEqual("no-store", raw.headers["cache-control"])
                self.assertEqual(entry["data"], self.fetch(job_id, commit, entry["path"]).data)      # (the same bytes when the link is built by hand)

    def test_only_a_commit_and_path_the_job_lists_is_served(self) -> None:
        job_id, commit, _packet = self.files_job()
        other_id, other_commit, _other = self.files_job([{"path": "docs/other.md", "change": "ADDED", "data": b"another job's file\n"}])
        cases = {"a path the job does not list": (commit, "docs/other.md"), "a deleted file": (commit, "docs/old.md"), "another job's commit": (other_commit, "docs/guide.md"),
                 "a commit nobody listed": ("0" * 40, "docs/guide.md"), "a short commit": (commit[:12], "docs/guide.md"), "an upper-case commit": (commit.upper(), "docs/guide.md"),
                 "a parent directory": (commit, "../docs/guide.md"), "a path that climbs out and back": (commit, "docs/../docs/guide.md"), "an absolute path": (commit, "/docs/guide.md"),
                 "an absolute path outside": (commit, "/etc/passwd"), "a directory": (commit, "docs"), "a dot part": (commit, "./docs/guide.md"), "an empty part": (commit, "docs//guide.md"),
                 "a backslash": (commit, "docs\\guide.md"), "a path with a control character": (commit, "docs/guide.md\x01")}
        for name, (use_commit, path) in cases.items():
            with self.subTest(name):
                self.assertRefusal(self.fetch(job_id, use_commit, path).reply(), 404, "not_found")
        self.assertEqual(b"another job's file\n", self.fetch(other_id, other_commit, "docs/other.md").data)      # (each job serves its own)
        self.assertRefusal(self.fetch(other_id, commit, "docs/guide.md").reply(), 404, "not_found")

    def test_an_encoded_traversal_a_nul_a_newline_and_a_revision_name_are_not_found(self) -> None:
        """The query is decoded once, then judged: an encoded `..`, a doubly encoded one (which is only odd text), an encoded NUL or newline, and a branch name in place of a commit are all the same 404."""
        job_id, commit, _packet = self.files_job()
        base = f"{JOB}{job_id}/files?"
        cases = {"encoded traversal": f"commit={commit}&path=%2e%2e/docs/guide.md", "encoded traversal with an encoded slash": f"commit={commit}&path=%2e%2e%2fdocs%2fguide.md",
                 "double-encoded traversal": f"commit={commit}&path=%252e%252e/docs/guide.md", "encoded NUL": f"commit={commit}&path=docs/guide.md%00", "encoded newline": f"commit={commit}&path=docs/guide.md%0a",
                 "HEAD": "commit=HEAD&path=docs/guide.md", "a branch name": "commit=main&path=docs/guide.md", "an option as a commit": "commit=--help&path=docs/guide.md"}
        for name, query in cases.items():
            with self.subTest(name):
                self.assertRefusal(self.call_raw("GET", base + query, self.token_a).reply(), 404, "not_found")
        self.assertEqual(200, self.call_raw("GET", f"{base}commit={commit}&path=docs/guide.md", self.token_a).status)      # (and the plain request still works)

    def test_another_principal_cannot_fetch_and_is_told_what_it_is_told_for_a_job_that_does_not_exist(self) -> None:
        job_id, commit, _packet = self.files_job()
        foreign = self.fetch(job_id, commit, "docs/guide.md", self.token_b)
        unknown = self.fetch(UNSEEN, commit, "docs/guide.md", self.token_b)
        self.assertRefusal(foreign.reply(), 404, "not_found")
        self.assertEqual((foreign.status, foreign.data), (unknown.status, unknown.data))
        self.assertEqual(404, self.fetch(UNSEEN, commit, "docs/guide.md").status)

    def test_a_fetch_needs_a_token_with_the_read_scope(self) -> None:
        job_id, commit, _packet = self.files_job()
        url = f"{JOB}{job_id}/files?commit={commit}&path=docs/guide.md"
        self.assertRefusal(self.call_raw("GET", url).reply(), 401, "unauthenticated")
        self.assertRefusal(self.call_raw("GET", url, "not-a-token-" + uuid.uuid4().hex).reply(), 401, "unauthenticated")
        self.assertRefusal(self.call_raw("GET", url, self.token_submit_only).reply(), 403, "forbidden")
        self.assertRefusal(self.call_raw("GET", url, self.token_read_only).reply(), 404, "not_found")      # (the scope is enough for the route; the job is another principal's)
        self.assertEqual(200, self.call_raw("GET", url, self.token_a).status)

    def test_a_fetch_names_the_file_with_commit_and_path_and_takes_no_other_option(self) -> None:
        job_id, commit, _packet = self.files_job()
        for query in ("", f"?commit={commit}", "?path=docs/guide.md", f"?commit={commit}&commit={commit}&path=docs/guide.md"):
            with self.subTest(query=query):
                self.assertRefusal(self.call_raw("GET", f"{JOB}{job_id}/files{query}", self.token_a).reply(), 400, "invalid_request")
        self.assertRefusal(self.fetch(job_id, commit, "docs/guide.md", extra="&limit=5").reply(), 400, "invalid_request")
        self.assertRefusal(self.call_raw("GET", f"{JOB}{job_id}?commit={commit}&path=docs/guide.md", self.token_a).reply(), 400, "invalid_request")      # (the other reads still take no file options)
        self.assertRefusal(self.fetch(job_id, commit, "docs/guide.md", extra="&contract_version=9").reply(), 400, "unsupported_contract_version")
        self.assertEqual(200, self.fetch(job_id, commit, "docs/guide.md", extra="&contract_version=1").status)
        self.assertRefusal(self.call_raw("GET", f"{JOB}{UNSEEN}/files", self.token_a).reply(), 404, "not_found")      # (a job that is not yours is not found before anything else is said)

    def test_a_link_and_a_submodule_are_listed_with_their_type_and_no_fetch_link(self) -> None:
        files = [{"path": "docs/latest.md", "change": "ADDED", "type": "symlink", "data": b"guide.md"}, {"path": "vendor/library", "change": "ADDED", "type": "submodule", "data": b""},
                 {"path": "docs/plain.md", "change": "ADDED", "data": b"plain\n"}]
        job_id, commit, packet = self.files_job(files)
        listed = self.file_artifacts(packet)
        self.assertEqual({"docs/latest.md", "vendor/library", "docs/plain.md"}, set(listed))
        for path, kind in (("docs/latest.md", "symlink"), ("vendor/library", "submodule")):
            with self.subTest(path=path):
                artifact = listed[path]
                self.assertEqual((kind, None, commit), (artifact["type"], artifact["sha256"], artifact["commit"]))
                self.assertNotIn("fetch", artifact)
                self.assertRefusal(self.fetch(job_id, commit, path).reply(), 404, "not_found")      # (nothing is served for a link or a submodule, even when asked by hand)
        self.assertEqual("file", listed["docs/plain.md"]["type"])
        self.assertEqual(8, listed["docs/latest.md"]["size"])

    def test_a_file_over_the_fetch_limit_is_listed_with_its_digest_but_refused_and_a_file_at_the_limit_is_served(self) -> None:
        at_limit, over = b"a" * FETCH_LIMIT, b"b" * (FETCH_LIMIT + 1)
        job_id, commit, packet = self.files_job([{"path": "data/at-limit.bin", "change": "ADDED", "data": at_limit}, {"path": "data/over.bin", "change": "ADDED", "data": over}])
        listed = self.file_artifacts(packet)
        self.assertEqual((FETCH_LIMIT, sha256(at_limit)), (listed["data/at-limit.bin"]["size"], listed["data/at-limit.bin"]["sha256"]))
        self.assertEqual((FETCH_LIMIT + 1, sha256(over)), (listed["data/over.bin"]["size"], listed["data/over.bin"]["sha256"]))
        refused = self.fetch(job_id, commit, "data/over.bin")
        self.assertRefusal(refused.reply(), 413, "too_large")
        self.assertIn("read it from the repository", refused.reply().body["message"])
        served = self.fetch(job_id, commit, "data/at-limit.bin")
        self.assertEqual((200, sha256(at_limit)), (served.status, served.headers["x-content-sha256"]))
        self.assertEqual(at_limit, served.data)
        self.assertEqual(10 * 1024 * 1024, FETCH_LIMIT)

    def test_a_job_that_produced_nothing_lists_no_files(self) -> None:
        packet = self.result(self.new_job("SUCCEEDED"))
        self.assertEqual({}, self.file_artifacts(packet))
        self.assertTrue(all(item["change"] in {"ADDED", "MODIFIED", "DELETED", "RENAMED", "CHANGED"} for item in packet["files_changed"]))

    def test_a_result_that_lists_files_does_not_change_what_an_earlier_reader_relies_on(self) -> None:
        """Errata 1 is additive: the fields every v1 reader used are unchanged, and a commit's digest is still null."""
        _job_id, commit, packet = self.files_job()
        commits = [item for item in packet["artifacts"] if item["kind"] == "commit"]
        self.assertEqual([{"kind": "commit", "ref": commit, "sha256": None}], commits)
        self.assertEqual({"kind", "ref", "sha256"}, set(commits[0]))
        for key in ("schema_version", "contract_version", "job_id", "correlation_id", "status", "final", "summary", "files_changed", "files_truncated", "checks", "decisions", "risks", "artifacts", "preserved"):
            self.assertIn(key, packet)

    # ================================================================================== 11. who produced the work, and when (errata 1, request B3)
    def test_the_job_and_the_result_carry_the_time_the_work_started_and_ended(self) -> None:
        running = self.new_job("RUNNING")
        for shown in (self.job(running), self.result(running)):
            self.assertIn("started_at", shown)
            self.assertIn("completed_at", shown)
            self.assertIsNone(shown["completed_at"])      # (a job that is not final has not completed)
        done = self.new_job("SUCCEEDED")
        for shown in (self.job(done), self.result(done)):
            self.assertIsInstance(shown["completed_at"], str)
            self.assertTrue(shown["started_at"] is None or shown["started_at"] <= shown["completed_at"], shown)
        for stamp in (self.job(done)["completed_at"], self.job(done)["started_at"]):
            if stamp is not None:
                self.assertIsNotNone(datetime.fromisoformat(stamp.replace("Z", "+00:00")).tzinfo)
        self.assertEqual(self.job(done)["completed_at"], self.result(done)["completed_at"])
        self.assertEqual(self.job(done)["started_at"], self.result(done)["started_at"])

    def test_the_result_lists_who_produced_the_work_as_the_controller_recorded_it(self) -> None:
        job_id, _commit, packet = self.files_job()
        producers = packet["producers"]
        self.assertLessEqual(len(producers), LIMITS["result"]["producers_max"])
        attempts = [item for item in producers if item["role"] == "implementation"]
        self.assertTrue(attempts, producers)
        task_ids = {item["task_id"] for item in self.job(job_id)["tasks"]}
        for item in producers:
            with self.subTest(role=item["role"], attempt=item["attempt_id"]):
                for name in ("model_identity", "runtime_kind", "runtime_version", "machine_id", "worker_id", "provider", "started_at", "completed_at"):
                    self.assertTrue(item[name] is None or (isinstance(item[name], str) and item[name]), name)      # (a value is recorded text, or null: never an empty guess)
        for item in attempts:
            self.assertIn(item["task_id"], task_ids)
            self.assertGreaterEqual(item["attempt_number"], 1)
            self.assertTrue(item["attempt_id"])

    def test_a_job_that_has_not_started_lists_no_attempt(self) -> None:
        packet = self.result(self.new_job("QUEUED"))
        self.assertEqual([], [item for item in packet["producers"] if item["role"] == "implementation"])
        self.assertIsNone(packet["started_at"])
        self.assertIsNone(packet["completed_at"])

    # ================================================================================== 12. keys and retries (errata 1, requests B2 and B4)
    def test_an_answer_that_was_lost_is_replayed_to_the_same_envelope_for_as_long_as_the_job_is_kept(self) -> None:
        """What a client does after a connection that dropped after the controller had handled the request (rules I2, O1 and O2): it sends the same envelope again and gets the stored answer."""
        envelope = self.envelope("job.submit", "new", self.submit_params(correlation_id="lost-answer"))
        first = self.send(envelope)
        self.assertEqual((200, False), (first.status, first.body["idempotent_replay"]))
        job_id = first.body["result"]["job_id"]
        self.job(job_id)      # (the job is read in between: nothing about reading changes the stored answer)
        for _ in range(2):
            again = self.send(envelope)
            self.assertEqual((200, True, job_id), (again.status, again.body["idempotent_replay"], again.body["result"]["job_id"]))
            self.assertEqual({key: value for key, value in first.body.items() if key != "idempotent_replay"}, {key: value for key, value in again.body.items() if key != "idempotent_replay"})

    def test_a_replay_is_answered_even_after_the_envelope_expired(self) -> None:
        """Rule I11: the stored answer outlives the envelope.  An envelope that lives two seconds is sent, left to expire, and sent again: it is the stored answer, not `410 expired`."""
        envelope = self.envelope("job.submit", "new", self.submit_params(correlation_id="expired-replay"), lifetime=2)
        first = self.send(envelope)
        self.assertEqual((200, False), (first.status, first.body["idempotent_replay"]), first.body)
        time.sleep(2.5)
        again = self.send(envelope)
        self.assertEqual((200, True, first.body["result"]["job_id"]), (again.status, again.body["idempotent_replay"], again.body["result"]["job_id"]), again.body)
        fresh = self.send(self.envelope("job.submit", "new", self.submit_params(correlation_id="expired-new"), "k-" + uuid.uuid4().hex, issued_ago=900))      # (a key never used is still `410`)
        self.assertRefusal(fresh, 410, "expired")

    def test_a_rate_limited_submit_says_when_to_retry_and_the_same_envelope_works_afterwards(self) -> None:
        envelope = self.envelope("job.submit", "new", self.submit_params(correlation_id="rate-limited"))
        self.provoke_rate_limit()
        refused = self.send(envelope)
        self.assertRefusal(refused, 429, "rate_limited")
        self.assertRegex(refused.headers["retry-after"], r"^[1-9][0-9]*$")      # (whole seconds to wait)
        self.end_rate_limit()
        accepted = self.send(envelope)
        self.assertEqual((200, False), (accepted.status, accepted.body["idempotent_replay"]), accepted.body)      # (the refused attempt created nothing, so this is the first time the key is used)
        self.assertEqual(accepted.body["result"]["job_id"], self.send(envelope).body["result"]["job_id"])

    # ================================================================================== 13. the completion callback (addendum 1)
    def receiver(self) -> CallbackReceiver:
        found = CallbackReceiver()
        self.addCleanup(found.stop)
        return found

    def callback_job(self, receiver: CallbackReceiver, status: str = "RUNNING", **over: Any) -> str:
        return self.new_job(status, callback_url=receiver.url, **over)

    def check_delivery(self, delivery: dict[str, Any], secrets_in_force: list[str] | None = None) -> dict[str, Any]:
        """The delivery is signed as the contract says and the reference verifier accepts it; returns the body."""
        headers, body = delivery["headers"], delivery["body"]
        held = secrets_in_force if secrets_in_force is not None else self.callback_secrets()
        self.assertEqual(verifier.VALID, verifier.verify(headers, body, held, int(headers["x-forgecommand-timestamp"])))      # (the controller's clock may be a test's; staleness has its own test)
        self.assertRegex(headers["x-forgecommand-delivery"], r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        self.assertRegex(headers["x-forgecommand-timestamp"], r"^[0-9]{9,12}$")
        decoded = json.loads(body)
        self.assertEqual(["event", "job_id", "status", "final", "result_url", "schema_version"], list(decoded))       # (compact JSON, keys in a fixed order, a pointer only)
        self.assertEqual(body, json.dumps(decoded, separators=(",", ":")).encode())
        self.assertEqual((headers["x-forgecommand-event"], "1.0"), (decoded["event"], decoded["schema_version"]))
        self.assertEqual(f"/api/v1/external-jobs/{decoded['job_id']}", decoded["result_url"])
        return decoded

    def test_a_callback_url_is_refused_for_a_principal_that_has_no_callback_registration(self) -> None:
        receiver = self.receiver()
        self.assertEqual(200, self.submit(callback_url=receiver.url).status)
        self.addCleanup(self.restore_callbacks)
        self.end_callbacks()
        reply = self.submit(callback_url=receiver.url)
        self.assertJobRefused(reply, "Callbacks are not enabled")
        self.assertNotIn(CallbackReceiver.QUERY_SECRET, json.dumps(reply.body))
        self.assertEqual(200, self.submit().status, "a job without a callback is as it always was")

    def test_a_malformed_callback_url_is_an_invalid_intent_and_the_address_is_not_repeated(self) -> None:
        for name, url in {"relative": "/hooks/forge", "no scheme": "hooks/forge", "other scheme": "ftp://127.0.0.1/hook", "credentials": "http://user:pw@127.0.0.1/hook", "user name": "http://user@127.0.0.1/hook",
                          "fragment": "http://127.0.0.1/hook#top", "space": "http://127.0.0.1/ho ok", "no host": "http:///hook", "port 0": "http://127.0.0.1:0/hook", "not text": 5,
                          "too long": "http://127.0.0.1/" + "a" * LIMITS["callback_url_bytes_max"]}.items():
            with self.subTest(name):
                reply = self.submit(callback_url=url)
                self.assertRefusal(reply, 400, "invalid_intent")
                self.assertNotIn("hook", reply.body["message"])

    def test_a_callback_url_for_a_host_that_was_not_allowed_is_refused_and_nothing_is_started(self) -> None:
        for url in ("https://elsewhere.example.test/hook", "http://127.0.0.2/hook", "http://example.test/hook"):
            with self.subTest(url):
                reply = self.submit(callback_url=url)
                self.assertJobRefused(reply, "not on the list of hosts")
                self.assertNotIn("elsewhere", reply.body["error"]["message"])

    def test_plain_http_is_refused_unless_it_is_enabled(self) -> None:
        receiver = self.receiver()
        self.addCleanup(self.allow_callback_http, True)
        self.allow_callback_http(False)
        self.assertJobRefused(self.submit(callback_url=receiver.url), "plain http")
        self.allow_callback_http(True)
        self.assertEqual(200, self.submit(callback_url=receiver.url).status)

    def test_a_job_without_a_callback_reads_null_and_one_with_a_callback_reads_its_transport_and_no_events_yet(self) -> None:
        self.assertIsNone(self.job(self.new_job())["callback"])
        job_id = self.callback_job(self.receiver())
        self.assertEqual({"transport": "http", "events": []}, self.job(job_id)["callback"])

    def test_the_callback_url_is_never_echoed_by_a_submit_a_replay_or_any_read(self) -> None:
        receiver = self.receiver()
        envelope = self.envelope("job.submit", "new", self.submit_params(callback_url=receiver.url))
        first, replay = self.send(envelope), self.send(envelope)
        self.assertTrue(replay.body["idempotent_replay"])
        job_id = first.body["result"]["job_id"]
        self.drive(job_id, "SUCCEEDED")
        self.deliver_callbacks()
        self.assertTrue(receiver.wait_for(1))
        everything = json.dumps([first.body, replay.body, self.job(job_id), self.result(job_id)])
        for needle in (CallbackReceiver.QUERY_SECRET, "/hooks/forge", f"127.0.0.1:{receiver.server.server_address[1]}"):
            self.assertNotIn(needle, everything)

    def test_the_same_key_with_another_callback_url_is_a_conflict(self) -> None:
        receiver = self.receiver()
        key = "k-" + uuid.uuid4().hex
        self.assertEqual(200, self.submit(key=key, callback_url=receiver.url).status)
        self.assertEqual(200, self.submit(key=key, callback_url=receiver.url).status)
        self.assertRefusal(self.submit(key=key, callback_url=receiver.url + "&other=1"), 409, "conflict")
        self.assertRefusal(self.submit(key=key), 409, "conflict")

    def test_a_signed_finished_callback_is_delivered_and_the_reference_verifier_accepts_it(self) -> None:
        receiver = self.receiver()
        job_id = self.callback_job(receiver)
        self.deliver_callbacks()
        self.assertFalse(receiver.wait_for(1, timeout=0.5), "nothing is sent while the job is running")
        self.drive(job_id, "SUCCEEDED")
        self.deliver_callbacks()
        self.assertTrue(receiver.wait_for(1))
        (delivery,) = receiver.deliveries
        self.assertEqual("/hooks/forge?token=" + CallbackReceiver.QUERY_SECRET, delivery["path"])
        body = self.check_delivery(delivery)
        self.assertEqual({"event": "job.finished", "job_id": job_id, "status": "SUCCEEDED", "final": True}, {key: body[key] for key in ("event", "job_id", "status", "final")})
        self.assertEqual(verifier.event_of(delivery["headers"]), "job.finished")
        for _ in range(3):
            self.deliver_callbacks()
        self.assertFalse(receiver.wait_for(2, timeout=0.5), "job.finished is sent once")
        (event,) = self.job(job_id)["callback"]["events"]
        self.assertEqual(("job.finished", delivery["headers"]["x-forgecommand-delivery"], "delivered", 1, None), (event["event"], event["delivery_id"], event["state"], event["attempts"], event["last_error"]))
        self.assertIsNotNone(event["delivered_at"])

    def test_a_tampered_body_a_tampered_timestamp_and_a_stale_timestamp_are_refused_by_the_reference_verifier(self) -> None:
        receiver = self.receiver()
        job_id = self.callback_job(receiver)
        self.drive(job_id, "SUCCEEDED")
        self.deliver_callbacks()
        self.assertTrue(receiver.wait_for(1))
        (delivery,) = receiver.deliveries
        headers, body, held = delivery["headers"], delivery["body"], self.callback_secrets()
        stamp = int(headers["x-forgecommand-timestamp"])
        self.assertEqual(verifier.VALID, verifier.verify(headers, body, held, stamp))
        self.assertEqual(verifier.BAD_SIGNATURE, verifier.verify(headers, body.replace(b"SUCCEEDED", b"FAILED  "), held, stamp))
        self.assertEqual(verifier.BAD_SIGNATURE, verifier.verify(headers, body + b" ", held, stamp))
        self.assertEqual(verifier.BAD_SIGNATURE, verifier.verify({**headers, "x-forgecommand-timestamp": str(stamp + 1)}, body, held, stamp))
        self.assertEqual(verifier.BAD_SIGNATURE, verifier.verify(headers, body, ["0" * 64], stamp))
        self.assertEqual(verifier.STALE_TIMESTAMP, verifier.verify(headers, body, held, stamp + 301))
        self.assertEqual(verifier.STALE_TIMESTAMP, verifier.verify(headers, body, held, stamp - 301))
        self.assertEqual(verifier.VALID, verifier.verify(headers, body, held, stamp + 300))
        self.assertEqual(verifier.MISSING_HEADER, verifier.verify({key: value for key, value in headers.items() if key != "x-forgecommand-signature"}, body, held, stamp))
        self.assertEqual(verifier.BAD_TIMESTAMP, verifier.verify({**headers, "x-forgecommand-timestamp": "yesterday"}, body, held, stamp))
        self.assertEqual(verifier.NO_SECRET, verifier.verify(headers, body, [], stamp))

    def test_two_signatures_are_sent_while_a_secret_is_being_rotated_and_either_secret_verifies(self) -> None:
        held = self.callback_secrets()
        self.assertEqual(2, len(held))
        receiver = self.receiver()
        job_id = self.callback_job(receiver)
        self.drive(job_id, "SUCCEEDED")
        self.deliver_callbacks()
        self.assertTrue(receiver.wait_for(1))
        (delivery,) = receiver.deliveries
        values = delivery["headers"]["x-forgecommand-signature"].split(",")
        self.assertEqual(2, len(values))
        stamp, body = int(delivery["headers"]["x-forgecommand-timestamp"]), delivery["body"]
        self.assertEqual([verifier.signature(held[0], stamp, body), verifier.signature(held[1], stamp, body)], values)       # (newest first)
        for secret in held:
            self.assertEqual(verifier.VALID, verifier.verify(delivery["headers"], body, [secret], stamp))

    def test_a_failed_delivery_is_retried_with_the_same_delivery_id_and_body(self) -> None:
        receiver = self.receiver()
        receiver.answers = [500, 503]
        job_id = self.callback_job(receiver)
        self.drive(job_id, "SUCCEEDED")
        self.deliver_callbacks()
        self.assertTrue(receiver.wait_for(1))
        for _ in range(2):
            self.callback_time_passes(301)
            self.deliver_callbacks()
        self.assertTrue(receiver.wait_for(3))
        self.assertEqual(1, len({item["headers"]["x-forgecommand-delivery"] for item in receiver.deliveries}))
        self.assertEqual(1, len({item["body"] for item in receiver.deliveries}))
        for delivery in receiver.deliveries:
            self.check_delivery(delivery)
        deadline = time.monotonic() + 10
        while self.job(job_id)["callback"]["events"][0]["state"] != "delivered" and time.monotonic() < deadline:
            time.sleep(0.05)
        (event,) = self.job(job_id)["callback"]["events"]
        self.assertEqual(("delivered", 3, None), (event["state"], event["attempts"], event["last_error"]))

    def test_needs_human_is_sent_before_finished(self) -> None:
        receiver = self.receiver()
        job_id = self.callback_job(receiver)
        self.drive(job_id, "NEEDS_HUMAN")
        self.deliver_callbacks()
        self.assertTrue(receiver.wait_for(1))
        self.drive(job_id, "SUCCEEDED")
        self.deliver_callbacks()
        self.assertTrue(receiver.wait_for(2))
        bodies = [self.check_delivery(item) for item in receiver.deliveries]
        self.assertEqual([("job.needs_human", "NEEDS_HUMAN", False), ("job.finished", "SUCCEEDED", True)], [(item["event"], item["status"], item["final"]) for item in bodies])
        self.assertEqual(["job.needs_human", "job.finished"], [item["event"] for item in self.job(job_id)["callback"]["events"]])

    def test_a_job_that_is_blocked_sends_nothing(self) -> None:
        receiver = self.receiver()
        job_id = self.callback_job(receiver)
        self.drive(job_id, "BLOCKED")
        self.deliver_callbacks()
        self.assertFalse(receiver.wait_for(1, timeout=0.7), "BLOCKED is not an event")
        self.assertEqual([], self.job(job_id)["callback"]["events"])
        self.drive(job_id, "SUCCEEDED")
        self.deliver_callbacks()
        self.assertTrue(receiver.wait_for(1))
        self.assertEqual(["job.finished"], [self.check_delivery(item)["event"] for item in receiver.deliveries])


def _status_test(status: str):
    """One test for one status: a fresh job is brought to it, then read, and what is read is validated (each in its own run, so each gets its own controller state)."""
    def test(self: JobContractSuite) -> None:
        self.reach_and_check(status)
    test.__name__ = f"test_the_status_{status.lower()}_is_reached_and_validated"
    return test


for _status in STATUSES:       # (every status of the index, so that a status added to the index is tested without a new test)
    _test = _status_test(_status)
    setattr(JobContractSuite, _test.__name__, _test)


# ====================================================================================================== fixture-only tests (errata 1, request B4)
class FixtureOnlyContractSuite(ContractClient):
    """FIXTURE-ONLY: what only the fixture server promises, so only the fixture's test module mixes this in (the real service has no state file and no fault injection).

    * a state file that survives a restart: status, result, idempotent replay, uploaded documents, templates and produced files come back exactly as they were;
    * a state file that is damaged is refused at start and left untouched;
    * the four faults (``http_5xx``, ``rate_limited_429``, ``drop_after_commit``, ``in_flight_409``) and what a client must do about each, by the contract's rules O1 to O4, I4 to I6 and the 429 rule;
    * faults and control are refused without ``--enable-control``.

    The real service is covered for the 429 (its real rate limit) and for the replay after a lost answer by the shared suite (``test_a_rate_limited_submit_says_when_to_retry_and_the_same_envelope_works_afterwards``
    and ``test_an_answer_that_was_lost_is_replayed_to_the_same_envelope_for_as_long_as_the_job_is_kept``).

    The harness supplies ``start_fixture(*args)`` (a started fixture with ``base_url`` and ``stop()``, stopped at the end of the test), ``run_fixture(*args)`` (a fixture that is expected to exit: its
    ``CompletedProcess``), ``new_state_file()`` (a path, in a scratch directory of its own, where no file exists yet), ``control(path, body=None, method="POST")`` (a call with ``token_a``), the shared
    harness hooks (``begin``, ``drive``, ``revoked_template_id``), the tokens, and ``template_id``.
    """

    # ---- helpers
    def tokens(self) -> list[str]:
        return ["--token", self.token_a, "--token", self.token_b, "--read-only-token", self.token_read_only, "--submit-only-token", self.token_submit_only, "--template", f"{self.template_id}:MEDIUM"]

    def boot(self, *args: str, state: Path | None = None, control: bool = True) -> Any:
        """Start a fixture (stopped when the test ends) and point this test's client at it."""
        server = self.start_fixture(*self.tokens(), *(["--state-file", str(state)] if state else []), *(["--enable-control"] if control else []), *args)
        self.base_url = server.base_url
        return server

    def advance(self, job_id: str, to: str) -> None:
        self.assertEqual(200, self.control(f"/fixture/v1/jobs/{job_id}/advance", {"to": to}).status)

    def attach(self, job_id: str, files: list[dict[str, Any]]) -> Reply:
        reply = self.control(f"/fixture/v1/jobs/{job_id}/files", {"files": files})
        self.assertEqual(200, reply.status, reply.body)
        return reply

    def fetch(self, job_id: str, commit: str, path: str) -> Raw:
        return JobContractSuite.fetch(self, job_id, commit, path)      # type: ignore[arg-type]

    @staticmethod
    def b64(data: bytes) -> str:
        return base64.b64encode(data).decode()

    def stop(self, server: Any) -> None:
        server.stop()

    # ---- the state file
    def test_a_restarted_fixture_answers_status_result_and_replay_exactly_as_before(self) -> None:
        state = self.new_state_file()
        first = self.boot(state=state)
        document = self.upload(data=b"# Notes\\nkept across restarts\\n").body["document_id"]
        envelope = self.envelope("job.submit", "new", self.submit_params(correlation_id="restart-1", document_ids=[document]))
        submitted = self.send(envelope)
        job_id = submitted.body["result"]["job_id"]
        self.advance(job_id, "SUCCEEDED")
        data = b"# Written before the restart\\n"
        self.attach(job_id, [{"path": "docs/kept.md", "change": "ADDED", "content_base64": self.b64(data)}, {"path": "docs/gone.md", "change": "DELETED"}])
        cancelled_id = self.new_job("RUNNING")
        self.assertEqual(200, self.cancel(cancelled_id).status)
        revoked = self.revoked_template_id()
        before = {"job": self.get(JOB + job_id, self.token_a).body, "result": self.get(JOB + job_id + "/result", self.token_a).body, "cancelled": self.get(JOB + cancelled_id + "/result", self.token_a).body}
        artifact = next(item for item in before["result"]["artifacts"] if item["kind"] == "file")
        self.stop(first)

        second = self.boot(state=state)
        after = {"job": self.get(JOB + job_id, self.token_a).body, "result": self.get(JOB + job_id + "/result", self.token_a).body, "cancelled": self.get(JOB + cancelled_id + "/result", self.token_a).body}
        self.assertEqual(before, after)
        replay = self.send(envelope)
        self.assertEqual((200, True, job_id), (replay.status, replay.body["idempotent_replay"], replay.body["result"]["job_id"]))
        self.assertEqual({key: value for key, value in submitted.body.items() if key != "idempotent_replay"}, {key: value for key, value in replay.body.items() if key != "idempotent_replay"})
        self.assertRefusal(self.submit(key=envelope["idempotency_key"], objective="a different request"), 409, "conflict")      # (the key is still spent for another request)
        fetched = self.call_raw("GET", artifact["fetch"], self.token_a)
        self.assertEqual((200, data, artifact["sha256"]), (fetched.status, fetched.data, fetched.headers["x-content-sha256"]))
        self.assertJobRefused(self.submit(document_ids=[document]), "not available to attach")      # (the document stayed attached to the first job)
        self.assertJobRefused(self.submit(template_id=revoked), "revoked")                          # (a revoked template stays revoked)
        self.assertEqual(200, self.submit().status)                                                  # (and the template that was in force still is)
        self.assertEqual("job-contract-v1", json.loads(state.read_text(encoding="utf-8"))["fixture"])

    def test_a_scripted_job_continues_from_where_it_stopped(self) -> None:
        state = self.new_state_file()
        script = state.parent / "script.json"
        script.write_text(json.dumps({"default": ["QUEUED", "PLANNING", "RUNNING", "SUCCEEDED"]}), encoding="utf-8")
        first = self.boot("--script", str(script), state=state)
        job_id = self.new_job()
        seen = [self.job(job_id)["status"], self.job(job_id)["status"]]
        self.stop(first)
        self.boot("--script", str(script), state=state)
        seen += [self.job(job_id)["status"] for _ in range(3)]
        self.assertEqual(["QUEUED", "PLANNING", "RUNNING", "SUCCEEDED", "SUCCEEDED"], seen)

    def test_the_state_file_is_always_whole_and_leaves_nothing_else_behind(self) -> None:
        state = self.new_state_file()
        server = self.boot(state=state)
        for number in range(5):
            self.new_job(correlation_id=f"whole-{number}")
            json.loads(state.read_text(encoding="utf-8"))      # (readable at every moment between changes)
        self.stop(server)
        self.assertEqual([state.name], sorted(path.name for path in state.parent.iterdir()))      # (each change is written to a new file that replaces the old one: no temporary file is left)

    def test_a_state_file_that_is_damaged_is_refused_at_start_and_left_as_it_is(self) -> None:
        state = self.new_state_file()
        for name, content in (("text that is not JSON", b"not json at all {"), ("a cut-off file", b'{"fixture": "job-contract-v1", "state_version": 1, "jobs": {'), ("another kind of JSON", b'{"jobs": 1}'),
                              ("another fixture's state", json.dumps({"fixture": "other", "state_version": 1, "jobs": {}, "templates": {}, "documents": {}, "intents": []}).encode()),
                              ("a job whose id is wrong", json.dumps({"fixture": "job-contract-v1", "state_version": 1, "jobs": {"job-0123456789abcdef": {"job_id": "x", "status": "RUNNING"}}, "templates": {}, "documents": {},
                                                                     "intents": []}).encode()),
                              ("bytes that are not UTF-8", b"\\xff\\xfe\\x00")):
            with self.subTest(name):
                state.write_bytes(content)
                completed = self.run_fixture(*self.tokens(), "--state-file", str(state))
                self.assertNotEqual(0, completed.returncode)
                self.assertIn("--state-file", completed.stderr)
                self.assertIn("did not start", completed.stderr)
                self.assertIn("left as it is", completed.stderr)
                self.assertEqual(content, state.read_bytes())      # (never reset, never rewritten)
        state.unlink()
        state.mkdir()
        completed = self.run_fixture(*self.tokens(), "--state-file", str(state))      # (a path that is a directory cannot be read as a state file)
        self.assertNotEqual(0, completed.returncode)
        self.assertIn("did not start", completed.stderr)

    def test_a_missing_state_file_is_a_fresh_start_and_without_the_option_nothing_is_written(self) -> None:
        state = self.new_state_file()
        server = self.boot(state=state)
        self.assertFalse(state.exists())      # (nothing to write until something changes)
        self.new_job()
        self.assertTrue(state.is_file())
        self.stop(server)
        written = sorted(path.name for path in state.parent.iterdir())
        memory = self.boot()      # (no --state-file: state stays in memory, as before)
        job_id = self.new_job()
        self.stop(memory)
        self.boot()
        self.assertRefusal(self.get(JOB + job_id, self.token_a), 404, "not_found")      # (state kept only in memory is gone after a restart)
        self.assertEqual(written, sorted(path.name for path in state.parent.iterdir()))      # (and it wrote no file)

    # ---- faults: what the client sees, and what the contract says it does
    def add_fault(self, kind: str, count: int = 1, match: str = "*", **more: Any) -> dict[str, Any]:
        reply = self.control("/fixture/v1/faults", {"kind": kind, "count": count, "match": match, **more})
        self.assertEqual(200, reply.status, reply.body)
        return reply.body["fault"]

    def test_the_faults_are_listed_added_and_cleared_through_the_control_path(self) -> None:
        self.boot()
        self.assertEqual({"faults": [], "in_flight": 0}, self.control("/fixture/v1/faults", method="GET").body)
        fault = self.add_fault("http_5xx", 2, "job.submit")
        self.assertEqual(("http_5xx", 2, "job.submit"), (fault["kind"], fault["count"], fault["match"]))
        self.assertEqual([fault["id"]], [item["id"] for item in self.control("/fixture/v1/faults", method="GET").body["faults"]])
        cleared = self.control("/fixture/v1/faults", method="DELETE")
        self.assertEqual((200, 1, []), (cleared.status, cleared.body["cleared"], cleared.body["faults"]))
        self.assertEqual([], self.control("/fixture/v1/faults", method="GET").body["faults"])
        self.assertEqual(200, self.submit().status)      # (a cleared fault does nothing)
        for bad in ({"kind": "explode"}, {"kind": "http_5xx", "count": 0}, {"kind": "http_5xx", "count": 1001}, {"kind": "http_5xx", "match": "job.unknown"}, {"kind": "http_5xx", "extra": 1},
                    {"kind": "rate_limited_429", "retry_after": 0}, {"kind": "in_flight_409", "hold_seconds": 99}, {"kind": "http_5xx", "count": True}):
            with self.subTest(bad=bad):
                self.assertRefusal(self.control("/fixture/v1/faults", bad), 400, "invalid_request")
        self.assertRefusal(self.call("GET", "/fixture/v1/faults"), 401, "unauthenticated")

    def test_faults_and_control_are_refused_without_enable_control(self) -> None:
        self.boot(control=False)
        for method, body in (("GET", None), ("POST", {"kind": "http_5xx"}), ("DELETE", None)):
            with self.subTest(method=method):
                self.assertRefusal(self.control("/fixture/v1/faults", body, method), 404, "not_found")
        completed = self.run_fixture(*self.tokens(), "--fault", "http_5xx:1")
        self.assertEqual(2, completed.returncode)
        self.assertIn("--fault needs --enable-control", completed.stderr)
        self.assertEqual(200, self.submit().status)      # (the server without control is unharmed)

    def test_faults_can_be_given_at_start(self) -> None:
        self.boot("--fault", '{"kind": "http_5xx", "count": 1, "match": "contract"}', "--fault", "rate_limited_429:1:job.submit")
        self.assertEqual(2, len(self.control("/fixture/v1/faults", method="GET").body["faults"]))
        self.assertRefusal(self.get(CONTRACT, self.token_a), 503, "unavailable")
        self.assertEqual(200, self.get(CONTRACT, self.token_a).status)
        self.assertRefusal(self.submit(), 429, "rate_limited")
        self.assertEqual(200, self.submit().status)
        completed = self.run_fixture(*self.tokens(), "--enable-control", "--fault", "{broken")
        self.assertEqual(2, completed.returncode)
        completed = self.run_fixture(*self.tokens(), "--enable-control", "--fault", "http_5xx:0")
        self.assertEqual(2, completed.returncode)

    def test_a_5xx_fault_answers_503_and_does_nothing_and_a_retry_with_the_same_key_then_works(self) -> None:
        """Rule O4: retry with backoff, with the same envelope.  The 503 recorded nothing, so the retry is the first use of the key."""
        self.boot()
        self.add_fault("http_5xx", 2, "job.submit")
        envelope = self.envelope("job.submit", "new", self.submit_params(correlation_id="five-xx"))
        for attempt in range(2):
            refused = self.send(envelope)
            with self.subTest(attempt=attempt):
                self.assertRefusal(refused, 503, "unavailable")
                self.assertEqual("1", refused.headers["retry-after"])
        accepted = self.send(envelope)
        self.assertEqual((200, False), (accepted.status, accepted.body["idempotent_replay"]))
        self.assertEqual(accepted.body["result"]["job_id"], self.send(envelope).body["result"]["job_id"])      # (rule I4)
        self.assertEqual(200, self.get(CONTRACT, self.token_a).status)      # (a fault that names an intent type does not touch the reads)
        self.add_fault("http_5xx", 1, "job")
        job_id = accepted.body["result"]["job_id"]
        self.assertRefusal(self.get(JOB + job_id, self.token_a), 503, "unavailable")
        self.assertEqual(200, self.get(JOB + job_id + "/result", self.token_a).status)      # (a fault that names the job route does not touch the result route)
        self.assertEqual(200, self.get(JOB + job_id, self.token_a).status)
        self.add_fault("http_5xx", 1)      # (no match means every request of the contract)
        self.assertRefusal(self.get(CONTRACT, self.token_a), 503, "unavailable")

    def test_a_429_fault_answers_with_retry_after_and_does_nothing(self) -> None:
        self.boot()
        self.add_fault("rate_limited_429", 2, "intents", retry_after=7)
        envelope = self.envelope("job.submit", "new", self.submit_params(correlation_id="limited"))
        for _ in range(2):
            refused = self.send(envelope)
            self.assertRefusal(refused, 429, "rate_limited")
            self.assertEqual("7", refused.headers["retry-after"])
        accepted = self.send(envelope)
        self.assertEqual((200, False), (accepted.status, accepted.body["idempotent_replay"]))
        self.add_fault("rate_limited_429", 1, "result")
        job_id = accepted.body["result"]["job_id"]
        limited = self.get(JOB + job_id + "/result", self.token_a)
        self.assertRefusal(limited, 429, "rate_limited")
        self.assertEqual("2", limited.headers["retry-after"])      # (the default wait is 2 seconds)
        self.assertEqual(200, self.get(JOB + job_id + "/result", self.token_a).status)

    def test_a_drop_after_commit_fault_applies_the_request_and_sends_no_answer_and_the_same_envelope_gets_the_stored_answer(self) -> None:
        """Rules O1 to O3: when no answer arrives the client sends the SAME envelope again, never a new key; the original did run, so it gets its stored answer."""
        state = self.new_state_file()
        server = self.boot(state=state)
        self.add_fault("drop_after_commit", 1, "job.submit")
        envelope = self.envelope("job.submit", "new", self.submit_params(correlation_id="dropped"))
        with self.assertRaises((http.client.RemoteDisconnected, ConnectionError, http.client.BadStatusLine)):
            self.send(envelope)
        self.assertEqual([], self.control("/fixture/v1/faults", method="GET").body["faults"])      # (the fault was used once)
        replay = self.send(envelope)
        self.assertEqual((200, True), (replay.status, replay.body["idempotent_replay"]))      # (it was applied and recorded before the connection was closed)
        job_id = replay.body["result"]["job_id"]
        self.assertEqual("dropped", self.job(job_id)["correlation_id"])
        self.stop(server)
        self.boot(state=state)      # (and the record had been written to the state file, so it survives a restart too)
        self.assertEqual(job_id, self.send(envelope).body["result"]["job_id"])

    def test_a_drop_after_commit_fault_on_a_read_sends_nothing_and_changes_nothing(self) -> None:
        self.boot()
        job_id = self.new_job()
        self.add_fault("drop_after_commit", 1, "result")
        with self.assertRaises((http.client.RemoteDisconnected, ConnectionError, http.client.BadStatusLine)):
            self.get(JOB + job_id + "/result", self.token_a)
        self.assertEqual(200, self.get(JOB + job_id + "/result", self.token_a).status)

    def test_an_in_flight_fault_answers_an_identical_resend_with_409_until_the_original_finishes(self) -> None:
        """Rule I6: a 409 for a request identical to the first means the earlier attempt is still running.  The client waits and resends the same envelope; it never starts a new job with a new key."""
        self.boot()
        self.add_fault("in_flight_409", 1, "job.submit", hold_seconds=2)
        envelope = self.envelope("job.submit", "new", self.submit_params(correlation_id="in-flight"))
        original: dict[str, Any] = {}
        thread = threading.Thread(target=lambda: original.update(reply=self.send(envelope)), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 15)
        deadline = time.monotonic() + 10
        while self.control("/fixture/v1/faults", method="GET").body["in_flight"] != 1:
            self.assertLess(time.monotonic(), deadline, "the fixture never held the request in flight")
            time.sleep(0.05)
        resent = self.send(envelope)
        self.assertRefusal(resent, 409, "conflict")
        self.assertRefusal(self.submit(key=envelope["idempotency_key"], objective="a different request"), 409, "conflict")      # (the key is busy for any request meanwhile)
        thread.join(15)
        self.assertEqual((200, False), (original["reply"].status, original["reply"].body["idempotent_replay"]))      # (the original was not harmed)
        again = self.send(envelope)
        self.assertEqual((200, True, original["reply"].body["result"]["job_id"]), (again.status, again.body["idempotent_replay"], again.body["result"]["job_id"]))
        self.assertEqual(0, self.control("/fixture/v1/faults", method="GET").body["in_flight"])

    def test_the_control_path_validates_the_files_it_attaches(self) -> None:
        self.boot()
        job_id = self.new_job()
        path = f"/fixture/v1/jobs/{job_id}/files"
        for bad in ({"files": [{"path": "../x", "change": "ADDED"}]}, {"files": [{"path": "/x", "change": "ADDED"}]}, {"files": [{"path": "a.md", "change": "REMOVED"}]}, {"files": [{"path": "a.md", "type": "pipe"}]},
                    {"files": [{"path": "a.md", "content_base64": "***"}]}, {"files": [{"path": "a.md", "generate": {"size": -1}}]}, {"files": [{"path": "a.md", "generate": {"size": 1, "byte": "xy"}}]},
                    {"files": [{"path": "a.md", "unknown": 1}]}, {"files": "no"}, {"other": []}):
            with self.subTest(bad=bad):
                self.assertRefusal(self.control(path, bad), 400, "invalid_request")
        self.assertRefusal(self.control(f"/fixture/v1/jobs/{UNSEEN}/files", {"files": []}), 404, "not_found")
        self.assertRefusal(self.control(path, {"files": [{"path": "a.md", "content_base64": self.b64(b"x" * (3 * 1024 * 1024 + 1))}]}), 413, "too_large")
        self.assertEqual(200, self.control(path, {"files": []}).status)
        self.assertEqual({}, JobContractSuite.file_artifacts(self.result(job_id)))

    def test_a_file_over_the_hash_limit_is_listed_with_its_size_only_and_its_fetch_is_413(self) -> None:
        """Two limits: over 10 MiB a file is listed with size and digest and refused with 413; over 256 MiB the controller does not hash it either, so it has no digest and no link, and a fetch of that pair is still 413."""
        self.boot()
        job_id = self.new_job("SUCCEEDED")
        reply = self.attach(job_id, [{"path": "data/huge.bin", "change": "ADDED", "generate": {"size": HASH_LIMIT + 1, "byte": "z"}},
                                     {"path": "data/large.bin", "change": "ADDED", "generate": {"size": FETCH_LIMIT + 1, "byte": "y"}}])
        commit = reply.body["commit"]
        listed = JobContractSuite.file_artifacts(self.result(job_id))
        self.assertEqual((HASH_LIMIT + 1, None), (listed["data/huge.bin"]["size"], listed["data/huge.bin"]["sha256"]))
        self.assertNotIn("fetch", listed["data/huge.bin"])
        self.assertIn("fetch", listed["data/large.bin"])
        self.assertIsNotNone(listed["data/large.bin"]["sha256"])
        for path, words in (("data/huge.bin", "too large for the controller to hash"), ("data/large.bin", "SHA-256 are in the job's result")):
            refused = self.fetch(job_id, commit, path)
            self.assertRefusal(refused.reply(), 413, "too_large")
            self.assertIn(words, refused.reply().body["message"])

    def test_the_control_path_can_say_who_produced_the_work_and_an_unrecorded_identity_stays_null(self) -> None:
        self.boot()
        job_id = self.new_job("SUCCEEDED")
        entry = {"task_id": "task-0123456789abcdef-step-0", "attempt_id": "attempt-1", "attempt_number": 1, "role": "implementation", "worker_id": "worker-1", "runtime_kind": "example-runtime",
                 "model_identity": None, "provider": None, "runtime_version": None, "machine_id": None, "started_at": None, "completed_at": None, "outcome": "VERIFIED"}
        self.assertEqual(200, self.control(f"/fixture/v1/jobs/{job_id}/producers", {"producers": [entry]}).status)
        (shown,) = self.result(job_id)["producers"]
        self.assertEqual(entry, shown)
        self.assertIsNone(shown["model_identity"])      # (not recorded is null: never filled in)
        self.assertRefusal(self.control(f"/fixture/v1/jobs/{job_id}/producers", {"producers": [{"role": "wizard"}]}), 400, "invalid_request")
        self.assertRefusal(self.control(f"/fixture/v1/jobs/{UNSEEN}/producers", {"producers": []}), 404, "not_found")
