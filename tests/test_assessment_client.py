"""FC-27.1 (D-076, ECO-D-013): the controller's client of a security-assessment service, against a local stand-in (``tests.fixtures.fake_testsecurity``, 127.0.0.1 only).

* The six calls work: the target list, the scanner list, a run submitted with an ``Idempotency-Key``, its status (pending, running, completed over reads), its report (``schema_version`` 1.1, with
  ``image_digest`` for each tool) and a stop of a run (FC-37.15e; one ``POST`` with no body).  Answers are parsed into fixed fields and unknown fields are ignored.
* An idempotent resubmission returns the same run id and creates no second run; a different body under the same key is ``CONFLICT``.
* Every failure maps to one code of the closed set with its fixed words (no word a server said is in them): unreachable, timeout, certificate, authentication (401 and 403), not found, conflict, invalid
  configuration (at most five problems of at most 200 characters), version (the API major and the report schema), too large, the cloud policy and refused addresses.
* The key goes only in the ``X-API-Key`` header, only to the host it is bound to, is resolved just before each request that carries it, is never sent to a version that was not accepted, and its value
  is nowhere (not in an answer, a log or the database).
* The outbound rules of the tool-server probe hold: refused address classes are refused before any key is read, the connection is made to the checked addresses with no second lookup, and the cloud
  decision is read before every request.
"""
from __future__ import annotations

import json
import logging
import sqlite3
import ssl
import time
import unittest
from contextlib import closing
from unittest.mock import patch

from forgecommand import assessment_client as client_module
from forgecommand import mcp_probe
from forgecommand.assessment_client import AssessmentClient
from forgecommand.cloud_access import WORDS_LOCKED, WORDS_OFF, WORDS_UNGRANTED, CloudAccess
from forgecommand.key_store import KeyStore
from forgecommand.settings_store import CONNECTIONS, LOCK, SettingsStore
from tests import fast_fixtures
from tests.fixtures import fake_testsecurity as fake
from tests.fixtures.fake_testsecurity import KEY, TARGET_ONE, TARGET_THREE, TARGET_TWO, FakeTestSecurity
from tests.keys_world import KeyWorld
from tests.oidc_world import certificates
from tests.test_mcp_probe import CaptureLogs, everything

PUBLIC = "203.0.113.9"          # (a documentation address: not loopback, not private, so a cloud target)
REPOSITORIES = ("acme/app", "acme/site")
CONFIG = {"tool_configs": [{"tool_id": fake.TOOL_ONE, "config": {"scan_timeout_minutes": 5}}]}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ClientWorld(KeyWorld):
    def setUp(self) -> None:
        super().setUp()
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("INSERT INTO policy_profiles(policy_id,schema_version,version,body_json,created_at) VALUES('p','1.0','1','{}','now')")
            for name in REPOSITORIES:
                connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,"
                                   "credential_profile,policy_profile,created_at,updated_at) VALUES(?,'1.0','github','acme','u','origin','/c','main','private','c','p','now','now')", (name,))
            connection.commit()
        self.settings = SettingsStore(self.db)
        self.access = CloudAccess(self.db, settings=self.settings)
        self.store = self.keystore()
        self.store.add("ts-key", source="encrypted", hosts=["localhost"], value=KEY, actor="alex", entered_via="command-line", presence="workstation")
        self.resolutions: dict[str, object] = {"localhost": ["127.0.0.1"]}
        self.logs = CaptureLogs()
        logging.getLogger().addHandler(self.logs)
        self.addCleanup(logging.getLogger().removeHandler, self.logs)

    # ---- fixtures
    def resolver(self, host: str, port: int, timeout: float) -> list[str]:
        value = self.resolutions.get(host, ["127.0.0.1"])
        if isinstance(value, Exception):
            raise value
        return list(value)    # type: ignore[arg-type]

    def service(self, **kwargs) -> FakeTestSecurity:
        server = FakeTestSecurity(**kwargs)
        self.addCleanup(server.stop)
        return server

    @staticmethod
    def entry(url: str, **over) -> dict:
        return {"id": "assess-one", "name": "Assessment one", "owner": "local:uid:0", "scope": "deployment", "url": url, "auth_key": "ts-key", "targets": [TARGET_ONE, TARGET_TWO],
                "profiles": [{"name": "quick-scan", "config": CONFIG}], "status": "registered", **over}

    def trusting(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=certificates()["ca.pem"])

    def client(self, server: FakeTestSecurity, *, host: str = "localhost", **over) -> AssessmentClient:
        context = self.trusting() if server.tls else None
        return AssessmentClient(self.db, self.store, self.entry(server.url(host=host), **over), cloud=self.access, resolver=self.resolver, context=context)

    def set_cloud(self, **updates) -> None:
        self.settings.change(updates, based_on=self.settings.current().version, actor="Alex", reason="test", may_remove_lock=True)

    @staticmethod
    def service_run(client: AssessmentClient, key: str = "step-0001") -> str:
        return client.submit_run(TARGET_ONE, CONFIG, idempotency_key=key).data["run_id"]

    @staticmethod
    def proof(server: FakeTestSecurity, *, url: str | None = None, cloud: bool = True) -> client_module.CloudProof:
        """What ``assessment_runs.submitted_to_cloud`` would build for a run sent to this stand-in (the test makes it the same way, through the one issuing door)."""
        return client_module.issue_proof(client_module.address_digest(url or server.url(host="localhost")), cloud)

    def assert_failed(self, answer, code: str) -> None:
        self.assertEqual(code, answer.code, answer.words)
        self.assertFalse(answer.ok)
        self.assertIsNone(answer.data)
        self.assertIn(code, client_module.CODES)


# ===================================================================================================== the five calls
class CallTests(ClientWorld):
    def test_the_targets_and_the_scanners_are_listed_into_fixed_fields_and_unknown_fields_are_ignored(self) -> None:
        server = self.service()
        client = self.client(server)
        targets = client.list_targets()
        self.assertEqual((client_module.OK, "2.1.0", True), (targets.code, targets.api_version, targets.local), targets.words)
        self.assertEqual(3, targets.data["total"])
        self.assertEqual({"id": TARGET_ONE, "name": "Example site", "target_type": "website", "archived": False}, targets.data["targets"][0])
        self.assertEqual({"id", "name", "target_type", "archived"}, set(targets.data["targets"][0]))
        tools = client.list_tools()
        self.assertEqual(client_module.OK, tools.code, tools.words)
        self.assertEqual({"id": fake.TOOL_ONE, "name": "Example scanner", "tool_type": "example-one", "is_active": True}, tools.data["tools"][0])
        self.assertNotIn("config_schema", json.dumps(tools.data))
        self.assertEqual(["GET /api/v1/health", "GET /api/v1/targets/", "GET /api/v1/tools/"], server.paths())          # (the version is asked once; the second call reuses what was verified)

    def test_a_run_is_submitted_polled_to_completion_and_its_report_read(self) -> None:
        server = self.service()
        client = self.client(server)
        created = client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
        self.assertEqual(client_module.OK, created.code, created.words)
        run_id = created.data["run_id"]
        self.assertEqual(("pending", TARGET_ONE), (created.data["status"], created.data["target_id"]))
        sent = server.keyed_requests()[-1]
        self.assertEqual(("POST", "/api/v1/test-runs/"), (sent["method"], sent["path"]))
        self.assertEqual({"target_id": TARGET_ONE, **CONFIG}, sent["body"])
        self.assertEqual("step-0001", sent["headers"]["idempotency-key"])
        states = [client.run_status(run_id).data["status"] for _ in range(3)]
        self.assertEqual(["running", "completed", "completed"], states)       # (pending on creation, running on the first read, completed from the second)
        report = client.run_report(run_id)
        self.assertEqual(client_module.OK, report.code, report.words)
        self.assertEqual(("1.1", run_id, "completed"), (report.data["schema_version"], report.data["run_id"], report.data["status"]))
        self.assertEqual([fake.IMAGE_DIGEST, fake.OTHER_DIGEST], [row["image_digest"] for row in report.data["tools"]])
        self.assertEqual(("1.2.3", "registry.example.test/scanners/example-one:1.2.3", 2), (report.data["tools"][0]["tool_version"], report.data["tools"][0]["image_ref"], report.data["tools"][0]["findings"]))
        self.assertEqual({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 1, "INFO": 0, "OTHER": 0}, report.data["totals"]["findings_by_severity"])
        self.assertNotIn("RAW-OUTPUT", json.dumps(report.data))                  # (raw tool output is neither asked for nor kept)
        self.assertEqual(f"/api/v1/test-runs/{run_id}/report?include_raw_output=false", server.keyed_requests()[-1]["path"])

    def test_a_report_schema_of_the_1_1_family_is_accepted_and_any_other_is_a_plain_refusal(self) -> None:
        self.assertEqual("1.1.4", client_module.parse_report({"schema_version": "1.1.4", "test_run": {"id": TARGET_ONE, "status": "completed"}, "target": {}, "totals": {}, "tools": []})["schema_version"])
        for version in ("1.0", "1.2", "2.0", "1.1.x", "1.1.", "", 1.1, None):
            with self.subTest(version=version), self.assertRaises(client_module._Stop) as caught:
                client_module.parse_report({"schema_version": version, "test_run": {"id": TARGET_ONE, "status": "completed"}, "target": {}, "totals": {}, "tools": []})
            self.assertEqual((client_module.VERSION_UNSUPPORTED, client_module.REPORT_SCHEMA_WORDS), (caught.exception.code, caught.exception.words))
        server = self.service(fault="bad_schema")
        client = self.client(server)
        run = self.service_run(client)
        answer = client.run_report(run)
        self.assert_failed(answer, client_module.VERSION_UNSUPPORTED)
        self.assertEqual("report schema not supported: the controller reads only version 1.1 of the report, so it kept nothing from it", answer.words)

    def test_an_answer_is_bounded_into_fixed_fields_whatever_the_server_sends(self) -> None:
        crowd = [{"id": f"t-{n}", "name": "n" * 5000 + "\x07\n", "target_type": "x" * 500} for n in range(client_module.MAX_TARGETS + 20)] + [{"id": "bad id!"}, {"name": "no id"}, "text"]
        parsed = client_module.parse_targets(crowd)
        self.assertEqual((client_module.MAX_TARGETS, len(crowd), 3), (len(parsed["targets"]), parsed["total"], parsed["skipped"]))
        self.assertEqual((client_module.MAX_TEXT_CHARS, 40), (len(parsed["targets"][0]["name"]), len(parsed["targets"][0]["target_type"])))
        self.assertNotIn("\x07", parsed["targets"][0]["name"])
        for bad in (None, {}, "text", 7):
            with self.subTest(bad=bad), self.assertRaises(client_module._Stop):
                client_module.parse_targets(bad)
            with self.assertRaises(client_module._Stop):
                client_module.parse_tools(bad)
            with self.assertRaises(client_module._Stop):
                client_module.parse_run(bad)
        for run in ({"id": "x y", "status": "running"}, {"id": TARGET_ONE, "status": "exploded"}, {"id": TARGET_ONE}):
            with self.subTest(run=run), self.assertRaises(client_module._Stop):
                client_module.parse_run(run)

    def test_a_caller_mistake_raises_before_anything_is_sent(self) -> None:
        server = self.service()
        client = self.client(server)
        for call in (lambda: client.submit_run("bad id", CONFIG, idempotency_key="step-0001"), lambda: client.submit_run(TARGET_ONE, CONFIG, idempotency_key=""),
                     lambda: client.submit_run(TARGET_ONE, CONFIG, idempotency_key="has space"), lambda: client.submit_run(TARGET_ONE, CONFIG, idempotency_key="k" * 256),
                     lambda: client.submit_run(TARGET_ONE, {**CONFIG, "target_id": TARGET_TWO}, idempotency_key="step-0001"),
                     lambda: client.submit_run(TARGET_ONE, {**CONFIG, "Callback_URL": "https://x.example.test/"}, idempotency_key="step-0001"),
                     lambda: client.run_status("../../etc"), lambda: client.run_report("a/b"), lambda: client.run_status("")):
            with self.assertRaises(ValueError) as caught:
                call()
            self.assertIn("Nothing was sent", str(caught.exception))
        self.assertEqual([], server.requests)


class RepairTests(ClientWorld):
    def test_a_service_that_echoes_the_key_in_its_reason_never_gets_it_back(self) -> None:
        server = self.service()
        client = self.client(server)
        original = server._create

        def echo(handler, headers, body):
            server._send(handler, 400, {"detail": f"bad option {KEY}; piece {KEY[5:21]} is wrong; ok"})
        server._create = echo
        answer = client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
        self.assert_failed(answer, client_module.INVALID_CONFIG)
        self.assertNotIn("FAKEKEY", repr(answer))
        self.assertNotIn(KEY[5:13], repr(answer))
        server._create = original

    def test_names_are_compared_normalised_and_nested_ones_are_refused_by_the_client(self) -> None:
        client = self.client(self.service())
        for name in (" target_id", "target-id", "callback_url ", "Callback-Url", "TARGET-ID"):
            for config in ({name: "x"}, {"tool_configs": [{"tool_id": "t", "config": {name: "x"}}]}):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    client.submit_run(TARGET_ONE, config, idempotency_key="step-0001")

    def test_redaction_keeps_ids_and_digests_and_takes_out_the_key_and_its_pieces(self) -> None:
        self.assertEqual(f"sha256:{'a1' * 32}", client_module.scrub(f"sha256:{'a1' * 32}", KEY))
        self.assertNotIn("0123456789", client_module.redact(f"x {KEY[10:25]} y", KEY))


# ===================================================================================================== idempotency
class IdempotencyTests(ClientWorld):
    def test_the_same_key_and_body_returns_the_same_run_and_creates_no_second(self) -> None:
        server = self.service()
        client = self.client(server)
        first = client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
        client.run_status(first.data["run_id"])
        again = client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
        self.assertEqual((client_module.OK, first.data["run_id"]), (again.code, again.data["run_id"]))
        self.assertEqual("running", again.data["status"])                          # (the progress is read when it is replayed)
        self.assertEqual(1, len(server.runs))
        other = client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0002")
        self.assertNotEqual(first.data["run_id"], other.data["run_id"])
        self.assertEqual(2, len(server.runs))

    def test_a_different_body_under_the_same_key_is_a_conflict_with_fixed_words(self) -> None:
        server = self.service()
        client = self.client(server)
        client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
        for target, config in ((TARGET_TWO, CONFIG), (TARGET_ONE, {"tool_configs": []})):
            answer = client.submit_run(target, config, idempotency_key="step-0001")
            self.assert_failed(answer, client_module.CONFLICT)
            self.assertEqual(client_module.WORDS[client_module.CONFLICT], answer.words)
        self.assertEqual(1, len(server.runs))

    def test_a_refused_request_records_nothing_so_the_same_key_can_be_retried(self) -> None:
        server = self.service(fault="invalid_config")
        client = self.client(server)
        self.assert_failed(client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001"), client_module.INVALID_CONFIG)
        server.fault = None
        retried = client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
        self.assertEqual(client_module.OK, retried.code, retried.words)
        self.assertEqual(1, len(server.runs))


# ===================================================================================================== FC-27.3: API major 3 and archived targets
class ArchivedTargetTests(ClientWorld):
    ARCHIVED = {"11111111-1111-4111-8111-111111111111"}

    def archived_service(self, **kwargs) -> FakeTestSecurity:
        return self.service(targets=[fake.target(TARGET_ONE, "Example site", archived=True), fake.target(TARGET_TWO, "Example image", "docker_image")], **kwargs)

    def test_major_2_lists_exactly_as_before_and_major_3_asks_for_archived_targets_in_the_same_request(self) -> None:
        two = self.service()
        self.client(two).list_targets()
        self.assertEqual(["GET /api/v1/health", "GET /api/v1/targets/"], two.paths())                      # (no query parameter at 2.1.0)
        three = self.archived_service(version="3.0.0")
        answer = self.client(three).list_targets()
        self.assertEqual(["GET /api/v1/health", "GET /api/v1/targets/?include_archived=true"], three.paths())
        self.assertEqual((client_module.OK, "3.0.0", 2), (answer.code, answer.api_version, answer.data["total"]), answer.words)
        self.assertEqual({TARGET_ONE: True, TARGET_TWO: False}, {item["id"]: item["archived"] for item in answer.data["targets"]})
        self.assertEqual(1, sum(1 for item in three.requests if "include_archived=true" in item["path"]))
        tools = self.client(three).list_tools()
        self.assertEqual("GET /api/v1/tools/", three.paths()[-1], tools.words)                              # (only the target list carries the parameter)

    def test_major_4_is_accepted_and_asks_for_archived_targets_like_major_3(self) -> None:
        """FC-27.4: nothing the client reads changed from 3 to 4.x."""
        for version in ("4.0.0", "4.3.0"):
            with self.subTest(version=version):
                four = self.archived_service(version=version)
                answer = self.client(four).list_targets()
                self.assertEqual((client_module.OK, version, 2), (answer.code, answer.api_version, answer.data["total"]), answer.words)
                self.assertEqual(["GET /api/v1/health", "GET /api/v1/targets/?include_archived=true"], four.paths())
                self.assertEqual({TARGET_ONE: True, TARGET_TWO: False}, {item["id"]: item["archived"] for item in answer.data["targets"]})

    def test_the_fake_at_major_3_hides_archived_targets_unless_asked_and_serves_one_by_id(self) -> None:
        three = self.archived_service(version="3.0.0")
        plain = self.client(three)._run("GET", client_module.TARGETS_PATH, client_module.parse_targets)          # (a list without the parameter)
        self.assertEqual([TARGET_TWO], [item["id"] for item in plain.data["targets"]])
        two = self.archived_service()
        self.assertEqual(2, self.client(two).list_targets().data["total"], "major 2 hides nothing")

    def test_a_malformed_or_odd_archived_at_counts_as_archived_and_null_or_absent_does_not(self) -> None:
        raw = [{"id": f"t-{index}", "name": "n", "archived_at": value} for index, value in enumerate(["2026-10-20T08:00:00", "", "not a time", 5, True, {"a": 1}, [1]])]
        raw += [{"id": "t-null", "name": "n", "archived_at": None}, {"id": "t-absent", "name": "n"}]
        found = {item["id"]: item["archived"] for item in client_module.parse_targets(raw)["targets"]}
        self.assertEqual({"t-null": False, "t-absent": False}, {name: found[name] for name in ("t-null", "t-absent")})
        self.assertTrue(all(found[f"t-{index}"] for index in range(7)), found)

    def test_a_run_on_an_archived_target_is_target_archived_with_fixed_words_and_is_not_started(self) -> None:
        for version in ("3.0.0", "2.1.0"):
            with self.subTest(version):
                server = self.archived_service(version=version)
                answer = self.client(server).submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
                self.assert_failed(answer, client_module.TARGET_ARCHIVED)
                self.assertEqual(client_module.WORDS[client_module.TARGET_ARCHIVED], answer.words)
                self.assertNotIn("Target is archived", answer.words)                                       # (the service's text is compared, never shown)
                self.assertEqual({}, server.runs)
                self.assertNotIn(client_module.TARGET_ARCHIVED, {"UNREACHABLE", "TIMEOUT", "UNEXPECTED"})
                self.assertIn("restore", answer.words)
                self.assertIn("removed from the step or the connection", answer.words)
                other = self.client(server).submit_run(TARGET_TWO, CONFIG, idempotency_key="step-0002")      # (another target is untouched)
                self.assertEqual(client_module.OK, other.code, other.words)

    def test_a_restored_target_takes_a_run_with_the_same_key(self) -> None:
        server = self.archived_service(version="3.0.0")
        client = self.client(server)
        self.assert_failed(client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001"), client_module.TARGET_ARCHIVED)
        server.restore(TARGET_ONE)
        again = client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
        self.assertEqual(client_module.OK, again.code, again.words)           # (a refused request records nothing)
        server.archive(TARGET_ONE)
        self.assert_failed(client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0002"), client_module.TARGET_ARCHIVED)

    def test_every_other_409_stays_a_conflict(self) -> None:
        server = self.service()
        client = self.client(server)
        client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
        answer = client.submit_run(TARGET_TWO, CONFIG, idempotency_key="step-0001")                           # (the idempotency mismatch)
        self.assert_failed(answer, client_module.CONFLICT)
        bodies = {"a page": b"<html>Target is archived</html>", "other detail": b'{"detail": "Target is archived."}', "detail in a list": b'{"detail": ["Target is archived"]}',
                  "another case": b'{"detail": "target is archived"}', "no detail": b'{"error": "Target is archived"}', "a list": b'["Target is archived"]', "empty": b"",
                  "not json": b"{Target is archived", "a string": b'"Target is archived"', "padded": b'{"detail": " Target is archived"}',
                  "too large": b'{"detail": "Target is archived", "pad": "' + b"x" * (client_module.ERROR_BODY_BYTES + 100) + b'"}'}
        for label, body in bodies.items():
            with self.subTest(label):
                server = self.service(conflict_body=body)
                answer = self.client(server).submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
                self.assert_failed(answer, client_module.CONFLICT)
                self.assertEqual(client_module.WORDS[client_module.CONFLICT], answer.words)

    def test_a_409_whose_body_arrives_too_slowly_is_a_conflict_within_the_deadline_and_another_status_is_not_changed(self) -> None:
        """A body that cannot be read in time is an unreadable body (``CONFLICT``), never a ``TIMEOUT``, which the runs path would ask again."""
        with patch.object(client_module, "TOTAL_SECONDS", 2.0):
            for label, server in (("an archived target", self.archived_service(version="3.0.0", slow_error_status=409)), ("a mismatch", self.service(slow_error_status=409, conflict_body=b"{}"))):
                with self.subTest(label):
                    started = time.monotonic()
                    answer = self.client(server).submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
                    self.assert_failed(answer, client_module.CONFLICT)
                    self.assertEqual(client_module.WORDS[client_module.CONFLICT], answer.words)
                    self.assertLess(time.monotonic() - started, 5.0)
                    self.assertEqual(1, len([item for item in server.requests if item["method"] == "POST"]))
            for status, body in ((422, None), (400, None)):         # (a slow body on another error status is what it was: a timeout)
                with self.subTest(status=status):
                    server = self.service(slow_error_status=status, fault="invalid_config" if status == 400 else None)
                    answer = self.client(server).submit_run(TARGET_ONE, CONFIG if status == 400 else {"unexpected": True}, idempotency_key="step-0002")
                    self.assert_failed(answer, client_module.TIMEOUT)

    def test_the_exact_text_is_target_archived_whatever_else_the_body_holds(self) -> None:
        server = self.service(conflict_body=b'{"detail": "Target is archived", "extra": "SECRET-LOOKING-DETAIL"}')
        answer = self.client(server).submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
        self.assert_failed(answer, client_module.TARGET_ARCHIVED)
        self.assertNotIn("SECRET-LOOKING-DETAIL", repr(answer))


# ===================================================================================================== acceptance 3: every failure maps to a code with fixed words
class FailureTests(ClientWorld):
    def test_unreachable(self) -> None:
        server = self.service()
        client = self.client(server)
        server.stop()
        answer = client.list_targets()
        self.assert_failed(answer, client_module.UNREACHABLE)
        self.assertEqual(client_module.WORDS[client_module.UNREACHABLE], answer.words)

    def test_a_name_that_does_not_resolve_is_unreachable_and_a_slow_lookup_is_a_timeout(self) -> None:
        server = self.service()
        self.resolutions["gone.example.test"] = OSError("no such host")
        self.assert_failed(self.client(server, host="gone.example.test").list_targets(), client_module.UNREACHABLE)
        self.resolutions["slow.example.test"] = TimeoutError("the name lookup took too long")
        self.assert_failed(self.client(server, host="slow.example.test").list_targets(), client_module.TIMEOUT)
        self.resolutions["empty.example.test"] = []
        self.assert_failed(self.client(server, host="empty.example.test").list_targets(), client_module.UNREACHABLE)
        self.assertEqual([], server.requests)

    def test_a_service_that_does_not_answer_in_time_is_a_timeout(self) -> None:
        server = self.service(fault="slow", slow_seconds=20)
        with patch.object(client_module, "TOTAL_SECONDS", 1.0):
            answer = self.client(server).list_targets()
        self.assert_failed(answer, client_module.TIMEOUT)
        self.assertEqual(client_module.WORDS[client_module.TIMEOUT], answer.words)

    def test_a_certificate_that_is_not_trusted_is_refused_and_nothing_is_sent(self) -> None:
        server = self.service(tls=True)
        other = ssl.create_default_context(cafile=certificates()["other-ca.pem"])
        answer = AssessmentClient(self.db, self.store, self.entry(server.url(host="localhost")), cloud=self.access, resolver=self.resolver, context=other).list_targets()
        self.assert_failed(answer, client_module.CERTIFICATE)
        self.assertEqual([], server.requests)

    def test_authentication_refused_for_an_unknown_key_and_for_a_missing_scope(self) -> None:
        for label, keys in (("unknown key", {"some-other-key-value": None}), ("no scope", {KEY: ["targets:read"]})):
            with self.subTest(label):
                server = self.service(keys=keys)
                client = self.client(server)
                answer = client.list_tools() if label == "no scope" else client.list_targets()
                self.assert_failed(answer, client_module.AUTH_REFUSED)
                self.assertEqual(client_module.WORDS[client_module.AUTH_REFUSED], answer.words)
                self.assertNotIn("Could not validate", answer.words)                      # (the service's own text is never repeated)

    def test_not_found_for_a_run_the_service_does_not_have_and_for_an_unknown_target(self) -> None:
        server = self.service()
        client = self.client(server)
        self.assert_failed(client.run_status("00000000-0000-4000-8000-000000000000"), client_module.NOT_FOUND)
        self.assert_failed(client.run_report("00000000-0000-4000-8000-000000000000"), client_module.NOT_FOUND)
        self.assert_failed(client.submit_run("44444444-4444-4444-8444-444444444444", CONFIG, idempotency_key="step-0001"), client_module.NOT_FOUND)
        self.assertEqual(client_module.WORDS[client_module.NOT_FOUND], client.run_status("00000000-0000-4000-8000-000000000000").words)

    def test_an_invalid_configuration_gives_at_most_five_short_problems_and_never_what_the_server_echoes(self) -> None:
        server = self.service(fault="invalid_config")
        answer = self.client(server).submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
        self.assert_failed(answer, client_module.INVALID_CONFIG)
        self.assertEqual(client_module.WORDS[client_module.INVALID_CONFIG], answer.words)
        self.assertEqual(client_module.MAX_PROBLEMS, len(answer.problems))
        self.assertTrue(all(len(item) <= client_module.MAX_PROBLEM_CHARS for item in answer.problems))
        self.assertTrue(answer.problems[0].startswith("Invalid config for tool 'Example scanner'"))
        self.assertEqual(0, len(server.runs))
        problems = client_module._problems({"detail": [{"loc": ["body", "tool_configs", 0, "tool_id"], "msg": "must be uuid", "type": "uuid_parsing", "input": "SECRET-LOOKING-INPUT"}] * 8})
        self.assertEqual((5, "body.tool_configs.0.tool_id: uuid_parsing"), (len(problems), problems[0]))
        long = client_module._problems({"detail": "x" * 900 + "; y"})
        self.assertEqual((client_module.MAX_PROBLEM_CHARS, "y"), (len(long[0]), long[1]))
        self.assertEqual(("(not shown)",), client_module._problems({"detail": "token=ghp_" + "a1B2c3D4" * 5}))
        self.assertEqual(("the service gave no reason",), client_module._problems({"nothing": 1}))
        shown = self.client(self.service()).submit_run(TARGET_ONE, {"unexpected": True}, idempotency_key="step-0009")
        self.assert_failed(shown, client_module.INVALID_CONFIG)                                  # (a 422 from a body without tool_configs: the reason names the field only)
        self.assertEqual("body.tool_configs: missing", shown.problems[0])
        self.assertNotIn("SECRET-LOOKING-INPUT", json.dumps(shown.problems))

    def test_an_api_version_other_than_major_2_3_or_4_is_unsupported_and_the_key_is_never_sent(self) -> None:
        for version in ("1.0.0", "5.0.0", "10.1.0", "0.9.0"):
            with self.subTest(version=version):
                server = self.service(version=version)
                answer = self.client(server).list_targets()
                self.assert_failed(answer, client_module.VERSION_UNSUPPORTED)
                self.assertEqual(client_module.WORDS[client_module.VERSION_UNSUPPORTED], answer.words)
                self.assertEqual(["GET /api/v1/health"], server.paths())
                self.assertEqual([None], server.keys_seen())
                self.assertEqual([], server.keyed_requests(), "no key was sent")
        self.assertEqual("version not supported: the controller works with major version 2, 3 or 4 of the service's API only, so nothing was sent with the key",
                         client_module.WORDS[client_module.VERSION_UNSUPPORTED])
        self.assertEqual((2, 3, 4), client_module.API_MAJORS)
        server = self.service(fault="wrong_version")
        self.assert_failed(self.client(server).submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001"), client_module.VERSION_UNSUPPORTED)
        self.assertEqual([], server.keyed_requests())
        for version in ("2.0.0", "2.1.0", "2.9.12", "3.0.0", "3.4.1"):
            with self.subTest(accepted=version):
                answer = self.client(self.service(version=version)).list_targets()
                self.assertEqual((client_module.OK, version), (answer.code, answer.api_version), answer.words)           # (the version actually read is recorded)
        for odd in ("2", "2.x.0", "", None, 2, "v2.0.0"):
            with self.subTest(odd=odd), self.assertRaises(client_module._Stop) as caught:
                client_module._parse_version({"version": odd})
            self.assertEqual(client_module.UNEXPECTED, caught.exception.code)

    def test_an_oversize_report_is_too_large_and_nothing_is_kept(self) -> None:
        server = self.service(fault="oversize_report")
        client = self.client(server)
        run = self.service_run(client)
        answer = client.run_report(run)
        self.assert_failed(answer, client_module.TOO_LARGE)
        self.assertEqual(client_module.WORDS[client_module.TOO_LARGE], answer.words)

    def test_a_server_error_a_web_page_bad_json_and_a_redirect_are_unexpected_and_the_redirect_is_never_followed(self) -> None:
        for fault in ("5xx", "html", "bad_json", "redirect"):
            with self.subTest(fault):
                elsewhere = self.service()
                server = self.service(fault=fault, redirect_to=elsewhere.url(path="/elsewhere"))
                answer = self.client(server).list_targets()
                self.assert_failed(answer, client_module.UNEXPECTED)
                self.assertEqual(client_module.WORDS[client_module.UNEXPECTED], answer.words)
                self.assertEqual([], elsewhere.requests)
                self.assertNotIn("SECRET-LOOKING-DETAIL", repr(answer))

    def test_the_words_of_every_code_are_fixed_and_the_set_is_closed(self) -> None:
        self.assertEqual(len(client_module.CODES), len(set(client_module.CODES)))
        listed = {"UNREACHABLE", "TIMEOUT", "CERTIFICATE", "AUTH_REFUSED", "NOT_FOUND", "CONFLICT", "INVALID_CONFIG", "VERSION_UNSUPPORTED", "TOO_LARGE", "CLOUD_REFUSED", "ADDRESS_REFUSED"}
        self.assertTrue(listed <= set(client_module.CODES))
        self.assertEqual({"KEY_UNUSABLE", "UNEXPECTED", "OK", "TARGET_ARCHIVED", "ALREADY_ENDED", "CONNECTION_CHANGED"}, set(client_module.CODES) - listed)
        self.assertEqual(set(client_module.CODES), set(client_module.WORDS))


# ===================================================================================================== acceptance 3: the key
class KeyTests(ClientWorld):
    def test_the_key_is_sent_as_x_api_key_on_every_keyed_request_and_never_on_the_version_request(self) -> None:
        server = self.service()
        client = self.client(server)
        client.list_targets()
        client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
        self.assertEqual([None, KEY, KEY], server.keys_seen())
        self.assertEqual([None] * 3, [item["headers"].get("authorization") for item in server.requests])

    def test_the_key_is_resolved_just_before_each_keyed_request_so_a_rotation_takes_effect_at_once(self) -> None:
        server = self.service()
        reads = []
        real = KeyStore.resolve

        def counting(self_, *args, **kwargs):
            reads.append((args[0], kwargs.get("host")))
            return real(self_, *args, **kwargs)
        client = self.client(server)
        with patch.object(KeyStore, "resolve", counting):
            client.list_targets()
            client.list_tools()
            run = client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001").data["run_id"]
            client.run_status(run)
        self.assertEqual([("ts-key", "localhost")] * 4, reads)                          # (one read for each of the four keyed requests; the version request has none)

    def test_a_key_bound_to_another_host_is_refused_before_its_value_is_read_and_nothing_is_sent(self) -> None:
        self.store.add("other-key", source="encrypted", hosts=["other.example.test"], value="sk-test-another-value-9999", actor="alex", entered_via="command-line", presence="workstation")
        server = self.service()
        with patch.object(KeyStore, "_read_encrypted", side_effect=AssertionError("the value must not be read")) as read:
            answer = self.client(server, auth_key="other-key").list_targets()
        read.assert_not_called()
        self.assert_failed(answer, client_module.KEY_UNUSABLE)
        self.assertIn("could not be used for this address", answer.words)
        self.assertIn("forgecommand secrets show other-key", answer.words)
        self.assertEqual(["GET /api/v1/health"], server.paths())                              # (the version request carries no key)
        self.assert_failed(self.client(server, auth_key="no-such-key").list_targets(), client_module.KEY_UNUSABLE)
        self.assertEqual([None, None], server.keys_seen())

    def test_a_key_is_never_sent_without_encryption_off_this_machine(self) -> None:
        server = self.service()
        self.resolutions["localhost"] = ["10.1.2.3"]            # (a private address: local, so no cloud gate, but plain http would cross the network)
        client = self.client(server)
        client._version = "2.1.0"                                # (the version request carries no key and may go over plain http to a private address; this is about the keyed one)
        with patch.object(KeyStore, "_read_encrypted", side_effect=AssertionError("the value must not be read")):
            answer = client.list_targets()
        self.assert_failed(answer, client_module.KEY_UNUSABLE)
        self.assertIn("not encrypted and not on this machine", answer.words)
        self.assertEqual([], server.requests)

    def test_a_key_over_https_to_this_machine_works_and_the_value_is_nowhere(self) -> None:
        server = self.service(tls=True)
        client = self.client(server)
        answers = [client.list_targets(), client.list_tools()]
        run = client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001")
        answers += [run, client.run_status(run.data["run_id"]), client.run_report(run.data["run_id"])]
        self.assertTrue(all(answer.ok for answer in answers), [answer.words for answer in answers])
        self.assertEqual([None] + [KEY] * 5, server.keys_seen())
        refused = self.client(self.service(tls=True, keys={"different-value": None})).list_targets()
        for label, text in (("answers", repr(answers)), ("refusal", repr(refused)), ("database", everything(self.db)), ("logs", "\n".join(self.logs.text))):
            with self.subTest(label):
                self.assertNotIn(KEY, text)
                self.assertNotIn("FAKEKEY", text)

    def test_a_connection_that_names_no_key_sends_nothing_with_a_key(self) -> None:
        server = self.service()
        answer = self.client(server, auth_key=None).list_targets()
        self.assert_failed(answer, client_module.KEY_UNUSABLE)
        self.assertEqual([None], server.keys_seen())


# ===================================================================================================== acceptance 3: addresses and the cloud
class AddressTests(ClientWorld):
    REFUSED = ("169.254.169.254", "169.254.0.1", "fe80::1", "::ffff:169.254.169.254", "0.0.0.0", "0.1.2.3", "::", "224.0.0.1", "239.255.255.250", "ff02::1", "255.255.255.255", "240.0.0.1")

    def test_refused_address_classes_are_refused_before_a_connection_or_a_key_read_under_every_setting(self) -> None:
        self.set_cloud(**{CONNECTIONS: "on"})
        self.access.grant(["acme/app"], actor="Alex")
        server = self.service(tls=True)
        for address in self.REFUSED:
            for scope in ("deployment", ["project:acme/app"]):
                for scheme_url in (f"http://[{address}]:9/api" if ":" in address else f"http://{address}:9/api", f"https://[{address}]/api" if ":" in address else f"https://{address}/api"):
                    with self.subTest(address=address, scope=scope, url=scheme_url):
                        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")), patch.object(KeyStore, "_read_encrypted", side_effect=AssertionError("the key must not be read")):
                            answer = AssessmentClient(self.db, self.store, self.entry(scheme_url, scope=scope), cloud=self.access, resolver=self.resolver, context=self.trusting()).list_targets()
                        self.assert_failed(answer, client_module.ADDRESS_REFUSED)
                        self.assertEqual(0, answer.requests_sent)
                        self.assertIn(answer.words, (mcp_probe.LINK_LOCAL_WORDS, mcp_probe.UNUSABLE_ADDRESS_WORDS))
        self.assertEqual([], server.requests)
        self.resolutions["meta.example.test"] = ["10.1.2.3", "169.254.169.254"]          # (a name with one such address among others)
        answer = self.client(server, host="meta.example.test").list_targets()
        self.assert_failed(answer, client_module.ADDRESS_REFUSED)
        self.assertEqual([], server.requests)

    def test_the_connection_is_made_to_the_checked_address_and_the_name_is_not_looked_up_again(self) -> None:
        server = self.service()
        calls = []

        def once(host: str, port: int, timeout: float) -> list[str]:
            calls.append(host)
            return ["127.0.0.1"] if len(calls) == 1 else [PUBLIC]       # (a second answer would be a rebinding)
        answer = AssessmentClient(self.db, self.store, self.entry(server.url(host="localhost")), cloud=self.access, resolver=once).list_targets()
        self.assertEqual(client_module.OK, answer.code, answer.words)
        self.assertEqual(["localhost"], calls)                                          # (the version request and the call itself share one lookup)
        self.assertEqual(2, len(server.requests))

    def mixed(self, host: str = "localhost") -> None:
        """A host name that resolves to this machine and to a public address: a cloud target, though the first address is the stand-in server."""
        self.resolutions[host] = ["127.0.0.1", PUBLIC]

    def test_a_cloud_host_with_connections_off_locked_or_ungranted_is_refused_and_nothing_is_sent(self) -> None:
        server = self.service(tls=True)
        self.mixed()
        cases = (("off", "deployment", {CONNECTIONS: "off", LOCK: False}, WORDS_OFF), ("off, project", ["project:acme/app"], {CONNECTIONS: "off", LOCK: False}, WORDS_OFF),
                 ("locked", "deployment", {CONNECTIONS: "off", LOCK: True}, WORDS_LOCKED), ("locked, project", ["project:acme/app"], {CONNECTIONS: "off", LOCK: True}, WORDS_LOCKED),
                 ("ungranted", ["project:acme/app"], {CONNECTIONS: "on", LOCK: False}, WORDS_UNGRANTED))
        for label, scope, state, words in cases:
            with self.subTest(label):
                if "acme/app" in self.access.granted_ids():
                    self.access.revoke(["acme/app"], actor="Alex")
                self.set_cloud(**{LOCK: False})
                self.set_cloud(**state)
                if label == "locked, project":
                    self.access.grant(["acme/app"], actor="Alex")      # (a grant is kept but has no effect while the lock is on)
                with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
                    answer = self.client(server, scope=scope).list_targets()
                self.assert_failed(answer, client_module.CLOUD_REFUSED)
                self.assertEqual((0, False), (answer.requests_sent, answer.local))
                self.assertTrue(answer.words.startswith("refused by the cloud policy"), answer.words)
                self.assertIn(words, answer.words)
                self.assertIn("Nothing was sent", answer.words)
                self.assertEqual([], server.requests)

    def test_every_project_a_connection_is_limited_to_must_be_granted(self) -> None:
        server = self.service(tls=True)
        self.mixed()
        self.set_cloud(**{CONNECTIONS: "on"})
        scope = ["project:acme/app", "project:acme/site"]
        self.access.grant(["acme/app"], actor="Alex")
        self.assert_failed(self.client(server, scope=scope).list_targets(), client_module.CLOUD_REFUSED)       # (one of two is not enough)
        self.access.grant(["acme/site"], actor="Alex")
        answer = self.client(server, scope=scope).list_targets()
        self.assertEqual((client_module.OK, False), (answer.code, answer.local), answer.words)

    def test_http_to_a_cloud_target_is_refused_even_when_the_cloud_is_allowed(self) -> None:
        server = self.service()
        self.mixed()
        self.set_cloud(**{CONNECTIONS: "on"})
        answer = self.client(server).list_targets()
        self.assert_failed(answer, client_module.CLOUD_REFUSED)
        self.assertIn("need https", answer.words)
        self.assertEqual([], server.requests)

    def test_a_cloud_target_over_https_goes_through_when_the_cloud_policy_allows_it(self) -> None:
        server = self.service(tls=True)
        self.mixed()
        self.set_cloud(**{CONNECTIONS: "on"})
        answer = self.client(server).list_targets()
        self.assertEqual((client_module.OK, False), (answer.code, answer.local), answer.words)

    def test_a_lock_turned_on_in_the_middle_stops_the_next_request(self) -> None:
        server = self.service(tls=True)
        self.mixed()
        self.set_cloud(**{CONNECTIONS: "on"})
        server.before_answer = lambda count: self.set_cloud(**{LOCK: True}) if count == 1 else None
        answer = self.client(server).list_targets()
        self.assert_failed(answer, client_module.CLOUD_REFUSED)
        self.assertIn(WORDS_LOCKED, answer.words)
        self.assertIn("The call stopped there", answer.words)
        self.assertEqual(["GET /api/v1/health"], server.paths())                           # (the version request went; the keyed request never did)
        self.assertEqual(1, answer.requests_sent)

    def test_a_local_or_private_host_is_allowed_with_cloud_off(self) -> None:
        self.assertEqual("off", self.settings.current().state)
        server = self.service()
        self.assertEqual(client_module.OK, self.client(server).list_targets().code)
        self.resolutions["tools.example.test"] = ["127.0.0.1", "10.1.2.3"]
        self.store.add("private-key", source="encrypted", hosts=["tools.example.test"], value=KEY, actor="alex", entered_via="command-line", presence="workstation")
        answer = self.client(server, host="tools.example.test", scope=["project:acme/app"], auth_key=None).list_tools()
        self.assertEqual(client_module.KEY_UNUSABLE, answer.code)                        # (no key named: nothing keyed is sent, and no cloud decision stood in the way)
        self.assertTrue(answer.local)


class SubmittedRunTests(ClientWorld):
    """FC-37.15d: a run proved (by the caller) to have been sent while the project's access was on is read after the project is turned off; connections off, the lock and unreadable settings still refuse."""

    def started(self) -> tuple[FakeTestSecurity, str]:
        """A run on a cloud-class service, sent while the project is granted and connections are on; then the project is turned off (connections stay on)."""
        server = self.service(tls=True)
        self.resolutions["localhost"] = ["127.0.0.1", PUBLIC]        # (a cloud-class target, though the first address is the stand-in server)
        self.set_cloud(**{CONNECTIONS: "on"})
        self.access.grant(["acme/app"], actor="Alex")
        run_id = self.service_run(self.client(server, scope=["project:acme/app"]))
        self.access.revoke(["acme/app"], actor="Alex")
        server.requests.clear()
        return server, run_id

    def test_status_and_report_with_the_flag_go_through_once_the_project_is_off_and_send_only_the_id(self) -> None:
        server, run_id = self.started()
        client = self.client(server, scope=["project:acme/app"])
        status = client.run_status(run_id, proof=self.proof(server))
        self.assertEqual((client_module.OK, False), (status.code, status.local), status.words)
        report = client.run_report(run_id, proof=self.proof(server))
        self.assertEqual(client_module.OK, report.code, report.words)
        self.assertEqual(["GET /api/v1/health", f"GET /api/v1/test-runs/{run_id}", f"GET /api/v1/test-runs/{run_id}/report?include_raw_output=false"], server.paths())
        self.assertEqual([b"", b"", b""], [item["raw"] for item in server.requests])
        self.assertEqual([None, KEY, KEY], server.keys_seen())

    def test_status_and_report_without_the_flag_are_refused_when_the_project_is_off_and_nothing_is_sent(self) -> None:
        server, run_id = self.started()
        client = self.client(server, scope=["project:acme/app"])
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
            for answer in (client.run_status(run_id), client.run_report(run_id), client.run_status(run_id, proof=None)):
                self.assert_failed(answer, client_module.CLOUD_REFUSED)
                self.assertIn(WORDS_UNGRANTED, answer.words)
        self.assertEqual([], server.requests)

    def test_the_flag_is_off_unless_it_is_asked_for(self) -> None:
        import inspect
        for call in (AssessmentClient.run_status, AssessmentClient.run_report):
            self.assertIsNone(inspect.signature(call).parameters["proof"].default)
            self.assertNotIn("submitted_to_cloud", inspect.signature(call).parameters)
        for call in (AssessmentClient.submit_run, AssessmentClient.list_targets, AssessmentClient.list_tools):
            self.assertNotIn("proof", inspect.signature(call).parameters)

    def test_a_submission_and_the_listings_are_refused_when_the_project_is_off(self) -> None:
        server, _run_id = self.started()
        client = self.client(server, scope=["project:acme/app"])
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
            for answer in (client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0002"), client.list_targets(), client.list_tools()):
                self.assert_failed(answer, client_module.CLOUD_REFUSED)
        self.assertEqual([], server.requests)

    def test_the_flag_is_refused_with_connections_off_the_lock_on_or_unreadable_settings_and_nothing_is_sent(self) -> None:
        server, run_id = self.started()
        cases = (("off", {CONNECTIONS: "off", LOCK: False}, WORDS_OFF), ("locked", {CONNECTIONS: "off", LOCK: True}, WORDS_LOCKED))
        for label, state, words in cases:
            with self.subTest(label):
                self.set_cloud(**{LOCK: False})
                self.set_cloud(**state)
                with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
                    for answer in (self.client(server, scope=["project:acme/app"]).run_status(run_id, proof=self.proof(server)),
                                   self.client(server, scope=["project:acme/app"]).run_report(run_id, proof=self.proof(server))):
                        self.assert_failed(answer, client_module.CLOUD_REFUSED)
                        self.assertEqual(0, answer.requests_sent)
                        self.assertIn(words, answer.words)
                        self.assertIn("Nothing was sent", answer.words)
                self.assertEqual([], server.requests, "not even the version read")
        self.set_cloud(**{LOCK: False})
        self.set_cloud(**{CONNECTIONS: "on"})
        version = self.settings.current().version
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("INSERT INTO controller_settings_versions VALUES(?,'{\"cloud.connections\":\"on\",\"cloud.air_gapped_lock\":false}',?,?,'t','tamper','x')", (version + 1, "0" * 64, version))
            connection.commit()
        answer = self.client(server, scope=["project:acme/app"]).run_status(run_id, proof=self.proof(server))
        self.assert_failed(answer, client_module.CLOUD_REFUSED)
        self.assertEqual(0, answer.requests_sent)
        self.assertIn("could not be read", answer.words)
        self.assertEqual([], server.requests)

    def test_the_flag_does_not_change_the_address_rules(self) -> None:
        server, run_id = self.started()
        client = AssessmentClient(self.db, self.store, self.entry(server.url(host="localhost").replace("https://", "http://"), scope=["project:acme/app"]), cloud=self.access, resolver=self.resolver)
        answer = client.run_status(run_id, proof=self.proof(server, url=client.entry["url"]))
        self.assert_failed(answer, client_module.CLOUD_REFUSED)
        self.assertIn("need https", answer.words)
        self.assertEqual([], server.requests)


class ProofTests(ClientWorld):
    """FC-37.15r1: a run is read, stopped or submitted only under a proof of where it was sent and under its project's decision."""

    def cloud(self, *, grant: bool) -> FakeTestSecurity:
        """A cloud-class service (https; the second address is public) with connections on, and project ``acme/app`` granted or not."""
        server = self.service(tls=True)
        self.resolutions["localhost"] = ["127.0.0.1", PUBLIC]
        self.set_cloud(**{CONNECTIONS: "on"})
        if grant:
            self.access.grant(["acme/app"], actor="Alex")
        return server

    def test_a_deployment_wide_connection_does_not_carry_a_project_that_is_local_only(self) -> None:
        server = self.cloud(grant=False)
        client = self.client(server)                                      # (scope "deployment")
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
            answers = (client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001", repository_id="acme/app"), client.list_targets(repository_id="acme/app"),
                       client.list_tools(repository_id="acme/app"))
        for answer in answers:
            self.assert_failed(answer, client_module.CLOUD_REFUSED)
            self.assertEqual(0, answer.requests_sent)
            self.assertIn(WORDS_UNGRANTED, answer.words)
        self.assertEqual([], server.requests, "not even the version read")

    def test_the_same_deployment_wide_connection_goes_through_for_a_project_that_is_granted_and_for_the_connection_check_that_names_none(self) -> None:
        server = self.cloud(grant=True)
        client = self.client(server)
        self.assertEqual(client_module.OK, client.submit_run(TARGET_ONE, CONFIG, idempotency_key="step-0001", repository_id="acme/app").code)
        self.assertEqual(client_module.OK, client.list_targets(repository_id="acme/app").code)
        self.assertEqual(client_module.OK, client.list_tools().code)
        self.access.revoke(["acme/app"], actor="Alex")
        self.assertEqual(client_module.OK, self.client(server).list_targets().code, "the connection check belongs to no project")
        self.assertEqual(client_module.CLOUD_REFUSED, self.client(server).list_targets(repository_id="acme/site").code, "another project that is not granted")

    def test_a_flag_a_lookalike_or_anything_but_a_cloud_proof_is_refused_before_anything_is_sent(self) -> None:
        server = self.cloud(grant=True)
        run_id = self.service_run(self.client(server))
        server.requests.clear()
        genuine = self.proof(server)

        class Lookalike:
            address, cloud = genuine.address, True
        client = self.client(server)
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
            for forged in (True, False, 1, "yes", {"address": genuine.address, "cloud": True}, (genuine.address, True), Lookalike(), Lookalike):
                for call in (client.run_status, client.run_report, client.run_cancel):
                    with self.subTest(forged=repr(forged)[:30], call=call.__name__), self.assertRaisesRegex(ValueError, "Nothing was sent"):
                        call(run_id, proof=forged)
        self.assertEqual([], server.requests)

    def test_a_cloud_proof_cannot_be_made_by_calling_the_class_changed_or_subclassed(self) -> None:
        genuine = client_module.issue_proof(client_module.address_digest("https://example.test/api"), True)
        self.assertIsInstance(genuine, client_module.CloudProof)
        with self.assertRaises(TypeError):
            client_module.CloudProof(genuine.address, True)
        with self.assertRaises(TypeError):
            client_module.CloudProof(genuine.address, True, _issuer=object())
        with self.assertRaises(AttributeError):
            genuine.cloud = False
        with self.assertRaises(AttributeError):
            del genuine.address
        with self.assertRaises(TypeError):
            type("Forged", (client_module.CloudProof,), {})
        self.assertNotIn(genuine.address, repr(genuine))

    def test_the_address_digest_ignores_spelling_and_tells_every_real_difference(self) -> None:
        base = client_module.address_digest("https://service.example.test/api")
        for same in ("HTTPS://Service.Example.TEST/api", "https://service.example.test:443/api", "https://service.example.test/api/", "https://service.example.test:443/api//"):
            with self.subTest(same):
                self.assertEqual(base, client_module.address_digest(same))
        for other in ("http://service.example.test/api", "https://service.example.org/api", "https://service.example.test:8443/api", "https://service.example.test/other",
                      "https://service.example.test", "https://other.example.test/api"):
            with self.subTest(other):
                self.assertNotEqual(base, client_module.address_digest(other))
        self.assertNotEqual(client_module.address_digest("http://service.example.test/api"), client_module.address_digest("http://service.example.test:8080/api"))
        self.assertEqual(client_module.address_digest("http://service.example.test/api"), client_module.address_digest("http://service.example.test:80/api"))

    def test_a_connection_that_no_longer_points_where_the_run_was_sent_gets_nothing_for_a_read_a_report_or_a_stop(self) -> None:
        sent_to = self.cloud(grant=True)
        run_id = self.service_run(self.client(sent_to, scope=["project:acme/app"]))
        elsewhere = self.service(tls=True)
        url = sent_to.url(host="localhost")
        port = f":{sent_to.port}"
        cases = {"another cloud service, the project still on": self.client(elsewhere, scope=["project:acme/app"]),
                 "same host, another port": AssessmentClient(self.db, self.store, self.entry(url.replace(port, f":{sent_to.port + 1}")), cloud=self.access, resolver=self.resolver, context=self.trusting()),
                 "same host and port, another path": AssessmentClient(self.db, self.store, self.entry(url.replace("/api", "/other")), cloud=self.access, resolver=self.resolver, context=self.trusting())}
        proof = self.proof(sent_to)
        sent_to.requests.clear()
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
            for label, client in cases.items():
                for call in (client.run_status, client.run_report, client.run_cancel):
                    with self.subTest(label, call=call.__name__):
                        answer = call(run_id, proof=proof)
                        self.assert_failed(answer, client_module.CONNECTION_CHANGED)
                        self.assertEqual(0, answer.requests_sent)
                        self.assertIn("the connection was changed", answer.words)
        self.assertEqual([], sent_to.requests)
        self.assertEqual([], elsewhere.requests)

    def test_a_local_service_pointed_at_another_local_service_gets_nothing_either(self) -> None:
        first, second = self.service(), self.service()
        run_id = self.service_run(self.client(first))
        first.requests.clear()
        proof = self.proof(first, url=first.url(host="localhost"), cloud=False)
        for call in (self.client(second).run_status, self.client(second).run_report, self.client(second).run_cancel):
            with self.subTest(call.__name__):
                answer = call(run_id, proof=proof)
                self.assert_failed(answer, client_module.CONNECTION_CHANGED)
                self.assertEqual(0, answer.requests_sent)
        self.assertEqual(([], []), (first.requests, second.requests))

    def test_the_matching_address_is_read_in_any_spelling_and_a_local_proof_still_needs_the_project_to_be_on(self) -> None:
        server = self.cloud(grant=True)
        run_id = self.service_run(self.client(server, scope=["project:acme/app"]))
        spelled = server.url(host="localhost").replace("localhost", "LOCALHOST", 1) + "/"
        client = AssessmentClient(self.db, self.store, self.entry(spelled, scope=["project:acme/app"]), cloud=self.access, resolver=self.resolver, context=self.trusting())
        self.assertEqual(client_module.OK, client.run_status(run_id, proof=self.proof(server)).code)
        self.access.revoke(["acme/app"], actor="Alex")
        local_proof = self.proof(server, cloud=False)
        refused = self.client(server, scope=["project:acme/app"]).run_status(run_id, proof=local_proof, repository_id="acme/app")
        self.assert_failed(refused, client_module.CLOUD_REFUSED)
        self.assertEqual(client_module.OK, self.client(server, scope=["project:acme/app"]).run_status(run_id, proof=self.proof(server)).code)

    def test_a_stop_is_ok_only_when_the_answer_names_the_same_run_with_status_cancelled(self) -> None:
        cases = (({"id": "another-run"}, client_module.RUN_ID_DIFFERS), ({"status": "pending"}, client_module.STATUS_NOT_CANCELLED), ({"status": "running"}, client_module.STATUS_NOT_CANCELLED),
                 ({"status": "completed"}, client_module.STATUS_NOT_CANCELLED), ({"status": "failed"}, client_module.STATUS_NOT_CANCELLED), ({"status": "bogus"}, None),
                 ({"id": "another-run", "status": "cancelled"}, client_module.RUN_ID_DIFFERS))
        for index, (answered, check) in enumerate(cases):
            with self.subTest(str(answered)):
                server = self.service()
                client = self.client(server)
                run_id = self.service_run(client, f"step-{index:04d}")
                server.cancel_answer = answered
                answer = client.run_cancel(run_id)
                self.assert_failed(answer, client_module.UNEXPECTED)
                self.assertEqual(check, answer.check)
                self.assertEqual(client_module.WORDS[client_module.UNEXPECTED], answer.words)
                self.assertNotIn("another-run", repr(answer))
        server = self.service()
        client = self.client(server)
        run_id = self.service_run(client)
        good = client.run_cancel(run_id)
        self.assertEqual((client_module.OK, "cancelled", run_id, None), (good.code, good.data["status"], good.data["run_id"], good.check))


class CancelTests(ClientWorld):
    """FC-37.15e (ECO-D-051): a stop of a run is one ``POST`` with the run's id and nothing else, allowed after the project is turned off on the caller's proof, and refused by the same installation-wide rules."""

    def started(self, **options) -> tuple[FakeTestSecurity, str]:
        """A run on a cloud-class service, sent while the project is granted and connections are on; the project is then turned off (connections stay on)."""
        server = self.service(tls=True, **options)
        self.resolutions["localhost"] = ["127.0.0.1", PUBLIC]
        self.set_cloud(**{CONNECTIONS: "on"})
        self.access.grant(["acme/app"], actor="Alex")
        run_id = self.service_run(self.client(server, scope=["project:acme/app"]))
        self.access.revoke(["acme/app"], actor="Alex")
        server.requests.clear()
        return server, run_id

    def test_a_stop_is_one_post_to_the_run_with_no_body_no_idempotency_header_and_the_key(self) -> None:
        server = self.service()
        client = self.client(server)
        run_id = self.service_run(client)
        server.requests.clear()
        answer = self.client(server).run_cancel(run_id)           # (a client that has not yet verified the service's version)
        self.assertEqual((client_module.OK, "cancelled", run_id), (answer.code, answer.data["status"], answer.data["run_id"]), answer.words)
        self.assertEqual(["GET /api/v1/health", f"POST /api/v1/test-runs/{run_id}/cancel"], server.paths())
        (_health, stop) = server.requests
        self.assertEqual((b"", None), (stop["raw"], stop["body"]))
        self.assertNotIn("idempotency-key", stop["headers"])
        self.assertNotIn("content-type", stop["headers"])
        self.assertEqual([None, KEY], server.keys_seen())
        self.assertEqual("cancelled", client.run_status(run_id).data["status"], "the service now reports the run as stopped")

    def test_the_service_answers_map_to_the_closed_set(self) -> None:
        server = self.service()
        client = self.client(server)
        run_id = self.service_run(client)
        self.assertEqual(client_module.OK, client.run_cancel(run_id).code)
        ended = client.run_cancel(run_id)
        self.assert_failed(ended, client_module.ALREADY_ENDED)
        self.assertEqual("the service says this run has already ended", ended.words)
        self.assertNotIn("SECRET-LOOKING", ended.words)
        missing = client.run_cancel("no-such-run")
        self.assert_failed(missing, client_module.NOT_FOUND)
        server.cancel_role_refused = True
        other = self.service_run(client, "step-0002")
        self.assert_failed(client.run_cancel(other), client_module.AUTH_REFUSED)
        server.cancel_role_refused = False
        server.keys[KEY] = ["runs:read"]
        self.assert_failed(client.run_cancel(other), client_module.AUTH_REFUSED)

    def test_a_bad_request_for_a_stop_is_not_an_ended_run_on_any_other_call(self) -> None:
        for call in (lambda c: c.run_status("r1"), lambda c: c.list_targets()):
            server = self.service(fault="5xx")
            self.assert_failed(call(self.client(server)), client_module.UNEXPECTED)
        self.assertIn(client_module.ALREADY_ENDED, client_module.CODES)
        self.assertIn(client_module.ALREADY_ENDED, client_module.WORDS)

    def test_a_stop_is_never_repeated_by_the_client(self) -> None:
        server = self.service(fault="5xx")
        answer = self.client(server).run_cancel("run-0001")
        self.assertEqual(client_module.UNEXPECTED, answer.code)
        self.assertEqual(1, sum(1 for item in server.requests if item["method"] == "POST"), server.paths())

    def test_a_stop_after_the_projects_turn_off_goes_through_with_the_flag_and_sends_only_the_id(self) -> None:
        server, run_id = self.started()
        client = self.client(server, scope=["project:acme/app"])
        answer = client.run_cancel(run_id, proof=self.proof(server))
        self.assertEqual((client_module.OK, False), (answer.code, answer.local), answer.words)
        self.assertEqual(["GET /api/v1/health", f"POST /api/v1/test-runs/{run_id}/cancel"], server.paths())
        self.assertEqual([b"", b""], [item["raw"] for item in server.requests])

    def test_without_the_flag_a_stop_is_refused_when_the_project_is_off_and_nothing_is_sent(self) -> None:
        server, run_id = self.started()
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
            for answer in (self.client(server, scope=["project:acme/app"]).run_cancel(run_id), self.client(server, scope=["project:acme/app"]).run_cancel(run_id, proof=None)):
                self.assert_failed(answer, client_module.CLOUD_REFUSED)
                self.assertIn(WORDS_UNGRANTED, answer.words)
        self.assertEqual([], server.requests)

    def test_the_flag_is_off_unless_asked_for(self) -> None:
        import inspect
        self.assertIsNone(inspect.signature(AssessmentClient.run_cancel).parameters["proof"].default)

    def test_the_flag_does_not_get_a_stop_past_connections_off_the_lock_or_unreadable_settings(self) -> None:
        server, run_id = self.started()
        for label, state, words in (("off", {CONNECTIONS: "off", LOCK: False}, WORDS_OFF), ("locked", {CONNECTIONS: "off", LOCK: True}, WORDS_LOCKED)):
            with self.subTest(label):
                self.set_cloud(**{LOCK: False})
                self.set_cloud(**state)
                with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
                    answer = self.client(server, scope=["project:acme/app"]).run_cancel(run_id, proof=self.proof(server))
                self.assert_failed(answer, client_module.CLOUD_REFUSED)
                self.assertEqual(0, answer.requests_sent)
                self.assertIn(words, answer.words)
                self.assertEqual([], server.requests, "not even the version read")
        self.set_cloud(**{LOCK: False})
        self.set_cloud(**{CONNECTIONS: "on"})
        version = self.settings.current().version
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("INSERT INTO controller_settings_versions VALUES(?,'{\"cloud.connections\":\"on\",\"cloud.air_gapped_lock\":false}',?,?,'t','tamper','x')", (version + 1, "0" * 64, version))
            connection.commit()
        answer = self.client(server, scope=["project:acme/app"]).run_cancel(run_id, proof=self.proof(server))
        self.assert_failed(answer, client_module.CLOUD_REFUSED)
        self.assertIn("could not be read", answer.words)
        self.assertEqual([], server.requests)

    def test_a_run_id_that_is_not_a_plain_id_raises_before_anything_is_sent(self) -> None:
        server = self.service()
        with self.assertRaisesRegex(ValueError, "Nothing was sent"):
            self.client(server).run_cancel("../targets")
        self.assertEqual([], server.requests)


if __name__ == "__main__":
    unittest.main()
