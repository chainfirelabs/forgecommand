"""FC-22.1 (D-062): ``GET /api/v1/agent-map``, the signed-in read of the Agent Map.

Who may ask, what each kind of reader is shown (the Status page rule, D-033), the filters and the project, the plain errors, and the promise that asking changes nothing.  Every answer is validated
against ``schemas/agent-map-v1.schema.json``.  The route is absent from the read-only loopback listener.
"""
from __future__ import annotations

import http.client
import json
import re
import socket
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path

import jsonschema

from forgecommand import visibility
from forgecommand.service import BackgroundServer, make_handler
from tests import fast_fixtures
from tests.account_world import SECOND
from tests.admin_world import AdminWorld
from tests.intent_world import REPOSITORY
from tests.test_intent_transports import call

SCHEMA = json.loads((Path(__file__).resolve().parents[1] / "schemas" / "agent-map-v1.schema.json").read_text(encoding="utf-8"))
ROUTE = "/api/v1/agent-map"
WATCHED = ("tasks", "attempts", "leases", "workers", "dependencies", "plan_nodes", "objective_plans", "request_plan_links", "audit_events", "controller_intents", "worker_capabilities",
           "machine_identities", "review_decisions", "controller_settings_versions", "capability_claims")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class MapWorld(AdminWorld):
    """Alex is an administrator; team-reviewer is an operator who may read the first project and nothing of the second.  T1 to T4 are in the first project, T5 is in the second and running."""

    def setUp(self) -> None:
        super().setUp()
        self.accounts.grant(REPOSITORY, "team-reviewer", "read", actor="test")
        self.controller.add_task(task_id="T5", repository_id=SECOND, objective="the second project's secret goal", risk_class="LOW")
        now = datetime.now(UTC)
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE tasks SET state='RUNNING' WHERE task_id IN ('T1','T5')")
            connection.execute("UPDATE tasks SET state='ACCEPTED',updated_at=? WHERE task_id='T4'", ((now - timedelta(days=2)).isoformat(timespec="seconds"),))
            connection.execute("UPDATE tasks SET state='ACCEPTED',updated_at=? WHERE task_id='T3'", ((now - timedelta(days=20)).isoformat(timespec="seconds"),))
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at) "
                               "VALUES('att-visible','T1',1,'dispatch-visible',?, '/x','{}','v','p','1','RUNNING',?)", ("0" * 40, now.isoformat(timespec="seconds")))
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at) "
                               "VALUES('att-secret','T5',1,'dispatch-secret',?, '/x','{}','v','p','1','RUNNING',?)", ("0" * 40, now.isoformat(timespec="seconds")))
            connection.commit()
        self.validator = jsonschema.Draft202012Validator(SCHEMA)

    def ask(self, device: str, query: str = "") -> tuple[int, dict]:
        status, _headers, body = self.get(ROUTE + query, self.people[device])
        if status == 200:
            self.validator.validate(body)
        return status, body

    def tasks_in(self, body: dict) -> set[str]:
        return {node["task_id"] for node in body["nodes"] if node["kind"] == "task" and not node.get("anonymous")}

    def assertNoRealIds(self, body: dict, *names: str) -> None:  # noqa: N802 - named like unittest's assertions, as its callers expect
        text = json.dumps(body)
        for name in names:
            self.assertIsNone(re.search(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", text), name)

    def counts(self) -> dict:
        with closing(sqlite3.connect(self.db.path)) as connection:
            return {table: connection.execute(f"SELECT count(*), coalesce(sum(length(quote(rowid))),0) FROM {table}" + (" WHERE event_type<>'SIGN_IN'" if table == "audit_events" else "")).fetchone() for table in WATCHED}


class WhoMayAskTests(MapWorld):
    def test_a_signed_in_reader_with_read_gets_the_map_and_it_matches_the_schema(self) -> None:
        for device in ("alex-phone", "alex-reader", "team-phone"):
            with self.subTest(device):
                status, body = self.ask(device)
                self.assertEqual(200, status, body)
                self.assertEqual(("1.0", "current", None, None, False), (body["schema_version"], body["filter"], body["since"], body["project"], body["truncated"]))
                self.assertEqual(4, len([node for node in body["nodes"] if node["kind"] == "connection"]))      # (the four jobs are always shown)

    def test_without_sign_in_it_is_401_and_without_the_read_scope_it_is_403(self) -> None:
        self.assertEqual(401, self.get(ROUTE, "")[0])
        self.assertEqual(401, self.get(ROUTE, "fct1.not-a-token")[0])
        token, _principal = self.token_principal("writer-only", "human", "task:cancel")
        status, _headers, body = self.get(ROUTE, token)
        self.assertEqual(403, status)
        self.assertEqual("forbidden", body["error"])
        self.assertIn("read", body["message"])

    def test_an_automation_principal_with_read_is_redacted_like_any_reader(self) -> None:
        status, _headers, body = self.get(ROUTE, self.robot_token)
        self.assertEqual(200, status, body)
        self.validator.validate(body)
        self.assertEqual(set(), self.tasks_in(body))                                           # (no grant: every task is a shape)
        self.assertTrue(all(node.get("anonymous") for node in body["nodes"] if node["kind"] == "task"))
        self.assertNoRealIds(body, "T1", "T5", "att-visible", "att-secret", REPOSITORY, SECOND)

    def test_a_person_with_no_account_is_shown_shapes_only(self) -> None:
        status, body = self.ask("stray-phone")
        self.assertEqual(200, status)
        self.assertEqual(set(), self.tasks_in(body))
        self.assertNoRealIds(body, "T1", "T2", "T5", REPOSITORY, SECOND)


class WhatEachReaderSeesTests(MapWorld):
    def test_an_administrator_sees_everything_in_full(self) -> None:
        body = self.ask("alex-phone")[1]
        self.assertEqual({"T1", "T2", "T5"}, self.tasks_in(body) & {"T1", "T2", "T5"})
        ids = {node["id"] for node in body["nodes"]}
        self.assertTrue({"attempt:att-visible", "attempt:att-secret"} <= ids)
        self.assertFalse([node for node in body["nodes"] if node.get("anonymous")])

    def test_a_reader_of_one_project_sees_its_work_and_only_a_shape_of_the_other(self) -> None:
        body = self.ask("team-phone")[1]
        self.assertTrue({"T1", "T2"} <= self.tasks_in(body))
        self.assertNotIn("T5", self.tasks_in(body))
        shapes = [node for node in body["nodes"] if node.get("anonymous")]
        self.assertEqual(1, len(shapes))
        self.assertEqual(visibility.ANONYMOUS_LABEL, shapes[0]["label"])
        self.assertNoRealIds(body, "T5", "att-secret", "dispatch-secret", SECOND, "second project's secret goal")
        self.assertIn("attempt:att-visible", {node["id"] for node in body["nodes"]})

    def test_the_ids_of_hidden_tasks_are_opaque_and_the_edges_to_them_carry_no_task_id(self) -> None:
        body = self.ask("team-phone")[1]
        (shape,) = [node for node in body["nodes"] if node.get("anonymous")]
        self.assertRegex(shape["id"], r"^hidden:[0-9]+$")
        for edge in body["edges"]:
            if shape["id"] in (edge["from"], edge["to"]):
                self.assertNotIn("task_id", edge)
                self.assertNotIn("link", edge)

    def test_changing_a_grant_changes_what_is_shown_at_once(self) -> None:
        self.accounts.grant(SECOND, "team-reviewer", "read", actor="test")
        body = self.ask("team-phone")[1]
        self.assertIn("T5", self.tasks_in(body))
        self.assertFalse([node for node in body["nodes"] if node.get("anonymous")])


class FilterTests(MapWorld):
    def test_current_completed_and_history_select_the_expected_tasks(self) -> None:
        current = self.tasks_in(self.ask("alex-phone")[1])
        self.assertTrue({"T1", "T2", "T5"} <= current and not {"T3", "T4"} & current)
        completed = self.ask("alex-phone", "?filter=completed")[1]                              # (since defaults to seven days ago)
        self.assertEqual({"T4"}, self.tasks_in(completed))
        self.assertEqual("completed", completed["filter"])
        self.assertIsNotNone(completed["since"])
        since = (datetime.now(UTC) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual({"T3", "T4"}, self.tasks_in(self.ask("alex-phone", f"?filter=completed&since={since}")[1]))
        history = self.ask("alex-phone", f"?filter=history&since={since}")[1]
        self.assertEqual({"T1", "T2", "T3", "T4", "T5"}, self.tasks_in(history))

    def test_a_since_with_an_offset_written_with_a_plus_is_understood(self) -> None:
        since = (datetime.now(UTC) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
        self.assertEqual(200, self.ask("alex-phone", f"?filter=completed&since={since}")[0])
        self.assertEqual(200, self.ask("alex-phone", f"?filter=completed&since={since.replace('+', '%2B')}")[0])

    def test_bad_parameters_are_400_with_the_existing_error_body_and_plain_words(self) -> None:
        now = datetime.now(UTC)
        bad = ["?filter=everything", "?filter=", "?filter=history", "?filter=history&since=yesterday", f"?filter=history&since={(now + timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ')}",
               f"?filter=history&since={(now - timedelta(days=91)).strftime('%Y-%m-%dT%H:%M:%SZ')}", "?filter=history&since=2026-10-01T00:00:00", "?project=bad%20id"]
        generic = ["?surprise=1", "?limit=5", "?filter=current&filter=history", "?project"]        # (an unknown, repeated or malformed option is refused by the listener's existing rule, before the map is asked)
        for query in generic:
            with self.subTest(query):
                status, _headers, body = self.get(ROUTE + query, self.people["alex-phone"])
                self.assertEqual((400, "1.0", "invalid_request"), (status, body["schema_version"], body["error"]), body)
        for query in bad:
            with self.subTest(query):
                status, _headers, body = self.get(ROUTE + query, self.people["alex-phone"])
                self.assertEqual(400, status, body)
                self.assertEqual("1.0", body["schema_version"])
                self.assertEqual("invalid_intent", body["error"], body)
                self.assertTrue(body["message"])

    def test_the_messages_say_what_to_change(self) -> None:
        body = self.get(ROUTE + "?filter=history", self.people["alex-phone"])[2]
        self.assertIn("since", body["message"])
        self.assertIn("90 days", body["message"])
        self.assertIn("one of current, completed, history", self.get(ROUTE + "?filter=x", self.people["alex-phone"])[2]["message"])

    def test_a_readable_project_limits_the_map(self) -> None:
        body = self.ask("alex-phone", f"?project={REPOSITORY}")[1]
        self.assertEqual(REPOSITORY, body["project"])
        self.assertNotIn("T5", self.tasks_in(body))
        self.assertTrue({"T1", "T2"} <= self.tasks_in(body))
        self.assertEqual({"T5"}, self.tasks_in(self.ask("alex-phone", f"?project={SECOND}")[1]))
        self.assertEqual({"T1", "T2"}, self.tasks_in(self.ask("team-phone", f"?project={REPOSITORY}")[1]) & {"T1", "T2"})

    def test_a_project_the_reader_may_not_read_is_404_not_found_exactly_like_one_that_does_not_exist(self) -> None:
        hidden = self.get(ROUTE + f"?project={SECOND}", self.people["team-phone"])
        missing = self.get(ROUTE + "?project=example/does-not-exist", self.people["team-phone"])
        for status, _headers, body in (hidden, missing):
            self.assertEqual(404, status)
            self.assertEqual({"schema_version": "1.0", "error": "not_found", "message": "That project is not known to you."}, body)
        self.assertEqual(404, self.get(ROUTE + "?project=example/does-not-exist", self.people["alex-phone"])[0])      # (even an administrator: it does not exist)
        self.assertEqual(404, self.get(ROUTE + f"?project={SECOND}", self.people["stray-phone"])[0])


class ReadOnlyTests(MapWorld):
    def test_asking_changes_nothing(self) -> None:
        before = self.counts()
        intents_before = len(self.intent_rows())
        for device in ("alex-phone", "team-phone"):
            for query in ("", "?filter=completed", f"?filter=history&since={(datetime.now(UTC) - timedelta(days=5)).strftime('%Y-%m-%dT%H:%M:%SZ')}", f"?project={REPOSITORY}"):
                self.assertEqual(200, self.get(ROUTE + query, self.people[device])[0])
        self.assertEqual(before, self.counts())
        self.assertEqual(intents_before, len(self.intent_rows()))

    def test_nothing_can_be_sent_to_the_route(self) -> None:
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            status, headers, _body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), method, ROUTE, headers=self.bearer(self.people["alex-phone"]), body={})
            self.assertIn(status, {404, 405}, method)


class LoopbackListenerTests(MapWorld):
    """The read-only loopback listener serves no signed-in data, so it does not serve the map either (the Status snapshot there is a different, unauthenticated read)."""

    def test_the_route_is_absent_there_and_nothing_can_be_posted(self) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(str(self.db.path), host="127.0.0.1", port=port))
        self.addCleanup(BackgroundServer(server, "read-only").start().stop)
        for query in ("", "?filter=completed", "?project=" + REPOSITORY):
            status, _headers, body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", ROUTE + query)
            self.assertIn(status, {400, 404}, query)
            self.assertNotIn("nodes", body if isinstance(body, dict) else {})
        status, _headers, body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", ROUTE)
        self.assertEqual((404, "not_found"), (status, body["error"]))
        self.assertEqual(405, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "POST", ROUTE, body={})[0])

    def test_the_emergency_loopback_listener_does_not_serve_it_either(self) -> None:
        port = self.loopback()
        for headers in ({}, {"X-ForgeCommand-Emergency-Session": "k" * 64}):
            self.assertIn(self.lo(port, "GET", ROUTE, headers=headers)[0], {401, 404})
