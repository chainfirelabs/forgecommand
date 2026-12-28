"""FC-26 (D-074): ``GET /api/v1/activity``, the counts-only read a hub polls with a narrow ``hub:read`` token.

Who may ask (a hub token reads this and ``/health`` and nothing else; ``read`` may too), the exact counts of seeded state, that no name or id ever appears whoever asks, that it is served on the
loopback listener, that no cross-origin header is ever sent, and that asking changes nothing.  Every answer is validated against ``schemas/activity-v1.schema.json``.
"""
from __future__ import annotations

import http.client
import json
import re
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jsonschema

from forgecommand import __version__
from forgecommand.database import CURRENT_SCHEMA_VERSION
from forgecommand.intents import SCOPES, TOKEN_PRESETS
from tests import fast_fixtures
from tests.account_world import SECOND
from tests.admin_world import AdminWorld
from tests.intent_world import REPOSITORY
from tests.test_intent_transports import call

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas" / "activity-v1.schema.json").read_text(encoding="utf-8"))
ROUTE = "/api/v1/activity"
SECRET_GOAL = "the second project's secret goal"
SECRET_TASK_ID = "activity-private-task-cd6cf5eafbe94adc"
WATCHED = ("tasks", "attempts", "leases", "workers", "audit_events", "controller_intents", "controller_settings_versions", "operator_tokens", "accounts")
# Every signed-in read route the service answers (the table a hub token must be shut out of), from the service's route handling.
READ_ROUTES = ("/api/v1/status", "/api/v1/overview", "/api/v1/dashboard", "/api/v1/tasks", "/api/v1/task-x", "/api/v1/objectives", "/api/v1/repositories", "/api/v1/fleet", "/api/v1/environments",
               "/api/v1/publications", "/api/v1/dependencies", "/api/v1/attempts", "/api/v1/workers", "/api/v1/blockers", "/api/v1/jobs", "/api/v1/capabilities", "/api/v1/retry-decisions",
               "/api/v1/readiness", "/api/v1/metrics", "/api/v1/health-summary", "/api/v1/host", "/api/v1/capacity", "/api/v1/timeline", "/api/v1/events", "/api/v1/audit-events",
               "/api/v1/agent-map", "/api/v1/ui-layouts?page=agent-map", "/api/v1/requests", "/api/v1/session", "/api/v1/account", "/api/v1/attention", "/api/v1/work-plans", "/api/v1/job-lists",
               "/api/v1/admin/overview", "/api/v1/intents/precondition?type=task.cancel&target=T1", "/api/v1/attempts/att-x/activity", "/api/v1/tasks/T1", "/api/v1/repositories/" + REPOSITORY,
               "/api/v1/contract", "/api/v1/fleet-requalify", "/api/v1/capabilities/projects", "/api/v1/capabilities/deployment",
               "/api/v1/work-projects/pj-0123456789abcdef/activity", "/api/v1/work-projects/pj-0123456789abcdef/activity?detail=1")      # (FC-31.3: the capability registry and a project's activity)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ActivityWorld(AdminWorld):
    """Alex is an administrator, team-reviewer an operator.  Eight tasks across two projects, in the states the counts are made from."""

    def setUp(self) -> None:
        super().setUp()
        self.controller.add_task(task_id=SECRET_TASK_ID, repository_id=SECOND, objective=SECRET_GOAL, risk_class="LOW")
        for task in ("T6", "T7", "T8"):
            self.controller.add_task(task_id=task, repository_id=REPOSITORY, objective=f"objective of {task}", risk_class="LOW")
        now = datetime.now(UTC)
        stamp = lambda delta: (now - delta).isoformat(timespec="seconds")      # noqa: E731
        with closing(sqlite3.connect(self.db.path)) as connection:
            for task, state, age in (("T1", "RUNNING", timedelta(0)), ("T2", "LEASED", timedelta(0)), ("T3", "HUMAN_APPROVAL_REQUIRED", timedelta(0)), ("T4", "BLOCKED", timedelta(0)),
                                     (SECRET_TASK_ID, "ACCEPTED", timedelta(hours=2)), ("T6", "FAILED", timedelta(hours=3)), ("T7", "ACCEPTED", timedelta(days=3)), ("T8", "QUEUED", timedelta(0))):
                connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (state, stamp(age), task))
            connection.commit()
        self.hub_token, _ = self.token_principal("hub-poller", "automation", "hub:read")
        self.validator = jsonschema.Draft202012Validator(SCHEMA)

    def ask(self, token: str) -> tuple[int, dict]:
        status, _headers, body = self.get(ROUTE, token)
        if status == 200:
            self.validator.validate(body)
        return status, body

    def counts(self) -> dict:
        with closing(sqlite3.connect(self.db.path)) as connection:
            return {table: connection.execute(f"SELECT count(*), coalesce(sum(length(quote(rowid))),0) FROM {table}" + (" WHERE event_type<>'SIGN_IN'" if table == "audit_events" else "")).fetchone() for table in WATCHED}


class WhoMayAskTests(ActivityWorld):
    def test_the_scope_and_the_preset_exist_and_the_preset_is_only_that_scope(self) -> None:
        self.assertIn("hub:read", SCOPES)
        self.assertEqual(("hub:read",), TOKEN_PRESETS["hub-read"])

    def test_a_hub_token_reads_the_activity_and_health_and_a_read_token_reads_the_activity(self) -> None:
        for name, token in (("hub", self.hub_token), ("alex-reader", self.people["alex-reader"]), ("alex-phone", self.people["alex-phone"]), ("robot", self.robot_token)):
            with self.subTest(name):
                status, body = self.ask(token)
                self.assertEqual(200, status, body)
        self.assertEqual(200, self.get("/health", self.hub_token)[0])

    def test_a_hub_token_is_refused_every_other_read_route_in_plain_words(self) -> None:
        for route in READ_ROUTES:
            with self.subTest(route):
                status, _headers, body = self.get(route, self.hub_token)
                self.assertEqual(403, status, body)
                self.assertEqual("forbidden", body["error"])
                self.assertIn("hub token", body["message"])
                self.assertIn("/api/v1/activity", body["message"])

    def test_a_hub_token_cannot_write_anything(self) -> None:
        envelope = self.service.new_envelope("task.cancel", "T1", {"reason": "no"}, idempotency_key="hub-try-1")
        status, _headers, body = self.post(envelope, self.hub_token)
        self.assertEqual(403, status, body)
        self.assertEqual("forbidden", body["error"])
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            status, _headers, _body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), method, ROUTE, headers={**self.bearer(self.hub_token), "Content-Type": "application/json"}, body={})
            self.assertGreaterEqual(status, 400, method)
        self.assertEqual("T1", self.db.query("SELECT task_id FROM tasks WHERE state='RUNNING'")[0][0])

    def test_no_sign_in_is_401_and_a_token_without_read_or_hub_read_is_403(self) -> None:
        self.assertEqual(401, self.get(ROUTE, "")[0])
        self.assertEqual(401, self.get(ROUTE, "fct1.not-a-token")[0])
        token, _principal = self.token_principal("writer-only", "human", "task:cancel")
        status, _headers, body = self.get(ROUTE, token)
        self.assertEqual(403, status)
        self.assertIn("'read' scope", body["message"])

    def test_the_scope_is_for_automation_only(self) -> None:
        with self.assertRaises(Exception) as raised:
            self.tokens.issue(principal_id="person-hub", kind="human", scopes=["hub:read"], expires_in_seconds=3600, actor="test")
        self.assertIn("automation principal only", str(raised.exception))
        self.assertIn("hub:read", str(raised.exception))
        self.assertNotIn("job:submit", str(raised.exception))

    def test_the_route_takes_no_options(self) -> None:
        for query in ("?limit=1", "?project=" + REPOSITORY, "?x=1"):
            self.assertEqual(400, self.get(ROUTE + query, self.hub_token)[0], query)


class TheAnswerTests(ActivityWorld):
    def test_seeded_state_gives_the_exact_counts_and_the_answer_matches_the_schema(self) -> None:
        status, body = self.ask(self.hub_token)
        self.assertEqual(200, status)
        data = body["data"]
        self.assertEqual("forgecommand", data["product"])
        self.assertEqual((__version__, CURRENT_SCHEMA_VERSION), (data["version"], data["database_schema_version"]))
        self.assertEqual({"paused": False, "draining": False, "emergency_stop": False}, data["switches"])
        self.assertEqual({"running": 2, "queued": 1, "needs_person": 1, "stopped": 2, "finished_last_24h": 2}, data["work"])
        self.assertIn(data["integrity"], {"ok", "failed", "unknown"})
        self.assertEqual({"HEALTHY", "WAITING", "DEGRADED", "BLOCKED", "NEEDS_OPERATOR_ACTION", "FAILED"}, set(data["operator"]))
        self.assertGreaterEqual(data["operator"]["BLOCKED"] + data["operator"]["FAILED"] + data["operator"]["NEEDS_OPERATOR_ACTION"], 1)
        newest = self.db.query("SELECT occurred_at FROM audit_events ORDER BY audit_id DESC LIMIT 1")[0][0]
        self.assertEqual(newest, data["last_activity_at"])

    def test_the_switches_follow_the_controller(self) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("INSERT OR REPLACE INTO controller_metadata(key,value,updated_at) VALUES('paused','true','2026-10-21T00:00:00+00:00'),('workers_drain','true','2026-10-21T00:00:00+00:00'), "
                               "('emergency_stop','false','2026-10-21T00:00:00+00:00')")
            connection.commit()
        self.assertEqual({"paused": True, "draining": True, "emergency_stop": False}, self.ask(self.hub_token)[1]["data"]["switches"])

    def test_when_every_task_is_queued_only_the_queued_count_is_set(self) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE tasks SET state='QUEUED'")
            connection.commit()
        data = self.ask(self.hub_token)[1]["data"]
        self.assertEqual({"running": 0, "queued": 8, "needs_person": 0, "stopped": 0, "finished_last_24h": 0}, data["work"])

    def test_no_name_or_id_appears_whoever_asks(self) -> None:
        names = ("T1", "T2", "T3", "T4", SECRET_TASK_ID, "T6", "T7", "T8", REPOSITORY, SECOND, SECRET_GOAL, "alex-phone", "alex-laptop", "alex-reader", "team-phone", "team-reviewer", "Alex", "robot",
                 "hub-poller", "stray-phone", "127.0.0.1", "8766", "forge.example.test", str(self.db.path), self.hub_token)
        for name, token in (("administrator", self.people["alex-phone"]), ("operator", self.people["team-phone"]), ("hub", self.hub_token), ("robot", self.robot_token)):
            status, body = self.ask(token)
            self.assertEqual(200, status, name)
            text = json.dumps(body)
            for secret in names:
                self.assertIsNone(re.search(r"(?<![A-Za-z0-9])" + re.escape(secret) + r"(?![A-Za-z0-9])", text), (name, secret))
        a, b = self.ask(self.people["alex-phone"])[1]["data"], self.ask(self.hub_token)[1]["data"]
        self.assertEqual(a, b)      # (the same numbers for everyone: nothing depends on who asks)

    def test_asking_changes_nothing_and_the_answer_is_small(self) -> None:
        before = self.counts()
        status, _headers, raw = self.raw_get(ROUTE, self.hub_token)
        self.assertEqual(200, status)
        self.assertLess(len(raw), 4096)
        self.assertEqual(before, self.counts())

    def raw_get(self, path: str, token: str) -> tuple[int, dict, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("GET", path, headers=self.bearer(token))
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()

    def test_no_cross_origin_header_is_ever_sent_and_a_preflight_is_not_answered(self) -> None:
        status, headers, _raw = self.raw_get(ROUTE, self.hub_token)
        self.assertEqual(200, status)
        self.assertEqual([], [name for name in headers if name.lower().startswith("access-control-")])
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("GET", ROUTE, headers={**self.bearer(self.hub_token), "Origin": "https://hub.example.test"})
        response = connection.getresponse()
        response.read()
        self.assertEqual([], [name for name, _ in response.getheaders() if name.lower().startswith("access-control-")])
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("OPTIONS", ROUTE, headers={"Origin": "https://hub.example.test", "Access-Control-Request-Method": "GET"})
        response = connection.getresponse()
        response.read()
        self.assertGreaterEqual(response.status, 400)
        self.assertEqual([], [name for name, _ in response.getheaders() if name.lower().startswith("access-control-")])


class LoopbackListenerTests(ActivityWorld):
    def test_the_unauthenticated_loopback_listener_serves_the_counts_without_a_token(self) -> None:
        port = self.loopback(emergency=False)
        status, headers, body = self.lo(port, "GET", ROUTE)
        self.assertEqual(200, status, body)
        self.validator.validate(body)
        self.assertEqual(2, body["data"]["work"]["running"])
        self.assertEqual([], [name for name in headers if name.lower().startswith("access-control-")])
        text = json.dumps(body)
        for secret in (SECRET_TASK_ID, REPOSITORY, SECOND, SECRET_GOAL, "alex-phone"):
            self.assertNotIn(secret, text)
        self.assertEqual(400, self.lo(port, "GET", ROUTE + "?limit=1")[0])
        self.assertEqual(405, self.lo(port, "POST", ROUTE, body={})[0])

    def test_the_emergency_loopback_listener_serves_it_too(self) -> None:
        port = self.loopback()
        self.assertEqual(200, self.lo(port, "GET", ROUTE)[0])
