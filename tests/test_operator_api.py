import io
import json
import hashlib
import sqlite3
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from forgecommand.controller import Controller
from tests.script_rules import page_script
from tests.composed_pages import page_text
from tests import fast_fixtures
from forgecommand.database import CURRENT_SCHEMA_VERSION, read_only_connection
from forgecommand.doctor import format_doctor, run_doctor
from forgecommand.queries import QueryService, _artifact_reference
from forgecommand.runtime.herdr import HerdrSnapshot
from forgecommand.service import DASHBOARD, STATUS, _require_loopback, make_handler
from forgecommand.proxy_conformance import ProxyObservation, fake_proxy_capture, validate_proxy_observation
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class OperatorAPITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "controller"
        source = Path(__file__).resolve().parents[1]
        fast_fixtures.copy_config(source / "config", self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(self.repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        registry["repositories"]["example/forgecommand"]["credential_profile"] = "secret-profile"
        registry_path.write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        self.controller.herdr.health = lambda: {"healthy": False, "reason": "test offline"}
        self.controller.add_task(
            task_id="T1", repository_id="example/forgecommand",
            objective="inspectable task", risk_class="LOW",
        )
        with self.controller.db.transaction() as connection:
            self.controller.db.audit(
                connection, actor="test", event_type="SECRET_TEST", reason="bounded",
                controller_version="test", policy_version="test",
                details={"token": "should-not-appear", "access_token": "also-secret", "message": "safe"},
            )

    def tearDown(self):
        self.temp.cleanup()

    def test_query_pagination_cursor_and_secret_redaction(self):
        query = QueryService(self.controller.db.path)

        repositories = query.project("repositories", limit=1, offset=0)
        detail = query.project("repositories", limit=100)  # the HTTP projector never takes a slash in an identifier
        events = query.project("events", limit=100, after=0)

        self.assertEqual(repositories["schema_version"], "1.0")
        self.assertNotIn("credential_profile", json.dumps(repositories))
        self.assertNotIn("secret-profile", json.dumps(detail))
        secret_event = next(item for item in events["data"] if item["event_type"] == "SECRET_TEST")
        rendered_event = json.dumps(secret_event)
        self.assertNotIn("should-not-appear", rendered_event)
        self.assertNotIn("also-secret", rendered_event)
        self.assertIn("evidence preview omitted", rendered_event)
        self.assertGreater(events["meta"]["next_cursor"], 0)

        artifact = _artifact_reference(json.dumps({"access_token": "hidden", "check": "passed"}))
        self.assertNotIn("hidden", artifact["preview"])
        self.assertEqual(len(artifact["sha256"]), 64)

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_http_api_and_dashboard_are_read_only_and_bounded(self, _health):
        handler_type = make_handler(str(self.controller.db.path))

        def request(path):
            handler = object.__new__(handler_type)
            handler.path = path
            handler.wfile = io.BytesIO()
            response = {"status": None, "headers": {}}
            handler.send_response = lambda status: response.update(status=status)
            handler.send_header = lambda name, value: response["headers"].update({name: value})
            handler.end_headers = lambda: None
            handler.do_GET()
            response["body"] = handler.wfile.getvalue()
            return response

        api = request("/api/v1/tasks?limit=1")
        objectives_api = request("/api/v1/objectives?limit=1")
        snapshot_api = request("/api/v1/dashboard?limit=1")
        paged_snapshot = request("/api/v1/dashboard?offset=1")
        cursor_snapshot = request("/api/v1/dashboard?after=1")
        dashboard_response = request("/dashboard")
        invalid = request("/api/v1/tasks?limit=1000")
        body = json.loads(api["body"])
        dashboard = dashboard_response["body"].decode()

        self.assertEqual(api["status"], 200)
        self.assertEqual(objectives_api["status"], 200)
        self.assertEqual(snapshot_api["status"], 200)
        self.assertEqual(paged_snapshot["status"], 400)
        self.assertEqual(cursor_snapshot["status"], 400)
        self.assertEqual(body["schema_version"], "1.0")
        self.assertEqual(len(body["data"]), 1)
        # FC-37.1 (U1): this listener has no sign-in and no projects route, so /dashboard (like /) opens the Status page there; the Work page (still served by the signed-in listeners) is checked as DASHBOARD.
        self.assertIn("<h1>Status</h1>", dashboard)
        self.assertNotIn("/assets/dashboard.js", dashboard)
        self.assertNotIn("page-note", dashboard)      # issue row 75: no note at the foot of the page
        self.assertNotIn("page-note", DASHBOARD)
        # Stage 16c: the health, workers and events panels moved to the Status page; the Work page holds the request flow.
        status_page = request("/status")["body"].decode()
        self.assertEqual(dashboard, status_page)
        self.assertIn("Ask a question or describe the work</p>", DASHBOARD)      # FC-31.5: the start view's one-line explanation (it was the "Ask or request" heading)
        self.assertIn("Health summary", status_page)
        self.assertIn("Active work", status_page)
        self.assertIn("Recent events", status_page)
        self.assertNotIn("<pre", dashboard.lower())
        self.assertNotIn("progress", DASHBOARD.lower())
        self.assertEqual(invalid["status"], 400)

    def test_non_loopback_bind_is_refused(self):
        with self.assertRaisesRegex(Exception, "loopback"):
            _require_loopback("0.0.0.0")

    def test_snapshot_projector_is_read_only_and_redacts_routes(self):
        before = self.controller.db.query("SELECT COUNT(*) count FROM audit_events")[0]["count"]
        snapshot = QueryService(self.controller.db.path)
        repositories = snapshot.project("repositories", limit=10)
        events = snapshot.project("events", limit=10)
        overview = snapshot.project("overview")

        self.assertEqual(repositories["meta"]["database_schema_version"], CURRENT_SCHEMA_VERSION)
        self.assertNotIn("remote", json.dumps(repositories["data"]).lower())
        secret = next(row for row in events["data"] if row["event_type"] == "SECRET_TEST")
        self.assertNotIn("should-not-appear", json.dumps(secret))
        self.assertEqual(secret["evidence"]["redactions_applied"], True)
        self.assertEqual(overview["data"]["tasks"]["QUEUED"], 1)
        after = self.controller.db.query("SELECT COUNT(*) count FROM audit_events")[0]["count"]
        self.assertEqual(before, after)

    def test_dashboard_snapshot_is_truth_bound_and_selects_latest_events(self):
        self.controller.add_task(
            task_id="T2", repository_id="example/forgecommand",
            objective="active task", risk_class="LOW",
        )
        self.controller.add_task(task_id="T3", repository_id="example/forgecommand", objective="queued task", risk_class="LOW")
        self.controller.add_task(task_id="T4", repository_id="example/forgecommand", objective="ready task", risk_class="LOW")
        self.controller.add_task(task_id="T5", repository_id="example/forgecommand", objective="blocked task", risk_class="LOW")
        observed = "2026-09-26T00:00:00+00:00"
        with self.controller.db.transaction() as connection:
            # Pin the ordering keys: task creation crosses second-resolution
            # utc_now() boundaries under slower CI runs.
            connection.execute("UPDATE tasks SET state='READY_FOR_MANUAL_PUBLICATION',current_attempt=1,updated_at='2026-09-26T00:00:05+00:00' WHERE task_id='T1'")
            connection.execute("UPDATE tasks SET state='RUNNING',current_attempt=2,updated_at='2026-09-26T00:00:04+00:00' WHERE task_id='T2'")
            connection.execute("UPDATE tasks SET updated_at='2026-09-26T00:00:03+00:00' WHERE task_id='T3'")
            connection.execute("UPDATE tasks SET state='READY',updated_at='2026-09-26T00:00:02+00:00' WHERE task_id='T4'")
            connection.execute("UPDATE tasks SET state='BLOCKED',updated_at='2026-09-26T00:00:01+00:00' WHERE task_id='T5'")
            connection.execute(
                "INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,last_seen,created_at) VALUES(?,?,?,?,?,?,?)",
                ("worker-success", "local", "model-one", "{}", "SUCCESS", observed, observed),
            )
            connection.execute(
                """INSERT INTO worker_capabilities
                   (capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,
                    availability,dispatchable,slot_count,context_capacity,tool_permissions_json,
                    repository_access_json,max_risk,current_load,cost_rank,reliability_successes,
                    reliability_failures,observed_at,stale_after,evidence_json,capability_tier)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("capability-unknown", "1.0", "local", "model-one", '[]', "AVAILABLE", 1,
                 2, 4096, '[]', '[]', "LOW", 0, 1, 0, 0, observed,
                 "not-a-timestamp", "{}", "luna"),
            )
            connection.execute(
                """INSERT INTO worker_capabilities
                   (capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,
                    availability,dispatchable,slot_count,context_capacity,tool_permissions_json,
                    repository_access_json,max_risk,current_load,cost_rank,reliability_successes,
                    reliability_failures,observed_at,stale_after,evidence_json,capability_tier)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("capability-stale", "1.0", "local", "model-two", '[]', "AVAILABLE", 1,
                 4, 4096, '[]', '[]', "LOW", 0, 2, 0, 0, "2000-09-26T00:00:00+00:00",
                 "2001-09-26T00:00:00+00:00", "{}", "luna"),
            )
            connection.execute(
                """INSERT INTO worker_capabilities
                   (capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,
                    availability,dispatchable,slot_count,context_capacity,tool_permissions_json,
                    repository_access_json,max_risk,current_load,cost_rank,reliability_successes,
                    reliability_failures,observed_at,stale_after,evidence_json,capability_tier)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("capability-bounded", "1.0", "local", "model-three", '[]', "AVAILABLE", 1,
                 4, 4096, '[]', '[]', "LOW", 0, 3, 0, 0, "2000-09-26T00:00:00+00:00",
                 "2099-09-26T00:00:00+00:00", json.dumps({"padding": "x" * 65537}), "luna"),
            )
            self.controller.db.audit(connection, actor="test", event_type="OLDER_EVENT", reason="test", controller_version="test", policy_version="test")
            self.controller.db.audit(connection, actor="test", event_type="LATEST_EVENT", reason="test", controller_version="test", policy_version="test")
        snapshot = QueryService(self.controller.db.path).project("dashboard", limit=50)["data"]
        attention = snapshot["needs_attention"]
        self.assertEqual(attention[0]["task_id"], "T1")
        self.assertEqual(attention[0]["state_reason"], "Ready for manual publication; not published.")
        self.assertEqual(attention[0]["next_step"], "Use the approved publication process if appropriate.")
        self.assertEqual(snapshot["active_tasks"][0]["task_id"], "T2")
        self.assertEqual(snapshot["active_tasks"][0]["current_attempt"], 2)
        self.assertTrue({"T3", "T4", "T5"}.issubset({row["task_id"] for row in snapshot["active_tasks"]}))
        self.assertIn("T5", {row["task_id"] for row in snapshot["needs_attention"]})
        self.assertEqual(snapshot["workers"][0]["state"], "SUCCESS")
        capabilities = {row["capability_id"]: row for row in snapshot["capabilities"]}
        self.assertEqual(capabilities["capability-unknown"]["readiness"], "UNKNOWN")
        self.assertEqual(capabilities["capability-unknown"]["used_slots"], 0)
        self.assertIsNone(capabilities["capability-unknown"]["remaining_slots"])
        self.assertEqual(capabilities["capability-stale"]["readiness"], "STALE")
        self.assertIsNone(capabilities["capability-stale"]["remaining_slots"])
        self.assertEqual(capabilities["capability-bounded"]["readiness"], "UNAVAILABLE")
        self.assertIsNone(capabilities["capability-bounded"]["remaining_slots"])
        self.assertEqual(snapshot["recent_activity_selection"], "latest_audit_id_desc")
        self.assertEqual([row["event_type"] for row in snapshot["recent_activity"][:2]], ["LATEST_EVENT", "OLDER_EVENT"])

    def test_dashboard_missing_switch_is_unknown(self):
        with self.controller.db.transaction() as connection:
            connection.execute("DELETE FROM controller_metadata WHERE key='paused'")
        snapshot = QueryService(self.controller.db.path).project("dashboard")["data"]
        self.assertIsNone(snapshot["controller"]["paused"])

    def test_opaque_operator_text_and_nested_evidence_are_never_previewed(self):
        secret = "opaque-secret-123"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET objective=? WHERE task_id='T1'", (secret,))
            self.controller.db.audit(
                connection, actor="test", event_type="OPAQUE_SECRET", reason=secret,
                controller_version="test", policy_version="test",
                details={"nested": {"value": secret}},
            )
        query = QueryService(self.controller.db.path)
        rendered = json.dumps({
            "tasks": query.project("tasks", limit=10),
            "events": query.project("events", limit=100),
        })
        self.assertNotIn(secret, rendered)
        self.assertIn("operator text omitted", rendered)
        self.assertIn("evidence preview omitted", rendered)

    def test_readiness_requires_exact_persisted_health_and_counts_active_workers(self):
        observed = "2026-09-26T00:00:00+00:00"
        stale_after = "2099-09-26T00:00:00+00:00"
        evidence = {
            "health_source": "controller-runtime-refresh-v1",
            "inference_endpoint_healthy": False,
            "inference_endpoint_id": "endpoint-one",
            "inference_harness": "example-harness",
            "inference_model_identity": "model-one",
        }
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO worker_capabilities
                   (capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,
                    availability,dispatchable,slot_count,context_capacity,tool_permissions_json,
                    repository_access_json,max_risk,current_load,cost_rank,reliability_successes,
                    reliability_failures,observed_at,stale_after,evidence_json,capability_tier)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("capability-one", "1.0", "omp-acp", "model-one", '["implementation"]',
                 "AVAILABLE", 1, 1, 4096, '["read"]', '["example/forgecommand"]',
                 "LOW", 0, 1, 0, 0, observed, stale_after, json.dumps(evidence), "luna"),
            )
            connection.execute(
                "INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,last_seen,created_at) VALUES(?,?,?,?,?,?,?)",
                ("worker-one", "omp-acp", "model-one", "{}", "WAITING_INFERENCE", observed, observed),
            )
        query = QueryService(self.controller.db.path, safe_settings={
            "endpoint_identities": {"capability-one": {
                "endpoint_id": "endpoint-one", "harness": "example-harness",
                "model_identity": "model-one",
            }},
        })
        blocked = query.project("readiness", limit=10)["data"]
        self.assertEqual(blocked["database"]["status"], "AVAILABLE")
        self.assertEqual(blocked["capabilities"][0]["health"], "UNAVAILABLE")
        self.assertEqual(query.project("status")["data"]["active_worker_count"], 1)
        evidence["inference_endpoint_healthy"] = True
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE worker_capabilities SET evidence_json=? WHERE capability_id='capability-one'",
                (json.dumps(evidence),),
            )
        available = query.project("readiness", limit=10)["data"]
        self.assertEqual(available["capabilities"][0]["health"], "AVAILABLE")
        evidence["inference_endpoint_id"] = "forged-endpoint"
        evidence["inference_harness"] = "forged-harness"
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE worker_capabilities SET evidence_json=? WHERE capability_id='capability-one'",
                (json.dumps(evidence),),
            )
        forged = query.project("readiness", limit=10)["data"]
        self.assertEqual(forged["capabilities"][0]["health"], "UNAVAILABLE")

    def test_every_dashboard_route_is_physical_and_logical_read_only(self):
        """A refresh may read SQLite, but cannot mutate its durable truth."""
        database = self.controller.db.path

        def state():
            with sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True) as connection:
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
                contents = {table: connection.execute(f"SELECT * FROM [{table}] ORDER BY rowid").fetchall() for table in tables}
            # Snapshot sidecars only after this helper's own SQLite reader has
            # closed.  SQLite may create an empty WAL/SHM while opening a WAL
            # database; that is the measurement baseline, not an API effect.
            siblings = {}
            for suffix in ("", "-wal", "-shm"):
                path = Path(str(database) + suffix)
                siblings[suffix] = None if not path.exists() else (path.stat().st_size, hashlib.sha256(path.read_bytes()).hexdigest())
            return version, tables, contents, siblings

        handler_type = make_handler(str(database))
        def request(path):
            handler = object.__new__(handler_type); handler.path = path; handler.wfile = io.BytesIO()
            handler.send_response = lambda _status: None; handler.send_header = lambda _name, _value: None; handler.end_headers = lambda: None
            handler.do_GET()

        before = state()
        # A handler has no Controller reference.  These tripwires would fail
        # immediately if a refresh reintroduced lifecycle or live probing.
        for name in ("recover", "dispatch_ready", "integrate_ready", "reconcile_runtime", "refresh_ready", "environment_publication_status"):
            setattr(self.controller, name, lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError(name)))
        for route in ("/", "/dashboard", "/assets/dashboard.css", "/assets/dashboard.js", "/health",
                      "/api/v1/overview", "/api/v1/status", "/api/v1/repositories", "/api/v1/tasks",
                      "/api/v1/objectives", "/api/v1/dependencies", "/api/v1/attempts", "/api/v1/workers",
                      "/api/v1/blockers", "/api/v1/jobs", "/api/v1/capabilities", "/api/v1/retry-decisions",
                      "/api/v1/readiness", "/api/v1/metrics", "/api/v1/events", "/api/v1/fleet",
                      "/api/v1/environments", "/api/v1/publications", "/api/v1/dashboard",
                      "/work", "/status", "/assets/shell.js", "/assets/status.js", "/api/v1/health-summary", "/api/v1/host",
                      "/api/v1/capacity", "/api/v1/timeline", "/api/v1/timeline?kind=failure"):  # Stage 16c pages and routes
            request(route)
        after = state()
        self.assertEqual(before[:3], after[:3])
        # SQLite may create/refresh only its shared-memory sidecar for a
        # mode=ro WAL reader; neither the main database nor WAL may change.
        self.assertEqual(before[3][""], after[3][""])
        self.assertEqual(before[3]["-wal"], after[3]["-wal"])
        with read_only_connection(database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            self.assertEqual(connection.execute("PRAGMA query_only").fetchone()[0], 1)
        def interleaved_writer():
            with self.controller.db.transaction() as connection:
                self.controller.db.audit(connection, actor="test", event_type="INTERLEAVED", reason="test", controller_version="test", policy_version="test")
        snapshot = QueryService(database, _after_snapshot=interleaved_writer)
        response = snapshot.project("events", limit=100)
        self.assertNotIn("INTERLEAVED", {item["event_type"] for item in response["data"]})
        self.assertEqual(response["meta"]["audit_high_watermark"], before[2]["audit_events"][-1][0])

    def test_dashboard_handler_rejects_write_method_and_unknown_query(self):
        handler_type = make_handler(str(self.controller.db.path))
        handler = object.__new__(handler_type)
        handler.path = "/api/v1/tasks?surprise=1"
        handler.wfile = io.BytesIO()
        response = {"status": None, "headers": {}}
        handler.send_response = lambda status: response.update(status=status)
        handler.send_header = lambda name, value: response["headers"].update({name: value})
        handler.end_headers = lambda: None
        handler.do_GET()
        self.assertEqual(response["status"], 400)
        handler._method_not_allowed()
        self.assertEqual(response["status"], 405)
        self.assertEqual(response["headers"]["Allow"], "GET, HEAD")

    def test_dashboard_assets_and_unknown_detail_ids_are_bounded(self):
        handler_type = make_handler(str(self.controller.db.path))

        def request(path):
            handler = object.__new__(handler_type)
            handler.path = path
            handler.wfile = io.BytesIO()
            response = {"status": None, "headers": {}}
            handler.send_response = lambda status: response.update(status=status)
            handler.send_header = lambda name, value: response["headers"].update({name: value})
            handler.end_headers = lambda: None
            handler.do_GET()
            response["body"] = handler.wfile.getvalue()
            return response

        css = request("/assets/dashboard.css")
        js = request("/assets/dashboard.js")
        status_js = request("/assets/status.js")  # Stage 16c: the snapshot panels (and their failure wording) moved to the Status page script
        missing_environment = request("/api/v1/environments/missing")
        missing_publication = request("/api/v1/publications/missing")
        self.assertEqual(css["status"], 200)
        self.assertEqual(js["status"], 200)
        self.assertIn("aria-live", DASHBOARD)
        self.assertNotIn("<style", DASHBOARD.lower())
        self.assertIn('<script src="/assets/dashboard.js">', DASHBOARD)
        self.assertIn("/api/v1/dashboard?limit=50", status_js["body"].decode())
        self.assertIn("Still loading", js["body"].decode())
        self.assertNotIn("private information from your ForgeCommand controller", DASHBOARD)      # issue row 74: the banner is gone
        self.assertIn("document.createElement", js["body"].decode())
        self.assertIn("textContent", js["body"].decode())
        self.assertNotIn("innerHTML", js["body"].decode())
        self.assertNotIn("ETA", js["body"].decode())
        self.assertNotIn("progress", js["body"].decode().lower())
        self.assertIn("prefers-reduced-motion", css["body"].decode())
        self.assertIn("forced-colors", css["body"].decode())
        self.assertIn("min-block-size:44px", css["body"].decode())
        self.assertIn("lastSuccessfulSnapshot", status_js["body"].decode())
        self.assertIn("Showing the last successful snapshot from", status_js["body"].decode())
        self.assertIn("No snapshot is displayed. Select Refresh to try again", status_js["body"].decode())
        self.assertIn("dataset.snapshotState", status_js["body"].decode())
        self.assertIn("There is no active work", status_js["body"].decode())
        self.assertIn("bounded subset", status_js["body"].decode())
        self.assertIn("tagName==='OL'?'li':'p'", status_js["body"].decode())
        self.assertIn("AVAILABLE:'Available'", status_js["body"].decode())
        self.assertIn("HEALTHY:'Healthy'", status_js["body"].decode())
        self.assertIn("UNAVAILABLE:'Unavailable'", status_js["body"].decode())
        self.assertIn("STALE:'Stale'", status_js["body"].decode())
        self.assertIn("overflow-x:hidden", css["body"].decode())
        # Stage 16c: the snapshot panels live on the Status page (health first, the collapsed detail last).
        self.assertLess(STATUS.index("Health summary"), STATUS.index("Exact work counts"))
        self.assertNotIn("More detail", STATUS)                      # F-102: the three parts are ordinary cards
        self.assertNotIn("<details", STATUS.split("Recent events", 1)[1])
        self.assertIn("/api/v1/dashboard?limit=50", STATUS)
        self.assertIn("Active work", STATUS)
        self.assertIn('aria-labelledby="capacity-heading"', STATUS)
        self.assertNotIn("Workers and model capability", STATUS)
        self.assertIn("scope='col'", status_js["body"].decode())
        self.assertIn("dataset.label", status_js["body"].decode())
        self.assertIn("max-width:39.99rem", css["body"].decode())
        self.assertIn("@media (min-width:80rem)", css["body"].decode())
        self.assertIn("inline-size:min(100% - 6rem,112rem)", css["body"].decode())
        self.assertIn(".advanced summary{display:flex;align-items:center;min-block-size:44px", css["body"].decode())
        self.assertNotIn('id="activity" class="activity" aria-live', DASHBOARD)
        self.assertEqual(css["headers"]["X-ForgeCommand-Data-Boundary"], "loopback")
        self.assertEqual(missing_environment["status"], 404)
        self.assertEqual(missing_publication["status"], 404)

    def test_proxy_conformance_is_stdlib_and_fail_closed(self):
        valid = ProxyObservation(
            method="GET", client_authenticated=True, upstream_host="127.0.0.1:8765",
            upstream_path="/dashboard", forwarded_headers={}, response_data_boundary="private-network",
        )
        self.assertEqual(validate_proxy_observation(valid), {"valid": True, "errors": []})
        invalid = replace(valid, method="POST", client_authenticated=False,
                          forwarded_headers={"Authorization": "secret", "X-Forwarded-For": "10.0.0.1"},
                          response_data_boundary=None, can_read_database=True)
        report = validate_proxy_observation(invalid)
        self.assertFalse(report["valid"])
        self.assertIn("method_not_allowed", report["errors"])
        self.assertIn("header_not_stripped:authorization", report["errors"])
        self.assertIn("database_access_granted", report["errors"])
        body = validate_proxy_observation(replace(valid, request_body_bytes=1))
        self.assertEqual(body, {"valid": False, "errors": ["request_body_not_allowed"]})

    def test_fake_proxy_capture_enforces_private_read_boundary(self):
        headers = {"Authorization": "secret", "Cookie": "session", "X-Forwarded-For": "10.0.0.1", "Accept": "application/json"}
        self.assertEqual(fake_proxy_capture(method="GET", path="/dashboard", headers=headers, authenticated=False)["status"], 401)
        accepted = fake_proxy_capture(method="HEAD", path="/api/v1/status", headers=headers, authenticated=True)
        self.assertEqual(accepted["status"], 200)
        self.assertEqual(accepted["response_boundary"], "private-network")
        self.assertEqual(accepted["forwarded_headers"], {"Accept": "application/json"})
        self.assertEqual(fake_proxy_capture(method="POST", path="/dashboard", headers={}, authenticated=True)["status"], 405)
        self.assertEqual(fake_proxy_capture(method="GET", path="/private/db", headers={}, authenticated=True)["status"], 404)
        self.assertEqual(fake_proxy_capture(method="GET", path="/dashboard", headers={}, authenticated=True, body_bytes=1)["status"], 405)

    def test_dashboard_snapshot_carries_the_operator_rollup_and_the_page_renders_it(self):
        """FR-45: the dashboard route used to omit the operator state that `status` carries, and the page had nowhere to show it."""
        data = QueryService(self.controller.db.path).project("dashboard")["data"]
        operator = data["operator"]
        self.assertEqual({"state", "counts", "lead", "items", "tasks_truncated", "qualification"}, set(operator))  # D-014: the qualification item rides along (None without settings)
        self.assertTrue(all(item["state"] != "HEALTHY" for item in operator["items"]))
        # Stage 16c: the page that shows it is Status, from the health summary built on the same operator state.
        script = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "status.js").read_text()
        self.assertIn("renderHealth", script)
        self.assertIn('id="health-rows"', page_text("status.html"))
        self.assertIn("What to do: ", script)

    def test_dashboard_shows_unrecognised_states_as_they_are_and_asks_for_the_token_in_a_password_field(self):
        script = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "dashboard.js").read_text()
        self.assertIn("state not recognized by this page", script)
        self.assertNotIn("labels[value]||'Unknown'", script)
        self.assertNotIn("window.prompt", script)
        self.assertRegex(DASHBOARD, r'<input id="token-input"[^>]*type="password"')
        self.assertIn('id="token-form"', DASHBOARD)
        # A token typed into the field is cleared from the page after it is saved for this tab only.
        self.assertIn("input.value=''", script)
        self.assertIn("sessionStorage", script)
        self.assertNotIn("localStorage", page_script(script))

    def test_dashboard_tells_a_refused_token_from_a_missing_scope_from_an_outage(self):
        script = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "dashboard.js").read_text()
        for needle in ("response.status===401", "response.status===403", "kind:'unreachable'", "kind:'denied'",
                       "refused the saved access token", "does not have the read scope", "did not answer"):
            self.assertIn(needle, script)

    def test_dashboard_script_behaves_for_each_failure_in_a_minimal_dom(self):
        """Run the real script under node with a fake DOM; skipped where node is not installed."""
        import shutil as _shutil
        import subprocess as _subprocess
        node = _shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        script_path = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "dashboard.js"
        harness = r"""
const fs=require('fs');const source=fs.readFileSync(process.argv[1],'utf8');
function element(id){return {id,hidden:false,dataset:{},children:[],textContent:'',value:'',className:'',listeners:{},
  append(...n){this.children.push(...n);},replaceChildren(...n){this.children=n;},addEventListener(t,f){this.listeners[t]=f;},
  querySelector(){return element('p');},focus(){},setAttribute(k,v){this[k]=v;},set scope(v){}};}
const ids={};const doc={getElementById:id=>ids[id]||(ids[id]=element(id)),createElement:tag=>element(tag)};
const store={};
async function scenario(name,fetchImpl,saved){
  for(const k of Object.keys(ids))delete ids[k];for(const k of Object.keys(store))delete store[k];if(saved)store['forgecommand.token']=saved;
  const sandbox={document:doc,window:{sessionStorage:{getItem:k=>store[k]??null,setItem:(k,v)=>{store[k]=v;}}},fetch:fetchImpl,setTimeout,clearTimeout,console};
  new Function('document','window','fetch','setTimeout','clearTimeout',source)(sandbox.document,sandbox.window,sandbox.fetch,setTimeout,clearTimeout);
  await new Promise(r=>setTimeout(r,20));
  return {state:ids.state.textContent,reason:ids.unavailable&&ids.unavailable.dataset.reason,tokenHidden:ids['token-panel']?ids['token-panel'].hidden:null};
}
const response=(status,body)=>({status,ok:status>=200&&status<300,headers:{get:()=>null},json:async()=>body});
(async()=>{
  const out={};
  out.noToken=await scenario('401',async()=>response(401,{}));
  out.refused=await scenario('401saved',async()=>response(401,{}),'old');
  out.scope=await scenario('403',async()=>response(403,{}));
  out.outage=await scenario('down',async()=>{throw new Error('net');});
  out.error=await scenario('500',async()=>response(500,{}));
  out.ok=await scenario('ok',async(url)=>response(200,url.startsWith('/api/v1/requests')?{requests:[]}:url.startsWith('/api/v1/attention')?{items:[]}:{principal_id:'p',actions:[]}));
  console.log(JSON.stringify(out));
})();
"""
        done = _subprocess.run([node, "-e", harness, str(script_path)], capture_output=True, text=True, timeout=30)
        self.assertEqual(0, done.returncode, done.stderr)
        seen = json.loads(done.stdout.strip().splitlines()[-1])
        self.assertEqual(("denied", False), (seen["noToken"]["reason"], seen["noToken"]["tokenHidden"]))
        self.assertIn("needs an access token", seen["noToken"]["state"])
        self.assertIn("refused the saved access token", seen["refused"]["state"])
        self.assertEqual("denied", seen["scope"]["reason"])
        self.assertIn("does not have the read scope", seen["scope"]["state"])
        self.assertEqual("unreachable", seen["outage"]["reason"])
        self.assertIn("did not answer", seen["outage"]["state"])
        self.assertEqual("unreachable", seen["error"]["reason"])
        self.assertEqual("Work page loaded.", seen["ok"]["state"])
        self.assertTrue(seen["ok"]["tokenHidden"])

    def test_dashboard_always_clears_slow_refresh_timer(self):
        javascript = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" /
                      "templates" / "dashboard.js").read_text()
        self.assertIn("try{", javascript)
        self.assertIn("finally{clearTimeout(stillChecking);", javascript)

    def test_metrics_route_serves_the_derived_summary_and_keeps_unknown_values_unknown(self):
        """FR-42: /api/v1/metrics returns metrics.derive (the CLI's numbers), not the unused metrics table."""
        data = QueryService(self.controller.db.path).project("metrics")["data"]

        self.assertEqual((data["samples"], data["samples_has_more"], data["samples_next_offset"]), ([], False, None))
        summary = data["summary"]
        self.assertEqual(summary["schema_version"], "1.0")
        self.assertIsNone(summary["accepted_changes_per_hour"]["value"])
        self.assertEqual(summary["accepted_changes_per_hour"]["samples"], 0)
        self.assertIsNone(summary["first_pass_acceptance"]["value"])

    def test_metrics_route_matches_the_cli_derivation_for_recorded_work(self):
        from forgecommand.metrics import derive
        verification = {"started_at": "2026-09-20T00:00:00+00:00", "completed_at": "2026-09-20T00:00:30+00:00"}
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='ACCEPTED',current_attempt=1 WHERE task_id='T1'")
            connection.execute(
                """INSERT INTO attempts
                   (attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,
                    result_packet_json,controller_version,policy_version,task_template_version,status,
                    started_at,completed_at,verification_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("attempt-metrics", "T1", 1, "dispatch-metrics", "base-sha", "/tmp/result.json", "{}",
                 json.dumps({"resource_usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8}}),
                 "test", "test", "1.0", "SUCCESS", "2026-09-20T00:00:00+00:00", "2026-09-20T00:01:00+00:00", json.dumps(verification)),
            )

        served = QueryService(self.controller.db.path).project("metrics")["data"]["summary"]
        with sqlite3.connect(f"{self.controller.db.path.as_uri()}?mode=ro", uri=True) as connection:
            derived = derive(connection)

        for key in ("schema_version", "first_pass_acceptance", "failure_rate_by_class"):
            self.assertEqual(derived[key], served[key], key)
        self.assertEqual(sorted(derived), sorted(served))
        self.assertEqual(served["first_pass_acceptance"]["numerator"], 1)

    @patch("forgecommand.doctor._agent_tool_check", new=lambda controller, problem: __import__("forgecommand.doctor", fromlist=["Diagnostic"]).Diagnostic("agent_tool.candidate", "HEALTHY", "stubbed: this test is about other checks"))
    @patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "bubblewrap sandbox starts"))
    @patch("forgecommand.doctor.shutil.which", return_value="/usr/bin/omp")
    @patch("forgecommand.doctor.endpoint_healthy", return_value=True)
    def test_doctor_has_stable_status_and_exit_code(self, _endpoint, _which, _sandbox):
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )

        healthy = run_doctor(self.controller)
        self.assertEqual((healthy["status"], healthy["exit_code"]), ("HEALTHY", 0))
        self.assertIn("readiness: HEALTHY", format_doctor(healthy))
        primary = next(
            check for check in healthy["checks"] if check["check_id"] == "inference.primary"
        )
        self.assertEqual(primary["evidence"]["harness"], "example-server")
        self.assertEqual(primary["evidence"]["endpoint_id"], "local-primary")
        self.assertEqual(primary["evidence"]["expected_served_model_id"], "example-model")

        def utility_check() -> dict:
            return next(check for check in run_doctor(self.controller)["checks"] if check["check_id"] == "inference.utility")

        # F-068: the utility model is optional and off by default; an unset one is not a problem and is never probed.
        self.assertEqual((None, False), (self.controller.settings.inference_utility_url, self.controller.settings.inference_utility_enabled))
        unset = utility_check()
        self.assertEqual(unset["status"], "HEALTHY")
        self.assertEqual(unset["reason"], "no utility model is configured (optional)")
        self.assertEqual(unset["evidence"], {"enabled": False, "healthy": None, "configured": False})

        self.controller.settings = replace(self.controller.settings, inference_utility_url="http://127.0.0.1:9")
        disabled = utility_check()
        self.assertEqual((disabled["status"], disabled["reason"]), ("HEALTHY", "utility inference endpoint is disabled"))

        self.controller.settings = replace(self.controller.settings, inference_utility_enabled=True)
        self.assertEqual(utility_check()["status"], "HEALTHY")
        _endpoint.return_value = False
        self.assertEqual(utility_check()["status"], "DEGRADED")
        _endpoint.return_value = True
        self.controller.settings = replace(self.controller.settings, inference_utility_url=None, inference_utility_enabled=False)

        self.controller.herdr.health = lambda: {"healthy": False}
        blocked = run_doctor(self.controller)
        self.assertEqual((blocked["status"], blocked["exit_code"]), ("BLOCKED", 1))


if __name__ == "__main__":
    unittest.main()
