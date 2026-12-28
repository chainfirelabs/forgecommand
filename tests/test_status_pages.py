"""Stage 16c (D-024): the Work and Status pages, the safety bar on every page, and the read routes the Status page shows.

Three kinds of check, as in Stage 16b: the new read routes through a real throwaway server (scope, bounds, no secrets, plain
sentences); the HTML structure of both pages (tabs, a safety bar on each, the strict policy, no inline script, labelled
controls); and, where node is installed, the real scripts run against a tiny hand-rolled DOM with a fake clock to prove tab
navigation, safety-bar visibility by scope, and that auto-refresh pauses while the page is hidden.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

from forgecommand import timeline, visibility
from forgecommand.database import CURRENT_SCHEMA_VERSION
from forgecommand.doctor import host_facts
from forgecommand.service import CONTENT_SECURITY_POLICY
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID
from tests.script_rules import page_script
from tests import fast_fixtures
from tests.test_dashboard_actions import ActionWorld
from tests.test_intent_transports import call
from tests.test_page_clock import compact
from tests.test_request_pages import FAKE_DOM, TEMPLATES, Collector, parse

SAFETY_BUTTONS = ("bar-pause", "bar-resume", "bar-drain", "bar-undrain", "bar-stop", "bar-clear-stop")
SAFETY_WORDS = {"bar-pause": "Pause", "bar-resume": "Resume", "bar-drain": "Drain", "bar-undrain": "Resume workers", "bar-stop": "Emergency stop", "bar-clear-stop": "Clear emergency stop"}
HEALTH_AREAS = ["controller", "model_servers", "qualification", "listener", "access_tokens", "telemetry_grants", "machine_certificates", "cloud", "job_planner", "job_reviewer", "job_approval_recommender", "job_answerer", "disk_memory", "runner_directories", "worker_activity"]      # R26-ADMIN-POLISH (ECO-D-309 A): the Worker activity row is last, after the runner directories


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ---------------------------------------------------------------------------------------------------- the read routes
class StatusRouteTests(ActionWorld):
    def setUp(self) -> None:
        super().setUp()
        self.reader, _ = self.token_principal("reader", "human", "read")
        self.switcher, _ = self.token_principal("switcher", "human", "control:switch")  # no read scope
        # A listener that can derive the settings-dependent rows (qualification, tokens, listener, disk).
        self.full_port = self.api(settings_provider=lambda: self.controller.settings)

    def fetch(self, path: str, token: str | None = None, port: int | None = None) -> tuple[int, dict, dict | bytes]:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return call(http.client.HTTPConnection("127.0.0.1", port or self.full_port, timeout=10), "GET", path, headers=headers)

    def data(self, path: str, port: int | None = None) -> dict:
        status, _headers, body = self.fetch(path, self.reader, port)
        self.assertEqual(200, status, body)
        return body["data"]

    ROUTES = ("/api/v1/health-summary", "/api/v1/host", "/api/v1/capacity", "/api/v1/timeline")

    def test_every_new_route_needs_the_read_scope(self) -> None:
        for path in self.ROUTES:
            with self.subTest(path):
                self.assertEqual(401, self.fetch(path)[0])
                self.assertEqual(401, self.fetch(path, "fct1." + "0" * 16 + "." + "0" * 64)[0])
                self.assertEqual(403, self.fetch(path, self.switcher)[0])
                status, headers, _body = self.fetch(path, self.reader)
                self.assertEqual(200, status)
                self.assertEqual("no-store", headers["cache-control"])
                self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])

    def test_the_routes_are_read_only_and_take_no_other_method(self) -> None:
        for path in self.ROUTES:
            for method in ("POST", "PUT", "DELETE"):
                status, _headers, _body = call(http.client.HTTPConnection("127.0.0.1", self.full_port, timeout=10), method, path, headers={"Authorization": f"Bearer {self.phone}"})
                self.assertIn(status, {404, 405}, (method, path))
        counts = self.counts()
        for path in self.ROUTES:
            self.data(path)
        self.assertEqual(counts, self.counts())

    def test_bounds_are_enforced(self) -> None:
        for path in ("/api/v1/timeline?limit=0", "/api/v1/timeline?limit=1000", "/api/v1/timeline?limit=x", "/api/v1/timeline?kind=bogus", "/api/v1/timeline?kind=",
                     "/api/v1/timeline?surprise=1", "/api/v1/timeline?kind=failure&kind=approval", "/api/v1/capacity?limit=1000", "/api/v1/capacity?kind=failure",
                     "/api/v1/health-summary?surprise=1", "/api/v1/host?surprise=1"):
            with self.subTest(path):
                self.assertEqual(400, self.fetch(path, self.reader)[0], path)
        for path in ("/api/v1/health-summary?limit=1", "/api/v1/host?limit=1"):  # limit is the common knob; these routes are one object and ignore it
            self.assertEqual(200, self.fetch(path, self.reader)[0], path)
        with self.db.transaction() as connection:
            for _ in range(130):
                self.db.audit(connection, actor="test", event_type="TASK_APPROVED", reason="r", controller_version="t", policy_version="t", task_id="T1")
        self.assertEqual(7, len(self.data("/api/v1/timeline?limit=7")["events"]))
        everything = self.data("/api/v1/timeline?limit=100")
        self.assertEqual(100, len(everything["events"]))
        self.assertTrue(everything["has_more"])
        self.assertEqual(timeline.SCAN_LIMIT, everything["scanned_latest"])
        self.assertLess(len(json.dumps(self.data("/api/v1/capacity?limit=1"))), 200_000)

    def test_the_disk_and_memory_row_reports_headroom_and_says_when_a_model_server_holds_memory(self) -> None:
        """F-057: the row must not repeat the kernel's optimistic figure when a model server pins memory."""
        gib = 1_073_741_824
        memory = {"state": "DEGRADED", "available_bytes": 74 * gib, "total_bytes": 96 * gib, "gpu_mapped_bytes": 68 * gib, "headroom_bytes": 6 * gib,
                  "headroom_note": "A model server or other GPU program is holding about 68.0 GiB of host memory mapped for the GPU. Trust the headroom."}
        facts = {"disk": {"state": "HEALTHY", "free_bytes": 50 * gib, "total_bytes": 100 * gib}, "memory": memory, "compaction_stalls_since_boot": 0,
                 "runner_directories": {"state": "UNKNOWN"}}
        with mock.patch("forgecommand.doctor.host_facts", return_value=facts):
            row = next(row for row in self.data("/api/v1/health-summary")["rows"] if row["area"] == "disk_memory")
        self.assertIn("6.0 GiB of 96.0 GiB host memory available", row["sentence"])
        self.assertNotIn("74.0 GiB", row["sentence"])
        self.assertIn("68.0 GiB", row["sentence"])
        self.assertEqual("DEGRADED", row["state"])

    def test_health_summary_has_one_plain_row_per_area(self) -> None:
        data = self.data("/api/v1/health-summary")
        self.assertEqual(HEALTH_AREAS, [row["area"] for row in data["rows"]])
        self.assertIn(data["level"], {"ok", "amber", "red"})
        for row in data["rows"]:
            with self.subTest(row["area"]):
                self.assertIn(row["level"], {"ok", "amber", "red"})
                self.assertTrue(row["state_word"] and row["label"] and row["sentence"].endswith((".", ")")), row["sentence"])
                self.assertEqual(row["state"] == "HEALTHY", row["level"] == "ok")  # a level is never ok unless the state is healthy
                if row["state"] != "HEALTHY":
                    self.assertTrue(row["action"], row)  # every unhealthy row says what to do
                else:
                    self.assertIsNone(row["action"])
        controller = data["rows"][0]
        self.assertEqual(CURRENT_SCHEMA_VERSION, controller["facts"]["schema"])
        self.assertEqual("ok", controller["facts"]["integrity"])
        self.assertEqual(self.controller.settings.rollout_mode, controller["facts"]["rollout_mode"])
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, data["switches"])
        self.assertTrue(data["headline"])

    def test_without_settings_the_derived_rows_are_unknown_never_healthy(self) -> None:
        data = self.data("/api/v1/health-summary", port=self.port)  # the listener the base class started: no settings provider
        rows = {row["area"]: row for row in data["rows"]}
        for area in ("qualification", "listener", "access_tokens"):
            self.assertEqual("UNKNOWN", rows[area]["state"], area)
            self.assertEqual("amber", rows[area]["level"])
            self.assertTrue(rows[area]["action"])
        self.assertNotEqual("ok", data["level"])
        self.assertIsNotNone(data["lead"])

    def test_switches_change_the_summary_in_words_and_levels(self) -> None:
        self.assertEqual(200, self.act("controller.pause", "controller")[0])
        paused = self.data("/api/v1/health-summary")
        self.assertTrue(paused["switches"]["paused"])
        row = paused["rows"][0]
        self.assertEqual(("WAITING", "amber"), (row["state"], row["level"]))
        self.assertIn("pause", row["sentence"].lower())
        self.assertIn("Resume", row["action"])
        self.assertEqual(200, self.act("controller.emergency_stop", "controller")[0])
        stopped = self.data("/api/v1/health-summary")
        row = stopped["rows"][0]
        self.assertEqual(("BLOCKED", "red"), (row["state"], row["level"]))
        self.assertEqual("red", stopped["level"])
        self.assertEqual("controller", stopped["lead"]["area"])
        self.assertTrue(stopped["switches"]["emergency_stop"])

    def insert_capability(self, capability_id: str, now: str = "2026-10-08T10:00:00+00:00") -> None:
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,"
                "tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,observed_at,stale_after,evidence_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (capability_id, "1.0", "omp-acp", "local/model", "[]", "AVAILABLE", 1, 2, "[]", "[]", "LOW", 0, 1, now, "2026-10-08T10:05:00+00:00", "{}"))

    def test_model_server_rows_follow_the_persisted_health_checks(self) -> None:
        self.assertEqual("UNKNOWN", self.data("/api/v1/health-summary")["rows"][1]["state"])  # nothing recorded yet
        prefix = "omp-acp" if self.controller.settings.omp_execution_transport == "acp" else PANE_ADAPTER_ID
        capability_id = f"{prefix}:local-primary"  # a configured endpoint
        self.insert_capability(capability_id)
        row = self.data("/api/v1/health-summary")["rows"][1]
        self.assertEqual("DEGRADED", row["state"])  # out of date: whether it is up is not known
        self.assertEqual(capability_id, row["facts"]["servers"][0]["capability_id"])
        self.assertEqual("local-primary", row["facts"]["servers"][0]["endpoint_id"])
        self.assertEqual("STALE", row["facts"]["servers"][0]["readiness"])
        self.assertIn("out of date", row["sentence"])
        self.assertIn("There is no active Fleet", row["sentence"])
        self.assertTrue(row["action"])

    def test_a_model_server_no_longer_in_the_configuration_is_not_shown_at_all(self) -> None:
        """D-026: its capability row stays in the database as history, but neither the health level nor any list mentions it."""
        self.insert_capability("omp-acp:removed-endpoint")
        self.insert_capability(PANE_ADAPTER_ID + ":removed-endpoint")
        row = self.data("/api/v1/health-summary")["rows"][1]
        self.assertEqual("UNKNOWN", row["state"])
        self.assertEqual([], row["facts"]["servers"])
        self.assertNotIn("removed-endpoint", json.dumps(self.data("/api/v1/health-summary")))
        self.assertEqual(2, len(self.db.query("SELECT 1 FROM worker_capabilities WHERE capability_id LIKE '%removed-endpoint'")))

    def test_no_route_leaks_a_secret_a_path_or_free_text(self) -> None:
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="test", event_type="OPERATOR_TOKEN_ISSUED", reason="password=hunter2 sk-supersecret", controller_version="t", policy_version="t",
                          details={"token": "fct1.deadbeefdeadbeef." + "ab" * 32, "path": str(self.root)})
            self.db.audit(connection, actor="test", event_type="DISPATCH_FAILED", reason="stderr: Traceback secret=abc123", controller_version="t", policy_version="t",
                          task_id="T1", details={"stderr": "/home/someone/.ssh/id_rsa"})
        everything = json.dumps({path: self.data(path) for path in (*self.ROUTES, "/api/v1/timeline?kind=token", "/api/v1/timeline?kind=routine", "/api/v1/fleet")}, default=str)
        for forbidden in (self.phone, self.reader, self.phone.split(".")[1], "fct1", "hunter2", "sk-supersecret", "abc123", "id_rsa", "Traceback", str(self.root), str(self.db.path), "/home/"):
            self.assertNotIn(forbidden, everything, forbidden)
        events = self.data("/api/v1/timeline")["events"]
        self.assertTrue(any("access token was issued" in event["sentence"] for event in events))
        failed = next(event for event in events if "Starting a worker failed" in event["sentence"])
        self.assertEqual("failure", failed["kind"])
        self.assertIn('(step "task T1")', failed["sentence"])      # (ECO-D-224: the step's name for a reader who is not an administrator; this fixture's task is named by its objective, "task T1")
        self.assertEqual({"audit_id", "occurred_at", "kind", "kind_label", "sentence"}, set(failed))

    def test_timeline_is_newest_first_plain_english_and_filtered_by_kind(self) -> None:
        self.assertEqual(200, self.act("controller.pause", "controller")[0])
        self.assertEqual(200, self.act("controller.resume", "controller")[0])
        events = self.data("/api/v1/timeline")["events"]
        ids = [event["audit_id"] for event in events]
        self.assertEqual(sorted(ids, reverse=True), ids)
        sentences = [event["sentence"] for event in events]
        self.assertIn("Dispatch was resumed.", sentences)
        self.assertIn("Dispatch was paused.", sentences)
        self.assertLess(sentences.index("Dispatch was resumed."), sentences.index("Dispatch was paused."))
        self.assertNotIn("routine", {event["kind"] for event in events})  # bookkeeping is hidden by default
        configuration = self.data("/api/v1/timeline?kind=configuration")
        self.assertEqual({"configuration"}, {event["kind"] for event in configuration["events"]})
        self.assertEqual("configuration", configuration["kind"])
        self.assertEqual(list(timeline.KINDS), [entry["kind"] for entry in configuration["kinds"]])
        routine = self.data("/api/v1/timeline?kind=routine")["events"]
        self.assertTrue(routine)
        self.assertEqual({"routine"}, {event["kind"] for event in routine})
        for event in events:
            self.assertRegex(event["sentence"], r"[.)]$")
            self.assertNotRegex(event["sentence"], r"[A-Z]{3,}_[A-Z]{3,}")  # no raw event type names

    def test_host_route_reports_read_only_facts_without_paths(self) -> None:
        data = self.data("/api/v1/host")
        self.assertEqual({"disk", "memory", "compaction_stalls_since_boot", "runner_directories", "observed_at"}, set(data))
        self.assertIn(data["disk"]["state"], {"HEALTHY", "DEGRADED", "UNKNOWN"})
        self.assertNotIn("namespaces", data["runner_directories"])

    def add_running_worker(self, task_id: str = "T1") -> None:
        started = "2026-10-08T09:00:00+00:00"
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,"
                "tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,observed_at,stale_after,evidence_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("cap-a", "1.0", "omp-acp", "local/model", "[]", "AVAILABLE", 1, 4, "[]", "[]", "LOW", 0, 1, started, started, "{}"))
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at) "
                "VALUES('att-run',?,1,'dsp-run','abc','/x/r.json','{}','t','t','1','RUNNING',?)", (task_id, started))
            connection.execute("INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,last_seen,created_at) VALUES('w-run','omp-acp','local/model','{}','RUNNING',?,?)", (started, started))
            connection.execute(
                "INSERT INTO worktrees(worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,worktree_path,worker_id,state,created_at) VALUES('wt-run',?,?,'att-run','b','abc','/x/wt','w-run','ACTIVE',?)",
                ("example/forgecommand", task_id, started))
            connection.execute("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state) VALUES('l-run','w-run',?,'att-run','wt-run',?,?,?,'ACTIVE')",
                               (task_id, started, started, started))
            connection.execute("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at) VALUES('c-run','cap-a',?,'att-run',1,'ACTIVE',?)", (task_id, started))
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at,completed_at) "
                "VALUES('att-done',?,2,'dsp-done','abc','/x/r2.json','{}','t','t','1','FAILED',?,?)", ("T2", started, "2026-10-08T09:30:00+00:00"))

    def test_capacity_lists_running_workers_slots_and_recent_attempts_in_plain_fields(self) -> None:
        empty = self.data("/api/v1/capacity")
        self.assertEqual([], empty["running"])
        self.assertEqual(0, empty["slots"]["in_use"])
        self.add_running_worker()
        data = self.data("/api/v1/capacity")
        self.assertEqual(1, len(data["running"]))
        worker = data["running"][0]
        self.assertEqual(("T1", "cap-a", "RUNNING", "w-run"), (worker["task_id"], worker["capability_id"], worker["state"], worker["worker_id"]))
        self.assertGreater(worker["elapsed_seconds"], 0)
        self.assertEqual((None, None, 600), (worker["last_activity_at"], worker["last_activity_seconds"], worker["stale_after_seconds"]))   # F-072: no heartbeat recorded, so none is claimed
        with self.db.transaction() as connection:
            connection.execute("UPDATE leases SET last_heartbeat='2099-01-01T00:00:00+00:00' WHERE lease_id='l-run'")
        beat = self.data("/api/v1/capacity")["running"][0]
        self.assertEqual("2099-01-01T00:00:00+00:00", beat["last_activity_at"])
        self.assertEqual(0, beat["last_activity_seconds"])   # never negative
        self.assertEqual({"in_use": 1, "model_slots": 4, "worker_limit": self.controller.settings.worker_limit}, data["slots"])
        self.assertEqual(["att-done"], [attempt["attempt_id"] for attempt in data["recent_attempts"]])
        self.assertEqual("FAILED", data["recent_attempts"][0]["status"])
        self.assertNotIn("/x/wt", json.dumps(data))

    def test_capacity_names_the_role_a_task_was_planned_for(self) -> None:
        plan = self.submit_work("Tidy the docs")
        self.wait_for(plan["plan_id"], "READY")
        status, _headers, confirmed = self.act("work.confirm", plan["plan_id"], {"plan_digest": self.plan(plan["plan_id"])["plan_digest"]})
        self.assertEqual(200, status, confirmed)
        task_id = self.db.query("SELECT task_id FROM plan_nodes LIMIT 1")[0][0]
        self.add_running_worker(task_id)
        worker = self.data("/api/v1/capacity")["running"][0]
        self.assertEqual("implementation", worker["role"])

    def test_the_new_routes_never_call_the_controller(self) -> None:
        for name in ("recover", "dispatch_ready", "integrate_ready", "reconcile_runtime", "refresh_ready"):
            setattr(self.controller, name, lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError(name)))
        for path in self.ROUTES:
            self.data(path)


class HostFactsTests(unittest.TestCase):
    def proc(self, meminfo: str | None, vmstat: str | None) -> Path:
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        if meminfo is not None:
            (directory / "meminfo").write_text(meminfo)
        if vmstat is not None:
            (directory / "vmstat").write_text(vmstat)
        return directory

    def test_memory_and_compaction_are_read_from_proc(self) -> None:
        proc = self.proc("MemTotal:       16000000 kB\nMemFree: 100 kB\nMemAvailable:   12000000 kB\n", "nr_free_pages 5\ncompact_stall 42\n")
        facts = host_facts(tempfile.gettempdir(), proc=proc)
        self.assertEqual(("HEALTHY", 12_000_000 * 1024, 16_000_000 * 1024), (facts["memory"]["state"], facts["memory"]["available_bytes"], facts["memory"]["total_bytes"]))
        self.assertEqual(42, facts["compaction_stalls_since_boot"])

    def test_low_memory_is_degraded_and_unreadable_facts_are_unknown_never_healthy(self) -> None:
        low = host_facts(tempfile.gettempdir(), proc=self.proc("MemTotal: 16000000 kB\nMemAvailable: 500000 kB\n", ""))
        self.assertEqual("DEGRADED", low["memory"]["state"])
        missing = host_facts(tempfile.gettempdir(), proc=self.proc(None, None))
        self.assertEqual("UNKNOWN", missing["memory"]["state"])
        self.assertIsNone(missing["compaction_stalls_since_boot"])
        garbled = host_facts(tempfile.gettempdir(), proc=self.proc("MemTotal: lots kB\nMemAvailable: some kB\n", "compact_stall many\n"))
        self.assertEqual("UNKNOWN", garbled["memory"]["state"])
        self.assertIsNone(garbled["compaction_stalls_since_boot"])

    def drm(self, proc: Path, *used: str | None) -> None:
        """A fake GPU driver directory beside the fake /proc: one card per value (None: a card that reports nothing)."""
        for index, value in enumerate(used):
            device = proc / "drm" / f"card{index}" / "device"
            device.mkdir(parents=True)
            if value is not None:
                (device / "mem_info_gtt_used").write_text(value + "\n")

    def test_headroom_subtracts_memory_a_model_server_holds_for_the_gpu(self) -> None:
        """F-057: MemAvailable counted ~68 GiB of pinned weights as free; the headroom does not, and says so in plain words."""
        gib = 1_073_741_824
        proc = self.proc(f"MemTotal: {96 * 1024 * 1024} kB\nMemAvailable: {74 * 1024 * 1024} kB\n", "")
        self.drm(proc, str(56 * gib), str(12 * gib), None)
        memory = host_facts(tempfile.gettempdir(), proc=proc)["memory"]
        self.assertEqual((74 * gib, 68 * gib, 6 * gib), (memory["available_bytes"], memory["gpu_mapped_bytes"], memory["headroom_bytes"]))
        self.assertEqual("DEGRADED", memory["state"], "6 GiB of 96 GiB is under 10 percent: the kernel's 74 GiB would have said HEALTHY")
        self.assertIn("68.0 GiB", memory["headroom_note"])
        self.assertIn("trust the headroom", memory["headroom_note"])

    def test_without_a_gpu_driver_headroom_equals_available_and_there_is_no_note(self) -> None:
        proc = self.proc("MemTotal: 16000000 kB\nMemAvailable: 12000000 kB\n", "")
        memory = host_facts(tempfile.gettempdir(), proc=proc)["memory"]
        self.assertEqual((12_000_000 * 1024, None, 12_000_000 * 1024, None, "HEALTHY"),
                         (memory["headroom_bytes"], memory["gpu_mapped_bytes"], memory["available_bytes"], memory["headroom_note"], memory["state"]))
        self.drm(proc, "not a number", "-5")
        self.assertIsNone(host_facts(tempfile.gettempdir(), proc=proc)["memory"]["gpu_mapped_bytes"], "an unreadable or negative driver value is ignored, never trusted")

    def test_a_small_gpu_mapping_changes_the_number_but_adds_no_note_and_headroom_never_goes_negative(self) -> None:
        proc = self.proc("MemTotal: 16000000 kB\nMemAvailable: 1000000 kB\n", "")
        self.drm(proc, str(512 * 1024 * 1024))
        memory = host_facts(tempfile.gettempdir(), proc=proc)["memory"]
        self.assertEqual((1_000_000 * 1024 - 512 * 1024 * 1024, None), (memory["headroom_bytes"], memory["headroom_note"]))
        proc2 = self.proc("MemTotal: 16000000 kB\nMemAvailable: 1000 kB\n", "")
        self.drm(proc2, str(10 * 1_073_741_824))
        self.assertEqual(0, host_facts(tempfile.gettempdir(), proc=proc2)["memory"]["headroom_bytes"])

    def test_low_disk_is_degraded_and_a_missing_volume_is_unknown(self) -> None:
        usage = mock.Mock(free=200_000_000, total=10_000_000_000)
        with mock.patch("forgecommand.doctor.shutil.disk_usage", return_value=usage):
            self.assertEqual("DEGRADED", host_facts(tempfile.gettempdir(), proc=self.proc(None, None))["disk"]["state"])
        with mock.patch("forgecommand.doctor.shutil.disk_usage", side_effect=OSError("gone")):
            self.assertEqual("UNKNOWN", host_facts(tempfile.gettempdir(), proc=self.proc(None, None))["disk"]["state"])

    def test_the_host_facts_carry_no_path(self) -> None:
        text = json.dumps(host_facts(tempfile.gettempdir(), proc=self.proc(None, None)))
        self.assertNotIn("/", text)


class _Hidden:
    sees_all = False

    def hidden_kinds(self) -> frozenset:
        return frozenset()

    def task_ok(self, *_args: object) -> bool:
        return False

    def project_ok(self, *_args: object) -> bool:
        return False

    def request_ok(self, *_args: object) -> bool:
        return False


class TimelineVocabularyTests(unittest.TestCase):
    def test_a_sentence_is_a_fixed_phrase_plus_at_most_an_identifier(self) -> None:
        entry = timeline.describe({"audit_id": 5, "occurred_at": "t", "event_type": "DISPATCH_FAILED", "task_id": "T-1", "repository_id": "o/r",
                                   "details_json": json.dumps({"stderr": "secret"}), "reason": "secret"})
        self.assertEqual("Starting a worker failed (T-1).", entry["sentence"])
        weird = timeline.describe({"audit_id": 6, "occurred_at": "t", "event_type": "DISPATCH_FAILED", "task_id": "T 1; rm -rf /\n", "repository_id": None})
        self.assertEqual("Starting a worker failed.", weird["sentence"])  # an identifier with odd characters is dropped, not repeated

    def test_the_cancellation_log_names_each_outcome_who_and_what(self) -> None:      # FC-31.6b
        def row(event: str, details: dict | None = None, reason: str | None = None, task: str | None = "T-1") -> dict:
            return {"audit_id": 1, "occurred_at": "t", "event_type": event, "task_id": task, "repository_id": None, "reason": reason, "details_json": json.dumps(details or {})}

        def log(item: dict, hide: bool = False) -> dict:
            [entry], _more = timeline.collect(iter([item]), limit=5, kind=None, log="all", reading=None if not hide else _Hidden())
            return entry
        named = log(row("TASK_CANCEL_REQUESTED", {"by": "person", "name": "Sam Rivera", "reason_given": True}, "No longer needed"))
        self.assertEqual(("canceled", "Sam Rivera", "No longer needed"), (named["outcome"], named["by"], named["what"]))
        self.assertEqual("Sam Rivera (a person) canceled a task (T-1). Reason: No longer needed.", named["sentence"])      # (the sentence is unchanged)
        self.assertEqual(("A person", "No reason was given."), tuple(log(row("TASK_CANCEL_REQUESTED", {"by": "person", "name": "a;b", "reason_given": False}))[key] for key in ("by", "what")))
        automation = log(row("TASK_CANCEL_REQUESTED", {"by": "automation"}))
        self.assertEqual(("An automation principal", "An automation principal canceled a task."), (automation["by"], automation["what"]))
        old = log(row("REQUEST_CANCELLED", task=None))      # an older record: no reason_given
        self.assertEqual(("canceled", "Not recorded", "A request was canceled.", "A request"), (old["outcome"], old["by"], old["what"], old["work_item"]))
        asked = log(row("REQUEST_CANCELLED", {"by": "person", "reason_given": True}, "Plan changed", task=None))
        self.assertEqual(("A person", "Plan changed"), (asked["by"], asked["what"]))
        self.assertEqual("An automation principal", log(row("JOB_CANCELLED"))["by"])
        self.assertEqual("A person", log(row("CHANGESET_STOPPED"))["by"])
        self.assertEqual("Not recorded", log(row("CANCELED"))["by"])
        failed = log(row("REPAIR_EXHAUSTED"))
        self.assertEqual(("failed", "Controller", "The allowed repair attempts ran out."), (failed["outcome"], failed["by"], failed["what"]))
        secret = log(row("TASK_CANCEL_REQUESTED", {"by": "person", "reason_given": True}, "use token sk-abcdefghijklmnopqrstuvwxyz0123456789 now"))
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz0123456789", secret["what"])
        for event in ("TASK_CANCEL_REQUESTED", "REQUEST_CANCELLED", "CANCELED", "REPAIR_EXHAUSTED"):
            hidden = log(row(event, {"by": "person", "name": "Sam Rivera", "reason_given": True, "request_id": "rq-x"}, "private words"), hide=True)
            self.assertEqual("Someone", hidden["by"], event)
            self.assertEqual(visibility.ANONYMOUS_LABEL, hidden["work_item"], event)
            self.assertNotIn("task_id", hidden)
            text = json.dumps(hidden)
            for leaked in ("T-1", "Sam Rivera", "private words"):
                self.assertNotIn(leaked, text, (event, leaked))

    def test_the_log_is_a_named_list_inside_its_kinds_and_leaves_other_events_out(self) -> None:      # FC-31.6b
        for event, outcome in timeline.LOG_OUTCOMES.items():
            self.assertEqual({"canceled": "cancellation", "failed": "failure"}[outcome], timeline.kind_of(event), event)
        for event in ("INTENT_REFUSED", "CANCELLATION_COMPLETED", "CANCELED_RESULT_CAPTURED"):
            self.assertNotIn(event, timeline.LOG_OUTCOMES)
        rows = [{"audit_id": number, "occurred_at": "t", "event_type": event, "task_id": None, "details_json": "{}"} for number, event in enumerate(("INTENT_REFUSED", "CANCELED", "CANCELLATION_COMPLETED", "DISPATCH_FAILED"), 1)]
        shown = lambda log: [entry["audit_id"] for entry in timeline.collect(iter(rows), limit=10, kind=None, log=log)[0]]      # noqa: E731
        self.assertEqual([2, 4], shown("all"))
        self.assertEqual([2], shown("canceled"))
        self.assertEqual([4], shown("failed"))

    def test_unknown_event_types_are_routine_and_never_invented(self) -> None:
        entry = timeline.describe({"audit_id": 1, "occurred_at": "t", "event_type": "SOMETHING_NEW_HAPPENED", "task_id": None})
        self.assertEqual("routine", entry["kind"])
        self.assertEqual("Recorded: Something new happened.", entry["sentence"])
        self.assertEqual("qualification", timeline.kind_of("QUALIFICATION_REVOKED"))
        self.assertEqual("fleet", timeline.kind_of("FLEET_HEAD_CHANGED"))

    def test_switch_sentences_come_from_an_allowlist(self) -> None:
        for switch, enabled, words in (("emergency_stop", True, "Emergency stop was turned on."), ("emergency_stop", False, "Emergency stop was cleared."),
                                       ("paused", True, "Dispatch was paused."), ("workers_drain", False, "Workers were set to take new work again.")):
            row = {"audit_id": 1, "occurred_at": "t", "event_type": "KILL_SWITCH_CHANGED", "details_json": json.dumps({"switch": switch, "enabled": enabled})}
            self.assertEqual(words, timeline.describe(row)["sentence"])
        self.assertEqual("A controller switch was changed.", timeline.describe({"audit_id": 1, "event_type": "KILL_SWITCH_CHANGED", "details_json": "{\"switch\":\"x\"}"})["sentence"])
        self.assertEqual("A controller switch was changed.", timeline.describe({"audit_id": 1, "event_type": "KILL_SWITCH_CHANGED", "details_json": "not json"})["sentence"])

    def test_collect_is_bounded_and_filters(self) -> None:
        rows = [{"audit_id": number, "occurred_at": "t", "event_type": "TASK_APPROVED" if number % 2 else "TASK_STATE_CHANGED"} for number in range(50, 0, -1)]
        shown, more = timeline.collect(iter(rows), limit=5, kind=None)
        self.assertEqual((5, True), (len(shown), more))
        self.assertEqual({"approval"}, {entry["kind"] for entry in shown})
        shown, more = timeline.collect(iter(rows), limit=100, kind="routine")
        self.assertEqual((25, False), (len(shown), more))


# ---------------------------------------------------------------------------------------------------- the pages
SHARED_SCRIPTS = {"status.js": ("/assets/fleet.js",)}      # FC-43d2a: the scripts a page loads after the sidebar and before its own


class PageStructureTests(unittest.TestCase):
    PAGES = (("dashboard.html", "dashboard.js", "work"), ("status.html", "status.js", "status"), ("review.html", "review.js", "review"))

    def test_both_pages_have_tabs_a_safety_bar_and_the_strict_page_contract(self) -> None:
        for page, script, name in self.PAGES:
            with self.subTest(page):
                html, collector = parse(page)
                ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
                nav = [attrs for tag, attrs in collector.tags if tag == "nav"]
                self.assertEqual(["Pages"], [attrs.get("aria-label") for attrs in nav])
                tabs = [(attrs.get("href"), attrs.get("aria-current")) for tag, attrs in collector.tags if tag == "a" and attrs.get("id") in {"tab-work", "tab-status"}]
                self.assertEqual(["/work", "/status"], [href for href, _current in tabs])
                current = {"work": ("page", None), "status": (None, "page"), "review": (None, None)}[name]
                self.assertEqual(current, tuple(current_value for _href, current_value in tabs))  # the page you are on is marked in the markup, not only by colour
                review_tab = [attrs.get("aria-current") for tag, attrs in collector.tags if tag == "a" and attrs.get("id") == "tab-review"]
                self.assertEqual(["page"] if name == "review" else [None] * len(review_tab), review_tab)   # (FC-31.8d: the Review page marks its own tab)
                for needed in ("safety-bar", "bar-state", "bar-health", "bar-message", "bar-sheet", "bar-confirm", "bar-cancel", "bar-reason", "updated-note", "refresh", *SAFETY_BUTTONS):
                    self.assertIn(needed, ids, needed)
                bar = re.search(r'<section id="safety-bar"[^>]*>', html)
                self.assertIn('aria-label="Controller safety and health"', bar.group(0))
                for button, words in SAFETY_WORDS.items():
                    self.assertRegex(html, rf'<button id="{button}" type="button"[^>]*hidden>{words}</button>')  # hidden until the script knows the state and the scope
                self.assertEqual(["/assets/theme.js", "/assets/shell.js", "/assets/sidebar.js", *SHARED_SCRIPTS.get(script, ()), f"/assets/{script}"], [attrs.get("src") for tag, attrs in collector.tags if tag == "script"])
                self.assertEqual(1, html.count("<main"))
                self.assertIn('lang="en"', html)
                self.assertIn('name="viewport"', html)
                self.assertRegex(html, r"<a class=\"skip-link\" href=\"#main\">")
                self.assertRegex(html, r'<p id="bar-state"[^>]*role="status"[^>]*aria-live="polite"')
                self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>")
                self.assertNotRegex(html.lower(), r"\bon[a-z]+\s*=")
                self.assertNotIn("<style", html.lower())
                for tag, attrs in collector.tags:
                    self.assertNotIn("style", attrs, tag)

    def test_every_control_on_both_pages_is_labelled(self) -> None:
        for page, _script, _name in self.PAGES:
            with self.subTest(page):
                _html, collector = parse(page)
                labels = {attrs.get("for") for tag, attrs in collector.tags if tag == "label"}
                for tag, attrs in collector.tags:
                    if tag in {"input", "select", "textarea"} and attrs.get("type") != "hidden":
                        self.assertTrue(attrs.get("id") in labels or attrs.get("aria-label") or attrs.get("aria-labelledby"), attrs)
                    if tag == "button":
                        self.assertIn(attrs.get("type"), {"button", "submit"}, attrs)
        # The bar's reason box and the Status page's event filter are labelled by name.
        _html, status = parse("status.html")
        self.assertIn("events-kind", {attrs.get("for") for tag, attrs in status.tags if tag == "label"})

    def test_the_work_page_is_the_request_flow_and_the_status_page_the_four_sections(self) -> None:
        work, work_tags = parse("dashboard.html")
        self.assertEqual(["Work", "Access token needed", "Work page unavailable", "Welcome", "Your requests", "Loading…", "User attention required", "Loading…", "Skills and Tools for your projects"], work_tags.headings)      # (FC-20.6 added the last, hidden until the controller names a project; FC-31.5: the headline replaces "Ask or request", and the two collapsed lines carry their count)
        for gone in ("Controller and safety", "Controller details", "Workers", "Recent activity"):
            self.assertNotIn(f">{gone}<", work)
        status, status_tags = parse("status.html")
        main_headings = [heading for heading in status_tags.headings if heading not in {"Status", "Access token needed", "Detail unavailable"}]
        self.assertEqual(["Health", "Health summary", "Cancellation log", "Fleet and qualification", "Jobs and their model lists", "Workers and capacity", "Recent events", "Exact work counts", "Active work", "Integration and publication"], main_headings)
        positions = [status.index(f">{title}<") for title in main_headings[:4]]
        self.assertEqual(sorted(positions), positions)
        self.assertNotIn("more-detail", status)       # F-102: no wrapper; the three parts are ordinary cards that start collapsed
        for key in ("counts", "active", "local"):
            self.assertRegex(status, rf'id="card-{key}-toggle" class="card-toggle" aria-expanded="false"')
        self.assertIn("/api/v1/dashboard?limit=50", status)

    def test_the_status_page_cannot_change_anything(self) -> None:
        js = (TEMPLATES / "status.js").read_text()
        self.assertNotIn("method:'POST'", js)
        self.assertNotIn("/api/v1/intents", js)
        self.assertEqual([], re.findall(r"method:'(?:POST|PUT|PATCH|DELETE)'", js))
        for forbidden in ("eval(", "new Function", "document.write", "innerHTML", "outerHTML", "insertAdjacentHTML", "localStorage", "document.cookie", "WebSocket", "EventSource", "XMLHttpRequest"):
            self.assertNotIn(forbidden, page_script(js), forbidden)
        self.assertNotRegex(js, r"[?&]token=")

    def test_the_safety_bar_script_only_posts_the_six_switch_intents_through_its_sheet(self) -> None:
        js = (TEMPLATES / "shell.js").read_text()
        self.assertEqual(["controller.clear_emergency_stop", "controller.drain", "controller.emergency_stop", "controller.pause", "controller.resume", "controller.undrain"],
                         sorted(set(re.findall(r"intent:'(controller\.[a-z_]+)'", js))))
        self.assertEqual(1, len(re.findall(r"method:'POST'", js)))
        self.assertEqual(["/api/v1/intents"], sorted(set(re.findall(r"(?:fetch|request)\((?:'intent',)?'(/api/v1/intents)'", js))))      # FC-37.1: the send now goes through the shared deadline wrapper, request('intent', '/api/v1/intents', ...); still exactly one address
        self.assertIn("readPrecondition", js)  # a switch is bound to the state just read
        self.assertIn("precondition_digest", js)
        self.assertIn("idempotency_key", js)
        self.assertIn("sessionStorage", js)
        self.assertIn("credentials:'omit'", js)
        for forbidden in ("eval(", "new Function", "innerHTML", "localStorage", "document.cookie", "WebSocket", "EventSource"):
            self.assertNotIn(forbidden, page_script(js), forbidden)

    def test_refresh_is_visible_only_one_at_a_time_and_backs_off(self) -> None:
        js = (TEMPLATES / "shell.js").read_text()
        for needed in ("visibilitychange", "visibilityState", "S.running", "S.again", "Math.pow(2,", "MAX_DELAY", "Updated "):
            self.assertIn(needed, js, needed)

    def test_the_stylesheet_serves_the_bar_on_a_phone_and_marks_state_without_colour_alone(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        for needed in (".topbar", ".safety-bar", ".nav a[aria-current]", ".bar-buttons", "button.danger", ".health-row", "(max-width:39.99rem)", "min-block-size:44px", "focus-visible"):
            self.assertIn(needed, css, needed)
        self.assertRegex(css, r"\.nav a\[aria-current\]\{[^}]*font-weight:800")  # the current page in the sidebar is bold as well as coloured (FC-31.0: the tabs became the sidebar)

    def test_long_unbroken_text_wraps_inside_its_card_on_a_phone(self) -> None:
        """Operator report 2026-10-08: a role list without spaces widened a health card's grid column past the phone screen."""
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn(".item{grid-template-columns:minmax(0,1fr)}", css)
        self.assertRegex(css, r"\.item p,\.item li,\.item h3,\.item dd\{overflow-wrap:anywhere\}")
        self.assertRegex(css, r"\.topbar-tools\{flex-wrap:wrap")

    def test_table_cells_wrap_at_spaces_and_only_ids_break_inside_a_word(self) -> None:
        """R25: `overflow-wrap:anywhere` on a cell shrinks a table column to one letter, so the Running now table broke words mid-word."""
        css = (TEMPLATES / "dashboard.css").read_text()
        cells = re.search(r"\.table-wrap th,\.table-wrap td\{([^}]*)\}", css)
        self.assertIsNotNone(cells)
        self.assertIn("overflow-wrap:break-word", cells.group(1))
        self.assertNotIn("anywhere", cells.group(1))
        self.assertRegex(css, r"a\.count-link,a\.work-link\{[^}]*overflow-wrap:anywhere")  # a long id still breaks where it must

    def test_stacked_table_cells_break_a_long_unspaced_run_on_a_phone(self) -> None:
        """R25: `break-word` does not shrink a flex item, so a 41-character run in a stacked cell scrolled the phone page sideways."""
        css = (TEMPLATES / "dashboard.css").read_text()
        narrow = re.search(r"@media \(max-width:39\.99rem\)\{\.table-wrap table,[^\n]*", css)
        self.assertIsNotNone(narrow)
        stacked = re.search(r"\.table-wrap td\{display:flex;([^}]*)\}", narrow.group(0))
        self.assertIsNotNone(stacked)
        self.assertIn("overflow-wrap:anywhere", stacked.group(1))

    def test_integration_records_sit_at_the_top_of_their_column(self) -> None:
        """R25: the two record lists share a row; the shorter grid's rows were stretched to the taller one's height."""
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertRegex(css, r"\.collection\{display:grid;[^}]*align-content:start")


class PagesServedTests(ActionWorld):
    def fetch(self, path: str, method: str = "GET") -> tuple[int, dict, bytes]:
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), method, path)

    def test_the_pages_and_scripts_are_shells_served_without_a_token_with_the_strict_policy(self) -> None:
        for path in ("/", "/dashboard", "/work", "/status", "/assets/shell.js", "/assets/status.js", "/assets/dashboard.js", "/assets/dashboard.css"):
            with self.subTest(path):
                status, headers, body = self.fetch(path)
                self.assertEqual(200, status)
                self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])
                self.assertEqual("no-store", headers["cache-control"])
                self.assertEqual("DENY", headers["x-frame-options"])
                self.assertNotIn("set-cookie", headers)
                self.assertNotIn(b"fct1", body)
        self.assertNotIn("unsafe-inline", CONTENT_SECURITY_POLICY)

    def test_work_opens_first_and_each_tab_leads_to_the_other_page(self) -> None:
        pages = {path: self.fetch(path)[2].decode() for path in ("/", "/dashboard", "/work", "/status")}
        self.assertEqual(pages["/work"], pages["/"])
        self.assertEqual(pages["/work"], pages["/dashboard"])
        self.assertIn("<h1>Work</h1>", pages["/work"])
        self.assertIn("<h1>Status</h1>", pages["/status"])
        # Follow the tabs the way a person would.
        for source, target, heading in (("/work", "/status", "<h1>Status</h1>"), ("/status", "/work", "<h1>Work</h1>")):
            hrefs = re.findall(r'<a id="tab-(?:work|status)" href="(/[a-z]+)"', pages[source])
            self.assertIn(target, hrefs)
            self.assertIn(heading, self.fetch(target)[2].decode())
        # The review page keeps both tabs and a way back to Work.
        review = self.fetch("/review/rq-0123456789abcdef")[2].decode()
        self.assertIn('href="/status"', review)
        self.assertIn('href="/work"', review)

    def test_the_data_behind_the_pages_still_needs_a_token(self) -> None:
        for path in ("/api/v1/health-summary", "/api/v1/capacity", "/api/v1/timeline", "/api/v1/host", "/api/v1/requests", "/api/v1/session"):
            self.assertEqual(401, self.fetch(path)[0], path)

    def test_unknown_pages_and_methods_are_refused(self) -> None:
        self.assertEqual(401, self.fetch("/statuses")[0])
        for path in ("/status", "/work"):
            self.assertIn(call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", path)[0], {404, 405}, path)  # a page takes no write


# ---------------------------------------------------------------------------------------------------- the scripts under node
SHELL_DOM = FAKE_DOM + r"""
Node_.prototype.removeAttribute=function(k){delete this.attrs[k];};
doc.documentElement=new Node_('html');
Node_.prototype.querySelector=function(){return new Node_('p');};
/* FC-31.6e3a (D-124): pages that run with a stand-in ForgeShell draw their pills through the REAL helper, cut from shell.js, so the stand-in cannot drift from it */
const realPill=(()=>{const text=fs.readFileSync('__SHELL_JS__','utf8');const found=/const PILL_GLYPH[\s\S]*?\n  return target;\n}/.exec(text);if(!found)throw new Error('the pill helper was not found in shell.js');return new Function('document',found[0]+';return pill;')(doc);})();
const timers=[];let fetches=[];let nowOffset=0;
function fakeSetTimeout(cb,ms){const t={cb,ms,cleared:false};timers.push(t);return t;}
function fakeClearTimeout(t){if(t)t.cleared=true;}
function pending(){return timers.filter(t=>!t.cleared&&!t.fired);}
async function fire(ms){const t=pending().find(x=>x.ms===ms);if(!t)return false;t.fired=true;await t.cb();return true;}
function setHidden(hidden){doc.visibilityState=hidden?'hidden':'visible';(doc.listeners.visibilitychange||[]).forEach(f=>f());}
function boot(files,pathname,routes){
  const window=win(pathname);
  const fetchImpl=async(url,options)=>{
    fetches.push({url,method:options&&options.method||'GET'});
    if(options&&options.method==='POST'){posts.push(JSON.parse(options.body));return response(200,{outcome:'SUCCEEDED',result:{}});}
    const key=Object.keys(routes).find(k=>url===k||url.startsWith(k));
    if(!key)return response(404,{});
    const value=routes[key];
    if(typeof value==='function')return value(url);
    return value&&value.status?value:response(200,value);};
  files.forEach(file=>new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(file,'utf8'))(doc,window,fetchImpl,fakeSetTimeout,fakeClearTimeout));
  return window;
}
const HEALTH=(extra)=>Object.assign({level:'ok',state:'HEALTHY',state_word:'Healthy',headline:'Everything is healthy.',lead:null,switches:{paused:false,workers_drain:false,emergency_stop:false},rows:[
  {area:'controller',label:'Controller',state:'HEALTHY',state_word:'Healthy',level:'ok',sentence:'Controller version 0.1.0, database schema 43, integrity check passed, rollout mode SHADOW (SHADOW means nothing is pushed or published).',action:null,command:null,facts:{}},
  {area:'model_servers',label:'Model servers',state:'DEGRADED',state_word:'Needs attention soon',level:'amber',sentence:'Only 1 of 2 model server(s) answered their last health check.',action:'Check that the model server is running.',command:'forgecommand capabilities --refresh',facts:{active_fleet:'workstation-001',servers:[{capability_id:'cap-a',model_identity:'local/m',readiness:'AVAILABLE',last_check:'2026-10-08T10:00:00+00:00'},{capability_id:'cap-b',model_identity:'local/n',readiness:'STALE',last_check:'2026-10-08T09:00:00+00:00',not_dispatchable_reason:'The agent cannot start here: no <sandbox> is available.'}],not_in_active_fleet:[{capability_id:'cap-x',model_identity:'local/x',readiness:'UNAVAILABLE',last_check:'2026-10-08T08:00:00+00:00'}]}},
  {area:'qualification',label:'Qualification',state:'HEALTHY',state_word:'Healthy',level:'ok',sentence:'cap-a qualified.',action:null,command:null,facts:{qualifications:[{capability_id:'cap-a',kind:'controller-run',roles:['implementation','answer'],expires_at:'2026-11-01T00:00:00+00:00',days_left:24}]}},
  {area:'access_tokens',label:'Access tokens',state:'HEALTHY',state_word:'Healthy',level:'ok',sentence:'No access token expires within 7 days.',action:null,command:null,facts:{nearest_expiry:'2026-11-01T00:00:00+00:00',warning_days:7}}]},extra||{});
const OKHEALTH=(extra)=>({schema_version:'1.0',data:HEALTH(extra),meta:{}});
const SESSION=actions=>({principal_id:'phone',scopes:['read'],actions});
const ALL=['controller.pause','controller.resume','controller.drain','controller.undrain','controller.emergency_stop','controller.clear_emergency_stop','work.submit'];
"""
SHELL_DOM = SHELL_DOM.replace("__SHELL_JS__", str(TEMPLATES / "shell.js"))

BAR_SCENARIO = SHELL_DOM + r"""
(async()=>{
  const out={};
  const bar=()=>({state:ids['bar-state'].textContent,health:ids['bar-health'].textContent,href:ids['bar-health'].getAttribute('href')||null,level:ids['safety-bar'].dataset.level,
    shown:['bar-pause','bar-resume','bar-drain','bar-undrain','bar-stop','bar-clear-stop'].filter(id=>ids[id].hidden===false)});
  // 1. an action token on a running controller: Pause, Drain and Emergency stop are offered; the health line is plain text (nothing to follow).
  boot(['SHELL'],'/work',{'/api/v1/session':SESSION(ALL),'/api/v1/health-summary':OKHEALTH()});
  await sleep(40);out.acting=bar();out.updated=ids['updated-note'].textContent;
  // 2. the same controller, paused and draining: the opposite switches are offered
  // 3. a read-only token sees the state in words and no switch at all
  const second=Object.keys(ids);second.forEach(k=>delete ids[k]);timers.length=0;fetches=[];
  boot(['SHELL'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':OKHEALTH({level:'amber',headline:'1 area needs attention: Model servers.',switches:{paused:true,workers_drain:true,emergency_stop:false}})});
  await sleep(40);out.readOnly=bar();
  // 4. a token with only the work scopes cannot flip a switch either
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];
  boot(['SHELL'],'/work',{'/api/v1/session':SESSION(['work.submit','task.cancel']),'/api/v1/health-summary':OKHEALTH({switches:{paused:false,workers_drain:false,emergency_stop:true},level:'red',headline:'1 area needs attention: Controller.'})});
  await sleep(40);out.workOnly=bar();
  // 5. no token at all: the state is not invented
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];
  boot(['SHELL'],'/work',{'/api/v1/session':response(401,{}),'/api/v1/health-summary':response(401,{})});
  await sleep(40);out.signedOut=bar();
  // 6. an action token while the emergency stop is on: only the clear button, and it asks for a reason
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];posts.length=0;
  boot(['SHELL'],'/work',{'/api/v1/session':SESSION(ALL),'/api/v1/health-summary':OKHEALTH({switches:{paused:false,workers_drain:false,emergency_stop:true},level:'red',headline:'1 area needs attention: Controller.'}),
    '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{paused:false,workers_drain:false,emergency_stop:true}}});
  await sleep(40);out.stopped=bar();
  ids['bar-clear-stop'].click();await sleep(40);
  out.sheetShown=ids['bar-sheet'].hidden===false;out.reasonShown=ids['bar-reason-wrap'].hidden===false;out.reasonDefault=ids['bar-reason'].value;out.confirmEnabled=ids['bar-confirm'].disabled===false;
  ids['bar-reason'].value='';ids['bar-confirm'].click();await sleep(20);out.noReasonPosts=posts.length;out.noReasonError=ids['bar-sheet-error'].textContent;
  ids['bar-reason'].value='Checked the model server';ids['bar-confirm'].click();await sleep(40);
  out.post=posts[0]||null;out.sheetClosed=ids['bar-sheet'].hidden===true;out.message=ids['bar-message'].textContent;
  // 7. Emergency stop itself is one sheet away and needs no reason
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];posts.length=0;
  boot(['SHELL'],'/work',{'/api/v1/session':SESSION(ALL),'/api/v1/health-summary':OKHEALTH(),'/api/v1/intents/precondition':{precondition_digest:'e'.repeat(64),facts:{}}});
  await sleep(40);ids['bar-stop'].click();await sleep(40);out.stopReason=ids['bar-reason-wrap'].hidden;ids['bar-confirm'].click();await sleep(40);out.stopPost=posts[0]||null;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

REFRESH_SCENARIO = SHELL_DOM + r"""
(async()=>{
  const out={};
  let calls=0;let release=null;let failing=false;
  boot(['SHELL'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':()=>{calls++;if(failing)throw new Error('down');return response(200,OKHEALTH());}});
  await sleep(30);
  out.firstCycle=calls;out.scheduled=pending().map(t=>t.ms).filter(ms=>ms>=8000);
  // a tick while visible refreshes again and schedules the next one
  await fire(8000);await sleep(10);out.afterTick=calls;
  // hidden: the pending refresh is cancelled and nothing is fetched until the page is visible again
  setHidden(true);out.pendingWhenHidden=pending().filter(t=>t.ms>=8000).length;
  const before=fetches.length;await sleep(30);out.fetchedWhileHidden=fetches.length-before;
  setHidden(false);await sleep(30);out.afterVisible=calls;out.scheduledAfterVisible=pending().filter(t=>t.ms>=8000).map(t=>t.ms);
  // errors back off: 8 s, 16 s, 32 s, then 60 s at most
  failing=true;const delays=[];
  for(let i=0;i<5;i++){const t=pending().find(x=>x.ms>=8000);if(!t)break;t.fired=true;await t.cb();await sleep(10);const next=pending().find(x=>x.ms>=8000);delays.push(next?next.ms:null);}
  out.delays=delays;
  failing=false;const t=pending().find(x=>x.ms>=8000);t.fired=true;await t.cb();await sleep(10);out.recovered=pending().find(x=>x.ms>=8000).ms;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

OVERLAP_SCENARIO = SHELL_DOM + r"""
(async()=>{
  const out={};let release;let healthCalls=0;
  const gate=new Promise(r=>{release=r;});
  boot(['SHELL'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':async()=>{healthCalls++;await gate;return response(200,OKHEALTH());}});
  await sleep(20);
  // the first refresh is still waiting for the controller: nothing else may start (manual refresh, a tick and a visibility change)
  ids.refresh.click();ids.refresh.click();setHidden(true);setHidden(false);await sleep(20);
  out.whileSlow=healthCalls;
  release();await sleep(60);
  out.afterRelease=healthCalls;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

STATUS_SCENARIO = SHELL_DOM + r"""
const HEAD={fleet_id:'workstation-001',event_id:'e1',event_type:'ACTIVATED',manifest_digest:'abcdef0123456789'.repeat(4),deployment_profile_id:'workstation',occurred_at:'2026-10-08T08:00:00+00:00',recorded_at:'2026-10-08T08:00:01+00:00',
  endpoints:[{endpoint_id:'local-primary',capability_id:'cap-a',roles:['implementation','answer'],tier:'advanced',resource_profile:'gpu',slots:2,not_dispatchable_reason:'The agent cannot start here: no <sandbox> is available.'}],required_suites:[]};
const OLD=Object.assign({},HEAD,{fleet_id:'workstation-000',event_type:'DEACTIVATED',manifest_digest:'0'.repeat(64),endpoints:[{endpoint_id:'old',capability_id:'cap-old',roles:['implementation'],tier:'standard',resource_profile:'gpu',slots:1}]});
const FLEET={data:{activation_head:HEAD,activation_heads:[OLD,HEAD],qualifications:[
  {qualification_id:'q1',manifest_digest:HEAD.manifest_digest,capability_id:'cap-a',endpoint_id:'local-primary',suite_id:'impl',suite_version:'1',result:'PASS',observed_at:'2026-10-08T08:00:00+00:00',expires_at:'2026-11-01T00:00:00+00:00',freshness:'AVAILABLE'},
  {qualification_id:'q0',manifest_digest:HEAD.manifest_digest,capability_id:'cap-a',endpoint_id:'local-primary',suite_id:'impl',suite_version:'0',result:'FAIL',observed_at:'2026-10-01T08:00:00+00:00',expires_at:'2026-10-02T00:00:00+00:00',freshness:'STALE'}]},meta:{}};
const CAPACITY={data:{running:[{worker_id:'w1',task_id:'T-1',display_name:'First item',repository_id:'o/r',attempt_number:1,role:'implementation',capability_id:'cap-a',started_at:'2026-10-08T09:00:00+00:00',elapsed_seconds:125,last_activity_seconds:40,stale_after_seconds:600,state:'RUNNING'},{worker_id:'w2',task_id:'T-9',display_name:'Quiet item',repository_id:'o/r',attempt_number:1,role:'review',capability_id:'cap-b',started_at:'2026-10-08T08:00:00+00:00',elapsed_seconds:3600,last_activity_seconds:null,stale_after_seconds:600,state:'RUNNING'}],running_has_more:false,
  slots:{in_use:1,model_slots:4,worker_limit:2},recent_attempts:[{attempt_id:'a9',task_id:'T-0',display_name:'Done item',attempt_number:2,status:'FAILED',started_at:'x',completed_at:'2026-10-08T08:30:00+00:00'}]},meta:{}};
const KINDS=[{kind:'dispatch',label:'Work and dispatch'},{kind:'failure',label:'Failures and refusals'},{kind:'routine',label:'Routine bookkeeping'}];
const TIMELINE=kind=>({data:{events:[{audit_id:9,occurred_at:'2026-10-08T10:00:00+00:00',kind:kind||'failure',kind_label:'Failures and refusals',sentence:'Starting a worker failed (T-1).'}],has_more:false,kind:kind||null,kinds:KINDS},meta:{}});
(async()=>{
  const out={};
  const win=boot(['THEME','SHELL','STATUS'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':OKHEALTH({level:'amber',headline:'1 area needs attention: Model servers.'}),'/api/v1/capacity':CAPACITY,
    '/api/v1/timeline':url=>response(200,TIMELINE((url.match(/kind=([a-z]+)/)||[])[1])),'/api/v1/fleet':FLEET,'/api/v1/dashboard':{data:{work_counts:{QUEUED:2},active_tasks:[],local_integration:[],publications:[]},meta:{collected_at:'t',audit_high_watermark:3}}});
  await sleep(120);
  const rows=all(ids['health-rows'],n=>n.className.includes('health-row'));
  out.rows=rows.length;out.healthText=ids['health-rows'].textContent;out.levels=rows.map(r=>r.dataset.level);out.healthMeta=ids['health-meta'].textContent;
  out.headings=all(ids['health-rows'],n=>n.className==='card-title').map(n=>n.textContent);   // each row is a card: its title is the name of its header button
  out.fleet=ids.fleet.textContent;out.inactive=ids['fleet-inactive'].textContent;
  out.capacity=ids.capacity.textContent;out.running=ids.running.textContent;out.recent=ids.recent.textContent;
  out.events=ids.events.textContent;out.options=all(ids['events-kind'],n=>n.tag==='option').map(n=>n.value);out.state=ids.state.textContent;
  out.updated=ids['updated-note'].textContent;out.tokenHidden=ids['token-panel'].hidden;
  // choosing a kind asks the controller for that kind only
  ids['events-kind'].value='failure';(ids['events-kind'].listeners.change||[]).forEach(f=>f());await sleep(120);
  out.kindRequests=fetches.filter(f=>f.url.startsWith('/api/v1/timeline')).map(f=>f.url);
  // (since FC-31.6a the snapshot is read on page open, for the four count cards at the top)
  out.snapshotBefore=fetches.some(f=>f.url.startsWith('/api/v1/dashboard'));
  win.ForgeCards.get("counts").set(true);await sleep(60);
  out.snapshotAfter=fetches.some(f=>f.url.startsWith('/api/v1/dashboard'));out.counts=ids.counts.textContent;
  out.posts=posts.length;out.writes=fetches.filter(f=>f.method!=='GET').length;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

STATE_LINE_SCENARIO = STATUS_SCENARIO.split("(async()=>{")[0] + r"""
(async()=>{
  const out={};let snapshotDown=false;
  const DASH={data:{work_counts:{QUEUED:2},active_tasks:[],local_integration:[],publications:[]},meta:{collected_at:'t',audit_high_watermark:3}};
  const win=boot(['THEME','SHELL','STATUS'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':OKHEALTH(),'/api/v1/capacity':CAPACITY,
    '/api/v1/timeline':url=>response(200,TIMELINE()),'/api/v1/fleet':FLEET,'/api/v1/dashboard':()=>snapshotDown?response(500,{}):response(200,DASH)});
  await sleep(120);out.first=ids.state.textContent;
  snapshotDown=true;win.ForgeShell.refreshNow();await sleep(120);out.partial=ids.state.textContent;
  snapshotDown=false;win.ForgeShell.refreshNow();await sleep(120);out.later=ids.state.textContent;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

DENIED_SCENARIO = SHELL_DOM + r"""
(async()=>{
  const out={};
  const refused={'/api/v1/session':response(401,{}),'/api/v1/health-summary':response(401,{}),'/api/v1/capacity':response(401,{}),'/api/v1/timeline':response(401,{}),'/api/v1/fleet':response(401,{})};
  delete store['forgecommand.token'];doc.getElementById('token-panel').hidden=true;
  boot(['SHELL','STATUS'],'/status',refused);
  await sleep(100);
  out.tokenShown=ids['token-panel'].hidden===false;out.help=ids['token-help'].textContent;out.state=ids.state.textContent;out.updated=ids['updated-note'].textContent;
  Object.keys(ids).forEach(k=>delete ids[k]);fetches=[];store['forgecommand.token']='old';
  boot(['SHELL','STATUS'],'/status',refused);
  await sleep(100);out.refusedHelp=ids['token-help'].textContent;
  Object.keys(ids).forEach(k=>delete ids[k]);fetches=[];
  boot(['SHELL','STATUS'],'/status',{'/api/v1/session':response(200,SESSION([])),'/api/v1/health-summary':response(403,{}),'/api/v1/capacity':response(403,{}),'/api/v1/timeline':response(403,{}),'/api/v1/fleet':response(403,{})});
  await sleep(100);out.scopeHelp=ids['token-help'].textContent;
  Object.keys(ids).forEach(k=>delete ids[k]);fetches=[];doc.getElementById('token-panel').hidden=true;
  boot(['SHELL','STATUS'],'/status',{'/api/v1/session':()=>{throw new Error('net');},'/api/v1/health-summary':()=>{throw new Error('net');},'/api/v1/capacity':()=>{throw new Error('net');},'/api/v1/timeline':()=>{throw new Error('net');},'/api/v1/fleet':()=>{throw new Error('net');}});
  await sleep(100);out.outageState=ids.state.textContent;out.outageCapacity=ids.capacity.textContent;out.outageBar=ids['bar-state'].textContent;out.outageTokenHidden=ids['token-panel'].hidden;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


PILL_SCENARIO = SHELL_DOM + r"""
(async()=>{
  const out={};
  const w=boot(['SHELL'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':OKHEALTH()});
  await sleep(20);
  const pill=w.ForgeShell.pill;
  const shape=node=>({tag:node.tag,cls:node.className,icon:node.kids[0].className,hidden:node.kids[0].attrs['aria-hidden'],glyph:node.kids[0].textContent,word:node.kids[1].textContent,kids:node.kids.length});
  out.tones={};['ok','warn','err','info',''].forEach(t=>{out.tones[t||'neutral']=shape(pill(t,'Word '+t));});
  out.unknown=['loud','OK','ok ',undefined,null,7].map(t=>shape(pill(t,'x')));
  out.words=['',' ',undefined,null,7].map(v=>shape(pill('ok',v)).word);
  const same=new Node_('span');
  const first=pill('warn','Slow',same);out.returned=first===same;
  const icon=same.kids[0],label=same.kids[1];
  const writes=[];
  [['node',same,'className'],['icon',icon,'textContent'],['label',label,'textContent']].forEach(([name,node,prop])=>{
    let value=node[prop];Object.defineProperty(node,prop,{get(){return value;},set(v){writes.push(name);value=v;}});});
  const replaced=[];const original=same.replaceChildren;same.replaceChildren=function(...a){replaced.push(1);return original.apply(this,a);};
  pill('warn','Slow',same);out.sameWrites=writes.slice();out.sameReplaced=replaced.length;out.sameKids=same.kids[0]===icon&&same.kids[1]===label;
  pill('warn','Slower',same);out.wordWrites=writes.slice();
  pill('ok','Slower',same);out.toneWrites=writes.slice();out.toneKids=same.kids[0]===icon&&same.kids[1]===label;out.toneAfter=shape(same);
  const stray=new Node_('span');stray.textContent='\u2026';pill('err','Stray',stray);out.stray=shape(stray);
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


ADMIN_LINK_SCENARIO = SHELL_DOM + r"""
const TOKENS=(reissue)=>({level:'amber',headline:'1 area needs attention: Access tokens.',rows:HEALTH().rows.map(row=>row.area==='access_tokens'?{area:'access_tokens',label:'Access tokens',state:'DEGRADED',state_word:'Needs attention soon',level:'amber',sentence:'1 access token(s) expire within 7 days: phone on 2026-10-10.',action:'Issue a replacement token, switch the device to it, then revoke the old one.',command:'forgecommand token issue --principal phone --kind human --scope read --expires-in 30d',facts:{nearest_expiry:'2026-10-10T00:00:00+00:00',warning_days:7,admin_reissue:reissue}}:row)});
async function look(admin,reissue){
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];
  const session=Object.assign({},SESSION([]),admin?{admin_page:{available:true}}:{});
  boot(['THEME','SHELL','STATUS'],'/status',{'/api/v1/session':session,'/api/v1/health-summary':OKHEALTH(TOKENS(reissue)),'/api/v1/capacity':{data:{running:[],slots:{},recent_attempts:[]},meta:{}},'/api/v1/timeline':{data:{events:[],has_more:false,kinds:[]},meta:{}},'/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},'/api/v1/dashboard':{data:{work_counts:{},active_tasks:[],local_integration:[],publications:[]},meta:{}}});
  await sleep(120);
  const links=all(ids['health-rows'],n=>n.tag==='a'&&(n.attrs.href||'').startsWith('/admin'));
  return {hrefs:links.map(n=>n.attrs.href),words:links.map(n=>n.textContent),text:ids['health-rows'].textContent};
}
(async()=>{
  const out={};
  out.adminAndPerson=await look(true,true);
  out.noAdmin=await look(false,true);
  out.automationOnly=await look(true,false);
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class NodeSmokeTests(unittest.TestCase):
    def run_node(self, scenario: str, **files: str) -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        body = scenario.replace("'THEME'", json.dumps(str(TEMPLATES / "theme.js"))).replace("'SHELL'", json.dumps(str(TEMPLATES / "shell.js"))).replace("'STATUS'", json.dumps(str(TEMPLATES / "fleet.js")) + "," + json.dumps(str(TEMPLATES / "status.js")))
        done = subprocess.run([node, "-e", body], capture_output=True, text=True, timeout=60, env=dict(os.environ, TZ="UTC"))      # FC-31.6g1: the zone is the test's own
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        return compact(json.loads(done.stdout.strip().splitlines()[-1]))      # (row 79: the shown times read as 24-hour; the format is pinned in test_page_clock)

    def test_the_shared_pill_helper_draws_each_tone_with_its_glyph_and_rewrites_nothing_unchanged(self) -> None:      # FC-31.6e3a (D-124)
        seen = self.run_node(PILL_SCENARIO)
        glyphs = {"ok": "\u2713", "warn": "\u26a0", "err": "\u26a0", "info": "", "neutral": ""}
        for tone, glyph in glyphs.items():
            self.assertEqual({"tag": "span", "cls": "pill" if tone == "neutral" else "pill " + tone, "icon": "pill-icon", "hidden": "true", "glyph": glyph, "word": "Word " + ("" if tone == "neutral" else tone), "kids": 2},
                             seen["tones"][tone], tone)
        for drawn in seen["unknown"]:
            self.assertEqual(("pill", "", "x", 2), (drawn["cls"], drawn["glyph"], drawn["word"], drawn["kids"]))          # an unknown tone is neutral, never green
        self.assertEqual(["Not recorded"] * 5, seen["words"])
        self.assertTrue(seen["returned"])
        self.assertEqual([], seen["sameWrites"])                                       # the same values: no class, glyph or label is written
        self.assertEqual(0, seen["sameReplaced"])
        self.assertTrue(seen["sameKids"])
        self.assertEqual(["label"], seen["wordWrites"][len(seen["sameWrites"]):])      # a new word writes the label only
        self.assertEqual(["label", "node", "icon"], seen["toneWrites"])                # a new tone writes the class and the glyph
        self.assertTrue(seen["toneKids"])
        self.assertEqual(("pill ok", "\u2713", "Slower", 2), (seen["toneAfter"]["cls"], seen["toneAfter"]["glyph"], seen["toneAfter"]["word"], seen["toneAfter"]["kids"]))
        self.assertEqual(("pill err", "\u26a0", "Stray", 2), (seen["stray"]["cls"], seen["stray"]["glyph"], seen["stray"]["word"], seen["stray"]["kids"]))        # a placeholder's text is replaced

    def test_the_status_line_is_empty_after_a_full_read_words_a_partial_failure_and_empties_again(self) -> None:      # FC-31.6e1 (D-121)
        seen = self.run_node(STATE_LINE_SCENARIO)
        self.assertEqual("", seen["first"])
        self.assertEqual("Some of the status could not be updated; the rest is shown. It is retried automatically.", seen["partial"])
        self.assertEqual("", seen["later"])

    def test_the_scripts_parse(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        for script in ("shell.js", "fleet.js", "status.js", "dashboard.js", "review.js"):
            done = subprocess.run([node, "--check", str(TEMPLATES / script)], capture_output=True, text=True, timeout=60)
            self.assertEqual(0, done.returncode, done.stderr)

    def test_the_safety_bar_shows_the_state_always_and_the_switches_only_with_the_scope(self) -> None:
        seen = self.run_node(BAR_SCENARIO)
        acting = seen["acting"]
        self.assertEqual("Controller: Running", acting["state"])
        self.assertEqual(["bar-pause", "bar-drain", "bar-stop"], acting["shown"])
        self.assertEqual("ok", acting["level"])
        self.assertEqual("Health: Healthy, Everything is healthy.", acting["health"])
        self.assertIsNone(acting["href"])  # nothing is wrong, so there is nothing to follow
        self.assertRegex(seen["updated"], r"^Updated \d+ s ago$")
        read_only = seen["readOnly"]
        self.assertEqual("Controller: Paused, workers draining", read_only["state"])  # state in words even without a switch
        self.assertEqual([], read_only["shown"])
        self.assertEqual(("amber", "/status"), (read_only["level"], read_only["href"]))  # amber or red: the health line leads to Status
        self.assertEqual("Health: Attention, 1 area needs attention: Model servers.", read_only["health"])
        work_only = seen["workOnly"]
        self.assertEqual("Controller: Emergency stop", work_only["state"])
        self.assertEqual([], work_only["shown"])
        self.assertEqual(("red", "/status"), (work_only["level"], work_only["href"]))
        self.assertIn("Problem", work_only["health"])
        signed_out = seen["signedOut"]
        self.assertEqual("Controller: sign in to see its state", signed_out["state"])
        self.assertEqual([], signed_out["shown"])
        self.assertIsNone(signed_out["href"])
        # Emergency stop on: the stop button is replaced by the clear button, which asks for a reason; the two other switches stay independent.
        self.assertEqual(["bar-pause", "bar-drain", "bar-clear-stop"], seen["stopped"]["shown"])
        self.assertTrue(seen["sheetShown"])
        self.assertTrue(seen["reasonShown"])
        self.assertEqual("Emergency stop cleared after checking the cause", seen["reasonDefault"])
        self.assertTrue(seen["confirmEnabled"])
        self.assertEqual(0, seen["noReasonPosts"])
        self.assertIn("short reason", seen["noReasonError"])
        post = seen["post"]
        self.assertEqual(("controller.clear_emergency_stop", "controller", "f" * 64, "Checked the model server"), (post["intent_type"], post["target"], post["precondition_digest"], post["params"]["reason"]))
        self.assertRegex(post["idempotency_key"], r"^ui-[0-9a-f]{32}$")
        self.assertTrue(seen["sheetClosed"])
        self.assertIn("Emergency stop cleared", seen["message"])
        # Emergency stop itself is one confirmation away and needs no reason.
        self.assertTrue(seen["stopReason"])
        self.assertEqual(("controller.emergency_stop", "e" * 64, {}), (seen["stopPost"]["intent_type"], seen["stopPost"]["precondition_digest"], seen["stopPost"]["params"]))

    def test_auto_refresh_pauses_while_hidden_backs_off_on_errors_and_recovers(self) -> None:
        seen = self.run_node(REFRESH_SCENARIO)
        self.assertEqual(1, seen["firstCycle"])
        self.assertEqual([8000], seen["scheduled"])
        self.assertEqual(2, seen["afterTick"])
        self.assertEqual(0, seen["pendingWhenHidden"])
        self.assertEqual(0, seen["fetchedWhileHidden"])
        self.assertEqual(3, seen["afterVisible"])  # becoming visible refreshes at once
        self.assertEqual([8000], seen["scheduledAfterVisible"])
        self.assertEqual([16000, 32000, 60000, 60000, 60000], seen["delays"])
        self.assertEqual(8000, seen["recovered"])

    def test_a_slow_controller_never_gets_overlapping_refreshes(self) -> None:
        seen = self.run_node(OVERLAP_SCENARIO)
        self.assertEqual(1, seen["whileSlow"])
        self.assertEqual(2, seen["afterRelease"])  # exactly one queued follow-up, run after the first finished

    def test_the_status_page_draws_every_section_from_the_routes_and_changes_nothing(self) -> None:
        seen = self.run_node(STATUS_SCENARIO)
        self.assertEqual(4, seen["rows"])
        self.assertEqual(["Controller", "Model servers", "Qualification", "Access tokens"], seen["headings"])
        self.assertEqual(["ok", "amber", "ok", "ok"], seen["levels"])
        health = seen["healthText"]
        for phrase in ("Healthy", "Needs attention soon", "Only 1 of 2 model server(s) answered their last health check.", "What to do: Check that the model server is running.",
                       "For reference, the command on the workstation: forgecommand capabilities --refresh", "cap-b (local/n): Stale, last checked 2026-10-08 09:00",
                       "Each model server in the active Fleet", "Not in the active Fleet (never counted in the health above)", "cap-x (local/x): Unavailable, last checked 2026-10-08 08:00",
                       "cap-a: controller-run qualification for implementation, answer, valid until 2026-11-01 00:00 (24 days left)",
                       "Nearest expiry of an active token: 2026-11-01 00:00"):
            self.assertIn(phrase, health, phrase)
        self.assertIn("Attention: 1 area needs attention: Model servers.", seen["healthMeta"])
        # G13-3-FIX-b: the reason a server row carries is shown as plain text beside that row; rows without one show nothing extra.
        self.assertIn("cap-b (local/n): Stale, last checked 2026-10-08 09:00. Not used for work: The agent cannot start here: no <sandbox> is available.", health)
        self.assertEqual(1, health.count("Not used for work"))
        fleet = seen["fleet"]
        self.assertIn("tier advanced", fleet)
        # ECO-D-174: the Fleet page shows the same reason, once, as plain text with the Status page's wording; the other (inactive) fleet's endpoint has none and shows nothing.
        self.assertIn("Not used for work: The agent cannot start here: no <sandbox> is available.", fleet)
        self.assertEqual(1, fleet.count("Not used for work"))
        self.assertNotIn("Not used for work", seen["inactive"])
        for legacy in ("luna", "sol", "terra"):
            self.assertNotRegex(health + fleet + seen["inactive"], rf"(?<![A-Za-z0-9-]){legacy}(?![A-Za-z0-9-])")
        for phrase in ("Active Fleet: workstation-001", "abcdef012345", "workstation", "local-primary", "implementation, answer", "cap-a, impl 1: Passed; not expired, revoked or replaced; expiry date 2026-11-01 00:00 (kind: controller-run)",
                       "These lines do not check the controller version or the agent tool, so a pass may stop counting for work after either one changes."):
            self.assertIn(phrase, fleet, phrase)
        self.assertNotIn("Current", fleet)
        self.assertNotIn("impl 0", fleet)  # only the latest result for each model and suite
        self.assertIn("Inactive Fleets (1)", seen["inactive"])
        self.assertIn("workstation-000", seen["inactive"])
        self.assertIn("1 of 4 model slot(s) in use. The controller allows at most 2 worker(s) at a time.", seen["capacity"])
        for phrase in ("First item (attempt 1)", "implementation", "cap-a", "2026-10-08 09:00", "2 min 5 s", "40 s ago", "Running the task", "Quiet item (attempt 1)", "No activity for 60 minutes - it may be stuck"):
            self.assertIn(phrase, seen["running"], phrase)
        for phrase in ("Done item", "The attempt failed", "2026-10-08 08:30"):
            self.assertIn(phrase, seen["recent"], phrase)
        self.assertIn("Starting a worker failed (T-1).", seen["events"])
        self.assertIn("Failures and refusals", seen["events"])
        self.assertEqual(["dispatch", "failure", "routine"], seen["options"])
        self.assertEqual("", seen["state"])      # FC-31.6e1 (D-121): a full read leaves the line empty
        self.assertRegex(seen["updated"], r"^Updated \d+ s ago$")
        self.assertTrue(seen["tokenHidden"])
        self.assertTrue(any(url.endswith("kind=failure") for url in seen["kindRequests"]), seen["kindRequests"])
        self.assertTrue(all("limit=100" in url for url in seen["kindRequests"] if "log=" not in url))      # (the cancellation log's own read, FC-31.6b, asks for 25)
        self.assertTrue(seen["snapshotBefore"])      # FC-31.6a (D-116): the snapshot is read on page open for the four count cards (was F-102: only while a card is open)
        self.assertTrue(seen["snapshotAfter"])
        self.assertIn("Waiting to start", seen["counts"])
        self.assertEqual((0, 0), (seen["posts"], seen["writes"]))

    def test_the_status_page_tells_a_refused_token_from_a_missing_scope_from_an_outage(self) -> None:
        seen = self.run_node(DENIED_SCENARIO)
        self.assertTrue(seen["tokenShown"])
        self.assertIn("needs an access token", seen["help"])
        self.assertIn("refused the saved access token", seen["refusedHelp"])
        self.assertIn("does not have the read scope", seen["scopeHelp"])
        self.assertIn("did not answer", seen["outageState"] + seen["outageCapacity"])
        self.assertIn("did not answer", seen["outageBar"])
        self.assertTrue(seen["outageTokenHidden"])
        self.assertEqual("Not updated yet (the last refresh failed; retrying)", seen["updated"])  # never shown as fresh, and the failure is said


    def test_the_access_token_row_links_to_admin_only_for_someone_who_can_use_admin_and_a_persons_token(self) -> None:      # FC-31.6m
        seen = self.run_node(ADMIN_LINK_SCENARIO)
        self.assertEqual(["/admin#card-devices"], seen["adminAndPerson"]["hrefs"])
        self.assertEqual(["Re-issue it on the Admin page (Devices and access tokens)"], seen["adminAndPerson"]["words"])
        self.assertIn("For reference, the command on the workstation: forgecommand token issue", seen["adminAndPerson"]["text"])
        self.assertEqual([], seen["noAdmin"]["hrefs"])
        self.assertNotIn("Re-issue it on the Admin page", seen["noAdmin"]["text"])
        self.assertIn("For reference, the command on the workstation: forgecommand token issue", seen["noAdmin"]["text"])
        self.assertEqual([], seen["automationOnly"]["hrefs"])


if __name__ == "__main__":
    unittest.main()
