"""RC-HEALTH-IDENTITIES: the read routes judge model servers by the configuration read now, and the model server row and the Status tiles say what to do and why.

Scratch root, no network, no live controller.  The health checks are patched; nothing is probed.
"""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.queries import QueryService
from tests import fast_fixtures
from tests.test_fc_nofile_nf3b_setting import endpoint

REPO = Path(__file__).resolve().parents[1]
TEMPLATES = REPO / "src" / "forgecommand" / "templates"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class HealthIdentities(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        shutil.copytree(REPO / "config", self.root / "config")
        fast_fixtures.fill_agent_paths(self.root / "config")
        self.config = self.root / "config" / "controller.json"
        self.controller = Controller.from_root(self.root)

    def set_endpoints(self, *ids: str) -> None:
        body = json.loads(self.config.read_text())
        body.pop("inference_endpoints", None)
        body.pop("inference_primary_endpoint_id", None)
        if ids:
            body["inference_primary_endpoint_id"] = ids[0]
            body["inference_endpoints"] = {"schema_version": "1.0", "endpoints": [endpoint(item, "standard") for item in ids]}
        self.config.write_text(json.dumps(body, indent=2) + "\n")

    def record_health(self, *, healthy: bool = True, blocker: str | None = None) -> None:
        """One controller health pass over the configuration as it is now, with the probe and the agent check replaced."""
        fresh = Controller.from_root(self.root)
        with patch("forgecommand.controller.endpoint_healthy", return_value=healthy), patch("forgecommand.doctor_prerequisites.local_agent_blocker", return_value=blocker):
            fresh.refresh_capabilities()

    def service(self, *, start: dict | None = None, provider=None) -> QueryService:
        provider = (lambda: Settings.from_root(self.root)) if provider is None else provider
        return QueryService(self.controller.db.path, safe_settings=start if start is not None else {"endpoint_identities": {}}, settings_provider=provider)

    def row(self, service: QueryService) -> dict:
        return {row["area"]: row for row in service.project("health-summary")["data"]["rows"]}["model_servers"]

    def test_a_model_server_declared_after_the_service_started_is_available_without_a_restart(self) -> None:
        service = self.service()
        self.assertEqual("UNKNOWN", self.row(service)["state"])
        self.set_endpoints("model-a")
        self.record_health()
        row = self.row(service)
        self.assertEqual("HEALTHY", row["state"], row)
        self.assertEqual(["AVAILABLE"], [server["readiness"] for server in row["facts"]["servers"]])
        self.assertIn("1 of 1 model server(s) answered their last health check.", row["sentence"])

    def test_a_renamed_model_server_is_available_without_a_restart(self) -> None:
        self.set_endpoints("model-a")
        started = {"endpoint_identities": {"omp-acp:model-a": {"endpoint_id": "model-a", "harness": "h", "model_identity": "m/x"}}}
        service = self.service(start=started)
        self.record_health()
        self.assertEqual("HEALTHY", self.row(service)["state"])
        self.set_endpoints("model-renamed")
        self.record_health()
        row = self.row(service)
        self.assertEqual("HEALTHY", row["state"], row)
        self.assertEqual(["omp-acp:model-renamed"], [server["capability_id"] for server in row["facts"]["servers"]])

    def test_the_other_settings_a_guided_change_can_make_come_from_the_configuration_now(self) -> None:
        service = self.service(start={"rollout_mode": "SHADOW", "configured_worker_limit": 1})
        body = json.loads(self.config.read_text())
        body.update(rollout_mode="BRANCH_PUSH", worker_limit=3, inference_slots=2)
        self.config.write_text(json.dumps(body, indent=2) + "\n")
        live = service.safe_settings
        self.assertEqual(("BRANCH_PUSH", 3, 2), (live["rollout_mode"], live["configured_worker_limit"], live["inference_slot_count"]))

    def test_an_unreadable_configuration_keeps_the_start_time_answer(self) -> None:
        self.set_endpoints("model-a")
        self.record_health()
        started = {"endpoint_identities": {"omp-acp:model-a": {"endpoint_id": "model-a", "harness": "h", "model_identity": "m/x"}}}
        self.config.write_text("{ not json")
        self.assertEqual(started["endpoint_identities"], self.service(start=started).safe_settings["endpoint_identities"])

        def broken() -> Settings:
            raise OSError("the configuration cannot be read")
        service = self.service(start=started, provider=broken)
        self.assertEqual(started["endpoint_identities"], service.safe_settings["endpoint_identities"])
        self.assertEqual(["AVAILABLE"], [server["readiness"] for server in self.row(service)["facts"]["servers"]])
        empty = self.service(start={"endpoint_identities": {}}, provider=broken)
        self.assertEqual(["UNAVAILABLE"], [server["readiness"] for server in self.row(empty)["facts"]["servers"]])

    def test_the_model_server_row_names_a_command_that_works_while_the_controller_runs(self) -> None:
        self.set_endpoints("model-a")
        self.record_health(healthy=False)
        service = self.service()
        row = self.row(service)
        self.assertEqual("forgecommand doctor", row["command"])
        self.assertNotIn("--refresh", json.dumps(row))
        self.assertIn("re-checks every minute", row["action"])

    def test_the_command_is_the_doctor_when_no_check_was_recorded_yet(self) -> None:
        self.set_endpoints("model-a")
        row = self.row(self.service())
        self.assertEqual("forgecommand doctor", row["command"])
        self.assertIn("re-checks every minute", row["action"])
        self.assertNotIn("--refresh", json.dumps(row))

    def test_an_unavailable_server_says_the_recorded_cause_and_that_a_busy_server_can_miss_a_check(self) -> None:
        self.set_endpoints("model-a")
        self.record_health(healthy=True, blocker="the agent program was not found")
        row = self.row(self.service())
        self.assertEqual("BLOCKED", row["state"], row)
        self.assertIn("The recorded cause: the agent program was not found.", row["sentence"])
        self.assertIn("A busy one-slot model server can miss a check and answers again at the next one.", row["sentence"])

    def test_an_unavailable_server_with_no_recorded_cause_still_says_a_busy_server_can_miss_a_check(self) -> None:
        self.set_endpoints("model-a")
        self.record_health(healthy=False)
        row = self.row(self.service())
        self.assertNotIn("The recorded cause", row["sentence"])
        self.assertIn("A busy one-slot model server can miss a check", row["sentence"])

    def test_a_healthy_row_adds_neither_line(self) -> None:
        self.set_endpoints("model-a")
        self.record_health()
        sentence = self.row(self.service())["sentence"]
        self.assertNotIn("one-slot", sentence)
        self.assertNotIn("recorded cause", sentence)

    def test_the_status_page_points_from_the_tiles_to_the_health_summary(self) -> None:
        page = (TEMPLATES / "status.html").read_text()
        script = (TEMPLATES / "status.js").read_text()
        self.assertLess(page.index('id="status-counts"'), page.index('id="tiles-note"'))
        self.assertLess(page.index('id="tiles-note"'), page.index('id="health-cards"'))
        self.assertIn('id="tiles-note" class="health-others" hidden', page)
        self.assertIn("'Health '+tilesWord+': See Summary'", script)      # RC-HEALTH-BUTTON (issue 200): the button alone, no sentence before it
        self.assertNotIn("The tiles count work. Health: ", script)
        self.assertNotIn("tiles-note-text", page + script)
        self.assertIn("const LEVEL_TEXT={ok:'OK',amber:'Attention',red:'Problem'};", script)
        self.assertIn("'tiles-note-open'", script.replace('"', "'").replace("$('tiles-note-open')", "'tiles-note-open'"))


if __name__ == "__main__":
    unittest.main()
