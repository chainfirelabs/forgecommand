"""``setup endpoint pictures`` and the Admin intent ``admin.endpoints.pictures``: an administrator marks a local model server as reading pictures (``accepts_images``), and turns it off again.

Plan, then confirm with the digest; a server off this machine or one without the vision role is refused; the Admin intent is for a person with a live admin session only.
A temporary root, no network, no live controller.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import job_routes
from forgecommand import setup_endpoint_add_roles as sar
from forgecommand import setup_endpoint_pictures as sep
from forgecommand.config import Settings
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_admin_settings import _Controller
from tests.test_fc_nofile_nf3a_setting import BASE_CONFIG
from tests.test_fc_nofile_nf3b_setting import endpoint
from tests.test_setup_endpoint import LAN, World

SERVER = "model-server-1"
INTENT = "admin.endpoints.pictures"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def fleet(url: str, roles: list[str]) -> dict:
    return {"active_fleet_id": "fleet-a", "fleet_id": "fleet-a-v2", "deployment_profile_id": "profile-a", "endpoint_ids": [SERVER],
            "payload": {"endpoints": [{"endpoint_id": SERVER, "url": url, "roles": roles}]}, "versions": {}}


class PicturesCommand(World):
    def setUp(self) -> None:
        super().setUp()
        status, result = self.plan_then_confirm(SERVER, "http://127.0.0.1:8000/v1")
        self.assertEqual(0, status, result)
        self.roles(SERVER, ["implementation", "vision"])

    def roles(self, endpoint_id: str, roles: list[str]) -> None:
        body = self.body()
        for item in body["inference_endpoints"]["endpoints"]:
            if item["endpoint_id"] == endpoint_id:
                item["model_roles"] = roles
        self.write(body)

    def entry(self, endpoint_id: str = SERVER) -> dict:
        return next(item for item in self.body()["inference_endpoints"]["endpoints"] if item["endpoint_id"] == endpoint_id)

    def pictures(self, *words: str) -> tuple[int, dict]:
        return self.run_cli("setup", "endpoint", "pictures", *words)

    def turn(self, *words: str) -> dict:
        status, plan = self.pictures(*words, "--plan")
        self.assertEqual(4, status, plan)
        status, done = self.pictures(*words, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        return done

    def refusal(self, code: str, *words: str) -> str:
        before = self.config.read_bytes()
        status, result = self.pictures(*words, "--plan")
        self.assertEqual(1, status, result)
        self.assertEqual(f"SETUP_ENDPOINT_{code}", result["error"]["code"], result)
        for word in ("Nothing was changed.", "Next:"):
            self.assertIn(word, result["error"]["message"])
        self.assertEqual(before, self.config.read_bytes())
        return result["error"]["message"]

    def records(self) -> list[dict]:
        folder = Path(Settings.from_root(self.root).runtime_dir) / sep.RECORD_PICTURES
        return [json.loads(path.read_text()) for path in sorted(folder.glob("*/record.json"))]

    def test_plan_changes_nothing_and_confirm_turns_pictures_on(self) -> None:
        before = self.config.read_bytes()
        status, plan = self.pictures(SERVER, "--on", "--plan", "--reason", "camera notes")
        self.assertEqual(4, status, plan)
        self.assertEqual("PLAN", plan["status"])
        self.assertEqual((False, True), (plan["accepts_images_before"], plan["accepts_images_after"]))
        self.assertEqual(before, self.config.read_bytes())                       # mutant: the plan writes
        self.assertTrue(any("--confirm " + plan["digest"] in line for line in plan["next"]), plan["next"])
        self.assertTrue(any("setup wizard" in line for line in plan["next"]), plan["next"])      # no Fleet yet: how pictures get qualified
        status, done = self.pictures(SERVER, "--on", "--reason", "camera notes", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual("PICTURES_CHANGED", done["status"])
        self.assertIs(True, self.entry()["accepts_images"])
        loaded = Settings.from_root(self.root).endpoint(SERVER)
        self.assertEqual((True, 1), (loaded.accepts_images, loaded.max_pictures))
        before_body = json.loads(before)
        after_body = self.body()
        for item in after_body["inference_endpoints"]["endpoints"]:
            item.pop("accepts_images", None)
        self.assertEqual(before_body, after_body)                                  # nothing else in the file changed

    def test_audit_record_names_the_action_actor_and_inputs(self) -> None:
        done = self.turn(SERVER, "--on", "--max-pictures", "3", "--reason", "camera notes")
        (record,) = self.records()
        self.assertEqual("setup endpoint pictures", record["action"])
        self.assertEqual(done["record"], str(next((Path(Settings.from_root(self.root).runtime_dir) / sep.RECORD_PICTURES).glob("*/record.json"))))
        self.assertEqual({"endpoint_id": SERVER, "accepts_images": True, "max_pictures": 3, "reason": "camera notes"},
                         {key: record["inputs"][key] for key in ("endpoint_id", "accepts_images", "max_pictures", "reason")})
        self.assertTrue(record["actor"])
        self.assertTrue(Path(record["backup"]).is_file())
        self.assertEqual(3, self.entry()["max_pictures"])

    def test_a_digest_that_is_not_the_plan_is_refused(self) -> None:
        before = self.config.read_bytes()
        status, result = self.pictures(SERVER, "--on", "--confirm", "0" * 64)
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_CHANGED", result["error"]["code"], result)
        self.assertEqual(before, self.config.read_bytes())
        status, plan = self.pictures(SERVER, "--on", "--plan")
        self.assertEqual(4, status, plan)
        status, result = self.pictures(SERVER, "--off", "--confirm", plan["digest"])        # a digest from another change
        self.assertEqual(1, status, result)
        self.assertEqual(before, self.config.read_bytes())

    def test_off_turns_pictures_off_and_keeps_the_vision_role(self) -> None:
        self.turn(SERVER, "--on", "--max-pictures", "2")
        done = self.turn(SERVER, "--off", "--reason", "not needed")
        self.assertEqual("PICTURES_CHANGED", done["status"])
        self.assertNotIn("accepts_images", self.entry())
        self.assertEqual(["implementation", "vision"], self.entry()["model_roles"])   # mutant: off also drops vision
        self.assertFalse(Settings.from_root(self.root).endpoint(SERVER).accepts_images)
        self.assertEqual(["setup endpoint pictures", "setup endpoint pictures"], [item["action"] for item in self.records()])

    def test_unchanged_is_refused(self) -> None:
        self.refusal("UNCHANGED", SERVER, "--off")
        self.turn(SERVER, "--on")
        self.refusal("UNCHANGED", SERVER, "--on")

    def test_a_server_off_this_machine_is_refused(self) -> None:
        self.lan("lan-model")
        self.roles("lan-model", ["implementation", "vision"])
        words = self.refusal("REMOTE", "lan-model", "--on")
        self.assertIn(LAN, words)
        self.assertIn("this machine", words)

    def test_turning_on_without_the_vision_role_names_the_next_step(self) -> None:
        self.roles(SERVER, ["implementation"])
        words = self.refusal("VISION", SERVER, "--on")
        self.assertIn(f"setup endpoint add-roles {SERVER} --role vision --plan", words)

    def test_bad_forms_are_refused(self) -> None:
        self.refusal("NOT_FOUND", "no-such-server", "--on")
        self.refusal("MAX_PICTURES", SERVER, "--on", "--max-pictures", "9")
        self.refusal("MAX_PICTURES", SERVER, "--on", "--max-pictures", "0")
        self.refusal("MAX_PICTURES", SERVER, "--off", "--max-pictures", "2")
        with self.assertRaises(SystemExit) as stopped:                             # neither --on nor --off: the parser refuses
            self.pictures(SERVER, "--plan")
        self.assertNotEqual(0, stopped.exception.code)

    def test_the_active_fleet_decides_whether_a_new_qualification_is_needed(self) -> None:
        with patch.object(sar, "next_version", lambda _settings: fleet("http://127.0.0.1:8000/v1", ["implementation", "vision"])):
            status, plan = self.pictures(SERVER, "--on", "--plan")
        self.assertEqual(4, status, plan)
        self.assertTrue(any("No new qualification is needed" in line for line in plan["next"]), plan["next"])
        with patch.object(sar, "next_version", lambda _settings: fleet("http://127.0.0.1:8000/v1", ["implementation"])):
            status, plan = self.pictures(SERVER, "--on", "--plan")
        self.assertEqual(4, status, plan)
        self.assertTrue(any(f"setup endpoint add-roles {SERVER} --role vision --plan" in line for line in plan["next"]), plan["next"])
        with patch.object(sar, "next_version", lambda _settings: fleet("http://127.0.0.1:8100/v1", ["implementation", "vision"])):
            words = self.refusal("FLEET_ADDRESS", SERVER, "--on")
        self.assertIn("http://127.0.0.1:8100/v1", words)

    def test_the_picture_routing_code_reads_the_setting(self) -> None:
        holder = SimpleNamespace(controller=None, _clock=lambda: datetime.now(UTC), _qualifier=None)
        source = object()
        with patch.object(job_routes, "_role_status", lambda *_args: SimpleNamespace(ok=True)):
            self.assertFalse(job_routes.JobRoutes.reads_pictures(holder, Settings.from_root(self.root).endpoint(SERVER), source))
            self.turn(SERVER, "--on")
            self.assertTrue(job_routes.JobRoutes.reads_pictures(holder, Settings.from_root(self.root).endpoint(SERVER), source))
            self.turn(SERVER, "--off")
            self.assertFalse(job_routes.JobRoutes.reads_pictures(holder, Settings.from_root(self.root).endpoint(SERVER), source))


class PicturesFromTheAdminPage(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config = self.root / "config" / "controller.json"
        self.config.parent.mkdir(parents=True)
        self.write(["implementation", "vision"])
        (self.root / "config" / "policies.json").write_text(json.dumps({"profiles": {"personal_private": {}, "strict_team": {}}}))
        self.service.admin.machine_controller = lambda: _Controller(self.root)
        self.assertEqual(200, self.start_session()[0])
        self.service.admin.machines_overview = lambda principal=None: {}

    def write(self, roles: list[str]) -> None:
        items = [{**endpoint("local-model", "standard"), "model_roles": roles}]
        body = {**BASE_CONFIG, "inference_primary_endpoint_id": "local-model", "inference_endpoints": {"schema_version": "1.0", "endpoints": items}}
        self.config.write_text(json.dumps(body, indent=2) + "\n")

    def entry(self) -> dict:
        return json.loads(self.config.read_text())["inference_endpoints"]["endpoints"][0]

    def preview_of(self, params: dict) -> dict:
        status, shown = self.preview("alex-phone", INTENT, "local-model", params)
        self.assertEqual(200, status, shown)
        return shown

    def confirm(self, params: dict, shown: dict, idem: str = "pictures-1") -> tuple[int, dict]:
        envelope = self.service.new_envelope(INTENT, "local-model", {**params, "plan_digest": shown["preview"]["plan_digest"]}, idempotency_key=idem, precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people["alex-phone"])
        return status, body

    def test_on_then_off_from_the_page(self) -> None:
        before = self.config.read_bytes()
        shown = self.preview_of({"on": True, "reason": "camera notes"})
        self.assertIsNone(shown["preview"]["blocked"], shown)
        self.assertEqual(before, self.config.read_bytes())                        # a preview changes nothing
        status, body = self.confirm({"on": True, "reason": "camera notes"}, shown)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertIs(True, self.entry()["accepts_images"])
        folder = Path(_Controller(self.root).settings.runtime_dir) / sep.RECORD_PICTURES
        (record,) = [json.loads(path.read_text()) for path in folder.glob("*/record.json")]
        self.assertEqual("setup endpoint pictures", record["action"])
        shown = self.preview_of({"on": False})
        status, body = self.confirm({"on": False}, shown, "pictures-2")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertNotIn("accepts_images", self.entry())
        self.assertIn("vision", self.entry()["model_roles"])

    def test_overview_shows_each_server(self) -> None:
        view = self.service.admin.pictures_overview()
        self.assertTrue(view["readable"], view)
        self.assertEqual({"accepts_images": False, "max_pictures": 1, "vision": True, "on_this_machine": True}, view["servers"]["local-model"])
        self.config.write_text("{not json")
        self.assertFalse(self.service.admin.pictures_overview()["readable"])

    def test_no_vision_role_blocks_the_preview_with_the_next_step(self) -> None:
        self.write(["implementation"])
        blocked = self.preview_of({"on": True})["preview"]["blocked"]
        self.assertIn("add-roles local-model --role vision", blocked)

    def test_a_stale_digest_is_refused(self) -> None:
        shown = self.preview_of({"on": True})
        shown["preview"]["plan_digest"] = "0" * 64
        _status, body = self.confirm({"on": True}, shown)
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertNotIn("accepts_images", self.entry())

    def test_who_may_never_use_it(self) -> None:
        admin = self.service.admin
        for principal in (SimpleNamespace(auth_method="emergency", is_human=True), SimpleNamespace(auth_method="local", is_human=True),
                          SimpleNamespace(auth_method="socket", is_human=True), SimpleNamespace(auth_method="token", is_human=False)):
            with self.subTest(principal=principal):
                self.assertIn("forgecommand setup endpoint pictures", admin.extra_refusal(INTENT, {}, principal, "local-model"))
        self.assertIsNone(admin.extra_refusal(INTENT, {}, SimpleNamespace(auth_method="token", is_human=True), "local-model"))

    def test_a_member_is_refused(self) -> None:
        self.assertEqual(403, self.preview("team-phone", INTENT, "local-model", {"on": True})[0])

    def test_bad_input_is_refused(self) -> None:
        for params in ({}, {"on": "yes"}, {"on": True, "max_pictures": 9}, {"on": True, "max_pictures": True}, {"on": False, "max_pictures": 2},
                       {"on": True, "reason": "x" * 201}, {"on": True, "extra": 1}):
            with self.subTest(params=params):
                self.assertEqual(400, self.preview("alex-phone", INTENT, "local-model", params)[0])
        self.assertEqual(400, self.preview("alex-phone", INTENT, "Not An Id", {"on": True})[0])


if __name__ == "__main__":
    unittest.main()
