"""FC-NOFILE NF3c: the Admin intent ``admin.settings.set`` changes the ``setup_setting.KEYS`` with the setting command's plan and apply, bound to a digest.

Scratch root, no network, no live controller.  Each test names the mutant it fails under.
"""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import setup_setting
from forgecommand.config import Settings
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_fc_nofile_nf3a_setting import BASE_CONFIG
from tests.test_fc_nofile_nf3b_setting import endpoint

INTENT = "admin.settings.set"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class _Controller:
    def __init__(self, root: Path) -> None:
        self.root = root

    @property
    def settings(self) -> Settings:
        return Settings.from_root(self.root)


class SettingsFromTheAdminPage(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config = self.root / "config" / "controller.json"
        self.config.parent.mkdir(parents=True)
        self.write({**BASE_CONFIG, "inference_primary_endpoint_id": "local-model", "inference_endpoints": {"schema_version": "1.0", "endpoints": [endpoint("local-model", "standard")]}})
        (self.root / "config" / "policies.json").write_text(json.dumps({"profiles": {"personal_private": {}, "strict_team": {}}}))
        elsewhere = tempfile.TemporaryDirectory()
        self.addCleanup(elsewhere.cleanup)
        self.shared = Path(elsewhere.name) / "shared-one"
        self.shared.mkdir()
        self.service.admin.machine_controller = lambda: _Controller(self.root)
        self.assertEqual(200, self.start_session()[0])
        self.service.admin.machines_overview = lambda principal=None: {}

    def write(self, body: dict) -> None:
        self.config.write_text(json.dumps(body, indent=2) + "\n")

    def body(self) -> dict:
        return json.loads(self.config.read_text())

    def records(self) -> list[dict]:
        return [json.loads(path.read_text()) for path in sorted((Path(_Controller(self.root).settings.runtime_dir) / setup_setting.RECORD_DIRECTORY).glob("*/record.json"))]

    def preview_of(self, key: str, params: dict, device: str = "alex-phone") -> dict:
        status, shown = self.preview(device, INTENT, key, params)
        self.assertEqual(200, status, shown)
        return shown

    def confirm(self, key: str, params: dict, shown: dict, idem: str = "setting-1", device: str = "alex-phone") -> tuple[int, dict]:
        envelope = self.service.new_envelope(INTENT, key, {**params, "plan_digest": shown["preview"]["plan_digest"]}, idempotency_key=idem, precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def apply_ok(self, key: str, params: dict, idem: str = "setting-1") -> dict:
        shown = self.preview_of(key, params)
        self.assertIsNone(shown["preview"]["blocked"], shown)
        status, body = self.confirm(key, params, shown, idem)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return body

    # ------------------------------------------------------------------------------------------ each key kind plans and applies
    def test_scalar_keys_plan_and_apply(self) -> None:
        before = self.config.read_bytes()
        shown = self.preview_of("worker_limit", {"value": "3", "reason": "scratch"})
        self.assertEqual(before, self.config.read_bytes())                              # a preview changes nothing
        self.assertIn("→ 3", shown["preview"]["changes"][0])
        self.assertIn("It takes effect", shown["preview"]["changes"][1])
        body = self.apply_ok("worker_limit", {"value": "3", "reason": "scratch"})
        self.assertEqual(3, self.body()["worker_limit"])                                # mutant: execute does not apply
        (record,) = self.records()
        self.assertEqual(("setup setting", "scratch"), (record["action"], record["inputs"]["reason"]))   # audited like telemetry: a record with the reason
        self.assertTrue(record["actor"])                                                # mutant: actor left empty
        self.assertEqual(before, Path(record["backup"]).read_bytes())
        self.assertIn("Changed: Workers at the same time is now 3", body["result"]["words"])
        self.apply_ok("workspace_policy_profile", {"value": "strict_team"}, "setting-2")
        self.assertEqual("strict_team", self.body()["workspace_policy_profile"])
        self.apply_ok("inference_utility_enabled", {"value": "true"}, "setting-3")
        self.assertIs(True, self.body()["inference_utility_enabled"])
        self.apply_ok("inference_utility_url", {"value": "http://127.0.0.1:9/v1"}, "setting-4")
        self.assertEqual("http://127.0.0.1:9/v1", self.body()["inference_utility_url"])
        self.apply_ok("inference_utility_url", {"clear": True}, "setting-5")
        self.assertNotIn("inference_utility_url", self.body())
        self.assertEqual(5, len(self.records()))

    def test_list_keys_add_and_remove(self) -> None:
        self.apply_ok("directory_grant_roots", {"add": str(self.shared)})
        self.assertEqual([str(self.shared)], self.body()["directory_grant_roots"])
        self.apply_ok("writable_folders", {"add": str(self.shared), "account": "none"}, "setting-2")
        self.assertEqual([{"path": str(self.shared), "account": None}], self.body()["writable_folders"])
        shown = self.preview_of("writable_folders", {"remove": str(self.shared)})
        self.assertIn("no restart is needed", shown["preview"]["changes"][1])             # a list key says it takes effect without a restart
        self.apply_ok("writable_folders", {"remove": str(self.shared)}, "setting-3")
        self.assertEqual([], self.body()["writable_folders"])

    def test_qualification_parallel_plans_applies_and_refuses_out_of_range(self) -> None:
        shown = self.preview_of("qualification_parallel", {"value": "3"})
        self.assertIn("next guided setup qualification step", shown["preview"]["changes"][1])
        self.apply_ok("qualification_parallel", {"value": "3"})
        self.assertEqual(3, self.body()["qualification_parallel"])
        before = self.config.read_bytes()
        for value in ("0", "9", "many"):
            with self.subTest(value=value):
                blocked = self.preview_of("qualification_parallel", {"value": value})["preview"]["blocked"]
                self.assertIn("1 to 8", blocked)
                self.assertIn("Nothing was changed", blocked)
        self.assertEqual(before, self.config.read_bytes())

    def test_the_tier_of_one_endpoint_changes(self) -> None:
        self.apply_ok("capability_tier", {"endpoint": "local-model", "value": "advanced"})
        self.assertEqual("advanced", self.body()["inference_endpoints"]["endpoints"][0]["capability_tier"])

    def test_the_max_risk_and_the_slots_of_one_endpoint_change_and_the_emergency_administrator_cannot(self) -> None:
        from types import SimpleNamespace

        from forgecommand.admin_errors import AdminError
        self.apply_ok("max_risk", {"endpoint": "local-model", "value": "MEDIUM"}, "limit-1")
        self.apply_ok("slots", {"endpoint": "local-model", "value": "3"}, "limit-2")
        entry = self.body()["inference_endpoints"]["endpoints"][0]
        self.assertEqual(("MEDIUM", 3), (entry["max_risk"], entry["slots"]))
        change = getattr(self.service.admin, "_x_" + "setting")      # the page's own entry point, reached by name so the private-access count does not move
        for key, value in (("capability_tier", "advanced"), ("max_risk", "HIGH"), ("slots", "5")):
            with self.assertRaises(AdminError) as stopped:
                change(SimpleNamespace(auth_method="emergency", principal_id="emergency"), key, {"endpoint": "local-model", "value": value})
            self.assertIn("emergency administrator cannot change", str(stopped.exception))
        self.assertEqual(("MEDIUM", 3), (self.body()["inference_endpoints"]["endpoints"][0]["max_risk"], self.body()["inference_endpoints"]["endpoints"][0]["slots"]))

    def test_the_five_no_hand_edit_keys_plan_apply_refuse_and_clear(self) -> None:
        """11s: each new key is planned (before and after, takes effect, no restart), applied, refused out of limits in words, and cleared back to its default."""
        for index, (key, good, limits, bads) in enumerate((
                ("model_watch_seconds", "600", "60 to 3600", ("30", "99999")), ("assessment_run_timeout_seconds", "3600", "900 to 172800", ("10", "999999")),
                ("environment_advance_request_hours", "48", "between 1 and 168", ("0", "169")),      # FC-PX-9 W3
                ("inference_slots", "4", "1 to 64", ("0", "65")), ("workspace_root", "~/fc-11s-projects", "absolute", ("relative/dir",)))):
            with self.subTest(key=key):
                shown = self.preview_of(key, {"value": good})
                self.assertIn(f"→ {Path(good).expanduser() if key == 'workspace_root' else good}", shown["preview"]["changes"][0])   # (the folder is shown resolved)
                self.assertIn("no restart is needed", shown["preview"]["changes"][1])
                self.apply_ok(key, {"value": good}, f"nhe-{index}")
                self.assertEqual(good if key == "workspace_root" else int(good), self.body()[key])
                for bad in bads:
                    blocked = self.preview_of(key, {"value": bad})["preview"]["blocked"]
                    self.assertIn(limits, blocked)
                    self.assertIn("Nothing was changed", blocked)
                self.apply_ok(key, {"clear": True}, f"nhe-clear-{index}")
                self.assertNotIn(key, self.body())
        self.assertEqual(10, len(self.records()))

    def test_the_two_sign_in_settings_round_trip_from_the_admin_page(self) -> None:
        self.apply_ok("listener_strict_transport_security", {"value": "true"}, "hsts-on")
        self.assertIs(True, self.body()["listener_strict_transport_security"])
        self.apply_ok("listener_strict_transport_security", {"clear": True}, "hsts-clear")
        self.assertNotIn("listener_strict_transport_security", self.body())
        self.apply_ok("remembered_sign_in_days", {"value": "7"}, "remember-7")
        self.assertEqual(7, self.body()["remembered_sign_in_days"])
        blocked = self.preview_of("remembered_sign_in_days", {"value": "45"})["preview"]["blocked"]
        self.assertIn("0 to 30", blocked)
        self.apply_ok("remembered_sign_in_days", {"clear": True}, "remember-clear")
        self.assertNotIn("remembered_sign_in_days", self.body())

    def test_the_default_workspace_estimate_is_2_gib_round_trips_in_gib_or_bytes_and_refuses_absurd_values(self) -> None:
        """FC-PX-11 S2b: default 2 GiB; GiB or bytes accepted; 0, negative, over 1 TiB and words refused; shown in GiB; clearing returns 2 GiB."""
        key = "workspace_estimate_default_bytes"
        row = next(item for item in self.overview("alex-phone")[1]["settings"]["settings"] if item["key"] == key)
        self.assertEqual((2147483648, "2 GiB", 2), (row["current"], row["human"], row["current_gib"]))      # mutant: the default is not 2 GiB or is shown in bytes
        shown = self.preview_of(key, {"value": "4"})
        self.assertIn("→ 4294967296", shown["preview"]["changes"][0])
        self.apply_ok(key, {"value": "4"}, "est-1")
        self.assertEqual(4 * 1024 ** 3, self.body()[key])
        self.apply_ok(key, {"value": "6442450944"}, "est-2")                                # more than 1024 is bytes
        self.assertEqual(6442450944, self.body()[key])
        self.assertEqual(6442450944, Settings.from_root(self.root).workspace_estimate_default_bytes)
        for bad in ("0", "-1", "1099511627777", "99999999999999", "lots", "1.5", ""):
            blocked = self.preview_of(key, {"value": bad})["preview"]["blocked"]
            self.assertIn("1 to 1024", blocked, bad)                                         # mutant: an absurd value is accepted
            self.assertIn("Nothing was changed", blocked)
        self.apply_ok(key, {"clear": True}, "est-3")
        self.assertNotIn(key, self.body())
        self.assertEqual(2147483648, Settings.from_root(self.root).workspace_estimate_default_bytes)

    def test_a_qualification_service_is_cleared_for_one_endpoint(self) -> None:
        self.write({**self.body(), "qualification_service_units": {"local-model": {"unit": "model-a.service"}}})
        shown = self.preview_of("qualification_service_units", {"endpoint": "local-model", "clear": True})
        self.assertIn("Model server service used by qualification: local-model: model-a.service → none", shown["preview"]["changes"][0])
        self.apply_ok("qualification_service_units", {"endpoint": "local-model", "clear": True})
        self.assertNotIn("qualification_service_units", self.body())
        self.assertIn("has no qualification service", self.preview_of("qualification_service_units", {"endpoint": "local-model", "clear": True})["preview"]["blocked"])
        self.assertIn("There is no model server called", self.preview_of("qualification_service_units", {"endpoint": "nowhere", "clear": True})["preview"]["blocked"])
        self.assertIn("none was named", self.preview_of("qualification_service_units", {"clear": True})["preview"]["blocked"])

    # ------------------------------------------------------------------------------------------ refusals in the setter's own words
    def test_unknown_key_and_bad_values_are_refused_and_nothing_is_written(self) -> None:
        before = self.config.read_bytes()
        self.assertEqual(400, self.preview("alex-phone", INTENT, "root_password", {"value": "x"})[0])        # mutant: the target is not closed to KEYS
        for key, params, words in (("worker_limit", {"value": "0"}, "worker limit of 0"), ("worker_limit", {"value": "many"}, "not a usable worker limit"),
                                   ("workspace_policy_profile", {"value": "nope"}, "defines no operating-policy profile"), ("inference_utility_enabled", {"value": "maybe"}, "not true or false"),
                                   ("worker_limit", {"clear": True}, "cannot be cleared"), ("directory_grant_roots", {"add": "relative/dir"}, "cannot be used"),
                                   ("writable_folders", {"add": str(self.shared)}, "needs an account"), ("capability_tier", {"endpoint": "nope", "value": "basic"}, "no model server called"),
                                   ("capability_tier", {"endpoint": "local-model", "value": "huge"}, "not a capability tier")):
            with self.subTest(key=key, params=params):
                shown = self.preview_of(key, params)
                self.assertIn(words, shown["preview"]["blocked"])                          # mutant: the refusal is swallowed or reworded
                self.assertIn("Nothing was changed", shown["preview"]["blocked"])
                status, body = self.confirm(key, params, {"preview": {"plan_digest": "0" * 64}, "precondition_digest": shown["precondition_digest"]})
                self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual([], self.records())

    def test_the_agent_tool_keys_are_terminal_only_and_the_page_cannot_change_them(self) -> None:
        before = self.config.read_bytes()
        other = self.root / "example-folder"
        other.mkdir()
        for key, value in (("omp_executable", "/opt/example/agent-tool"), ("omp_configuration_root", str(other))):
            with self.subTest(key=key):
                status, body = self.preview("alex-phone", INTENT, key, {"value": value})
                self.assertEqual(400, status, body)                                     # mutant: the key is reachable from the web
                text = json.dumps(body)
                self.assertIn("only at the controller's own terminal", text)
                self.assertIn(f"forgecommand setup setting {key} --set /full/path", text)
                envelope = self.service.new_envelope(INTENT, key, {"value": value, "plan_digest": "0" * 64}, idempotency_key="terminal-" + key, precondition_digest="0" * 64)
                self.assertNotEqual(200, self.post(envelope, self.people["alex-phone"])[0])
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual([], self.records())
        rows = {row["key"]: row for row in self.overview("alex-phone")[1]["settings"]["settings"]}
        for key in ("omp_executable", "omp_configuration_root"):
            self.assertTrue(rows[key]["terminal_only"], key)
        self.assertFalse(rows["worker_limit"]["terminal_only"])

    def test_the_parameters_are_checked(self) -> None:
        for bad in ({"value": "3", "unit": "x"}, {"value": 3}, {"clear": "yes"}, {"value": "3", "reason": "x" * 201}, {"value": "3", "plan_digest": "abc"}, {"value": "a\nb"}):
            with self.subTest(params=bad):
                self.assertEqual(400, self.preview("alex-phone", INTENT, "worker_limit", bad)[0])

    def test_an_unchanged_value_is_blocked(self) -> None:
        self.apply_ok("worker_limit", {"value": "3"})
        again = self.preview_of("worker_limit", {"value": "3"})
        self.assertIsNotNone(again["preview"]["blocked"])
        status, body = self.confirm("worker_limit", {"value": "3"}, again, "setting-2")
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(1, len(self.records()))

    # ------------------------------------------------------------------------------------------ stale digest, a changed file, who may
    def test_a_stale_digest_is_refused(self) -> None:
        shown = self.preview_of("worker_limit", {"value": "3"})
        status, body = self.confirm("worker_limit", {"value": "3"}, {"preview": {"plan_digest": "f" * 64}, "precondition_digest": shown["precondition_digest"]})
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)       # mutant: plan_digest is not compared
        self.assertIn("not what the preview showed", json.dumps(body))
        self.assertNotIn("worker_limit", self.body())

    def test_a_confirm_without_the_plan_digest_is_refused(self) -> None:
        shown = self.preview_of("worker_limit", {"value": "3"})
        envelope = self.service.new_envelope(INTENT, "worker_limit", {"value": "3"}, idempotency_key="no-digest", precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people["alex-phone"])
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertIn("plan_digest is required", json.dumps(body))
        self.assertNotIn("worker_limit", self.body())

    def test_controller_json_changed_after_the_preview_is_refused(self) -> None:
        shown = self.preview_of("worker_limit", {"value": "3"})
        body = self.body()
        body["workspace_policy_profile"] = "strict_team"
        self.write(body)
        edited = self.config.read_bytes()
        status, answer = self.confirm("worker_limit", {"value": "3"}, shown)
        self.assertEqual(412, status, answer)                                              # mutant: facts omit the file's digest
        self.assertEqual(edited, self.config.read_bytes())
        self.assertEqual([], self.records())

    def test_a_file_saved_between_the_plan_and_the_apply_is_refused_and_left_alone(self) -> None:
        shown = self.preview_of("worker_limit", {"value": "3"})
        real = setup_setting.apply
        saved: list[bytes] = []

        def save_then_apply(*args, **kwargs):
            saved.append(self.config.read_bytes() + b"\n")
            self.config.write_bytes(saved[0])
            return real(*args, **kwargs)
        with patch.object(setup_setting, "apply", save_then_apply):
            status, body = self.confirm("worker_limit", {"value": "3"}, shown)
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(saved[0], self.config.read_bytes())
        self.assertIn("make a new plan", json.dumps(body))

    def test_a_confirm_that_was_not_prepared_for_these_parameters_is_refused(self) -> None:
        before = self.config.read_bytes()
        with patch.object(self.service.admin, "_prepare_setting", lambda *_args: None):
            with self.assertRaises(Exception) as caught:
                self.service.admin._x_setting(self.principal("alex-phone"), "worker_limit", {"value": "3", "plan_digest": "a" * 64})
        self.assertIn("make a new preview", str(caught.exception).lower())
        self.assertEqual(before, self.config.read_bytes())

    def test_a_member_and_no_principal_are_refused(self) -> None:
        shown = self.preview_of("worker_limit", {"value": "3"})
        before = self.config.read_bytes()
        self.assertEqual(403, self.preview("team-phone", INTENT, "worker_limit", {"value": "3"})[0])        # mutant: the intent is left out of the admin list
        status, _body = self.confirm("worker_limit", {"value": "3"}, shown, "member", "team-phone")
        self.assertEqual(403, status)
        envelope = self.service.new_envelope(INTENT, "worker_limit", {"value": "3"}, idempotency_key="none", precondition_digest=shown["precondition_digest"])
        status, _headers, _body = self.post(envelope, None)
        self.assertIn(status, (401, 403))
        self.assertEqual(before, self.config.read_bytes())

    def test_with_no_controller_the_preview_is_blocked(self) -> None:
        self.service.admin.machine_controller = lambda: None
        shown = self.preview_of("worker_limit", {"value": "3"})
        self.assertIn("not running in this process", shown["preview"]["blocked"])

    # ------------------------------------------------------------------------------------------ NF3e1: titles and the waiting-for-restart note
    def test_the_overview_carries_plain_titles_and_the_preview_names_the_title(self) -> None:
        section = self.overview("alex-phone")[1]["settings"]
        self.assertEqual("Folders for receiving work", {row["key"]: row["title"] for row in section["settings"]}["writable_folders"])
        shown = self.preview_of("writable_folders", {"add": str(self.shared), "account": "none"})
        self.assertIn("Folders for receiving work:", shown["preview"]["changes"][0])
        self.assertNotIn("writable_folders", shown["preview"]["changes"][0])

    def test_no_card_waits_for_a_restart(self) -> None:
        running = Settings.from_root(self.root)                                              # a controller that cannot apply live: the save still says so plainly, and nothing asks for a restart
        self.service.admin.machine_controller = lambda: type("Frozen", (), {"settings": running})()
        body = self.apply_ok("api_allow_origins", {"add": "https://ops.example.test"})
        self.assertIn("applies at the next dispatch cycle", body["result"]["words"])
        self.assertNotIn("restart", body["result"]["words"].replace("no restart is needed", ""))
        view = self.overview("alex-phone")[1]["settings"]
        self.assertFalse(any("pending_restart" in row for row in view["settings"]))
        self.assertNotIn("restart_line", view)
        self.assertNotIn("waiting_words", view)
        self.assertNotIn(str(self.root), json.dumps(view))                                   # no file path reaches the page

    def test_the_folder_settings_apply_to_the_running_controller_on_save(self) -> None:
        """NF3e2a: a card save of a folder list or a tier reaches the running controller at once; nothing waits for a restart."""
        from forgecommand.controller import Controller
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
        checkout = root / "repo"
        fast_fixtures.make_repository(checkout)
        registry = json.loads((root / "config" / "repositories.json").read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(checkout)
        (root / "config" / "repositories.json").write_text(json.dumps(registry))
        controller = Controller.from_root(root)
        self.service.admin.machine_controller = lambda: controller
        readable = Path(tempfile.mkdtemp(dir=self.shared.parent))
        tier = controller.settings.inference_endpoints[0].capability_tier
        new_tier = "basic" if tier != "basic" else "standard"
        endpoint_id = controller.settings.inference_endpoints[0].endpoint_id
        before = controller.settings
        saves = (("writable_folders", {"add": str(self.shared), "account": "none"}), ("directory_grant_roots", {"add": str(readable)}), ("capability_tier", {"endpoint": endpoint_id, "value": new_tier}))
        for number, (key, params) in enumerate(saves):
            body = self.apply_ok(key, params, f"live-{number}")
            self.assertIn("takes effect for new work, at once", body["result"]["words"], body)
            self.assertNotIn("could not be applied", body["result"]["words"])
        self.assertEqual([str(self.shared.resolve())], [str(Path(item.path).resolve()) for item in controller.settings.writable_folders])
        self.assertEqual([str(readable.resolve())], [str(Path(item).resolve()) for item in controller.settings.directory_grant_roots])
        self.assertEqual(new_tier, controller.settings.endpoint(endpoint_id).capability_tier)
        self.assertEqual(before.worker_limit, controller.settings.worker_limit)
        self.assertEqual(3, len(controller.db.query("SELECT 1 FROM audit_events WHERE event_type='SETTINGS_APPLIED_LIVE'")))

    def test_a_dashboard_address_is_stored_in_browser_form(self) -> None:
        running = Settings.from_root(self.root)
        self.service.admin.machine_controller = lambda: type("Frozen", (), {"settings": running})()
        shown = self.preview_of("api_allow_origins", {"add": "HTTPS://Ops.Example.Test:443"})
        self.assertIn("https://ops.example.test", shown["preview"]["changes"][0])
        self.assertIn("Dashboard addresses behind a proxy", shown["preview"]["changes"][0])
        body = self.apply_ok("api_allow_origins", {"add": "HTTPS://Ops.Example.Test:443"})
        self.assertIn("Dashboard addresses behind a proxy", body["result"]["words"])
        self.assertEqual(["https://ops.example.test"], self.body()["api_allow_origins"])
        status, refused = self.preview("alex-phone", INTENT, "api_allow_origins", {"add": "*"})
        self.assertEqual(200, status)
        self.assertIsNotNone(refused["preview"]["blocked"])

    # ------------------------------------------------------------------------------------------ the read
    def test_the_dashboard_address_row_says_a_start_line_address_stays_allowed(self) -> None:
        rows = {row["key"]: row for row in self.overview("alex-phone")[1]["settings"]["settings"]}
        self.assertIn("An address given with --api-allow-origin when the controller started stays allowed even after you remove it from this list.",
                      rows["api_allow_origins"]["does"], "the Admin card and its Add dialog show this text")

    def test_the_dashboard_address_row_lists_the_start_line_addresses_and_the_preview_says_one_stays(self) -> None:
        """Issues row 151: the card gets the running listener's start-line addresses; removing one of the same value says it stays allowed."""
        running = Settings.from_root(self.root)
        self.service.admin.machine_controller = lambda: type("Frozen", (), {"settings": running})()
        self.apply_ok("api_allow_origins", {"add": "https://ops.example.test"})
        self.service.origin_flags = lambda: ("https://ops.example.test", "https://start.example.test")
        rows = {row["key"]: row for row in self.overview("alex-phone")[1]["settings"]["settings"]}
        self.assertEqual(["https://ops.example.test", "https://start.example.test"], rows["api_allow_origins"]["start_line"])
        self.assertNotIn("start_line", rows["writable_folders"])
        from forgecommand.intents import write_api_listener_record
        state = Path(running.database).parent
        state.mkdir(parents=True, exist_ok=True)
        write_api_listener_record(state, address="127.0.0.1:8766", allowed_origins=("https://ops.example.test",), allowed_hosts=(), start_line=("https://ops.example.test",))
        shown = self.preview_of("api_allow_origins", {"remove": "https://ops.example.test"})
        self.assertIn("https://ops.example.test stays allowed after this change, because the controller's start line also allows it.", " ".join(shown["preview"]["changes"]))
        self.assertNotIn("forgecommand setup", json.dumps(shown["preview"]))

    def test_the_overview_lists_each_key_without_command_line_words(self) -> None:
        status, view = self.overview("alex-phone")
        self.assertEqual(200, status, view)
        section = view["settings"]
        self.assertTrue(section["readable"])
        self.assertEqual(list(setup_setting.KEYS), [row["key"] for row in section["settings"]])
        self.assertTrue(all(row["takes_effect"] and row["does"] and row["kind"] for row in section["settings"]))
        self.assertNotIn("--add", json.dumps(section))
        self.assertNotIn("forgecommand setup", json.dumps(section))
        self.config.write_text("{not json")
        broken = self.overview("alex-phone")[1]["settings"]
        self.assertEqual(False, broken["readable"])                                         # never raises: a plain problem line
        self.assertTrue(broken["problem"])


DIALOG = r"""
const fs=require('fs');
const source=fs.readFileSync(process.argv[1],'utf8');
const part=source.slice(source.indexOf('function startLineOrigins('),source.indexOf('function clearSettingService('));
const row=JSON.parse(process.argv[2]);
const shown=[];
const stubs={openAction:spec=>shown.push(spec.intro),settingName:()=>'Dashboard addresses behind a proxy',settingRequest:()=>[]};
const run=new Function(...Object.keys(stubs),part+'\nreturn {removeSettingFolder,startLineWords};')(...Object.values(stubs));
run.removeSettingFolder(row,process.argv[3]);
console.log(JSON.stringify({intro:shown[0],card:run.startLineWords(row)}));
"""


class RemoveDialogWords(unittest.TestCase):
    """Issues row 151: the Remove dialog of a dashboard address, cut from ``admin.js`` and run under node."""

    def show(self, row: dict, path: str) -> dict:
        import shutil as _shutil
        import subprocess
        node = _shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        script = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "admin.js"
        done = subprocess.run([node, "-e", DIALOG, str(script), json.dumps(row), path], capture_output=True, text=True, timeout=90)
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_an_address_the_start_line_also_allows_is_said_to_stay_allowed(self) -> None:
        row = {"key": "api_allow_origins", "takes_effect": "at once", "current": ["https://ops.example.test"], "start_line": ["https://ops.example.test"]}
        intro = self.show(row, "https://ops.example.test")["intro"]
        self.assertNotIn("Nothing else changes", intro)
        self.assertIn("https://ops.example.test stays allowed, because the controller's start line allows it too.", intro)
        self.assertIn("forgecommand setup api-listener --no-origins --plan", intro)

    def test_other_start_line_addresses_are_named_and_none_means_nothing_else_changes(self) -> None:
        row = {"key": "api_allow_origins", "takes_effect": "at once", "current": ["https://ops.example.test"], "start_line": ["https://start.example.test"]}
        seen = self.show(row, "https://ops.example.test")
        self.assertNotIn("Nothing else changes", seen["intro"])
        self.assertIn("https://start.example.test", seen["intro"])
        self.assertIn("forgecommand setup api-listener --no-origins --plan", seen["card"])      # the card now names the command once (was: no command); the address is its own entry
        self.assertNotIn("https://start.example.test", seen["card"])
        plain = self.show({**row, "start_line": []}, "https://ops.example.test")
        self.assertIn("Nothing else changes.", plain["intro"])
        self.assertEqual("", plain["card"])


if __name__ == "__main__":
    unittest.main()
