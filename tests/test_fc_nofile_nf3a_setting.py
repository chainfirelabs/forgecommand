"""``setup setting`` (FC-NOFILE NF3a): four controller.json settings changed by plan and confirm; a temporary root, no network, no live controller."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, render, setup_setting
from forgecommand.config import Settings

BASE_CONFIG = {
    "schema_version": "1.0", "rollout_mode": "SHADOW", "repository_registry": "config/repositories.json", "policy_profiles": "config/policies.json",
    "retry_policy": "config/retry-policy.json", "omp_executable": "/opt/test/bin/omp", "omp_configuration_root": "/opt/test/omp-config",
    "omp_execution": {"schema_version": "1.0", "transport": "acp", "protocol_version": 1, "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1"},
}


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        fresh_output = patch.object(cli, "_OUTPUT", type(cli.output_state())())      # cli.main(--json) must not leave JSON mode on for the next module in the process
        fresh_output.start()
        self.addCleanup(fresh_output.stop)
        self.root = Path(self.directory.name)
        self.config =self.root / "config" / "controller.json"
        self.config.parent.mkdir(parents=True)
        self.write(BASE_CONFIG)
        (self.root / "config" / "policies.json").write_text(json.dumps({"profiles": {"personal_private": {}, "strict_team": {}}}))

    def write(self, body: dict) -> None:
        self.config.write_text(json.dumps(body, indent=2) + "\n")

    def body(self) -> dict:
        return json.loads(self.config.read_text())

    def run_cli(self, *words: str) -> tuple[int, dict]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(["--root", str(self.root), "--json", *words])
        text = out.getvalue() or err.getvalue()
        return status, (json.loads(text) if text.strip().startswith("{") else {"raw": text})

    def plan(self, key: str, *form: str) -> dict:
        status, plan = self.run_cli("setup", "setting", key, *form)
        self.assertEqual(4, status, plan)
        self.assertEqual("PLAN", plan["status"])
        return plan

    def refused(self, code: str, key: str, *form: str) -> dict:
        before = self.config.read_bytes()
        status, result = self.run_cli("setup", "setting", key, *form)
        self.assertEqual(1, status, result)
        self.assertEqual(f"SETUP_SETTING_{code}", result["error"]["code"], result)
        self.assertEqual(before, self.config.read_bytes())
        return result


class PerKey(World):
    def test_worker_limit(self) -> None:
        for good in ("1", "3", "64", " 8 "):
            self.plan("worker_limit", "--set", good)
        for bad in ("0", "-1", "two", "1.5", "", "true"):
            self.refused("VALUE", "worker_limit", "--set", bad)

    def test_workspace_policy_profile(self) -> None:
        self.plan("workspace_policy_profile", "--set", "strict_team")
        result = self.refused("PROFILE_UNKNOWN", "workspace_policy_profile", "--set", "nope")
        self.assertIn("strict_team", result["error"]["message"])
        self.refused("VALUE", "workspace_policy_profile", "--set", "bad name!")

    def test_utility_url(self) -> None:
        self.plan("inference_utility_url", "--set", "http://127.0.0.1:9/v1")
        for bad in ("http://192.168.9.9:9/v1", "http://user:pw@127.0.0.1:9/v1", "", "   "):
            self.refused("VALUE", "inference_utility_url", "--set", bad)

    def test_utility_enabled(self) -> None:
        self.plan("inference_utility_enabled", "--set", "true")
        self.plan("inference_utility_enabled", "--set", "True")
        for bad in ("yes", "1", ""):
            self.refused("VALUE", "inference_utility_enabled", "--set", bad)

    def test_enabled_without_address_says_so(self) -> None:
        self.assertIn("no address", self.plan("inference_utility_enabled", "--set", "true")["note"])

    def test_unknown_key_names_the_list(self) -> None:
        result = self.refused("KEY", "rollout_mode", "--set", "x")
        for name in setup_setting.KEYS:
            self.assertIn(name, result["error"]["message"])

    def test_a_setting_of_the_controller_store_points_to_settings_set(self) -> None:
        """Issue row 145: `remote.silent_machine` is a stored setting changed by `settings set`; `setup setting` must say so instead of "not a setting"."""
        result = self.refused("KEY", "remote.silent_machine", "--set", "offer")
        message = result["error"]["message"]
        self.assertNotIn("is not a setting", message)
        self.assertIn("forgecommand settings set remote.silent_machine", message)

    def test_form_errors(self) -> None:
        self.refused("FORM", "worker_limit")
        self.refused("FORM", "worker_limit", "--set", "2", "--clear")
        self.refused("CLEAR", "worker_limit", "--clear")


class RoundTrip(World):
    def test_plan_then_confirm_each_key(self) -> None:
        cases = (("worker_limit", "3", 3), ("workspace_policy_profile", "strict_team", "strict_team"), ("inference_utility_url", "http://127.0.0.1:9/v1", "http://127.0.0.1:9/v1"),
                 ("inference_utility_enabled", "true", True))
        for key, text, value in cases:
            plan = self.plan(key, "--set", text)
            self.assertEqual(value, plan["changes"][key]["after"])
            self.assertNotIn(key, self.body())      # a plan writes nothing
            status, done = self.run_cli("setup", "setting", key, "--set", text, "--confirm", plan["digest"])
            self.assertEqual(0, status, done)
            self.assertEqual("SETTING_CHANGED", done["status"])
            self.assertEqual(value, self.body()[key])
            self.assertIn("takes effect", done["next"][0])
            self.assertTrue(Path(done["backup"]).is_file())
            self.assertIn("setting-change_", Path(done["record"]).parent.name)
        loaded = Settings.from_root(self.root)
        self.assertEqual((3, "strict_team", True), (loaded.worker_limit, loaded.workspace_policy_profile, loaded.inference_utility_enabled))

    def test_the_backup_is_the_file_before(self) -> None:
        before = self.config.read_bytes()
        plan = self.plan("worker_limit", "--set", "4")
        _status, done = self.run_cli("setup", "setting", "worker_limit", "--set", "4", "--confirm", plan["digest"])
        self.assertEqual(before, Path(done["backup"]).read_bytes())

    def test_clear_removes_the_address_and_any_older_spelling(self) -> None:
        from forgecommand.legacy_translation import LEGACY_SETTINGS_KEYS
        self.write({**BASE_CONFIG, "inference_utility_url": "http://127.0.0.1:9/v1", LEGACY_SETTINGS_KEYS["utility_url"]: "http://127.0.0.1:9/v1"})
        plan = self.plan("inference_utility_url", "--clear")
        status, _done = self.run_cli("setup", "setting", "inference_utility_url", "--clear", "--confirm", plan["digest"])
        self.assertEqual(0, status)
        self.assertNotIn("inference_utility_url", self.body())
        self.assertNotIn(LEGACY_SETTINGS_KEYS["utility_url"], self.body())
        self.assertIsNone(Settings.from_root(self.root).inference_utility_url)

    def test_stale_digest_is_refused(self) -> None:
        plan = self.plan("worker_limit", "--set", "3")
        before = self.config.read_bytes()
        status, result = self.run_cli("setup", "setting", "worker_limit", "--set", "5", "--confirm", plan["digest"])
        self.assertEqual(1, status)
        self.assertEqual("SETUP_SETTING_PLAN_STALE", result["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())
        status, result = self.run_cli("setup", "setting", "worker_limit", "--set", "3", "--confirm", "abc")
        self.assertEqual("SETUP_SETTING_DIGEST", result["error"]["code"])

    def test_file_changed_between_plan_and_confirm_is_refused(self) -> None:
        plan = self.plan("worker_limit", "--set", "3")
        self.write({**BASE_CONFIG, "model_watch_seconds": 120})
        changed = self.config.read_bytes()
        status, result = self.run_cli("setup", "setting", "worker_limit", "--set", "3", "--confirm", plan["digest"])
        self.assertEqual(1, status)
        self.assertEqual("SETUP_SETTING_PLAN_STALE", result["error"]["code"])
        self.assertEqual(changed, self.config.read_bytes())

    def test_apply_refuses_a_plan_for_a_file_that_moved_on(self) -> None:
        settings = Settings.from_root(self.root)
        plan = setup_setting.build(settings, key="worker_limit", value="3", clear=False, reason=None)
        self.write({**BASE_CONFIG, "model_watch_seconds": 120})
        with self.assertRaises(Exception) as caught:
            setup_setting.apply(settings, plan, actor="tester")
        self.assertIn("SETUP_ENDPOINT_CHANGED", getattr(caught.exception, "code", ""))
        self.assertNotIn("worker_limit", self.body())

    def test_load_check_failure_puts_the_old_file_back(self) -> None:
        settings = Settings.from_root(self.root)
        plan = setup_setting.build(settings, key="worker_limit", value="3", clear=False, reason=None)
        before = self.config.read_bytes()
        real = Settings.from_root

        def broken(root, **kw):
            if b'"worker_limit": 3' in self.config.read_bytes():
                from forgecommand.errors import ConfigurationError
                raise ConfigurationError("simulated load failure")
            return real(root, **kw)
        with patch.object(Settings, "from_root", staticmethod(broken)), self.assertRaises(Exception) as caught:
            setup_setting.apply(settings, plan, actor="tester")
        self.assertIn("WRITE_CHECK", caught.exception.code)
        self.assertEqual(before, self.config.read_bytes())
        self.assertIn("put back", str(caught.exception))

    def test_no_change_writes_nothing(self) -> None:
        self.write({**BASE_CONFIG, "worker_limit": 3})
        before = self.config.read_bytes()
        status, result = self.run_cli("setup", "setting", "worker_limit", "--set", "3")
        self.assertEqual((0, "NO_CHANGE"), (status, result["status"]))
        self.assertIn("nothing was written", result["next"][0])
        self.assertEqual(before, self.config.read_bytes())
        self.assertFalse((self.root / "runtime").exists() and any((self.root / "runtime").rglob("setting-change*")))

    def test_the_default_value_with_no_key_written_is_still_a_plan(self) -> None:
        # The value does not change but the file would (the key is written out), so it is planned, not skipped.
        status, result = self.run_cli("setup", "setting", "worker_limit", "--set", "1")
        self.assertEqual((4, "PLAN"), (status, result["status"]))
        self.assertNotIn("worker_limit", self.body())


class Listing(World):
    def test_list(self) -> None:
        self.write({**BASE_CONFIG, "worker_limit": 2})
        status, result = self.run_cli("setup", "setting", "list")
        self.assertEqual(0, status)
        rows = {row["key"]: row for row in result["settings"]}
        self.assertEqual(list(setup_setting.KEYS), list(rows))
        self.assertEqual(2, rows["worker_limit"]["current"])
        self.assertEqual("personal_private", rows["workspace_policy_profile"]["current"])
        self.assertIn("personal_private", rows["workspace_policy_profile"]["choices"])      # the profiles a person may pick are shown
        self.assertIsNone(rows["inference_utility_url"]["current"])
        self.assertIs(False, rows["inference_utility_enabled"]["current"])
        for row in rows.values():
            self.assertTrue(row["does"].endswith("."))
            self.assertIn({"api_allow_origins": "next browser request", "trusted_proxies": "restart the controller to apply it", "listener_strict_transport_security": "restart the controller to apply it", "remembered_sign_in_days": "next dispatch cycle", "directory_grant_roots": "for new work, at once", "writable_folders": "for new work, at once", "capability_tier": "for new work, at once", "max_risk": "for new work, at once", "slots": "for new work, at once", **dict.fromkeys(("project_roots", "project_git_hosts", "project_size_cap_mib", "workspace_estimate_default_bytes"), "for new work, at once"), "qualification_parallel": "next guided setup qualification step", "omp_executable": "agent-tool qualify", **dict.fromkeys(("model_watch_seconds", "environment_advance_request_hours", "assessment_run_timeout_seconds", "inference_slots", "workspace_root", "qualification_service_units"), "next dispatch cycle")}.get(row["key"], "next work"), row["takes_effect"])      # NF3e2a: the folder and tier keys apply at once; the dashboard addresses are read at controller start


    def test_plain_list_shows_every_setting(self) -> None:
        """The words name every key, not only the first LIST_LIMIT (the identity-provider guide checks api_allow_origins there)."""
        self.write({**BASE_CONFIG, "api_allow_origins": ["https://forge.example.test"]})
        text = render.render(("setup", "setting"), json.loads(json.dumps(setup_setting.listing(Settings.from_root(self.root)), default=str)))
        self.assertGreater(len(setup_setting.KEYS), render.LIST_LIMIT)
        for key in setup_setting.KEYS:
            self.assertIn(key, text)
        self.assertIn("- https://forge.example.test", text)
        self.assertNotIn("more; full list in the log", text)
        self.assertIn("Nothing was changed.", text)

    def test_plan_words_unchanged(self) -> None:
        """A change plan has no settings rows, so it keeps the generic words."""
        words = render.render(("setup", "setting"), {"status": "PLAN", "key": "worker_limit", "digest": "a" * 64})
        self.assertIn("Result of `forgecommand setup setting`:", words)


class Messages(unittest.TestCase):
    def test_the_old_messages_name_the_command(self) -> None:
        src = Path(setup_setting.__file__).parent
        for name, key in (("admin_policies.py", "worker_limit"), ("policy_cli.py", "worker_limit"), ("folder_import.py", "workspace_policy_profile"),
                          ("new_projects.py", "workspace_policy_profile"), ("doctor.py", "inference_utility_url")):
            self.assertIn(f"forgecommand setup setting {key} --set", (src / name).read_text(encoding="utf-8"), name)


if __name__ == "__main__":
    unittest.main()
