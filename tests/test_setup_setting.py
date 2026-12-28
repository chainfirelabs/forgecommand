"""NF3e1: the plain titles of the changeable settings and that every one applies without a restart (public seams only)."""
from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_setting
from forgecommand.config import Settings
from tests.test_fc_nofile_nf3a_setting import World
from tests.test_fc_nofile_nf3b_setting import endpoint
from tests.test_fc_nofile_nf3d1_repair import Repair


class SettingTitles(unittest.TestCase):
    def test_every_key_has_a_title_that_is_not_its_name(self) -> None:
        for name, key in setup_setting.KEYS.items():
            self.assertTrue(key.title and key.title != name and "_" not in key.title, name)
        self.assertEqual("Workers at the same time", setup_setting.KEYS["worker_limit"].title)
        self.assertEqual("Model server capability tiers", setup_setting.KEYS["capability_tier"].title)

    def test_only_trusted_proxies_and_the_https_listener_setting_wait_for_a_restart(self) -> None:
        self.assertTrue(all("no restart is needed" in key.effect for name, key in setup_setting.KEYS.items() if name not in {"trusted_proxies", "listener_strict_transport_security"}))
        self.assertEqual(setup_setting.RESTART_HTTPS, setup_setting.KEYS["listener_strict_transport_security"].effect)
        self.assertEqual(setup_setting.RESTART_NEEDED, setup_setting.KEYS["trusted_proxies"].effect)
        self.assertEqual(setup_setting.LIVE_BROWSER, setup_setting.KEYS["api_allow_origins"].effect)
        self.assertIn("api_allow_origins", setup_setting.LIVE_KEYS)
        self.assertIn("next browser request", setup_setting.LIVE_BROWSER)
        self.assertNotIn("new work", setup_setting.LIVE_BROWSER)
        self.assertFalse(hasattr(setup_setting, "restart_line"))


class DashboardAddressesPointEachInstallKindAtItsOwnStep(unittest.TestCase):
    """ECO-D-289: only a workstation install has the command; a container and Kubernetes install each have their own step."""

    def test_the_setting_words_name_one_step_per_install_kind(self) -> None:
        words = setup_setting.KEYS["api_allow_origins"].does
        self.assertIn("on a workstation install, run forgecommand setup api-listener --no-origins --plan", words)
        self.assertIn("in a container, unset FORGECOMMAND_API_ALLOW_ORIGIN in the compose environment and start again", words)
        self.assertIn("on Kubernetes, change the chart value listener.allowOrigins and run helm upgrade", words)
        self.assertNotIn("keep the listener on, run forgecommand setup api-listener", words)


class QualificationParallel(unittest.TestCase):
    def test_title_effect_and_range(self) -> None:
        key = setup_setting.KEYS["qualification_parallel"]
        self.assertEqual("Servers qualified at the same time", key.title)
        self.assertIn("guided setup qualification step", key.effect)
        self.assertNotEqual(setup_setting.LIVE_NOW, key.effect)
        for good in ("1", "2", "8"):
            self.assertEqual(int(good), setup_setting._qualification_parallel(None, {}, good))  # type: ignore[arg-type]
        for bad in ("0", "9", "-1", "two", "", "2.5"):
            with self.subTest(bad=bad), self.assertRaises(Exception) as caught:
                setup_setting._qualification_parallel(None, {}, bad)  # type: ignore[arg-type]
            self.assertIn("1 to 8", str(caught.exception))


class QualificationParallelRepair(Repair):
    def test_a_bad_value_is_dropped_and_the_file_loads_with_two(self) -> None:
        for bad in (9, "x"):
            with self.subTest(bad=bad):
                self.broken(qualification_parallel=bad)
                self.assertEqual(["qualification_parallel"], [item["section"] for item in self.plan_repair()["repairs"]])
                self.confirm_repair()
                self.assertNotIn("qualification_parallel", self.body())
                self.assertEqual(2, setup_setting.Settings.from_root(self.root).qualification_parallel)


class ListExamples(unittest.TestCase):
    def refusal(self, key: str) -> str:
        with self.assertRaises(Exception) as caught:
            setup_setting._list_plan(None, {}, key, None, None, None)  # type: ignore[arg-type]
        return str(caught.exception) + repr(getattr(caught.exception, "__dict__", ""))

    def test_the_origin_list_refusal_gives_an_origin_example_and_the_folder_lists_keep_a_folder(self) -> None:
        text = self.refusal("api_allow_origins")
        self.assertIn("--add http://example.test:3000", text)
        self.assertNotIn("/srv/example/shared", text)
        for key in ("directory_grant_roots", "writable_folders"):
            self.assertIn(f"{key} --add /srv/example/shared", self.refusal(key))


class NoHandEditKeys(World):
    """11s FC-NO-HAND-EDITS: the five settings that had no setter, each planned, confirmed, refused out of limits and cleared (the plan is the command's; the card reuses it)."""

    def setUp(self) -> None:
        super().setUp()
        self.write({**self.body(), "inference_primary_endpoint_id": "local-model", "inference_endpoints": {"schema_version": "1.0", "endpoints": [endpoint("local-model", "standard"), endpoint("second-model", "basic")]}})

    def confirm(self, key: str, *form: str) -> dict:
        plan = self.plan(key, *form)
        status, done = self.run_cli("setup", "setting", key, *form, "--confirm", plan["digest"])
        self.assertEqual((0, "SETTING_CHANGED"), (status, done["status"]), done)
        return done

    def test_the_two_sign_in_settings_plan_confirm_refuse_and_clear(self) -> None:
        self.assertFalse(setup_setting.Settings.from_root(self.root).listener_strict_transport_security)          # off by default
        self.assertEqual(30, setup_setting.Settings.from_root(self.root).remembered_sign_in_days)                  # 30 days unless changed
        self.confirm("listener_strict_transport_security", "--set", "true")
        self.assertIs(True, self.body()["listener_strict_transport_security"])
        self.assertTrue(setup_setting.Settings.from_root(self.root).listener_strict_transport_security)
        self.confirm("listener_strict_transport_security", "--clear")
        self.assertNotIn("listener_strict_transport_security", self.body())
        self.confirm("remembered_sign_in_days", "--set", "0")
        self.assertEqual(0, setup_setting.Settings.from_root(self.root).remembered_sign_in_days)
        for bad in ("31", "-1", "a month"):
            status, refused = self.run_cli("setup", "setting", "remembered_sign_in_days", "--set", bad)
            self.assertNotEqual(0, status, (bad, refused))
        self.confirm("remembered_sign_in_days", "--clear")
        self.assertEqual(30, setup_setting.Settings.from_root(self.root).remembered_sign_in_days)

    def test_scalar_keys_plan_confirm_and_clear(self) -> None:
        for key, good, field, default, words in (("model_watch_seconds", "600", 600, 300, "How often the model servers are checked"),
                                                 ("assessment_run_timeout_seconds", "3600", 3600, 21_600, "Longest an assessment run may take"),
                                                 ("environment_advance_request_hours", "48", 48, 24, "How long a requested start of environment parts stays valid"),      # FC-PX-9 W3
                                                 ("inference_slots", "4", 4, 2, "Model requests at the same time"),
                                                 ("workspace_root", "~/fc-11s-projects", "~/fc-11s-projects", None, "Folder for new projects")):
            with self.subTest(key=key):
                self.assertEqual(words, setup_setting.KEYS[key].title)
                self.assertIn("no restart is needed", setup_setting.KEYS[key].effect)
                self.assertNotEqual(setup_setting.LIVE_NOW, setup_setting.KEYS[key].effect)
                before = self.config.read_bytes()
                plan = self.plan(key, "--set", good)
                self.assertEqual(before, self.config.read_bytes())               # a plan writes nothing
                self.confirm(key, "--set", good)
                self.assertEqual(field, self.body()[key])
                self.assertTrue(plan["digest"])
                self.confirm(key, "--clear")
                self.assertNotIn(key, self.body())                               # cleared: the default applies
                if default is not None:
                    self.assertEqual(default, getattr(setup_setting.Settings.from_root(self.root), key))

    def test_out_of_limit_values_are_refused_in_words(self) -> None:
        for key, bad, limit in (("model_watch_seconds", "30", "60 to 3600"), ("model_watch_seconds", "7200", "60 to 3600"), ("model_watch_seconds", "soon", "whole number"),
                                ("assessment_run_timeout_seconds", "899", "900 to 172800"), ("assessment_run_timeout_seconds", "172801", "900 to 172800"),
                                ("environment_advance_request_hours", "0", "between 1 and 168"), ("environment_advance_request_hours", "169", "between 1 and 168"), ("environment_advance_request_hours", "a day", "whole number"),
                                ("inference_slots", "0", "1 to 64"), ("inference_slots", "65", "1 to 64"), ("inference_slots", "-1", "whole number"),
                                ("workspace_root", "relative/folder", "absolute"), ("workspace_root", "~", "dedicated projects folder")):
            with self.subTest(key=key, bad=bad):
                refused = self.refused("VALUE", key, "--set", bad)
                self.assertIn(limit, str(refused))
        self.assertEqual("PLAN", self.plan("model_watch_seconds", "--set", "0")["status"])     # 0 switches the check off: it is a plan, not a refusal

    def test_the_controller_root_cannot_be_the_projects_folder(self) -> None:
        refused = self.refused("VALUE", "workspace_root", "--set", str(self.root / "projects"))
        self.assertIn("dedicated projects folder", str(refused))

    def test_a_service_entry_is_cleared_for_one_endpoint_only(self) -> None:
        self.write({**self.body(), "qualification_service_units": {"local-model": {"unit": "model-a.service"}, "second-model": {"unit": "model-b.service", "system": True}}})
        listed = {row["key"]: row for row in setup_setting.listing(setup_setting.Settings.from_root(self.root))["settings"]}
        self.assertEqual({"local-model": "model-a.service", "second-model": "model-b.service (system service)"}, listed["qualification_service_units"]["current"])
        plan = self.plan("qualification_service_units", "--endpoint", "local-model", "--clear")
        self.assertEqual({"second-model": "model-b.service (system service)"}, plan["changes"]["qualification_service_units"]["after"])
        self.confirm("qualification_service_units", "--endpoint", "local-model", "--clear")
        self.assertEqual({"second-model": {"unit": "model-b.service", "system": True}}, self.body()["qualification_service_units"])
        self.confirm("qualification_service_units", "--endpoint", "second-model", "--clear")
        self.assertNotIn("qualification_service_units", self.body())               # the last entry removed: absent means none

    def test_service_refusals_name_what_to_do_and_write_nothing(self) -> None:
        self.write({**self.body(), "qualification_service_units": {"local-model": {"unit": "model-a.service"}}})
        for form, code, words in ((("--endpoint", "nowhere", "--clear"), "ENDPOINT", "There is no model server called"),
                                  (("--endpoint", "second-model", "--clear"), "ABSENT", "has no qualification service"),
                                  (("--clear",), "ENDPOINT", "none was named"),
                                  (("--endpoint", "local-model", "--set", "x.service"), "FORM", "can only be cleared")):
            with self.subTest(form=form):
                self.assertIn(words, str(self.refused(code, "qualification_service_units", *form)))

    def listed(self) -> dict:
        return {row["key"]: row for row in setup_setting.listing(setup_setting.Settings.from_root(self.root))["settings"]}

    def test_a_clearable_key_says_whether_it_is_written_so_clear_is_offered_only_then(self) -> None:
        clearable = [name for name, key in setup_setting.KEYS.items() if key.clearable]
        self.assertTrue(all(self.listed()[name]["written"] is False for name in clearable if name not in self.body()))
        self.assertEqual(300, self.listed()["model_watch_seconds"]["current"])          # the default is shown, but nothing is written to clear
        self.confirm("model_watch_seconds", "--set", "300")
        self.assertIs(True, self.listed()["model_watch_seconds"]["written"])            # written, even at the default's value: clearing tidies the file
        self.confirm("model_watch_seconds", "--clear")
        self.assertIs(False, self.listed()["model_watch_seconds"]["written"])
        self.write({**self.body(), setup_setting.LEGACY_SETTINGS_KEYS["utility_url"]: "http://127.0.0.1:9/v1"})
        self.assertIs(True, self.listed()["inference_utility_url"]["written"])          # the older spelling counts: Clear removes it too
        self.assertNotIn("written", self.listed()["worker_limit"])                      # only clearable keys carry it

    def test_an_unreadable_file_keeps_clear_offered(self) -> None:
        self.assertTrue(setup_setting._is_written("model_watch_seconds", None))

    def test_the_utility_address_is_not_touched_by_clearing_another_key(self) -> None:
        self.write({**self.body(), "inference_slots": 3, "inference_utility_url": "http://127.0.0.1:9/v1"})
        self.confirm("inference_slots", "--clear")
        self.assertEqual("http://127.0.0.1:9/v1", self.body()["inference_utility_url"])


class AgentToolSettings(World):
    def setUp(self) -> None:
        super().setUp()
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.tools = Path(scratch.name)
        self.program = self.tools / "bin" / "agent-tool"
        self.program.parent.mkdir()
        self.program.write_text("#!/bin/sh\n")
        self.program.chmod(0o755)
        self.folder = self.tools / "agent-config"
        self.folder.mkdir()

    def change(self, key: str, value: str) -> dict:
        plan = self.plan(key, "--set", value)
        status, done = self.run_cli("setup", "setting", key, "--set", value, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        return plan

    def test_program_is_changed_and_read_back(self) -> None:
        plan = self.change("omp_executable", str(self.program))
        self.assertIn("agent-tool qualify", plan["takes_effect"])
        self.assertIn("agent-tool activate", plan["takes_effect"])
        self.assertEqual(str(self.program), self.body()["omp_executable"])
        self.assertEqual(str(self.program), Settings.from_root(self.root).omp_executable)

    def test_folder_is_changed_and_read_back(self) -> None:
        plan = self.change("omp_configuration_root", str(self.folder))
        self.assertEqual(setup_setting.LIVE_NEXT_WORK, plan["takes_effect"])
        self.assertEqual(str(self.folder), self.body()["omp_configuration_root"])
        self.assertEqual(self.folder.resolve(), Settings.from_root(self.root).omp_configuration_root)

    def test_refusals_change_nothing(self) -> None:
        plain = self.tools / "plain"
        plain.write_text("x")
        plain.chmod(stat.S_IRUSR | stat.S_IWUSR)
        cases = (
            ("omp_executable", "bin/agent-tool"), ("omp_executable", str(self.tools / "absent")), ("omp_executable", str(plain)),
            ("omp_executable", str(self.tools / "bin")),
            ("omp_configuration_root", "agent-config"), ("omp_configuration_root", str(plain)), ("omp_configuration_root", str(self.tools / "absent")),
        )
        for key, value in cases:
            with self.subTest(key=key, value=value):
                self.refused("VALUE", key, "--set", value)
        refusal = self.refused("VALUE", "omp_configuration_root", "--set", str(self.tools / "absent"))
        self.assertIn("create the folder yourself", str(refusal))
        self.assertTrue(os.path.isdir(self.folder) and not (self.tools / "absent").exists())

    def test_not_clearable_and_listed(self) -> None:
        self.refused("CLEAR", "omp_executable", "--clear")
        status, result = self.run_cli("setup", "setting", "list")
        self.assertEqual(0, status, result)
        listed = {row["key"]: row for row in result["settings"]}
        self.assertEqual("/opt/test/bin/omp", listed["omp_executable"]["current"])
        self.assertIn("omp_configuration_root", listed)


if __name__ == "__main__":
    unittest.main()
