"""``setup setting repair`` (FC-NOFILE NF3d1): a controller.json that does not load is repaired by plan and confirm; a temporary root, no network, no live controller."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from forgecommand.config import Settings
from forgecommand.errors import ConfigurationError
from tests.test_fc_nofile_nf3a_setting import World


class Repair(World):
    def setUp(self) -> None:
        super().setUp()
        shared = tempfile.TemporaryDirectory()
        self.addCleanup(shared.cleanup)
        self.base = Path(shared.name)
        self.good, self.good2 = self.base / "good", self.base / "good2"
        for item in (self.good, self.good2):
            item.mkdir()
        self.missing = str(self.base / "missing")

    def broken(self, **extra: object) -> dict:
        body = {**self.body(), **extra}
        self.write(body)
        with self.assertRaises(ConfigurationError):
            Settings.from_root(self.root)
        return body

    def repair(self, *form: str) -> tuple[int, dict]:
        return self.run_cli("setup", "setting", "repair", *form)

    def plan_repair(self) -> dict:
        status, plan = self.repair()
        self.assertEqual(4, status, plan)
        self.assertEqual("PLAN", plan["status"])
        return plan

    def confirm_repair(self) -> dict:
        plan = self.plan_repair()
        status, done = self.repair("--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual("SETTING_REPAIRED", done["status"])
        Settings.from_root(self.root)
        return done


class Sections(Repair):
    def test_directory_grant_roots_drops_only_the_bad_entry(self) -> None:
        self.broken(directory_grant_roots=[str(self.good), self.missing, str(self.good2)])
        plan = self.plan_repair()
        self.assertEqual(["directory_grant_roots"], [item["section"] for item in plan["repairs"]])
        self.assertIn(self.missing, plan["repairs"][0]["dropped"])
        self.assertTrue(plan["repairs"][0]["reason"])
        self.confirm_repair()
        self.assertEqual([str(self.good), str(self.good2)], self.body()["directory_grant_roots"])

    def test_writable_folders_drops_only_the_bad_entry(self) -> None:
        self.broken(writable_folders=[{"path": str(self.good), "account": None}, {"path": self.missing, "account": "a1"}, {"path": str(self.good2), "account": "a2"}])
        plan = self.plan_repair()
        self.assertEqual(["writable_folders"], [item["section"] for item in plan["repairs"]])
        self.confirm_repair()
        self.assertEqual([str(self.good), str(self.good2)], [item["path"] for item in self.body()["writable_folders"]])

    def test_review_adapter_is_removed(self) -> None:
        self.broken(environment_review_adapter={"schema_version": "9", "enabled": True})
        self.assertEqual("environment_review_adapter", self.plan_repair()["repairs"][0]["section"])
        self.confirm_repair()
        self.assertNotIn("environment_review_adapter", self.body())

    def test_network_policy_is_removed_and_the_plan_says_what_it_means(self) -> None:
        self.broken(inference_network_policy={"private_targets": []})
        plan = self.plan_repair()
        self.assertIn("setup endpoint add --private-target", plan["repairs"][0]["effect"])
        self.confirm_repair()
        self.assertNotIn("inference_network_policy", self.body())

    def test_utility_settings_are_removed(self) -> None:
        self.broken(inference_utility_url="http://192.0.2.9:9/v1", inference_utility_enabled="yes")
        self.assertEqual({"inference_utility_url", "inference_utility_enabled"}, {item["section"] for item in self.plan_repair()["repairs"]})
        self.confirm_repair()
        self.assertNotIn("inference_utility_url", self.body())
        self.assertNotIn("inference_utility_enabled", self.body())

    def test_other_sections_are_never_touched(self) -> None:
        self.broken(worker_limit=3, directory_grant_roots=[self.missing], inference_utility_url="http://127.0.0.1:9/v1")
        self.confirm_repair()
        body = self.body()
        self.assertEqual(3, body["worker_limit"])
        self.assertEqual("http://127.0.0.1:9/v1", body["inference_utility_url"])
        self.assertEqual([], body["directory_grant_roots"])


class Conflicts(Repair):
    def test_a_list_that_is_not_a_list_is_reset(self) -> None:
        self.broken(writable_folders="x", directory_grant_roots={"a": 1})
        plan = self.plan_repair()
        self.assertEqual({"writable_folders", "directory_grant_roots"}, {item["section"] for item in plan["repairs"]})
        self.assertTrue(all(item["dropped"] == "the whole section" and item["reason"] for item in plan["repairs"]))
        self.confirm_repair()
        self.assertEqual([], self.body()["writable_folders"])
        self.assertEqual([], self.body()["directory_grant_roots"])

    def test_an_overlapping_later_entry_is_dropped_with_its_original_index(self) -> None:
        inner = self.good / "inner"
        inner.mkdir()
        self.broken(writable_folders=[{"path": self.missing, "account": "a0"}, {"path": str(self.good), "account": "a1"}, {"path": str(inner), "account": "a2"}],
                    directory_grant_roots=[str(self.good), str(self.good)])
        plan = self.plan_repair()
        by = {item["section"]: item for item in plan["repairs"]}
        self.assertEqual(2, sum(1 for item in plan["repairs"] if item["section"] == "writable_folders"))
        overlap = [item for item in plan["repairs"] if item["section"] == "writable_folders" and "inner" in item["dropped"]][0]
        self.assertIn("writable_folders[2]", overlap["reason"])
        self.assertIn("directory_grant_roots[1]", by["directory_grant_roots"]["reason"])
        self.confirm_repair()
        self.assertEqual([str(self.good)], [item["path"] for item in self.body()["writable_folders"]])
        self.assertEqual([str(self.good)], self.body()["directory_grant_roots"])


class Flow(Repair):
    def test_plan_writes_nothing(self) -> None:
        self.broken(directory_grant_roots=[self.missing])
        before = self.config.read_bytes()
        self.plan_repair()
        self.assertEqual(before, self.config.read_bytes())
        self.assertFalse((self.root / "state").exists() and any((self.root / "state").rglob("setting-change*")))

    def test_confirm_keeps_a_backup_in_a_setting_change_record(self) -> None:
        self.broken(directory_grant_roots=[self.missing])
        before = self.config.read_bytes()
        done = self.confirm_repair()
        backup = Path(done["backup"])
        self.assertEqual(before, backup.read_bytes())
        self.assertIn("setting-change", str(backup.parent.parent))
        self.assertTrue(Path(done["record"]).is_file())

    def test_stale_digest_is_refused(self) -> None:
        self.broken(directory_grant_roots=[self.missing])
        plan = self.plan_repair()
        self.assertEqual(1, self.repair("--confirm", "0" * 64)[0])
        before = self.config.read_bytes()
        self.write({**self.body(), "writable_folders": [{"path": self.missing, "account": None}]})
        changed = self.config.read_bytes()
        status, result = self.repair("--confirm", plan["digest"])
        self.assertEqual(1, status)
        self.assertEqual("SETUP_SETTING_PLAN_STALE", result["error"]["code"])
        self.assertNotEqual(before, changed)
        self.assertEqual(changed, self.config.read_bytes())

    def test_a_loading_file_is_no_change(self) -> None:
        before = self.config.read_bytes()
        status, result = self.repair()
        self.assertEqual(0, status)
        self.assertEqual("NO_CHANGE", result["status"])
        self.assertEqual(before, self.config.read_bytes())

    def test_a_plan_that_still_does_not_load_is_refused(self) -> None:
        body = self.broken(directory_grant_roots=[self.missing])
        self.write({**body, "rollout_mode": "nonsense"})
        before = self.config.read_bytes()
        status, result = self.repair()
        self.assertEqual(1, status)
        self.assertEqual("SETUP_SETTING_REMAINING", result["error"]["code"])
        self.assertIn("rollout_mode", result["error"]["message"] + result["error"].get("why", ""))
        self.assertEqual(before, self.config.read_bytes())

    def test_a_file_that_is_not_an_object_is_refused_unchanged(self) -> None:
        self.config.write_text("[1, 2]\n")
        before = self.config.read_bytes()
        status, result = self.repair()
        self.assertEqual(1, status)
        self.assertIn("CONFIG_UNREADABLE", result["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())

    def test_repair_takes_no_value(self) -> None:
        status, result = self.repair("--set", "3")
        self.assertEqual(1, status)
        self.assertEqual("SETUP_SETTING_FORM", result["error"]["code"])


if __name__ == "__main__":
    unittest.main()
