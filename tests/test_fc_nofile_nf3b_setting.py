"""``setup setting`` (FC-NOFILE NF3b): the two folder lists (--add/--remove) and the per-endpoint capability_tier; temporary roots, no network, no live controller."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_setting
from forgecommand.config import Settings
from tests.test_fc_nofile_nf3a_setting import BASE_CONFIG, World


def endpoint(endpoint_id: str, tier: str) -> dict:
    return {"endpoint_id": endpoint_id, "url": "http://127.0.0.1:9/v1", "harness": "h", "model_identity": "m/x", "served_model_id": "x", "model_roles": ["implementation"],
            "context_capacity": 8192, "slots": 1, "capability_tier": tier, "cost_rank": 1, "max_risk": "LOW", "optional": False}


class Folders(World):
    def setUp(self) -> None:
        super().setUp()
        self.shared = tempfile.TemporaryDirectory()
        self.addCleanup(self.shared.cleanup)
        self.base = Path(self.shared.name)
        self.one, self.two = self.base / "one", self.base / "two"
        for item in (self.one, self.two, self.base / ".hidden"):
            item.mkdir()

    def confirm(self, key: str, *form: str) -> dict:
        plan = self.plan(key, *form)
        status, done = self.run_cli("setup", "setting", key, *form, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual("SETTING_CHANGED", done["status"])
        return done


class PerKey(Folders):
    def test_root_values(self) -> None:
        self.plan("directory_grant_roots", "--add", str(self.one))
        self.refused("VALUE", "directory_grant_roots", "--add", "relative/dir")
        self.refused("VALUE", "directory_grant_roots", "--add", str(self.base / "missing"))
        self.refused("VALUE", "directory_grant_roots", "--add", "/usr/share")
        self.refused("VALUE", "directory_grant_roots", "--add", str(self.root))      # the controller's own root

    def test_writable_values(self) -> None:
        self.plan("writable_folders", "--add", str(self.one), "--account", "acct-1")
        self.plan("writable_folders", "--add", str(self.one), "--account", "none")
        self.refused("VALUE", "writable_folders", "--add", "relative/dir", "--account", "none")
        self.refused("VALUE", "writable_folders", "--add", str(self.base / "missing"), "--account", "none")
        hidden = self.refused("VALUE", "writable_folders", "--add", str(self.base / ".hidden"), "--account", "none")
        self.assertIn("dot", hidden["error"]["message"] + hidden["error"].get("why", ""))
        self.refused("ACCOUNT", "writable_folders", "--add", str(self.one))
        self.refused("VALUE", "writable_folders", "--add", str(self.one), "--account", "bad\x07id")

    def test_overlapping_writable_folder_is_refused(self) -> None:
        self.confirm("writable_folders", "--add", str(self.one), "--account", "none")
        (self.one / "inner").mkdir()
        self.refused("VALUE", "writable_folders", "--add", str(self.one / "inner"), "--account", "none")

    def test_same_path_other_account_is_refused(self) -> None:
        self.confirm("writable_folders", "--add", str(self.one), "--account", "a1")
        self.refused("EXISTS", "writable_folders", "--add", str(self.one), "--account", "a2")

    def test_form_errors(self) -> None:
        self.refused("FORM", "directory_grant_roots", "--set", str(self.one))
        self.refused("FORM", "directory_grant_roots")
        self.refused("FORM", "directory_grant_roots", "--add", str(self.one), "--remove", str(self.one))
        self.refused("FORM", "directory_grant_roots", "--add", str(self.one), "--account", "x")
        self.refused("FORM", "worker_limit", "--add", "3")
        self.refused("FORM", "worker_limit", "--set", "3", "--endpoint", "e")


class AddRemove(Folders):
    def test_roots_round_trip(self) -> None:
        done = self.confirm("directory_grant_roots", "--add", str(self.one))
        self.assertEqual([str(self.one)], self.body()["directory_grant_roots"])
        self.assertIn("restart", done["next"][0])
        self.confirm("directory_grant_roots", "--add", str(self.two))
        self.assertEqual([str(self.one), str(self.two)], Settings.from_root(self.root).directory_grant_roots and list(Settings.from_root(self.root).directory_grant_roots))
        self.confirm("directory_grant_roots", "--remove", str(self.one))
        self.assertEqual([str(self.two)], self.body()["directory_grant_roots"])
        self.confirm("directory_grant_roots", "--remove", str(self.two))
        self.assertEqual([], self.body()["directory_grant_roots"])

    def test_writable_round_trip(self) -> None:
        self.confirm("writable_folders", "--add", str(self.one), "--account", "acct-1")
        self.confirm("writable_folders", "--add", str(self.two), "--account", "none")
        self.assertEqual([{"path": str(self.one), "account": "acct-1"}, {"path": str(self.two), "account": None}], self.body()["writable_folders"])
        loaded = Settings.from_root(self.root)
        self.assertEqual([(str(self.one), "acct-1"), (str(self.two), None)], [(item.path, item.account) for item in loaded.writable_folders])
        self.confirm("writable_folders", "--remove", str(self.one))
        self.assertEqual([{"path": str(self.two), "account": None}], self.body()["writable_folders"])

    def test_duplicate_add_is_no_change(self) -> None:
        self.confirm("directory_grant_roots", "--add", str(self.one))
        before = self.config.read_bytes()
        status, result = self.run_cli("setup", "setting", "directory_grant_roots", "--add", str(self.one))
        self.assertEqual((0, "NO_CHANGE"), (status, result["status"]))
        self.assertEqual(before, self.config.read_bytes())
        self.confirm("writable_folders", "--add", str(self.two), "--account", "none")
        status, result = self.run_cli("setup", "setting", "writable_folders", "--add", str(self.two), "--account", "none")
        self.assertEqual((0, "NO_CHANGE"), (status, result["status"]))

    def test_absent_remove_is_refused(self) -> None:
        self.refused("ABSENT", "directory_grant_roots", "--remove", str(self.one))
        self.confirm("writable_folders", "--add", str(self.two), "--account", "none")
        result = self.refused("ABSENT", "writable_folders", "--remove", str(self.one))
        self.assertIn(str(self.two), result["error"]["message"] + result["error"].get("why", ""))

    def test_plan_writes_nothing_and_names_the_command(self) -> None:
        before = self.config.read_bytes()
        plan = self.plan("writable_folders", "--add", str(self.one), "--account", "none")
        self.assertEqual(before, self.config.read_bytes())
        self.assertIn("--account none", plan["next"][0])
        self.assertIn("no restart is needed", plan["takes_effect"])

    def test_stale_digest_is_refused(self) -> None:
        plan = self.plan("directory_grant_roots", "--add", str(self.one))
        before = self.config.read_bytes()
        status, result = self.run_cli("setup", "setting", "directory_grant_roots", "--add", str(self.two), "--confirm", plan["digest"])
        self.assertEqual(1, status)
        self.assertEqual("SETUP_SETTING_PLAN_STALE", result["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())

    def test_planned_lists_are_checked_by_the_loaders(self) -> None:
        calls = []
        real_roots, real_load = setup_setting.dg.load_roots, setup_setting.wf.load
        setup_setting.dg.load_roots = lambda *a, **k: calls.append("roots") or real_roots(*a, **k)
        setup_setting.wf.load = lambda *a, **k: calls.append("folders") or real_load(*a, **k)
        self.addCleanup(setattr, setup_setting.dg, "load_roots", real_roots)
        self.addCleanup(setattr, setup_setting.wf, "load", real_load)
        self.plan("directory_grant_roots", "--add", str(self.one))
        self.plan("writable_folders", "--add", str(self.one), "--account", "none")
        self.assertIn("roots", calls)
        self.assertIn("folders", calls)


class Tier(World):
    def setUp(self) -> None:
        super().setUp()
        self.write({**BASE_CONFIG, "inference_primary_endpoint_id": "model-a", "inference_endpoints": {"schema_version": "1.0", "endpoints": [endpoint("model-a", "luna"), endpoint("model-b", "standard")]}})

    def test_set_tier_round_trip(self) -> None:
        plan = self.plan("capability_tier", "--endpoint", "model-b", "--set", "advanced")
        self.assertEqual({"model-a": "basic", "model-b": "standard"}, plan["changes"]["capability_tier"]["before"])
        self.assertEqual({"model-a": "basic", "model-b": "advanced"}, plan["changes"]["capability_tier"]["after"])
        self.assertIn("--endpoint model-b", plan["next"][0])
        status, done = self.run_cli("setup", "setting", "capability_tier", "--endpoint", "model-b", "--set", "advanced", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        tiers = {item["endpoint_id"]: item["capability_tier"] for item in self.body()["inference_endpoints"]["endpoints"]}
        self.assertEqual({"model-a": "luna", "model-b": "advanced"}, tiers)
        self.assertEqual("advanced", Settings.from_root(self.root).endpoint("model-b").capability_tier)
        self.assertIn("no restart is needed", done["takes_effect"])

    def test_legacy_tier_is_rewritten_to_the_new_name(self) -> None:
        plan = self.plan("capability_tier", "--endpoint", "model-a", "--set", "basic")      # same tier by meaning, but the file still holds the old spelling
        status, _done = self.run_cli("setup", "setting", "capability_tier", "--endpoint", "model-a", "--set", "basic", "--confirm", plan["digest"])
        self.assertEqual(0, status)
        self.assertEqual("basic", self.body()["inference_endpoints"]["endpoints"][0]["capability_tier"])
        self.assertIsNone(Settings.from_root(self.root).endpoint("model-a").declared_tier)
        self.plan("capability_tier", "--endpoint", "model-b", "--set", "terra")
        status, plan = self.run_cli("setup", "setting", "capability_tier", "--endpoint", "model-b", "--set", "terra")
        self.assertEqual("advanced", plan["changes"]["capability_tier"]["after"]["model-b"])

    def test_same_tier_in_current_name_is_no_change(self) -> None:
        status, result = self.run_cli("setup", "setting", "capability_tier", "--endpoint", "model-b", "--set", "standard")
        self.assertEqual((0, "NO_CHANGE"), (status, result["status"]))

    def test_refusals(self) -> None:
        unknown = self.refused("ENDPOINT", "capability_tier", "--endpoint", "nope", "--set", "basic")
        self.assertIn("model-a", unknown["error"]["message"] + unknown["error"].get("why", "") + unknown["error"].get("next", ""))
        self.refused("ENDPOINT", "capability_tier", "--set", "basic")
        self.refused("VALUE", "capability_tier", "--endpoint", "model-a", "--set", "gold")
        self.refused("FORM", "capability_tier", "--endpoint", "model-a")

    def test_no_pool_in_a_legacy_file(self) -> None:
        self.write(BASE_CONFIG)
        self.refused("ENDPOINT", "capability_tier", "--endpoint", "model-a", "--set", "basic")

    def test_slots_plan_then_confirm_changes_one_server_and_dispatch_reads_it(self) -> None:
        plan = self.plan("slots", "--endpoint", "model-b", "--set", "3")
        self.assertEqual({"model-a": 1, "model-b": 1}, plan["changes"]["slots"]["before"])
        self.assertEqual({"model-a": 1, "model-b": 3}, plan["changes"]["slots"]["after"])
        self.assertIn("--endpoint model-b", plan["next"][0])
        status, stale = self.run_cli("setup", "setting", "slots", "--endpoint", "model-b", "--set", "4", "--confirm", plan["digest"])
        self.assertEqual(1, status, stale)
        status, done = self.run_cli("setup", "setting", "slots", "--endpoint", "model-b", "--set", "3", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual({"model-a": 1, "model-b": 3}, {item["endpoint_id"]: item["slots"] for item in self.body()["inference_endpoints"]["endpoints"]})
        self.assertEqual(3, Settings.from_root(self.root).endpoint("model-b").slots)
        self.assertIn("no restart is needed", done["takes_effect"])

    def test_slots_refusals_change_nothing(self) -> None:
        for value in ("0", "-1", "two", "1.5", ""):
            self.refused("VALUE", "slots", "--endpoint", "model-a", "--set", value)
        self.refused("ENDPOINT", "slots", "--set", "2")
        self.refused("ENDPOINT", "slots", "--endpoint", "nope", "--set", "2")


class Listing(Folders):
    def test_list_shows_new_keys(self) -> None:
        self.confirm("directory_grant_roots", "--add", str(self.one))
        self.confirm("writable_folders", "--add", str(self.two), "--account", "none")
        status, result = self.run_cli("setup", "setting", "list")
        self.assertEqual(0, status)
        rows = {row["key"]: row for row in result["settings"]}
        self.assertEqual(list(setup_setting.KEYS), list(rows))
        self.assertEqual([str(self.one)], rows["directory_grant_roots"]["current"])
        self.assertEqual([{"path": str(self.two), "account": None}], rows["writable_folders"]["current"])
        self.assertEqual({}, rows["capability_tier"]["current"])
        self.assertIn("a running step keeps what it started with", rows["writable_folders"]["takes_effect"])

    def test_list_shows_tier_per_endpoint(self) -> None:
        self.write({**BASE_CONFIG, "inference_primary_endpoint_id": "model-a", "inference_endpoints": {"schema_version": "1.0", "endpoints": [endpoint("model-a", "sol")]}})
        _status, result = self.run_cli("setup", "setting", "list")
        self.assertEqual({"model-a": "standard"}, {row["key"]: row for row in result["settings"]}["capability_tier"]["current"])


if __name__ == "__main__":
    unittest.main()
