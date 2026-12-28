"""``setup restore`` (FC-NOFILE NF3d2a): a damaged controller.json or repositories.json is put back from a verified saved copy; temporary roots, no network, no live controller."""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from unittest.mock import patch

from forgecommand import model_change as mc
from forgecommand import setup_restore
from forgecommand.config import Settings
from forgecommand.controller_lock import acquire_controller_lock
from tests.test_fc_nofile_nf3a_setting import World as ControllerWorld
from tests.test_repo_add_confirm import World as RepoWorld
from tests.test_repo_add_confirm import make_checkout
from tests.test_setup_endpoint import World as EndpointWorld


class Controller(ControllerWorld):
    def change(self, value: str) -> None:
        plan = self.plan("worker_limit", "--set", value)
        status, done = self.run_cli("setup", "setting", "worker_limit", "--set", value, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)

    def restore(self, *form: str) -> tuple[int, dict]:
        return self.run_cli("setup", "restore", "controller", *form)

    def runtime(self) -> Path:
        return self.root / ".runtime"

    def plan_restore(self, *form: str) -> dict:
        status, plan = self.restore(*form)
        self.assertEqual(4, status, plan)
        self.assertEqual("PLAN", plan["status"])
        return plan

    def folders(self, word: str) -> list[Path]:
        return sorted((self.runtime() / word).iterdir())


class Choosing(Controller):
    def setUp(self) -> None:
        super().setUp()
        self.original = self.config.read_bytes()
        self.change("3")
        self.after_first = self.config.read_bytes()
        self.change("4")
        self.config.write_text("{not json")

    def test_newest_loading_copy_is_chosen_and_plan_states_what_it_is(self) -> None:
        plan = self.plan_restore()
        self.assertEqual(2, len(plan["copies"]))
        self.assertEqual(plan["copies"][0]["name"], plan["chosen"]["name"])
        self.assertEqual("a setting change", plan["chosen"]["preceded"])
        self.assertIn("Changes made after that are not in it", plan["note"])
        self.assertEqual("{not json", self.config.read_text())      # a plan writes nothing
        status, done = self.restore("--confirm", plan["digest"], "--reason", "test")
        self.assertEqual(0, status, done)
        self.assertEqual("RESTORED", done["status"])
        self.assertEqual(self.after_first, self.config.read_bytes())
        self.assertEqual(b"{not json", Path(done["damaged_copy"]).read_bytes())
        record = json.loads(Path(done["record"]).read_text())
        self.assertEqual("test", record["inputs"]["reason"])
        self.assertEqual(1, len(self.folders("config-restore")))
        Settings.from_root(self.root)

    def test_second_run_is_no_change(self) -> None:
        plan = self.plan_restore()
        self.assertEqual(0, self.restore("--confirm", plan["digest"])[0])
        status, again = self.restore()
        self.assertEqual((0, "NO_CHANGE"), (status, again["status"]))
        self.assertEqual(1, len(self.folders("config-restore")))

    def test_loading_file_is_no_change_and_nothing_is_written(self) -> None:
        self.config.write_bytes(self.original)
        status, result = self.restore()
        self.assertEqual((0, "NO_CHANGE"), (status, result["status"]))
        self.assertFalse((self.runtime() / "config-restore").exists())

    def test_unverified_copy_is_ignored(self) -> None:
        newest = self.folders("setting-change")[-1]
        (newest / "controller.json.before").write_text('{"rollout_mode": "SHADOW"}')      # no longer matches the record's digest
        plan = self.plan_restore()
        self.assertEqual([f"setting-change/{self.folders('setting-change')[0].name}"], [item["name"] for item in plan["copies"]])
        self.assertEqual(plan["copies"][0]["name"], plan["chosen"]["name"])
        self.assertEqual(self.original, (self.folders("setting-change")[0] / "controller.json.before").read_bytes())

    def test_backup_choice_and_refusals(self) -> None:
        names = [item["name"] for item in self.plan_restore()["copies"]]
        oldest = names[-1]
        plan = self.plan_restore("--backup", oldest)
        self.assertEqual(oldest, plan["chosen"]["name"])
        self.assertEqual(0, self.restore("--backup", oldest, "--confirm", plan["digest"])[0])
        self.assertEqual(self.original, self.config.read_bytes())
        self.config.write_text("{not json")
        status, result = self.restore("--backup", "setting-change/nope")
        self.assertEqual(1, status)
        self.assertEqual("SETUP_RESTORE_BACKUP_UNKNOWN", result["error"]["code"])
        self.assertEqual("{not json", self.config.read_text())

    def test_a_copy_that_does_not_load_is_refused_when_named_and_skipped_otherwise(self) -> None:
        newest = self.folders("setting-change")[-1]
        bad = b'{"rollout_mode": "NOPE"}\n'
        (newest / "controller.json.before").write_bytes(bad)
        record = json.loads((newest / "record.json").read_text())
        record["before_sha256"] = setup_restore.se._sha(bad)
        (newest / "record.json").write_text(json.dumps(record))
        plan = self.plan_restore()
        self.assertFalse(plan["copies"][0]["loads"])
        self.assertNotEqual(f"setting-change/{newest.name}", plan["chosen"]["name"])
        status, result = self.restore("--backup", f"setting-change/{newest.name}")
        self.assertEqual("SETUP_RESTORE_BACKUP_NOT_LOADING", result["error"]["code"])

    def test_stale_digest_is_refused(self) -> None:
        plan = self.plan_restore()
        self.config.write_text("[1]")
        status, result = self.restore("--confirm", plan["digest"])
        self.assertEqual(1, status)
        self.assertEqual("SETUP_RESTORE_PLAN_STALE", result["error"]["code"])
        self.assertEqual("[1]", self.config.read_text())
        self.assertFalse((self.runtime() / "config-restore").exists())

    def test_put_back_when_the_restored_file_fails_the_load_check(self) -> None:
        plan = self.plan_restore()
        seen: dict[str, bool] = {}
        real_replace, real_loads = mc.replace_config, setup_restore._loads

        def replace(*args: object) -> None:
            real_replace(*args)
            seen["written"] = True

        def loads(kind: object, root: object, data: bytes) -> str | None:
            return "forced failure" if seen.get("written") else real_loads(kind, root, data)

        with patch.object(setup_restore.mc, "replace_config", replace), patch.object(setup_restore, "_loads", loads):
            status, result = self.restore("--confirm", plan["digest"])
        self.assertEqual(1, status)
        self.assertEqual("SETUP_RESTORE_WRITE_CHECK", result["error"]["code"])
        self.assertEqual("{not json", self.config.read_text())

    def test_link_is_refused(self) -> None:
        target = self.root / "real.json"
        shutil.move(self.config, target)
        os.symlink(target, self.config)
        status, result = self.restore()
        self.assertEqual("SETUP_RESTORE_NOT_REGULAR", result["error"]["code"])


class Damage(Controller):
    def test_not_an_object_is_restored_and_kept(self) -> None:
        self.change("3")
        self.config.write_text("[1, 2]\n")
        plan = self.plan_restore()
        status, done = self.restore("--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual(b"[1, 2]\n", Path(done["damaged_copy"]).read_bytes())

    def test_missing_file_is_restored_with_nothing_to_keep(self) -> None:
        self.change("3")
        self.config.unlink()
        plan = self.plan_restore()
        self.assertEqual("missing", plan["file_state"])
        status, done = self.restore("--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertIsNone(done["damaged_copy"])
        Settings.from_root(self.root)

    def test_no_copy_is_no_backup_naming_the_full_restore(self) -> None:
        self.config.write_text("{not json")
        status, result = self.restore()
        self.assertEqual((1, "NO_BACKUP"), (status, result["status"]))
        self.assertIn("forgecommand restore", result["next"][0])
        self.assertEqual("{not json", self.config.read_text())
        self.assertFalse((self.root / ".runtime" / "config-restore").exists())

    def test_bad_digest_form(self) -> None:
        self.config.write_text("{not json")
        status, result = self.restore("--confirm", "abc")
        self.assertEqual("SETUP_RESTORE_DIGEST", result["error"]["code"])


class Messages(Controller):
    def test_unparseable_and_non_object_name_the_restore_command(self) -> None:
        for text in ("{not json", "[1]"):
            self.config.write_text(text)
            status, result = self.run_cli("setup", "setting", "worker_limit", "--set", "3")
            self.assertEqual(1, status, result)
            self.assertIn("forgecommand setup restore controller", result["error"]["message"])
            with self.assertRaises(mc.ModelChangeRefusal) as caught:
                mc.read_config(self.config)
            self.assertIn("forgecommand setup restore controller", str(caught.exception))
            self.assertNotIn("repair config", str(caught.exception))


class EndpointRemove(EndpointWorld):
    """NF3d3c: the copy made before ``setup endpoint remove`` is listed and restorable like the other controller.json copies."""
    def setUp(self) -> None:
        super().setUp()
        for endpoint_id, port in (("first-model", 9101), ("second-model", 9102)):
            status, result = self.plan_then_confirm(endpoint_id, f"http://127.0.0.1:{port}/v1")
            self.assertEqual(0, status, result)
        self.original = self.config.read_bytes()
        _status, plan = self.run_cli("setup", "endpoint", "remove", "second-model", "--plan")
        status, done = self.run_cli("setup", "endpoint", "remove", "second-model", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.config.write_text("{not json")

    def folder(self) -> Path:
        return sorted((self.root / ".runtime" / "endpoint-remove").iterdir())[-1]

    def test_the_copy_is_listed_by_what_it_preceded_and_restores_the_file(self) -> None:
        status, plan = self.run_cli("setup", "restore", "controller")
        self.assertEqual(4, status, plan)
        self.assertEqual("retiring a model server", plan["chosen"]["preceded"])
        self.assertIn(f"endpoint-remove/{self.folder().name}", [item["name"] for item in plan["copies"]])
        status, done = self.run_cli("setup", "restore", "controller", "--backup", f"endpoint-remove/{self.folder().name}", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual(self.original, self.config.read_bytes())

    def test_a_tampered_copy_is_ignored(self) -> None:
        (self.folder() / "controller.json.before").write_text('{"rollout_mode": "SHADOW"}')
        status, plan = self.run_cli("setup", "restore", "controller")
        self.assertEqual(4, status, plan)
        self.assertNotIn(f"endpoint-remove/{self.folder().name}", [item["name"] for item in plan["copies"]])


class Repositories(RepoWorld):
    def setUp(self) -> None:
        super().setUp()
        self.two = make_checkout(self.checkouts, "beta")
        for path in (self.one, self.two):
            digest = self.plan(path)["digest"]
            self.assertEqual(0, self.confirm(digest, path)[0])
        self.good = self.registry.read_bytes()
        self.three = make_checkout(self.checkouts, "gamma")
        self.after_first = None

    def restore(self, *form: str) -> tuple[int, dict]:
        return self.run_cli("setup", "restore", "repositories", *form)

    def test_unknown_fields_are_restored_under_the_lock(self) -> None:
        body = json.loads(self.good)
        next(iter(body["repositories"].values()))["surprise"] = 1
        self.registry.write_text(json.dumps(body))
        status, refused = self.run_cli("repo", "add", str(self.three), "--plan", "--visibility", "private")
        self.assertEqual(1, status)
        self.assertIn("forgecommand setup restore repositories", refused["error"]["message"])
        status, plan = self.restore()
        self.assertEqual((4, "PLAN"), (status, plan["status"]))
        self.assertEqual("adding a repository", plan["chosen"]["preceded"])
        self.assertIn("Changes made after that are not in it", plan["note"])
        status, done = self.restore("--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        restored = json.loads(self.registry.read_text())
        self.assertEqual(1, len(restored["repositories"]))      # the file as it was before the second add
        self.assertIn("surprise", Path(done["damaged_copy"]).read_text())
        self.assertEqual((0, "NO_CHANGE"), (self.restore()[0], self.restore()[1]["status"]))

    def test_lock_held_refuses(self) -> None:
        self.registry.write_text("{not json")
        status, plan = self.restore()
        self.assertEqual(4, status, plan)
        state = Path(Settings.from_root(self.root).database).parent
        held = acquire_controller_lock(state, purpose="serve")
        try:
            status, result = self.restore("--confirm", plan["digest"])
        finally:
            held.release()
        self.assertEqual(1, status)
        self.assertEqual("CONTROLLER_RUNNING", result["error"]["code"])
        self.assertEqual("{not json", self.registry.read_text())

    def test_unparseable_names_the_restore_and_a_missing_registry_is_no_change(self) -> None:
        self.registry.write_text("{not json")
        status, refused = self.run_cli("repo", "add", str(self.three), "--plan", "--visibility", "private")
        self.assertIn("forgecommand setup restore repositories", refused["error"]["message"])
        self.registry.unlink()
        self.assertEqual("NO_CHANGE", self.restore()[1]["status"])

    def test_controller_must_load_first(self) -> None:
        (self.root / "config" / "controller.json").write_text("{not json")
        status, result = self.restore()
        self.assertEqual("SETUP_RESTORE_CONTROLLER_FIRST", result["error"]["code"])
        self.assertIn("setup restore controller", result["error"]["message"])


if __name__ == "__main__":
    import unittest
    unittest.main()
