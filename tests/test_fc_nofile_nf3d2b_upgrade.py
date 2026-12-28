"""``setup endpoint upgrade`` (FC-NOFILE NF3d2b): a legacy model-server entry moves to a schema 1.3 entry built from what the server shows.

Temporary controller roots and a fake model list; no network, no live controller, no fixed port.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from forgecommand import model_change as mc
from forgecommand import setup_endpoint
from forgecommand.config import ConfigurationError, Settings
from forgecommand.qualification_run import draft_fleet_manifest
from tests.test_setup_endpoint import BASE_CONFIG, World, seams

URL = "http://127.0.0.1:9101/v1"
OTHER_URL = "http://127.0.0.1:9102/v1"
CATALOG_DIGEST = hashlib.sha256(b'{"model_ids":["example-model"]}').hexdigest()
PRIMARY_KEYS = {"inference_primary_endpoint_id": "legacy-1", "inference_primary_url": URL, "inference_primary_harness": "my-server",
                "inference_primary_model_identity": "example-provider/example-model", "inference_primary_served_model_id": "example-model",
                "inference_primary_model_roles": ["implementation", "test"], "inference_primary_context_capacity": 65536}


def pool_entry(endpoint_id: str, url: str, **extra: object) -> dict:
    entry = {"endpoint_id": endpoint_id, "url": url, "harness": "my-server", "model_identity": "example-provider/example-model", "served_model_id": "example-model",
             "model_roles": ["implementation"], "context_capacity": 65536, "slots": 2, "capability_tier": "standard", "cost_rank": 3, "max_risk": "MEDIUM", "optional": False}
    entry.update(extra)
    return entry


class Upgrade(World):
    def primary_form(self) -> None:
        self.write({**BASE_CONFIG, **PRIMARY_KEYS, "qwen_main_url": URL, "worker_limit": 2})

    def pool(self, version: str, *entries: dict) -> None:
        self.write({**BASE_CONFIG, "inference_primary_endpoint_id": entries[0]["endpoint_id"], "inference_endpoints": {"schema_version": version, "endpoints": list(entries)}})

    def pool_1_1(self, *ids: str) -> None:
        urls = {"legacy-1": URL, "legacy-2": OTHER_URL}
        self.pool("1.1", *(pool_entry(item, urls[item], supports_developer_role=True, supports_multiple_system_messages=False, max_output_tokens=2048) for item in ids))

    def upgrade(self, *words: str, fake: mc.Seams | None = None) -> tuple[int, dict]:
        return self.run_cli("setup", "endpoint", "upgrade", *words, fake=fake)

    def runtime(self) -> Path:
        return self.root / ".runtime"

    def plan(self, *words: str) -> dict:
        status, plan = self.upgrade(*words)
        self.assertEqual(4, status, plan)
        self.assertEqual("PLAN", plan["status"])
        return plan

    def refusal(self, code: str, *words: str, fake: mc.Seams | None = None) -> dict:
        before = self.config.read_bytes()
        status, result = self.upgrade(*words, fake=fake)
        self.assertEqual(1, status, result)
        self.assertEqual(f"SETUP_ENDPOINT_{code}", result["error"]["code"], result)
        self.assertEqual(before, self.config.read_bytes())
        self.assertFalse((self.runtime() / "endpoint-upgrade").exists())
        return result

    def sources(self, plan: dict, endpoint_id: str = "legacy-1") -> dict:
        row = next(item for item in plan["endpoints"] if item["endpoint_id"] == endpoint_id)
        found = {}
        for source, text in row["values"].items():
            for part in text.split("; "):
                name, value = part.split("=", 1)
                found[name] = (json.loads(value), source)
        return found


class PrimaryKeys(Upgrade):
    def test_plan_shows_each_value_with_its_source_and_writes_nothing(self) -> None:
        self.primary_form()
        before = self.config.read_bytes()
        plan = self.plan("--endpoint", "legacy-1")
        self.assertEqual(before, self.config.read_bytes())
        self.assertFalse(self.runtime().exists())
        fields = self.sources(plan)
        self.assertEqual(("example-model", "observed from the server"), fields["served_model_id"])
        self.assertEqual((CATALOG_DIGEST, "observed from the server"), fields["catalog_digest"])
        self.assertEqual((["implementation", "test"], "from your entry"), fields["model_roles"])
        self.assertEqual((2, "from your entry"), fields["slots"])
        self.assertEqual((False, "cautious default"), fields["supports_developer_role"])
        self.assertEqual((4096, "cautious default"), fields["max_output_tokens"])
        self.assertEqual("unspecified", fields["provider"][0])
        self.assertIn("not observed", fields["provider"][1])
        self.assertEqual(URL, fields["url"][0])
        self.assertIn("--confirm " + plan["digest"], plan["next"][0])
        self.assertNotIn("controller.json", " ".join(plan["next"]))

    def test_round_trip_writes_one_full_entry_and_keeps_the_id_and_address(self) -> None:
        self.primary_form()
        before = self.config.read_bytes()
        plan = self.plan("--endpoint", "legacy-1", "--reason", "moving to the full form")
        status, done = self.upgrade("--endpoint", "legacy-1", "--reason", "moving to the full form", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual("UPGRADED", done["status"])
        body = self.body()
        pool = body["inference_endpoints"]
        self.assertEqual("1.3", pool["schema_version"])
        self.assertEqual(1, len(pool["endpoints"]))
        entry = pool["endpoints"][0]
        self.assertEqual(("legacy-1", URL, "example-model", CATALOG_DIGEST), (entry["endpoint_id"], entry["url"], entry["served_model_id"], entry["catalog_digest"]))
        self.assertEqual(("unspecified", "unspecified", "unspecified/example-model"), (entry["provider"], entry["harness"], entry["model_identity"]))
        self.assertEqual(hashlib.sha256(b"unobserved:configuration").hexdigest(), entry["config_digest"])
        self.assertEqual((2, ["implementation", "test"]), (entry["slots"], entry["model_roles"]))
        self.assertNotIn("qwen_main_url", body)
        self.assertEqual("legacy-1", body["inference_primary_endpoint_id"])
        self.assertEqual("unspecified/example-model", body["inference_primary_model_identity"])        # the primary alias still agrees with the entry
        settings = Settings.from_root(self.root)
        self.assertTrue(settings.endpoint("legacy-1").environment_eligible)
        manifest, _notes = draft_fleet_manifest(settings, fleet_id="fleet-1", deployment_profile_id="profile-1", endpoint_ids=["legacy-1"])
        self.assertIn("legacy-1", json.dumps(manifest))
        self.assertEqual(before, Path(done["backup"]).read_bytes())
        self.assertEqual(0o600, Path(done["backup"]).stat().st_mode & 0o777)
        record = json.loads(Path(done["record"]).read_text())
        self.assertEqual("setup endpoint upgrade", record["action"])
        self.assertEqual("moving to the full form", record["inputs"]["reason"])
        self.assertEqual(1, len(list((self.runtime() / "endpoint-upgrade").iterdir())))

    def test_values_the_person_gives_are_used_and_labelled(self) -> None:
        self.primary_form()
        plan = self.plan("--endpoint", "legacy-1", "--max-output-tokens", "2048", "--developer-role", "yes")
        fields = self.sources(plan)
        self.assertEqual((2048, "given with the command"), fields["max_output_tokens"])
        self.assertEqual((True, "given with the command"), fields["supports_developer_role"])
        self.assertIn("--max-output-tokens 2048 --developer-role yes", plan["next"][0])
        status, _done = self.upgrade("--endpoint", "legacy-1", "--max-output-tokens", "2048", "--developer-role", "yes", "--confirm", plan["digest"])
        self.assertEqual(0, status)
        self.assertEqual(2048, self.body()["inference_endpoints"]["endpoints"][0]["max_output_tokens"])
        self.assertEqual(0, self.upgrade("--endpoint", "legacy-1")[0])

    def test_an_output_limit_not_below_the_window_is_refused(self) -> None:
        self.primary_form()
        self.refusal("OUTPUT_TOO_LARGE", "--endpoint", "legacy-1", "--max-output-tokens", "65536")

    def test_second_run_is_no_change_and_writes_nothing(self) -> None:
        self.primary_form()
        plan = self.plan("--endpoint", "legacy-1")
        self.assertEqual(0, self.upgrade("--endpoint", "legacy-1", "--confirm", plan["digest"])[0])
        written = self.config.read_bytes()
        for words in (("--endpoint", "legacy-1"), ("--endpoint", "legacy-1", "--confirm", "0" * 64)):
            status, result = self.upgrade(*words)
            self.assertEqual((0, "NO_CHANGE"), (status, result["status"]), result)
        self.assertEqual(written, self.config.read_bytes())
        self.assertEqual(1, len(list((self.runtime() / "endpoint-upgrade").iterdir())))

    def test_the_listed_endpoint_must_exist(self) -> None:
        self.primary_form()
        result = self.refusal("UNKNOWN", "--endpoint", "nope")
        self.assertIn("legacy-1", result["error"]["message"] + json.dumps(result))

    def test_nothing_configured_is_refused_in_plain_words(self) -> None:
        self.refusal("NONE", "--endpoint", "legacy-1")


class Pool(Upgrade):
    def test_pool_1_1_upgrade_keeps_the_values_it_holds_and_sets_the_pool_to_1_3(self) -> None:
        self.pool_1_1("legacy-1")
        plan = self.plan("--endpoint", "legacy-1")
        fields = self.sources(plan)
        self.assertEqual((True, "from your entry"), fields["supports_developer_role"])
        self.assertEqual((2048, "from your entry"), fields["max_output_tokens"])
        self.assertEqual((3, "from your entry"), fields["cost_rank"])
        self.assertEqual(("MEDIUM", "from your entry"), fields["max_risk"])
        status, done = self.upgrade("--endpoint", "legacy-1", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        body = self.body()
        self.assertEqual("1.3", body["inference_endpoints"]["schema_version"])
        entry = body["inference_endpoints"]["endpoints"][0]
        self.assertEqual((True, 2048, "MEDIUM", 3, 2, False), (entry["supports_developer_role"], entry["max_output_tokens"], entry["max_risk"], entry["cost_rank"], entry["slots"], entry["optional"]))
        self.assertEqual(CATALOG_DIGEST, entry["catalog_digest"])
        self.assertTrue(Settings.from_root(self.root).endpoint("legacy-1").environment_eligible)

    def test_pool_1_0_upgrade_uses_the_cautious_answers_for_what_it_lacks(self) -> None:
        self.pool("1.0", pool_entry("legacy-1", URL))
        plan = self.plan("--endpoint", "legacy-1")
        fields = self.sources(plan)
        self.assertEqual((False, "cautious default"), fields["supports_multiple_system_messages"])
        self.assertEqual((4096, "cautious default"), fields["max_output_tokens"])
        self.assertEqual(0, self.upgrade("--endpoint", "legacy-1", "--confirm", plan["digest"])[0])
        self.assertEqual("1.3", self.body()["inference_endpoints"]["schema_version"])

    def test_other_older_entries_are_named_with_the_command_that_upgrades_them_together(self) -> None:
        self.pool_1_1("legacy-1", "legacy-2")
        result = self.refusal("OTHERS", "--endpoint", "legacy-1")
        text = json.dumps(result)
        self.assertIn("legacy-2", text)
        self.assertIn("setup endpoint upgrade --endpoint legacy-1 --endpoint legacy-2", text)
        plan = self.plan("--endpoint", "legacy-1", "--endpoint", "legacy-2")
        self.assertEqual(0, self.upgrade("--endpoint", "legacy-1", "--endpoint", "legacy-2", "--confirm", plan["digest"])[0])
        loaded = Settings.from_root(self.root)
        self.assertTrue(all(loaded.endpoint(item).environment_eligible for item in ("legacy-1", "legacy-2")))

    def retired_pool(self) -> None:
        self.pool("1.1", pool_entry("legacy-1", URL, supports_developer_role=True, supports_multiple_system_messages=False, max_output_tokens=2048),
                  pool_entry("legacy-2", OTHER_URL, supports_developer_role=True, supports_multiple_system_messages=False, max_output_tokens=2048, retired=True))

    def test_a_retired_entry_is_refused_with_the_exact_carry_command(self) -> None:
        self.retired_pool()
        text = json.dumps(self.refusal("OTHERS", "--endpoint", "legacy-1"))
        self.assertIn("setup endpoint upgrade --endpoint legacy-1 --carry-retired", text)
        self.assertIn("never contacted", text)

    def test_carry_retired_writes_the_retired_entry_in_the_new_form_without_contacting_it(self) -> None:
        self.retired_pool()
        calls: list[str] = []
        fake = seams(calls=calls)
        status, plan = self.upgrade("--endpoint", "legacy-1", "--carry-retired", fake=fake)
        self.assertEqual((4, "PLAN"), (status, plan["status"]))
        carried = plan["carried_retired"][0]
        self.assertEqual(("legacy-2", False), (carried["endpoint_id"], carried["contacted"]))
        self.assertIn("served_model_id=\"example-model\"", carried["values"]["from your entry"])
        self.assertIn("provider=\"unspecified\"", carried["values"]["not observed (recorded as unspecified)"])
        self.assertIn("--carry-retired", plan["next"][0])
        status, done = self.upgrade("--endpoint", "legacy-1", "--carry-retired", "--confirm", plan["digest"], fake=fake)
        self.assertEqual(0, status, done)
        self.assertEqual({URL + "/models"}, set(calls))
        self.assertTrue(all(OTHER_URL not in item for item in calls))
        body = self.body()["inference_endpoints"]
        retired = next(item for item in body["endpoints"] if item["endpoint_id"] == "legacy-2")
        self.assertEqual(("1.3", True, OTHER_URL, "unspecified"), (body["schema_version"], retired["retired"], retired["url"], retired["provider"]))
        loaded = Settings.from_root(self.root)
        self.assertTrue(loaded.endpoint("legacy-1").environment_eligible)
        self.assertEqual(["legacy-2"], [item.endpoint_id for item in loaded.retired_endpoints])

    def test_the_digest_binds_the_carry_flag(self) -> None:
        self.retired_pool()
        with_flag = self.plan("--endpoint", "legacy-1", "--carry-retired")["digest"]
        self.assertEqual(with_flag, self.plan("--endpoint", "legacy-1", "--carry-retired")["digest"])
        status, result = self.upgrade("--endpoint", "legacy-1", "--confirm", with_flag)
        self.assertEqual("SETUP_ENDPOINT_OTHERS", result["error"]["code"])

    def test_the_primary_alias_that_a_pool_carries_follows_the_entry(self) -> None:
        self.pool_1_1("legacy-1")
        body = self.body()
        body.update({"inference_primary_model_identity": "example-provider/example-model", "inference_primary_harness": "my-server"})
        self.write(body)
        plan = self.plan("--endpoint", "legacy-1")
        self.assertEqual(0, self.upgrade("--endpoint", "legacy-1", "--confirm", plan["digest"])[0])
        self.assertEqual(("unspecified/example-model", "unspecified"), (self.body()["inference_primary_model_identity"], self.body()["inference_primary_harness"]))

    def test_an_already_full_pool_is_no_change(self) -> None:
        self.pool_1_1("legacy-1")
        plan = self.plan("--endpoint", "legacy-1")
        self.upgrade("--endpoint", "legacy-1", "--confirm", plan["digest"])
        status, result = self.upgrade("--endpoint", "legacy-1")
        self.assertEqual((0, "NO_CHANGE"), (status, result["status"]))


class Refusals(Upgrade):
    def test_an_unreachable_server_is_refused_and_nothing_is_written_or_invented(self) -> None:
        self.primary_form()

        def down(url: str, timeout: float, limit: int, **kwargs: object) -> bytes:
            raise OSError("connection refused")
        result = self.refusal("UNREACHABLE", "--endpoint", "legacy-1", fake=mc.Seams(fetch=down))
        self.assertIn("nothing is invented", json.dumps(result))
        self.assertFalse(self.runtime().exists())

    def test_a_server_that_serves_a_different_model_is_refused(self) -> None:
        self.primary_form()
        result = self.refusal("MODEL_DIFFERS", "--endpoint", "legacy-1", fake=seams(("another-model",)))
        text = json.dumps(result)
        self.assertIn("another-model", text)
        self.assertIn("setup endpoint add", text)

    def test_a_server_listing_several_models_is_read_for_the_one_the_entry_names(self) -> None:
        self.primary_form()
        fake = seams(("example-model", "second-model"))
        plan = self.plan_with(fake, "--endpoint", "legacy-1")
        self.assertEqual("example-model", self.sources(plan)["served_model_id"][0])
        self.assertEqual(hashlib.sha256(b'{"model_ids":["example-model","second-model"]}').hexdigest(), self.sources(plan)["catalog_digest"][0])

    def plan_with(self, fake: mc.Seams, *words: str) -> dict:
        status, plan = self.upgrade(*words, fake=fake)
        self.assertEqual(4, status, plan)
        return plan

    def test_a_stale_or_wrong_digest_is_refused_and_writes_nothing(self) -> None:
        self.primary_form()
        plan = self.plan("--endpoint", "legacy-1")
        self.refusal("PLAN_STALE", "--endpoint", "legacy-1", "--confirm", "0" * 64)
        body = self.body()
        body["worker_limit"] = 3                       # the file is not what the plan read
        self.write(body)
        self.refusal("PLAN_STALE", "--endpoint", "legacy-1", "--confirm", plan["digest"])
        fresh = self.plan("--endpoint", "legacy-1")
        self.refusal("PLAN_STALE", "--endpoint", "legacy-1", "--confirm", fresh["digest"], fake=seams(("example-model", "second-model")))        # the server's list changed

    def test_a_digest_for_a_different_reason_is_stale(self) -> None:
        self.primary_form()
        plan = self.plan("--endpoint", "legacy-1", "--reason", "one")
        self.refusal("PLAN_STALE", "--endpoint", "legacy-1", "--reason", "two", "--confirm", plan["digest"])

    def test_a_configuration_that_would_not_load_is_put_back(self) -> None:
        self.primary_form()
        settings = Settings.from_root(self.root)
        plan = setup_endpoint.build_upgrade(settings, endpoint_ids=["legacy-1"], reason=None, seams=seams())
        before = self.config.read_bytes()
        with patch.object(Settings, "from_root", side_effect=ConfigurationError("did not load")):
            with self.assertRaises(mc.ModelChangeRefusal) as caught:
                setup_endpoint.apply_upgrade(settings, plan, actor="tester")
        self.assertEqual("SETUP_ENDPOINT_WRITE_CHECK", caught.exception.code)
        self.assertEqual(before, self.config.read_bytes())
        backups = list((self.runtime() / "endpoint-upgrade").glob("*/controller.json.before"))
        self.assertEqual([before], [item.read_bytes() for item in backups])


class Words(Upgrade):
    def test_the_old_next_steps_name_the_upgrade_command_and_no_file(self) -> None:
        self.primary_form()
        status, result = self.run_cli("setup", "endpoint", "add", "second", "--url", OTHER_URL, "--context-capacity", "65536", "--max-output-tokens", "8192", "--developer-role", "yes", "--plan")
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_LEGACY", result["error"]["code"])
        self.assertIn("forgecommand setup endpoint upgrade --endpoint legacy-1", json.dumps(result))
        self.pool_1_1("legacy-1")
        status, result = self.run_cli("setup", "endpoint", "add", "second", "--url", OTHER_URL, "--context-capacity", "65536", "--max-output-tokens", "8192", "--developer-role", "yes", "--plan")
        self.assertEqual("SETUP_ENDPOINT_POOL", result["error"]["code"])
        self.assertIn("forgecommand setup endpoint upgrade --endpoint ENDPOINT_ID", json.dumps(result))
        status, result = self.run_cli("model", "observe", "--endpoint", "legacy-1")
        self.assertEqual("ENDPOINT_IDENTITY_INCOMPLETE", result["error"]["code"], result)
        self.assertIn("forgecommand setup endpoint upgrade --endpoint legacy-1", json.dumps(result))
        self.assertNotIn("controller.json", json.dumps(result))


class Restore(Upgrade):
    def test_restore_lists_the_copy_made_before_the_upgrade(self) -> None:
        self.primary_form()
        before = self.config.read_bytes()
        plan = self.plan("--endpoint", "legacy-1")
        self.assertEqual(0, self.upgrade("--endpoint", "legacy-1", "--confirm", plan["digest"])[0])
        self.config.write_text("{not json")
        status, restore = self.run_cli("setup", "restore", "controller")
        self.assertEqual(4, status, restore)
        self.assertEqual(1, len(restore["copies"]))
        self.assertEqual("upgrading a model server entry", restore["chosen"]["preceded"])
        status, done = self.run_cli("setup", "restore", "controller", "--confirm", restore["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual(before, self.config.read_bytes())
