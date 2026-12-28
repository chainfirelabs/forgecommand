"""FC-47e2/e3: ``setup endpoint remove`` (plan, then confirm) marks the endpoint retired (kept, history still resolves) and is refused only by LIVE references; a temporary root, no network, no live controller."""
from __future__ import annotations

import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand.config import Settings
from forgecommand.database import Database
from forgecommand.errors import ConfigurationError

from tests.test_setup_endpoint import LAN, STATEMENT, World


class Remove(World):
    def two(self) -> None:
        for endpoint_id, port in (("first-model", 8000), ("second-model", 8001)):
            status, result = self.plan_then_confirm(endpoint_id, f"http://127.0.0.1:{port}/v1")
            self.assertEqual(0, status, result)

    def remove(self, *words: str) -> tuple[int, dict]:
        return self.run_cli("setup", "endpoint", "remove", *words)

    def refusal(self, code: str, endpoint_id: str = "second-model") -> dict:
        before = self.config.read_bytes()
        status, result = self.remove(endpoint_id, "--plan")
        self.assertEqual(1, status, result)
        self.assertEqual(f"SETUP_ENDPOINT_{code}", result["error"]["code"], result)
        for word in ("Nothing was changed.", "Next:"):
            self.assertIn(word, result["error"]["message"])
        self.assertEqual(before, self.config.read_bytes())
        return result

    def database(self) -> Path:
        path = Path(Settings.from_root(self.root).database)
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def test_plan_shows_the_entry_the_checks_and_changes_nothing_then_confirm_retires_it(self) -> None:
        self.two()
        before = self.config.read_bytes()
        status, plan = self.remove("second-model", "--plan", "--reason", "retired")
        self.assertEqual(4, status, plan)
        self.assertEqual("PLAN", plan["status"])
        self.assertEqual("second-model", plan["removing"]["endpoint_id"])
        self.assertEqual(["inference_endpoints.endpoints[second-model].retired"], list(plan["changes"]))
        self.assertTrue(any("never initialized" in line for line in plan["checked"]), plan["checked"])
        self.assertEqual(before, self.config.read_bytes())
        status, done = self.remove("second-model", "--reason", "retired", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual("RETIRED", done["status"])
        settings = Settings.from_root(self.root)
        self.assertEqual(["first-model"], [item.endpoint_id for item in settings.inference_endpoints])
        self.assertEqual(["second-model"], [item.endpoint_id for item in settings.retired_endpoints])
        self.assertTrue(self.body()["inference_endpoints"]["endpoints"][1]["retired"])
        entry = dict(self.body()["inference_endpoints"]["endpoints"][1])
        entry.pop("retired")
        self.assertEqual(entry, json.loads(before)["inference_endpoints"]["endpoints"][1])        # otherwise unchanged
        self.assertEqual("second-model", settings.find_endpoint("second-model")[0].endpoint_id)
        self.assertTrue(settings.find_endpoint("second-model")[1])
        self.assertEqual(before, Path(done["backup"]).read_bytes())
        self.assertTrue(Path(done["record"]).is_file())
        self.assertEqual(0o600, Path(done["backup"]).stat().st_mode & 0o777)

    def test_a_wrong_digest_or_a_changed_file_is_refused_as_changed(self) -> None:
        self.two()
        _status, plan = self.remove("second-model", "--plan")
        status, result = self.remove("second-model", "--confirm", "0" * 64)
        self.assertEqual("SETUP_ENDPOINT_CHANGED", result["error"]["code"])
        self.config.write_text(self.config.read_text() + "\n")
        status, result = self.remove("second-model", "--confirm", plan["digest"])
        self.assertEqual(1, status)
        self.assertEqual("SETUP_ENDPOINT_CHANGED", result["error"]["code"])
        self.assertEqual(2, len(Settings.from_root(self.root).inference_endpoints))
        self.assertEqual((), Settings.from_root(self.root).retired_endpoints)
        status, result = self.remove("second-model", "--confirm", "not-a-digest")
        self.assertEqual("SETUP_ENDPOINT_DIGEST", result["error"]["code"])

    def test_the_primary_endpoint_is_refused(self) -> None:
        self.two()
        self.assertIn("primary", self.refusal("PRIMARY", "first-model")["error"]["message"])

    def test_an_unknown_or_badly_named_endpoint_is_refused(self) -> None:
        self.two()
        self.refusal("NOT_FOUND", "no-such-model")
        self.refusal("ID", "Bad Name")

    def test_a_non_optional_sole_holder_of_a_role_is_refused_but_an_optional_one_is_not(self) -> None:
        self.two()
        body = self.body()
        body["inference_endpoints"]["endpoints"][1].update(optional=False, model_roles=["implementation", "reviewer"])
        self.write(body)
        self.refusal("ROLE")
        body["inference_endpoints"]["endpoints"][1]["optional"] = True
        self.write(body)
        status, plan = self.remove("second-model", "--plan")
        self.assertEqual(4, status, plan)

    def test_a_qualification_service_units_entry_is_named_and_never_deleted(self) -> None:
        self.two()
        body = self.body()
        body["qualification_service_units"] = {"second-model": {"unit": "model-server.service"}}
        self.write(body)
        message = self.refusal("UNITS")["error"]["message"]
        self.assertIn("qualification_service_units", message)
        self.assertIn("model-server.service", message)

    def test_another_setting_that_names_the_endpoint_is_refused(self) -> None:
        self.two()
        body = self.body()
        body["example_setting"] = {"jobs": ["second-model"]}
        self.write(body)
        self.assertIn("example_setting.jobs[0]", self.refusal("CONFIG_REF")["error"]["message"])

    def insert(self, path: Path, sql: str, *values: object) -> None:
        with closing(sqlite3.connect(path)) as connection:
            connection.execute(sql, values)
            connection.commit()

    def test_history_rows_do_not_block_and_still_resolve_but_live_ones_do(self) -> None:
        self.two()
        path = self.database()
        Database(path).migrate()
        self.insert(path, "INSERT INTO endpoint_holds(endpoint_id,reason_code,source,set_at,set_by) VALUES('second-model','TEST','person','2026-01-01T00:00:00Z','alice')")
        before = path.read_bytes()
        status, plan = self.remove("second-model", "--plan")
        self.assertEqual(4, status, plan)
        self.assertTrue(any("endpoint_holds.endpoint_id (1 stored record)" in line and "kept; they still resolve to the retired entry" in line for line in plan["kept_history"]), plan["kept_history"])
        self.assertEqual(before, path.read_bytes())        # read-only
        status, done = self.remove("second-model", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual(1, sqlite3.connect(path).execute("SELECT count(*) FROM endpoint_holds WHERE endpoint_id='second-model'").fetchone()[0])
        self.assertEqual("second-model", Settings.from_root(self.root).find_endpoint("second-model")[0].endpoint_id)
        status, plan = self.remove("first-model", "--plan")          # the primary is refused for its own reason, not because of the database
        self.assertEqual("SETUP_ENDPOINT_PRIMARY", plan["error"]["code"])

    def test_a_finished_job_is_history_and_an_unfinished_one_is_live(self) -> None:
        self.two()
        path = self.database()
        Database(path).migrate()
        columns = [row[1] for row in sqlite3.connect(path).execute("PRAGMA table_info(fleet_requalify_jobs)").fetchall()]
        self.assertIn("endpoints_json", columns)
        now = "2026-01-01T00:00:00Z"
        row = {"job_id": "rj-" + "0" * 16, "state": "FAILED", "fleet_id": "f", "manifest_digest": "0" * 64, "cause": "FIRST_ACTIVATION", "actor": "a", "dispatch_before_json": "{}",
               "endpoints_json": '[{"endpoint_id":"second-model"}]', "created_at": now, "updated_at": now, "finished_at": now}
        def put(**changes: object) -> None:
            data = {**row, **changes}
            self.insert(path, f"INSERT INTO fleet_requalify_jobs({','.join(data)}) VALUES({','.join('?' * len(data))})", *data.values())
        put()
        status, plan = self.remove("second-model", "--plan")
        self.assertEqual(4, status, plan)
        put(job_id="rj-" + "1" * 16, state="REQUALIFYING", finished_at=None)
        message = self.refusal("DB_REF")["error"]["message"]
        self.assertIn("fleet_requalify_jobs.endpoints_json (1 document", message)
        self.assertIn("a requalification job that has not finished", message)

    def test_an_unfinished_attempt_or_a_grant_in_force_is_live(self) -> None:
        self.two()
        path = self.database()
        Database(path).migrate()
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("INSERT INTO machine_telemetry_grants(grant_id,machine_id,endpoint_id,granted_by,granted_at,expires_at,reason,ended_at,end_kind,ended_by,end_reason) VALUES('g1','m1','second-model','a','2026-01-01T00:00:00Z','2026-01-01T01:00:00Z','r','2026-01-01T00:30:00Z','REVOKED','a','r')")
            connection.commit()
        status, plan = self.remove("second-model", "--plan")
        self.assertEqual(4, status, plan)        # an ended grant is history
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("INSERT INTO machine_telemetry_grants(grant_id,machine_id,endpoint_id,granted_by,granted_at,expires_at,reason) VALUES('g2','m1','second-model','a','2026-01-01T00:00:00Z','2999-01-01T00:00:00Z','r')")
            connection.commit()
        self.assertIn("a telemetry grant still in force", self.refusal("DB_REF")["error"]["message"])

    def test_an_unclassified_table_that_names_the_endpoint_is_unknown_and_refuses(self) -> None:
        self.two()
        path = self.database()
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("CREATE TABLE some_future_table(endpoint_id TEXT)")
            connection.execute("INSERT INTO some_future_table VALUES('second-model')")
            connection.commit()
        self.assertIn("some_future_table.endpoint_id", self.refusal("UNKNOWN")["error"]["message"])

    def test_the_current_fleet_manifest_and_settings_document_block_but_superseded_ones_do_not(self) -> None:
        self.two()
        path = self.database()
        Database(path).migrate()
        def manifest(*ids: str) -> str:
            return json.dumps({"endpoints": [{"endpoint_id": item} for item in ids]})
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("INSERT INTO fleet_manifests(fleet_id,payload_sha256,schema_version,payload_json,recorded_at,recorded_by,reason) VALUES('f',?,'1.0',?,'2026-01-01T00:00:00Z','a','r')", ("a" * 64, manifest("second-model")))
            connection.execute("INSERT INTO fleet_manifests(fleet_id,payload_sha256,schema_version,payload_json,recorded_at,recorded_by,reason) VALUES('f',?,'1.0',?,'2026-01-02T00:00:00Z','a','r')", ("b" * 64, manifest("first-model")))
            columns = [row[1] for row in connection.execute("PRAGMA table_info(fleet_activation_events)").fetchall()]
            self.assertIn("manifest_digest", columns)
            connection.execute("DROP TRIGGER IF EXISTS fleet_activation_events_immutable_update")
            connection.commit()
        def activate(digest: str, number: int) -> None:
            with closing(sqlite3.connect(path)) as connection:
                connection.execute("PRAGMA foreign_keys=OFF")
                connection.execute("PRAGMA ignore_check_constraints=ON")
                data = {"event_id": f"e{number}", "payload_sha256": f"{number:064x}", "schema_version": "1.0", "payload_json": "{}", "event_type": "ACTIVATED", "fleet_id": f"f{number}", "manifest_digest": digest,
                        "plan_digest": "0" * 64, "deployment_profile_id": "p", "resource_snapshot_digest": "0" * 64, "qualification_snapshot_digest": "0" * 64}
                names = [row[1] for row in connection.execute("PRAGMA table_info(fleet_activation_events)").fetchall() if row[3] and row[4] is None and row[1] != "sequence_id"]
                for name in names:
                    data.setdefault(name, "0" if name.endswith("epoch") else "2026-01-01T00:00:00Z")
                connection.execute(f"INSERT INTO fleet_activation_events({','.join(data)}) VALUES({','.join('?' * len(data))})", tuple(data.values()))
                connection.commit()
        activate("b" * 64, 1)                 # the current Fleet is the one that does not name the endpoint; the older version that does is history
        status, plan = self.remove("second-model", "--plan")
        self.assertEqual(4, status, plan)
        self.assertTrue(any(line.startswith("fleet_manifests.payload_json") for line in plan["kept_history"]), plan["kept_history"])
        activate("a" * 64, 2)                 # now the current Fleet names it
        self.assertIn("the current Fleet manifest", self.refusal("DB_REF")["error"]["message"])

    def test_the_current_settings_document_blocks_and_an_older_version_does_not(self) -> None:
        self.two()
        path = self.database()
        Database(path).migrate()
        def version(number: int, ids: list[str]) -> None:
            with closing(sqlite3.connect(path)) as connection:
                connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(?,?,?,?,'2026-01-01T00:00:00Z','a','r')",
                                   (number, json.dumps({"jobs": ids}), "0" * 64, number - 1))
                connection.commit()
        version(1, ["second-model"])
        version(2, ["first-model"])
        status, plan = self.remove("second-model", "--plan")
        self.assertEqual(4, status, plan)
        version(3, ["second-model"])
        self.assertIn("the current settings document", self.refusal("DB_REF")["error"]["message"])

    def test_a_retired_id_is_refused_again_by_remove_and_by_add_and_listed_as_retired(self) -> None:
        self.two()
        _status, plan = self.remove("second-model", "--plan")
        self.assertEqual(0, self.remove("second-model", "--confirm", plan["digest"])[0])
        self.assertIn("already retired", self.refusal("ALREADY_RETIRED")["error"]["message"])
        result = self.refused("RETIRED", "second-model", "http://127.0.0.1:8003/v1")
        self.assertIn("retired", result["error"]["message"])
        status, listing = self.run_cli("setup", "endpoint", "list")
        self.assertEqual(0, status, listing)
        self.assertEqual(["first-model"], [row["endpoint_id"] for row in listing["endpoints"]])
        self.assertEqual([("second-model", "retired")], [(row["endpoint_id"], row["status"]) for row in listing["retired_endpoints"]])
        self.assertIn("1 retired one", listing["note"])

    def test_a_configuration_whose_primary_is_retired_or_with_no_active_endpoint_or_a_bad_flag_does_not_load(self) -> None:
        self.two()
        for change, words in ((lambda b: b["inference_endpoints"]["endpoints"][0].update(retired=True), "at least one endpoint"),
                              (lambda b: (b["inference_endpoints"]["endpoints"][0].update(retired=True), b["inference_endpoints"]["endpoints"][1].update(retired=False)), "must not be retired"),
                              (lambda b: b["inference_endpoints"]["endpoints"][1].update(retired="yes"), "retired must be true or false"),
                              (lambda b: b["inference_endpoints"]["endpoints"][1].update(retired=1), "retired must be true or false")):
            body = self.body()
            change(body)
            if words == "at least one endpoint":
                body["inference_endpoints"]["endpoints"][1]["retired"] = True
            with self.assertRaises(ConfigurationError) as raised:
                Settings.from_body(Path(self.root), body)
            self.assertIn(words, str(raised.exception))

    def test_readers_that_pick_a_server_skip_a_retired_one(self) -> None:
        self.two()
        body = self.body()
        body["inference_endpoints"]["endpoints"][1]["retired"] = True
        settings = Settings.from_body(Path(self.root), body)
        self.assertEqual(("first-model",), tuple(item.endpoint_id for item in settings.inference_endpoints))
        self.assertEqual(["first-model"], list(settings.endpoint_urls()))
        with self.assertRaises(ConfigurationError):
            settings.endpoint("second-model")                       # no picker or router can reach it
        self.assertEqual("second-model", settings.find_endpoint("second-model")[0].endpoint_id)       # a stored id still resolves

    def test_a_database_that_exists_but_cannot_be_read_is_unknown_and_refuses(self) -> None:
        self.two()
        self.database().write_bytes(b"this is not a database file at all" * 200)
        self.refusal("UNKNOWN")

    def test_the_network_policy_is_left_alone_and_the_plan_says_so(self) -> None:
        self.lan()
        self.plan_then_confirm("local-model", "http://127.0.0.1:8002/v1")
        before = self.body()["inference_network_policy"]
        status, plan = self.remove("lan-model", "--plan")
        if status == 1:      # the first endpoint added is the primary; make the other one primary so the LAN server can go
            body = self.body()
            body["inference_primary_endpoint_id"] = "local-model"
            self.write(body)
            status, plan = self.remove("lan-model", "--plan")
        self.assertEqual(4, status, plan)
        self.assertIn(f"The network-policy entry for {LAN} stays.", plan["network_policy"])
        self.assertIn(f"forgecommand setup endpoint network --remove-target {LAN} --plan", plan["network_policy"])
        status, done = self.remove("lan-model", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual(before, self.body()["inference_network_policy"])
        self.assertNotIn(STATEMENT, self.config.read_text())


if __name__ == "__main__":
    unittest.main()
