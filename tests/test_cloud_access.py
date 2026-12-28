"""Stage 17a.3 (D-027): repository cloud access, the live decision for each combination, the Status summary and the plain wording of each decision."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand.cloud_access import (
    WORDS_ALLOWED, WORDS_GRANTS_UNREADABLE, WORDS_LOCKED, WORDS_OFF, WORDS_UNGRANTED, WORDS_UNREADABLE, CloudAccess, CloudAccessError, adapter_is_cloud,
)
from forgecommand.database import Database
from forgecommand.settings_store import CONNECTIONS, LOCK, SettingsStore
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


REPOSITORIES = ("acme/app", "acme/site", "acme/docs")


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        self.db = Database(self.path)
        self.db.migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO policy_profiles(policy_id,schema_version,version,body_json,created_at) VALUES('p','1.0','1','{}','now')")
            for name in REPOSITORIES:
                connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,"
                                   "credential_profile,policy_profile,created_at,updated_at) VALUES(?,'1.0','github','acme','u','origin','/c','main','private','c','p','now','now')", (name,))
            connection.commit()
        self.store = SettingsStore(self.db)
        self.access = CloudAccess(self.db, settings=self.store)

    def set(self, updates: dict) -> None:
        self.store.change(updates, based_on=self.store.current().version, actor="Alex", reason="test", may_remove_lock=True)

    def audit(self, event_type: str) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))


class GrantTests(World):
    def test_every_repository_is_local_only_until_granted(self) -> None:
        self.assertEqual(set(), self.access.granted_ids())
        self.assertEqual({name: "local only" for name in REPOSITORIES}, {item["repository_id"]: item["words"] for item in self.access.listing()})

    def test_one_and_several_repositories_are_granted_and_revoked_with_audit_rows(self) -> None:
        one = self.access.grant(["acme/app"], actor="Alex")
        self.assertEqual((["acme/app"], []), (one["changed"], one["unchanged"]))
        several = self.access.grant(["acme/app", "acme/site", "acme/docs"], actor="Alex")
        self.assertEqual((["acme/site", "acme/docs"], ["acme/app"]), (several["changed"], several["unchanged"]))      # the first was already granted
        self.assertEqual(set(REPOSITORIES), self.access.granted_ids())
        rows = self.audit("CLOUD_ACCESS_GRANTED")
        self.assertEqual(["acme/app", "acme/site", "acme/docs"], [row["repository_id"] for row in rows])
        self.assertEqual(["Alex"] * 3, [row["actor"] for row in rows])
        gone = self.access.revoke(["acme/site", "acme/app"], actor="Alex")
        self.assertEqual(["acme/site", "acme/app"], gone["changed"])
        self.assertEqual({"acme/docs"}, self.access.granted_ids())
        self.assertEqual(2, len(self.audit("CLOUD_ACCESS_REVOKED")))
        self.assertEqual({"acme/docs"}, {item["repository_id"] for item in self.access.listing() if item["granted"]})
        with closing(sqlite3.connect(self.path)) as connection:      # a grant and a revoke are appended rows: nothing is edited
            self.assertEqual(5, connection.execute("SELECT COUNT(*) FROM repository_cloud_events").fetchone()[0])

    def test_an_unknown_repository_refuses_the_whole_change(self) -> None:
        with self.assertRaisesRegex(CloudAccessError, "not registered, so nothing was changed"):
            self.access.grant(["acme/app", "nope/missing"], actor="Alex")
        self.assertEqual(set(), self.access.granted_ids())
        for bad in ([], "acme/app", ["../x"], ["a"] * 0):
            with self.subTest(bad), self.assertRaises(CloudAccessError):
                self.access.grant(bad, actor="Alex")      # type: ignore[arg-type]
        with self.assertRaisesRegex(CloudAccessError, "At most 200"):
            self.access.grant([f"r{index}" for index in range(201)], actor="Alex")

    def test_a_grant_never_turns_cloud_connections_on_and_is_kept_but_inactive_while_off_or_locked(self) -> None:
        self.access.grant(["acme/app"], actor="Alex")
        self.assertEqual("off", self.store.current().state)                                            # the grant changed no setting
        entry = next(item for item in self.access.listing() if item["repository_id"] == "acme/app")
        self.assertEqual((True, False, "granted, inactive: cloud connections are off"), (entry["granted"], entry["active"], entry["words"]))
        plan = self.access.plan(["acme/site"], grant=True)
        self.assertIn("kept but has no effect yet: cloud connections are off", plan["notes"][0])
        self.set({CONNECTIONS: "on"})
        entry = next(item for item in self.access.listing() if item["repository_id"] == "acme/app")
        self.assertEqual((True, True, "granted cloud access"), (entry["granted"], entry["active"], entry["words"]))
        self.set({LOCK: True})
        entry = next(item for item in self.access.listing() if item["repository_id"] == "acme/app")
        self.assertEqual((True, False, "granted, inactive: the air-gapped lock is on"), (entry["granted"], entry["active"], entry["words"]))
        self.assertEqual({"acme/app"}, self.access.granted_ids())                                       # kept

    def test_the_grant_survives_a_removed_registration_without_applying_to_it(self) -> None:
        self.access.grant(["acme/app"], actor="Alex")
        self.set({CONNECTIONS: "on"})
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("DELETE FROM repositories WHERE repository_id='acme/app'")
            connection.commit()
        self.assertEqual(set(), self.access.granted_ids())
        self.assertFalse(self.access.decision("acme/app").allowed)


class DecisionTests(World):
    def decide(self, repository: str | None = "acme/app"):
        return self.access.decision(repository)

    def test_each_combination_and_its_plain_wording(self) -> None:
        # off (the default), even for a granted repository
        self.access.grant(["acme/app"], actor="Alex")
        self.assertEqual((False, "OFF", WORDS_OFF), tuple(vars(self.decide()).values()))
        self.assertEqual("cloud not used: cloud connections are off", WORDS_OFF)
        # on but not granted
        self.set({CONNECTIONS: "on"})
        self.assertEqual((False, "NOT_GRANTED", WORDS_UNGRANTED), tuple(vars(self.decide("acme/site")).values()))
        self.assertEqual("cloud not used: this repository is not granted cloud access", WORDS_UNGRANTED)
        # on and granted
        self.assertEqual((True, "ALLOWED", WORDS_ALLOWED), tuple(vars(self.decide()).values()))
        # a repository the controller does not know, or none at all
        self.assertEqual("NOT_GRANTED", self.decide("nope/missing").code)
        self.assertEqual("NOT_GRANTED", self.decide(None).code)
        # revoked
        self.access.revoke(["acme/app"], actor="Alex")
        self.assertEqual("NOT_GRANTED", self.decide().code)
        # locked beats granted and on
        self.access.grant(["acme/app"], actor="Alex")
        self.set({LOCK: True})
        self.assertEqual((False, "LOCKED", WORDS_LOCKED), tuple(vars(self.decide()).values()))
        # removing the lock leaves connections off
        self.set({LOCK: False})
        self.assertEqual("OFF", self.decide().code)

    def test_an_unreadable_setting_or_grant_ledger_means_no_cloud(self) -> None:
        self.access.grant(["acme/app"], actor="Alex")
        self.set({CONNECTIONS: "on"})
        self.assertTrue(self.decide().allowed)

        class BrokenLedger(CloudAccess):
            def granted_ids(self):
                raise sqlite3.OperationalError("disk I/O error")

        broken = BrokenLedger(self.db, settings=self.store).decision("acme/app")
        self.assertEqual((False, "GRANTS_UNREADABLE", WORDS_GRANTS_UNREADABLE), tuple(vars(broken).values()))
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO controller_settings_versions VALUES(3,'{\"cloud.connections\":\"on\",\"cloud.air_gapped_lock\":false}',?,2,'t','tamper','x')", ("0" * 64,))
            connection.commit()
        self.assertEqual((False, "UNREADABLE", WORDS_UNREADABLE), tuple(vars(self.decide()).values()))
        self.assertEqual("Cloud connections: off (the cloud settings could not be read)", self.access.summary()["line"])
        listed = next(item for item in self.access.listing() if item["repository_id"] == "acme/app")
        self.assertEqual((True, False, "granted, inactive: the cloud settings could not be read"), (listed["granted"], listed["active"], listed["words"]))

    def test_a_ledger_that_lost_its_guard_is_not_trusted(self) -> None:
        self.access.grant(["acme/app"], actor="Alex")
        self.set({CONNECTIONS: "on"})
        with closing(sqlite3.connect(self.path)) as connection:      # the controller refuses to open a database whose ledger lost a trigger, so no cloud is allowed
            connection.execute("DROP TRIGGER controller_settings_versions_immutable_delete")
            connection.commit()
        self.assertEqual((False, "UNREADABLE"), (self.decide().allowed, self.decide().code))

    def test_the_decision_is_read_fresh_each_time(self) -> None:
        self.access.grant(["acme/app"], actor="Alex")
        self.set({CONNECTIONS: "on"})
        self.assertTrue(self.decide().allowed)
        self.set({CONNECTIONS: "off"})                      # turned off between two calls
        self.assertFalse(self.decide().allowed)
        self.assertEqual("OFF", CloudAccess(self.db).decision("acme/app").code)

    def test_the_summary_line_for_everyone(self) -> None:
        self.assertEqual("Cloud connections: off", self.access.summary()["line"])
        self.access.grant(["acme/app", "acme/site"], actor="Alex")
        self.set({CONNECTIONS: "on"})
        summary = self.access.summary()
        self.assertEqual(("on", 2, "Cloud connections: on, 2 repositories may use them"), (summary["state"], summary["granted_repositories"], summary["line"]))
        self.access.revoke(["acme/site"], actor="Alex")
        self.assertEqual("Cloud connections: on, 1 repository may use them", self.access.summary()["line"])
        self.set({LOCK: True})
        self.assertEqual(("locked", "Cloud connections: locked off (air-gapped)"), (self.access.summary()["state"], self.access.summary()["line"]))

    def test_no_provider_or_model_names_appear_in_the_decision_wording(self) -> None:
        words = " ".join((WORDS_ALLOWED, WORDS_UNREADABLE, WORDS_LOCKED, WORDS_OFF, WORDS_UNGRANTED, WORDS_GRANTS_UNREADABLE)).lower()
        for name in ("codex", "openai", "claude", "anthropic", "gemini", "gpt"):
            self.assertNotIn(name, words)


class AdapterLocalityTests(unittest.TestCase):
    def test_only_a_profile_bound_to_a_local_endpoint_without_a_credential_is_not_a_cloud_route(self) -> None:
        local = {"executable": None, "endpoint_binding": {"url": "http://127.0.0.1:8001"}, "credential_profile_id": None, "network_policy": "LOCAL_ONLY"}
        self.assertFalse(adapter_is_cloud(local))
        self.assertFalse(adapter_is_cloud({**local, "network_policy": "DENY_EXTERNAL"}))
        self.assertTrue(adapter_is_cloud({**local, "executable": "/usr/bin/tool", "endpoint_binding": None}))      # an agent command-line tool
        self.assertTrue(adapter_is_cloud({**local, "credential_profile_id": "stored-key"}))                          # a hosted API with a stored key
        self.assertTrue(adapter_is_cloud({**local, "network_policy": "ALLOW_EXTERNAL"}))
        self.assertTrue(adapter_is_cloud({}))                                                                         # unknown fails closed
        self.assertTrue(adapter_is_cloud(None))                                                                       # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
