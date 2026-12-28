"""Stage 17b.2 (D-027, D-040): what the Status page says about stored keys.

A key in order has no item.  An item warns 14 days before a stated expiry and after it; a provider refusing a key makes the hosted entry unavailable with "the provider refused the stored
key NAME" and the exact ``secrets rotate`` command; a key encrypted under a controller key this machine does not have says, in plain words, that it must be entered again.
"""
from __future__ import annotations

import json
import os
import unittest
from datetime import UTC, datetime, timedelta

from forgecommand.key_store import KeyStore
from forgecommand.operator_state import status_summary
from forgecommand.settings_store import SettingsStore
from tests import fast_fixtures, job_world
from tests.intent_world import IntentWorld
from tests.keys_world import SEEDED, FakeProvider


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class KeyStatusWorld(IntentWorld):
    CLOUD_ALLOWED = False

    def setUp(self) -> None:
        super().setUp()
        fast_fixtures.real_job_status(self)
        self.state = self.state_dir
        self.keys = KeyStore(self.db, state_dir=self.state)

    def rows(self) -> dict:
        with self.db.transaction(immediate=False) as connection:
            summary = status_summary(connection, self.controller.settings, host={}, servers=[], listener=None,
                                     controller={"version": "x", "schema": 1, "integrity": "ok", "rollout_mode": "SHADOW"})
        return {row["area"]: row for row in summary["rows"]}

    def add(self, name: str = "hosted-one", expires_on: str | None = None) -> None:
        self.keys.add(name, source="encrypted", hosts=["localhost"], value=SEEDED, expires_on=expires_on, actor="alex", entered_via="command-line", presence="workstation")


class KeyItemTests(KeyStatusWorld):
    def test_a_key_in_order_has_no_item_and_a_fresh_install_has_none(self) -> None:
        self.assertEqual([], [area for area in self.rows() if area.startswith("key_")])
        self.add(expires_on=(datetime.now(UTC).date() + timedelta(days=90)).isoformat())
        self.assertEqual([], [area for area in self.rows() if area.startswith("key_")])

    def test_it_warns_fourteen_days_before_the_stated_expiry_and_after_it(self) -> None:
        today = datetime.now(UTC).date()
        for days, state, level in ((15, None, None), (14, "DEGRADED", "amber"), (3, "DEGRADED", "amber"), (0, "DEGRADED", "amber"), (-1, "NEEDS_OPERATOR_ACTION", "red")):
            self.keys.remove("hosted-one", actor="x") if self.keys.get("hosted-one") else None
            self.add(expires_on=(today + timedelta(days=days)).isoformat())
            row = self.rows().get("key_hosted-one")
            if state is None:
                self.assertIsNone(row, days)
                continue
            self.assertEqual((state, level), (row["state"], row["level"]), (days, row["sentence"]))
            self.assertIn("stated expiry", row["sentence"])
            self.assertEqual("forgecommand secrets rotate hosted-one", row["command"])
            self.assertNotIn(SEEDED, json.dumps(row))

    def test_a_key_the_provider_refused_is_an_item_and_makes_the_job_entry_unavailable_with_the_command(self) -> None:
        provider = FakeProvider("openai-chat")
        self.addCleanup(provider.stop)
        self.add()
        connection = {"id": "hosted-a", "kind": "hosted-api", "label": "hosted-a", "api": "openai-chat", "base_url": provider.base_url, "model": "model-one", "key": "hosted-one"}
        job_world.assign(self.db, [connection], {"reviewer": ["hosted-a"]})
        from forgecommand.job_routes import JobRoutes
        routes = JobRoutes(lambda: self.controller)
        job_world.qualify(routes, connection, "reviewer")
        store = SettingsStore(self.db)
        store.change({"cloud.connections": "on"}, based_on=store.current().version, actor="w", reason="t", may_remove_lock=True)
        info = self.keys.require("hosted-one")
        self.keys.mark_refused("hosted-one", info.current_version)
        rows = self.rows()
        key_row = rows["key_hosted-one"]
        self.assertEqual("NEEDS_OPERATOR_ACTION", key_row["state"])
        self.assertIn("provider refused the stored key `hosted-one`", key_row["sentence"])
        self.assertIn("the connection `hosted-a`", key_row["sentence"])
        self.assertEqual("forgecommand secrets rotate hosted-one", key_row["command"])
        job_row = rows["job_reviewer"]
        self.assertIn("provider refused the stored key `hosted-one`", job_row["sentence"])
        self.assertEqual("forgecommand secrets rotate hosted-one", job_row["command"])
        self.assertEqual("KEY_REFUSED", job_row["facts"]["entries"][0]["state"])

    def test_a_key_that_cannot_be_decrypted_on_this_machine_says_it_must_be_entered_again(self) -> None:
        self.add()
        (self.state / "credential-key").unlink()
        row = self.rows()["key_hosted-one"]
        self.assertEqual("NEEDS_OPERATOR_ACTION", row["state"])
        self.assertIn("must be entered again here", row["sentence"])
        self.assertEqual("forgecommand secrets rotate hosted-one", row["command"])


if __name__ == "__main__":
    unittest.main()
