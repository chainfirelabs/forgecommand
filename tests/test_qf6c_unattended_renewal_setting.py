"""FC-QUAL-FAST QF-6c: the setting ``qualification.unattended_renewal`` (off by default) and the expiring-qualification attention item.

The setting is held, ledgered and changed only by an administrator session through ``admin.qualification.set_unattended_renewal``; nothing else
reads it yet, so nothing else changes when it is on.  The attention item for a qualification within the warning window names each expiring server
once with its expiry date.
"""
from __future__ import annotations

import json
import unittest

from forgecommand import attention, operator_state as ops, settings_store as module
from forgecommand.settings_store import DEFAULTS, OUTDATED, UNATTENDED_RENEWAL, SettingsInvalid, SettingsStore
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_attention import AttentionWorld
from tests.zone_pin import exact_words

INTENT = "admin.qualification.set_unattended_renewal"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SettingTests(AdminWorld):
    CLOUD_ALLOWED = False   # a fresh install: no settings version yet
    def setUp(self) -> None:
        super().setUp()
        self.store = SettingsStore(self.db)

    def test_the_key_is_off_by_default_and_named_plainly(self) -> None:
        self.assertEqual("qualification.unattended_renewal", UNATTENDED_RENEWAL)
        self.assertEqual("off", DEFAULTS[UNATTENDED_RENEWAL])
        self.assertFalse(self.store.current().unattended_renewal)
        self.assertIn(UNATTENDED_RENEWAL, module.SETTING_WORDS)

    def test_on_and_off_round_trip_is_ledgered_with_the_actor_and_the_version(self) -> None:
        done = self.store.change({UNATTENDED_RENEWAL: "on"}, based_on=0, actor="Alex", reason="a reason", may_remove_lock=False)
        self.assertEqual((1, 0, [UNATTENDED_RENEWAL]), (done["version"], done["was_version"], done["changed"]))
        record = self.store.current()
        self.assertTrue(record.unattended_renewal)
        self.assertEqual("Alex", record.changed_by)
        self.store.change({UNATTENDED_RENEWAL: "off"}, based_on=1, actor="Alex", reason="off again", may_remove_lock=False)
        self.assertFalse(self.store.current().unattended_renewal)
        self.assertEqual(2, self.store.current().version)

    def test_an_invalid_value_is_refused_and_nothing_is_changed(self) -> None:
        for bad in ("maybe", True, 1, None, ""):
            with self.assertRaises(SettingsInvalid):
                self.store.change({UNATTENDED_RENEWAL: bad}, based_on=0, actor="Alex", reason="t", may_remove_lock=False)
        self.assertEqual(0, self.store.current().version)
        self.assertFalse(self.store.current().unattended_renewal)

    def test_a_document_stored_by_an_earlier_build_without_the_key_loads_as_off(self) -> None:
        earlier = {key: value for key, value in DEFAULTS.items() if key not in (UNATTENDED_RENEWAL, module.PROJECT_CACHE_CAP)}
        self.assertEqual(module.PRE_UNATTENDED_KEYS, frozenset(earlier))
        values, stored = module._strict_values(earlier)
        self.assertEqual("off", values[UNATTENDED_RENEWAL])
        self.assertNotIn(UNATTENDED_RENEWAL, stored)
        older = {key: value for key, value in earlier.items() if key not in module.AGENT_KEYS}
        self.assertEqual("off", module._strict_values(older)[0][UNATTENDED_RENEWAL])


class IntentTests(AdminWorld):
    CLOUD_ALLOWED = False   # a fresh install: no settings version yet
    def setUp(self) -> None:
        super().setUp()
        self.store = SettingsStore(self.db)
        self.assertEqual(200, self.start_session()[0])
        self.people["requalifier"], _ = self.token_principal("requalifier", "human", "read", "fleet:requalify")

    def test_an_administrator_previews_confirms_and_the_change_is_ledgered_with_that_administrator(self) -> None:
        status, shown = self.preview("alex-phone", INTENT, "qualification", {"value": "on", "based_on": 0})
        self.assertEqual(200, status, shown)
        self.assertEqual("Turn unattended renewal on", shown["preview"]["title"])
        self.assertIsNone(shown["preview"]["blocked"])
        self.assertFalse(self.store.current().unattended_renewal, "a preview changes nothing")
        body = self.must("alex-phone", INTENT, "qualification", {"value": "on", "based_on": 0})
        self.assertEqual((1, 0, [UNATTENDED_RENEWAL]), (body["result"]["version"], body["result"]["was_version"], body["result"]["changed"]))
        self.assertTrue(self.store.current().unattended_renewal)
        self.assertEqual("alex-phone", self.audit("CLOUD_SETTINGS_CHANGED")[0]["actor"])
        status, overview = self.overview("alex-phone")
        self.assertEqual("on", overview["qualification"]["unattended_renewal"])
        self.must("alex-phone", INTENT, "qualification", {"value": "off", "based_on": 1})
        self.assertFalse(self.store.current().unattended_renewal)

    def test_an_invalid_value_or_an_outdated_version_changes_nothing(self) -> None:
        status, shown = self.preview("alex-phone", INTENT, "qualification", {"value": "maybe", "based_on": 0})
        self.assertNotEqual(200, status)
        self.must("alex-phone", INTENT, "qualification", {"value": "on", "based_on": 0})
        status, shown = self.preview("alex-phone", INTENT, "qualification", {"value": "off", "based_on": 0})
        self.assertEqual(OUTDATED, shown["preview"]["blocked"])
        self.assertTrue(self.store.current().unattended_renewal)

    def test_a_non_administrator_and_a_principal_holding_only_fleet_requalify_are_refused(self) -> None:
        params = {"value": "on", "based_on": 0}
        for device in ("alex-reader", "requalifier"):
            status, body = self.preview(device, INTENT, "qualification", params)
            self.assertEqual(403, status, (device, body))
            envelope = self.service.new_envelope(INTENT, "qualification", params, precondition_digest="0" * 64)
            self.assertEqual(403, self.post(envelope, self.people[device])[0], device)
        self.assertEqual(0, self.store.current().version)
        self.assertFalse(self.store.current().unattended_renewal)

    def test_turning_it_on_changes_no_other_setting_and_no_work_state(self) -> None:
        before = {key: value for key, value in self.store.current().values.items() if key != UNATTENDED_RENEWAL}
        tasks = self.db.query("SELECT COUNT(*) FROM tasks")[0][0]
        jobs = self.db.query("SELECT COUNT(*) FROM fleet_requalify_jobs")[0][0]
        self.must("alex-phone", INTENT, "qualification", {"value": "on", "based_on": 0})
        self.assertEqual(before, {key: value for key, value in self.store.current().values.items() if key != UNATTENDED_RENEWAL})
        self.assertEqual((tasks, jobs), (self.db.query("SELECT COUNT(*) FROM tasks")[0][0], self.db.query("SELECT COUNT(*) FROM fleet_requalify_jobs")[0][0]))


class ExpiringItemTests(AttentionWorld):
    def detail(self) -> dict:
        record = lambda endpoint, when: {"endpoint_id": endpoint, "fleet_id": "fleet-one", "expires_at": when, "kind": "QUICK", "roles": ["worker"]}   # noqa: E731
        soon = {"cap-a": record("server-one", "2026-12-01T00:00:00Z"), "cap-a-review": record("server-one", "2026-12-03T00:00:00Z"), "cap-b": record("server-two", "2026-12-02T00:00:00Z")}
        return {"unqualified": {}, "min_kind": "QUICK", "unusable": {}, "qualified": soon, "expiring": soon, "commands": {}}

    def test_the_attention_item_names_each_expiring_server_once_with_its_expiry_date(self) -> None:
        entry = ops._health("qualification", "qualified_expiring", self.detail())
        self.assertTrue(ops.qualification_needs_action(entry))
        with self.db.transaction() as connection:
            (item,) = attention.collect(connection, self.controller.settings, operator_items=[entry], detail=False)
        self.assertEqual(attention.QUALIFICATION, item.kind)
        what = dict(item.facts)["What"]
        self.assertEqual(1, what.count("server-one"))
        self.assertEqual(1, what.count("server-two"))
        self.assertIn(exact_words("2026-12-01T00:00:00Z"), what)      # row 79: shown in the system's zone
        self.assertNotIn("2026-12-03", what)
        self.assertIn("Requalify before then", what)


if __name__ == "__main__":
    unittest.main()
