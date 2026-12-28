"""P5-01: a model host's telemetry grant lasts a year, is warned about on Status, and a granted machine is never refused for waiting.

* The wizard asks for 365 days and names the revoke and grant commands for renewing.
* A never-granted machine is still refused at day 31; a machine that once held a grant (ended or not) keeps renewing, stays QUARANTINED, and is never auto-refused.
* The Status item: warning inside seven days or when open past its end, healthy when none, unknown when unreadable.
"""
from __future__ import annotations

import json
import unittest
from datetime import timedelta
from unittest import mock

from forgecommand import operator_state as ops
from forgecommand.database import Database
from forgecommand.enrollment import EnrollmentError, MAX_TELEMETRY_GRANT_DAYS
from tests import fast_fixtures
from tests.test_fc46c_telemetry_grant import MACHINE, GrantWorld
from tests.test_machine_enrollment_cli import MachineCliWorld
from tests.test_wizard_fingerprint import REAL, GrantRunner, WizardGrantTests


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def iso_plus(moment, days: int) -> str:
    from forgecommand.enrollment import _iso
    return _iso(moment + timedelta(days=days))


class RefusalRuleTests(GrantWorld):
    def test_a_never_granted_machine_is_still_refused_at_day_31(self) -> None:
        self.advance(days=31)
        with self.assertRaisesRegex(EnrollmentError, "waited 30 days"):
            self.enrollment.renew(MACHINE, self.renewal())
        self.assertEqual("REFUSED", self.db.query("SELECT state FROM machine_identities")[0]["state"])

    def test_a_machine_whose_grant_ended_renews_at_day_46_and_stays_quarantined(self) -> None:
        self.advance(days=5)
        self.grant(days=10)
        self.advance(days=41)                       # day 46: the grant ended on day 15
        before = self.certificates()
        self.enrollment.renew(MACHINE, self.renewal())
        self.assertEqual(before + 1, self.certificates())
        self.assertEqual("QUARANTINED", self.db.query("SELECT state FROM machine_identities")[0]["state"])
        self.assertIsNone(self.enrollment.active_telemetry_grant(MACHINE))

    def test_a_revoked_grant_does_not_bring_the_refusal_back(self) -> None:
        self.grant()
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        self.advance(days=60)
        self.enrollment.renew(MACHINE, self.renewal())
        self.assertEqual("QUARANTINED", self.db.query("SELECT state FROM machine_identities")[0]["state"])

    def test_an_administrator_can_still_refuse_it_by_hand(self) -> None:
        self.grant()
        self.advance(days=60)
        self.enrollment.refuse(MACHINE, actor="admin", reason="decommissioned")
        self.assertEqual("REFUSED", self.db.query("SELECT state FROM machine_identities")[0]["state"])


class WizardTests(unittest.TestCase):
    setUp = WizardGrantTests.setUp
    go = WizardGrantTests.go

    def test_the_wizard_asks_for_a_year_and_names_the_renewal_commands(self) -> None:
        runner = GrantRunner(self.home)
        _code, text = self.go(runner, typed=REAL[-16:])
        grants = [c for c in runner.passed if c[:2] == ["machine", "telemetry-grant"]]
        self.assertEqual(1, len(grants), text)
        self.assertEqual("365", grants[0][grants[0].index("--expires-days") + 1])
        self.assertIn("lasts a year", text)
        self.assertIn("a week before", text)
        self.assertIn("forgecommand machine telemetry-revoke --machine-id model-server-1", text)
        self.assertIn("forgecommand machine telemetry-grant", text)
        self.assertNotIn("30 days", text)


class StatusTests(GrantWorld):
    def item(self, facts):
        return next(item for item in ops.classify({"tasks": [], "health": facts}) if item["subject"] == "health:telemetry_grants")

    def facts(self):
        with self.db.transaction(immediate=False) as connection:
            return ops._telemetry_grant_facts(connection, self.enrollment.now())

    def test_a_grant_ending_within_a_week_warns_with_the_revoke_then_grant_commands(self) -> None:
        self.grant(days=6)
        item = self.item(self.facts())
        self.assertEqual(ops.DEGRADED, item["state"])
        self.assertIn(MACHINE, item["reason"])
        self.assertIn("local-model", item["reason"])
        self.assertIn(iso_plus(self.enrollment.now(), 6)[:10], item["reason"])
        self.assertIn("secure front closes", item["reason"])
        self.assertIn("so that connection does not stop", item["reason"])     # the controller does not use the front yet (P9 guided gaps item 3)
        self.assertNotIn("stops using that model server", item["reason"])
        self.assertIn("pauses for a few minutes", item["reason"])
        revoke, grant = item["next_action"].split(" && ")
        self.assertEqual(f"forgecommand machine telemetry-revoke --machine-id {MACHINE} --actor YOU --reason 'renewing the grant'", revoke)
        self.assertEqual(f"forgecommand machine telemetry-grant --machine-id {MACHINE} --endpoint local-model --expires-days 365 --actor YOU --reason 'why the machine is still trusted'", grant)

    def test_a_grant_far_from_its_end_or_no_grant_is_healthy(self) -> None:
        self.assertEqual(ops.HEALTHY, self.item(self.facts())["state"])
        self.grant(days=365)
        self.assertEqual(ops.HEALTHY, self.item(self.facts())["state"])

    def test_an_open_grant_past_its_end_warns_and_names_the_command_that_works(self) -> None:
        self.grant(days=1)
        self.advance(days=3)
        item = self.item(self.facts())
        self.assertEqual(ops.DEGRADED, item["state"])
        self.assertIn("ended", item["reason"])
        self.assertTrue(item["next_action"].startswith("forgecommand machine telemetry-grant --machine-id"), item["next_action"])
        self.assertNotIn("telemetry-revoke", item["next_action"])

    def test_an_ended_grant_is_not_warned_about(self) -> None:
        self.grant(days=3)
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        self.assertEqual(ops.HEALTHY, self.item(self.facts())["state"])

    def test_an_unreadable_table_is_unknown_never_healthy(self) -> None:
        class Broken:
            def execute(self, *_args):
                raise RuntimeError("unreadable")
        facts = ops._telemetry_grant_facts(Broken(), self.enrollment.now())
        self.assertEqual("unknown", facts["telemetry_grants"])
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, self.item(facts)["state"])

    def test_reading_writes_nothing(self) -> None:
        self.grant(days=2)
        before = self.grants()
        self.facts()
        self.assertEqual(before, self.grants())


class MachineCertificateStatusTests(GrantWorld):
    def item(self, facts):
        return next(item for item in ops.classify({"tasks": [], "health": facts}) if item["subject"] == "health:machine_certificates")

    def facts(self):
        with self.db.transaction(immediate=False) as connection:
            return ops._machine_certificate_facts(connection, self.enrollment.now())

    def test_a_fresh_certificate_is_healthy(self) -> None:
        self.assertEqual(ops.HEALTHY, self.item(self.facts())["state"])

    def test_a_certificate_ending_within_five_days_warns_naming_machine_and_date(self) -> None:
        self.advance(days=26)           # a 30-day certificate has 4 days left
        item = self.item(self.facts())
        self.assertEqual(ops.DEGRADED, item["state"])
        self.assertIn(MACHINE, item["reason"])
        self.assertIn("ends", item["reason"])
        self.assertIn("renews by itself", item["reason"])

    def test_an_ended_certificate_names_the_recovery_commands(self) -> None:
        self.advance(days=31)
        item = self.item(self.facts())
        self.assertEqual(ops.DEGRADED, item["state"])
        self.assertIn("ended", item["reason"])
        self.assertIn(f"forgecommand machine revoke --machine-id {MACHINE}", item["next_action"])
        self.assertIn("forgecommand machine code create", item["next_action"])

    def test_an_unreadable_table_is_unknown_never_healthy(self) -> None:
        class Broken:
            def execute(self, *_args):
                raise RuntimeError("unreadable")
        facts = ops._machine_certificate_facts(Broken(), self.enrollment.now())
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, self.item(facts)["state"])


if __name__ == "__main__":
    unittest.main()
