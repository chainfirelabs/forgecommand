"""Access-token expiry warnings (D-020): status, attention and the API status warn 7 days before a dashboard/API token stops working."""
from __future__ import annotations

import io
import json
import os
import unittest
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout

from forgecommand import attention, operator_commands as oc, operator_state as ops, render
from forgecommand.cli import build_parser, main
from forgecommand.database import read_only_connection
from forgecommand.intents import clear_api_listener_record, write_api_listener_record
from forgecommand.queries import QueryService
from tests import fast_fixtures
from tests.intent_world import IntentWorld

DAY = 86_400


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class TokenExpiryTests(IntentWorld):
    def issue(self, name: str, days: float, *scopes: str, kind: str = "human") -> dict:
        """A token that expires in ``days`` from now.  It is issued as a 30-day token some days ago, so the standard 7-day window applies (a token issued short-lived has a shorter one)."""
        if days >= 30:
            return self.issue_for(name, days, *scopes, kind=kind)
        self.clock.advance(seconds=-int((30 - days) * DAY))
        try:
            return self.issue_for(name, 30, *scopes, kind=kind)
        finally:
            self.clock.advance(seconds=int((30 - days) * DAY))

    def issue_for(self, name: str, days: float, *scopes: str, kind: str = "human") -> dict:
        """A token issued now with a lifetime of ``days``."""
        return self.tokens.issue(principal_id=name, kind=kind, scopes=list(scopes) or ["read"], expires_in_seconds=int(days * DAY), actor="test-admin")

    def listener(self) -> None:
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=("https://controller.example.test",), allowed_hosts=())
        self.addCleanup(clear_api_listener_record, self.state_dir)

    def items(self, **kwargs):
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            items, _ = ops.operator_view(connection, now=self.clock(), settings=self.controller.settings, **kwargs)
        return items

    def item(self) -> dict:
        return next(item for item in self.items() if item["subject"] == "health:access_tokens")

    def test_no_tokens_and_no_listener_is_healthy(self) -> None:
        item = self.item()
        self.assertEqual(ops.HEALTHY, item["state"])
        self.assertIn("No access token expires within 7 days", item["reason"])

    def test_far_expiry_is_healthy(self) -> None:
        self.issue("reader-phone", 30)
        self.listener()
        self.assertEqual(ops.HEALTHY, self.item()["state"])

    def test_within_seven_days_is_degraded_with_the_exact_renew_command(self) -> None:
        later = self.issue("reader-laptop", 20)
        soon = self.issue("reader-phone", 3, "read", "control:switch")
        self.issue("ci-bot", 5, "read", kind="automation")
        item = self.item()
        self.assertEqual(ops.DEGRADED, item["state"])
        self.assertTrue(item["reason"].startswith("2 access token(s) expire within 7 days: reader-phone on "), item["reason"])
        self.assertIn(soon["expires_at"][:10], item["reason"])
        self.assertLess(item["reason"].index("reader-phone"), item["reason"].index("ci-bot"), "soonest first")
        self.assertNotIn("reader-laptop", item["reason"])
        self.assertEqual("forgecommand token issue --principal reader-phone --kind human --scope control:switch --scope read --expires-in 30d", item["next_action"])
        self.assertIn("revoke the old token", item["reason"])
        args = build_parser().parse_args(item["next_action"].split()[1:])
        self.assertEqual((["control:switch", "read"], "human", "reader-phone"), (args.scope, args.kind, args.principal))
        self.assertNotIn(later["token_id"], json.dumps(item))

    def test_a_token_issued_short_lived_is_not_an_alarm_until_its_last_quarter(self) -> None:
        self.issue_for("ci-job", 0.125, "read")          # 3 hours, on purpose
        self.assertEqual(ops.HEALTHY, self.item()["state"])
        self.clock.advance(minutes=60)                   # 2 hours left of 3: not yet the last quarter (45 minutes)
        self.assertEqual(ops.HEALTHY, self.item()["state"])
        self.clock.advance(minutes=100)                  # 20 minutes left
        item = self.item()
        self.assertEqual(ops.DEGRADED, item["state"])
        self.assertIn("1 access token(s) expire within 7 days: ci-job on ", item["reason"])

    def test_a_thirty_day_token_is_warned_at_six_days_and_not_at_ten(self) -> None:
        self.issue_for("reader-phone", 30, "read")
        self.clock.advance(seconds=20 * DAY)             # 10 days left
        self.assertEqual(ops.HEALTHY, self.item()["state"])
        self.clock.advance(seconds=4 * DAY)              # 6 days left
        self.assertEqual(ops.DEGRADED, self.item()["state"])

    def test_a_token_with_no_known_issue_time_keeps_the_seven_day_rule(self) -> None:
        self.issue_for("ci-job", 0.125, "read")
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            from forgecommand import intents
            original = intents.token_metadata
            with mock.patch.object(intents, "token_metadata", lambda c, n: [{**t, "issued_at": None} for t in original(c, n)]):
                facts = ops._access_token_facts(connection, self.controller.settings, self.clock())
        self.assertEqual("expiring", facts["access_tokens"])
        self.assertNotIn("token_id", json.dumps(facts))

    def test_at_most_five_are_listed(self) -> None:
        for number in range(7):
            self.issue(f"device-{number}", 1 + number / 10)
        reason = self.item()["reason"]
        self.assertTrue(reason.startswith("7 access token(s) expire within 7 days: device-0 on "))
        self.assertIn("device-4", reason)
        self.assertNotIn("device-5", reason)
        self.assertIn("and more", reason)

    def test_a_token_already_replaced_by_a_longer_one_is_not_warned_about(self) -> None:
        self.issue("reader-phone", 3)
        self.issue("reader-phone", 30)
        self.assertEqual(ops.HEALTHY, self.item()["state"])
        self.issue("reader-tablet", 3)
        self.issue("reader-tablet", 30, "control:switch")  # a longer token that does not grant the same scopes is not a replacement
        self.assertEqual(ops.DEGRADED, self.item()["state"])

    def test_revoked_and_already_expired_tokens_are_not_expiring(self) -> None:
        revoked = self.issue("reader-old", 2)
        self.tokens.revoke(revoked["token_id"], actor="test-admin", reason="device lost")
        self.assertEqual(ops.HEALTHY, self.item()["state"])

    def test_expired_only_with_the_listener_enabled_needs_the_operator(self) -> None:
        self.issue("reader-phone", 1)
        self.clock.advance(days=2)
        self.listener()
        item = self.item()
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, item["state"])
        self.assertIn("no active access token can read", item["reason"])
        self.assertEqual("forgecommand token issue --principal reader-phone --kind human --scope read --expires-in 30d", item["next_action"])

    def test_a_listener_waiting_for_a_way_to_sign_in_is_degraded_in_plain_words_with_the_issue_command(self) -> None:
        from forgecommand.doctor import api_listener_diagnostic
        write_api_listener_record(self.state_dir, address="0.0.0.0:8766", allowed_origins=(), allowed_hosts=(), waiting=True)
        self.addCleanup(clear_api_listener_record, self.state_dir)
        item = api_listener_diagnostic(self.controller, None)
        self.assertEqual("DEGRADED", item.status)
        self.assertIn("enabled at 0.0.0.0:8766 but is not listening yet: no way to sign in yet", item.reason)
        self.assertIn("forgecommand token issue", item.remediation)
        self.assertTrue(item.evidence["waiting_for_token"])
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=(), allowed_hosts=())   # started: no waiting flag
        self.assertNotIn("waiting", api_listener_diagnostic(self.controller, None).reason)

    def test_an_old_listener_record_without_the_waiting_flag_is_still_read(self) -> None:
        from forgecommand.intents import API_LISTENER_RECORD, api_listener_status
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=(), allowed_hosts=())
        path = self.state_dir / API_LISTENER_RECORD
        record = json.loads(path.read_text())
        record.pop("waiting_for_first_key", None)
        record.pop("waiting_for_token", None)
        path.write_text(json.dumps(record))
        self.addCleanup(clear_api_listener_record, self.state_dir)
        status = api_listener_status(self.state_dir)
        self.assertTrue(status["enabled"])
        self.assertFalse(status["waiting_for_token"])

    def test_listener_enabled_with_no_tokens_at_all_needs_the_operator_with_a_generic_command(self) -> None:
        self.listener()
        item = self.item()
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, item["state"])
        self.assertTrue(item["next_action"].startswith(f"forgecommand token issue --principal {oc.os_actor()} --kind human --scope read"))

    def test_expired_only_without_a_listener_is_healthy(self) -> None:
        self.issue("reader-phone", 1)
        self.clock.advance(days=2)
        self.assertEqual(ops.HEALTHY, self.item()["state"])

    def test_secrets_and_hashes_are_never_shown(self) -> None:
        issued = self.issue("reader-phone", 2)
        raw = self.tokens.db.query("SELECT token_sha256 FROM operator_tokens")[0][0]
        self.listener()
        shown = json.dumps(self.item()) + json.dumps(self.items())
        for secret in (issued["token"], issued["token"].split(".")[2], issued["token_id"], raw):
            self.assertNotIn(secret, shown)
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            shown_attention = json.dumps([entry.to_object() for entry in attention.collect(connection, self.controller.settings, detail=False)])
        for secret in (issued["token"], issued["token_id"], raw):
            self.assertNotIn(secret, shown_attention)

    def test_without_settings_the_item_is_absent_like_the_qualification_item(self) -> None:
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            items, _ = ops.operator_view(connection)
        self.assertNotIn("health:access_tokens", [item["subject"] for item in items])

    def test_an_unreadable_token_table_is_unknown_never_healthy(self) -> None:
        facts = {"access_tokens": "unknown", "access_tokens_detail": {}}
        item = next(item for item in ops.classify({"tasks": [], "health": facts}) if item["subject"] == "health:access_tokens")
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, item["state"])
        self.assertEqual("forgecommand doctor", item["next_action"])

    def reissue_fact(self) -> bool:
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            summary = ops.status_summary(connection, self.controller.settings, host={}, servers=[], listener=None, controller={"integrity": "ok"}, now=self.clock())
        row = next(row for row in summary["rows"] if row["area"] == "access_tokens")
        return row["facts"]["admin_reissue"]

    def test_admin_reissue_is_true_for_a_persons_expiring_token(self) -> None:
        self.issue("reader-phone", 3)
        self.assertIs(True, self.reissue_fact())

    def test_admin_reissue_is_false_for_automation_only(self) -> None:
        self.issue("ci-bot", 3, "read", kind="automation")
        self.assertEqual(ops.DEGRADED, self.item()["state"])
        self.assertIs(False, self.reissue_fact())

    def test_admin_reissue_is_false_when_healthy(self) -> None:
        self.issue("reader-laptop", 20)
        self.assertIs(False, self.reissue_fact())

    def test_admin_reissue_follows_the_last_reader_when_no_reader_is_left(self) -> None:
        self.issue("reader-gone", 1)
        self.clock.advance(days=2)
        self.listener()
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, self.item()["state"])
        self.assertIs(True, self.reissue_fact())

    def test_plain_render_uses_words_not_the_subject(self) -> None:
        self.issue("reader-phone", 3)
        degraded = self.item()
        self.assertEqual("Access tokens", render.subject_words("health:access_tokens"))
        result = {"operator": {"state": "DEGRADED", "counts": {"DEGRADED": 1}, "lead": None, "items": [degraded]},
                  "controller_version": "0.1.0", "rollout_mode": "SHADOW", "database_integrity": "ok", "database_schema_version": 43,
                  "tasks": {}, "active_worker_count": 0, "configured_worker_limit": 1, "paused": False, "workers_drain": False, "emergency_stop": False}
        text = render.render(("status",), result)
        self.assertIn("- Access tokens: 1 access token(s) expire within 7 days: reader-phone on ", text)
        self.assertIn("What to do next:", text)
        self.assertIn("forgecommand token issue --principal reader-phone --kind human --scope read --expires-in 30d", text)
        self.assertNotIn("health:access_tokens", text)

    def test_attention_lists_the_warning_with_its_command(self) -> None:
        self.issue("reader-phone", 3)
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            found = [entry for entry in attention.collect(connection, self.controller.settings, detail=False) if entry.kind == attention.TOKEN_EXPIRY]
            counted = attention.count_items(connection, self.controller.settings)
        self.assertEqual(1, len(found))
        self.assertEqual("forgecommand token issue --principal reader-phone --kind human --scope read --expires-in 30d", found[0].command)
        self.assertEqual(ops.DEGRADED, found[0].state)
        self.assertEqual(attention.URGENCY[attention.TOKEN_EXPIRY], found[0].urgency)
        self.assertGreaterEqual(counted, 1)
        self.assertEqual(0, attention.exit_status(found), "a warning is not a blocked item")
        self.assertEqual(1, len([entry for entry in self.items() if entry["subject"] == "health:access_tokens"]), "one item, no duplicate OTHER item")

    def test_attention_reports_a_missing_read_token_as_needing_action(self) -> None:
        self.listener()
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            found = [entry for entry in attention.collect(connection, self.controller.settings, detail=False) if entry.kind == attention.TOKEN_EXPIRY]
        self.assertEqual([ops.NEEDS_OPERATOR_ACTION], [entry.state for entry in found])
        self.assertEqual(0, attention.exit_status(found), "needs a person but is not blocked or failed")

    def test_the_cli_status_and_the_api_status_show_the_same_item(self) -> None:
        self.issue("reader-phone", 3)
        root = ["--root", str(self.root)]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(0, main(root + ["--json", "status"]), err.getvalue())
        cli_item = next(item for item in json.loads(out.getvalue())["operator"]["items"] if item["subject"] == "health:access_tokens")
        api = QueryService(self.controller.settings.database, settings_provider=lambda: self.controller.settings).project("status")
        api_item = next(item for item in (api.get("data") or api)["operator"]["items"] if item["subject"] == "health:access_tokens")
        self.assertEqual(cli_item, api_item)
        self.assertEqual(ops.DEGRADED, cli_item["state"])
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}), redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.assertEqual(0, main(root + ["status"]))
        self.assertIn("Access tokens: 1 access token(s) expire within 7 days", out.getvalue())


if __name__ == "__main__":
    unittest.main()
