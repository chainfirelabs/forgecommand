"""Row 78: admin session lines name the browser and address of the sign-in they belong to; the session id is only a Technical details value."""
from __future__ import annotations

import json
import unittest

from forgecommand import timeline
from tests.password_world import PasswordWorld

SESSION = "session:0123456789abcdef"


def row(event_type: str, device: str, **details):
    body = {"account_name": "demo-admin", "device": device, **details}
    return {"audit_id": 1, "occurred_at": "2026-01-02T03:04:05+00:00", "event_type": event_type, "repository_id": None, "task_id": None, "details_json": json.dumps(body)}


class SentenceTests(unittest.TestCase):
    def test_a_password_sign_in_is_named_by_its_browser_and_address(self) -> None:
        record = {"device_label": "Chrome on Linux", "address": "192.0.2.5"}
        started = timeline.describe(row("ADMIN_SESSION_STARTED", SESSION), sign_in=record)
        self.assertEqual("demo-admin started an admin session from Chrome on Linux at 192.0.2.5.", started["sentence"])
        self.assertEqual([["Session id", SESSION]], started["technical"])
        ended = timeline.describe(row("ADMIN_SESSION_ENDED", SESSION, ended_because="idle for 15 minutes"), sign_in=record)
        self.assertEqual("demo-admin's admin session from Chrome on Linux at 192.0.2.5 ended: it was idle for 15 minutes.", ended["sentence"])

    def test_nothing_recorded_says_nothing_and_never_the_session_id(self) -> None:
        for record in (None, {"device_label": "<b>x</b>", "address": "unknown"}):
            entry = timeline.describe(row("ADMIN_SESSION_STARTED", SESSION), sign_in=record)
            self.assertEqual("demo-admin started an admin session.", entry["sentence"])
            self.assertEqual([["Session id", SESSION]], entry["technical"])

    def test_a_device_token_keeps_its_name_and_shows_no_address(self) -> None:
        entry = timeline.describe(row("ADMIN_SESSION_STARTED", "demo-laptop"))
        self.assertEqual("demo-admin started an admin session from demo-laptop.", entry["sentence"])
        self.assertNotIn("technical", entry)

    def test_hidden_work_gets_no_record_and_no_technical_details(self) -> None:
        entry = timeline.describe(row("ADMIN_SESSION_STARTED", SESSION), hide_work=True, sign_in={"device_label": "Chrome on Linux", "address": "192.0.2.5"})
        self.assertNotIn("technical", entry)
        self.assertNotIn("192.0.2.5", entry["sentence"])
        self.assertNotIn(SESSION, entry["sentence"])


class StatusRouteTests(PasswordWorld):
    def test_rows_already_written_are_read_with_the_sign_in_record_even_after_it_ended(self) -> None:
        self.sign_up()
        alex = self.log_in()
        name = self.use(alex)
        self.assertEqual(200, self.start_session(name)[0])
        self.service.credentials.end_session(self.session_id(alex), actor="x", reason="signed out")
        self.service.admin_sessions.revalidate_all()
        record = self.service.db.query("SELECT device_label,address FROM password_sessions WHERE session_id=?", (self.session_id(alex),))[0]
        phone = self.log_in()
        events = self.get("/api/v1/timeline?kind=signin&limit=100", phone["session"])[2]["data"]["events"]
        mine = [event for event in events if "admin session" in event["sentence"]]
        self.assertEqual(2, len(mine), events)
        for event in mine:
            self.assertIn(f"admin session from {record['device_label']} at {record['address']}", event["sentence"])
            self.assertNotIn("session:", event["sentence"])
            self.assertEqual([["Session id", self.principal_of(alex)]], event["technical"])


class AdminSignInCardTests(PasswordWorld):
    """Issue row 98: Admin > Sign-in, "Recent sign-ins and refusals"."""

    def activity(self) -> list[dict]:
        self.assertEqual(200, self.start_session("alex-phone")[0])
        status, body = self.overview("alex-phone")
        self.assertEqual(200, status, body)
        return body["sign_in_activity"]

    def test_a_password_sign_in_is_named_by_its_browser_and_address_even_after_it_ended(self) -> None:
        self.sign_up()
        alex = self.log_in()
        self.service.credentials.end_session(self.session_id(alex), actor="x", reason="signed out")
        record = self.service.db.query("SELECT device_label,address FROM password_sessions WHERE session_id=?", (self.session_id(alex),))[0]
        rows = [row for row in self.activity() if ["Session id", self.principal_of(alex)] in row.get("technical", [])]
        self.assertEqual(1, len(rows), self.activity())
        self.assertEqual((record["device_label"], record["address"]), (rows[0]["device"], rows[0]["address"]))
        for row in self.activity():
            self.assertNotIn("session:", str(row["device"]))

    def test_a_session_with_no_record_and_nothing_written_in_the_row_is_never_guessed(self) -> None:
        with self.service.db.transaction() as connection:
            self.service.db.audit(connection, actor=SESSION, event_type="SIGN_IN", reason="a person signed in with a password", controller_version="0", policy_version="accounts-1",
                                  details={"account_name": "demo-admin", "device": SESSION, "method": "password"}, correlation={"outcome_class": "SUCCEEDED"})
        row = [row for row in self.activity() if row["account"] == "demo-admin"][0]
        self.assertEqual((None, None, [["Session id", SESSION]]), (row["device"], row["address"], row.get("technical")))

    def test_a_device_token_keeps_its_name_and_has_no_technical_details(self) -> None:
        with self.service.db.transaction() as connection:
            self.service.db.audit(connection, actor="demo-laptop", event_type="SIGN_IN", reason="a device signed in", controller_version="0", policy_version="accounts-1",
                                  details={"account_name": "demo-admin", "device": "demo-laptop", "address": "192.0.2.7", "method": "token"}, correlation={"outcome_class": "SUCCEEDED"})
        row = [row for row in self.activity() if row["account"] == "demo-admin"][0]
        self.assertEqual(("demo-laptop", "192.0.2.7"), (row["device"], row["address"]))
        self.assertNotIn("technical", row)


if __name__ == "__main__":
    unittest.main()
