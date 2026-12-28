"""RC-S3b item 2: an administrator clears a machine's skills flag, with a reason.

The intent ``admin.machines.clear_skills_flag`` is refused for anyone who is not an administrator, for an unknown machine, for a machine that is not flagged, and for an empty or overlong
reason.  A clear sets the count to 0 and the flag off, writes who, when and why on the row, writes one audit row, and the machine receives skills again.
"""
from __future__ import annotations

import json
import shutil
import unittest
from datetime import UTC, datetime
from unittest.mock import patch

from forgecommand import skills_flag
from forgecommand.pull_adapter import PullAdapter
from tests import fast_fixtures
from tests.test_machine_admin import MachineWorld

MACHINE = "example-machine"
INTENT = "admin.machines.clear_skills_flag"
REASON = "the skills folder was repaired on the machine"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


@unittest.skipIf(shutil.which("openssl") is None, "the OpenSSL command-line tool is not installed")
class ClearSkillsFlagTests(MachineWorld):
    def setUp(self) -> None:
        super().setUp()
        self.identity = self.enrolled(MACHINE)

    def flag(self) -> None:
        for _ in range(skills_flag.THRESHOLD):
            with self.db.transaction() as connection:
                skills_flag.record_mismatch(connection, MACHINE, "2026-12-01T10:00:00+00:00")
        self.assertTrue(skills_flag.is_flagged(self.db, MACHINE))

    def row(self):
        return self.db.query("SELECT * FROM machine_skills_flags WHERE machine_id=?", (MACHINE,))[0]

    def audit(self) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (skills_flag.CLEARED,))

    def test_a_non_administrator_is_refused_and_nothing_changes(self) -> None:
        self.flag()
        params = {"reason": REASON}
        self.assertEqual(403, self.preview("team-phone", INTENT, MACHINE, params)[0])
        digest = self.preview("alex-phone", INTENT, MACHINE, params)[1]["precondition_digest"]
        envelope = self.service.new_envelope(INTENT, MACHINE, params, idempotency_key="ui-operator-1", precondition_digest=digest)
        status, _headers, body = self.post(envelope, self.people["team-phone"])
        self.assertEqual(403, status, body)
        self.assertTrue(skills_flag.is_flagged(self.db, MACHINE))
        self.assertEqual([], self.audit())

    def test_clearing_writes_the_row_and_one_audit_row(self) -> None:
        self.flag()
        status, shown = self.preview("alex-phone", INTENT, MACHINE, {"reason": REASON})
        self.assertEqual(200, status, shown)
        self.assertIsNone(shown["preview"]["blocked"])
        self.assertEqual([], self.audit(), "a preview writes nothing")
        body = self.must("alex-phone", INTENT, MACHINE, {"reason": REASON})
        self.assertEqual(MACHINE, body["result"]["machine_id"])
        row = self.row()
        self.assertEqual((0, 0, REASON), (row["consecutive_failures"], row["flagged"], row["clear_reason"]))
        self.assertTrue(row["cleared_by"].startswith("alex"), row["cleared_by"])
        self.assertTrue(row["cleared_at"])
        audit = self.audit()
        self.assertEqual(1, len(audit))
        details = json.loads(audit[0]["details_json"])
        self.assertEqual((MACHINE, REASON), (details["machine_id"], details["reason"]))
        self.assertEqual(row["cleared_by"], audit[0]["actor"])

    def test_an_unflagged_machine_is_refused(self) -> None:
        status, shown = self.preview("alex-phone", INTENT, MACHINE, {"reason": REASON})
        self.assertEqual(200, status, shown)
        self.assertIn("nothing to clear", shown["preview"]["blocked"])
        with self.db.transaction() as connection:
            skills_flag.record_mismatch(connection, MACHINE, "2026-12-01T10:00:00+00:00")      # (one mismatch is a count, not a flag)
        self.assertNotEqual(200, self.change("alex-phone", INTENT, MACHINE, {"reason": REASON})[0])
        self.assertEqual([], self.audit())
        self.flag()
        self.must("alex-phone", INTENT, MACHINE, {"reason": REASON})
        self.assertNotEqual(200, self.change("alex-phone", INTENT, MACHINE, {"reason": REASON}, key="again")[0], "a second clear finds nothing to clear")
        self.assertEqual(1, len(self.audit()))

    def test_an_unknown_machine_and_a_bad_reason_are_refused(self) -> None:
        self.flag()
        status, shown = self.preview("alex-phone", INTENT, "no-such-machine", {"reason": REASON})
        self.assertIn("has enrolled", shown["preview"]["blocked"])
        for params in ({}, {"reason": ""}, {"reason": "   "}, {"reason": "x" * (skills_flag.MAX_REASON + 1)}, {"reason": REASON, "extra": 1}):
            with self.subTest(params=params):
                self.assertEqual(400, self.preview("alex-phone", INTENT, MACHINE, params)[0])
        self.assertTrue(skills_flag.is_flagged(self.db, MACHINE))
        self.assertEqual([], self.audit())

    def test_after_a_clear_the_machine_receives_skills_again(self) -> None:
        adapter = PullAdapter(self.db, self.controller.settings.runtime_dir, skills=lambda: object(), features=lambda machine, job: frozenset({"skills"}), clock=lambda: datetime.now(UTC))
        with patch.object(adapter, "receives_documents", return_value=True):
            self.assertTrue(adapter.receives_skills(MACHINE))
            self.flag()
            self.assertFalse(adapter.receives_skills(MACHINE))
            self.must("alex-phone", INTENT, MACHINE, {"reason": REASON})
            self.assertTrue(adapter.receives_skills(MACHINE))
            with self.db.transaction() as connection:
                skills_flag.record_mismatch(connection, MACHINE, "2026-12-02T10:00:00+00:00")
            self.assertTrue(adapter.receives_skills(MACHINE), "the count starts again from 0")

    def test_flagging_again_after_a_clear_drops_the_old_clear_words(self) -> None:
        self.flag()
        self.must("alex-phone", INTENT, MACHINE, {"reason": REASON})
        self.flag()
        row = self.row()
        self.assertEqual((1, None, None, None), (row["flagged"], row["cleared_by"], row["cleared_at"], row["clear_reason"]))


if __name__ == "__main__":
    unittest.main()
