"""FC-46a2a: the controller's telemetry challenge (Enrollment.issue_telemetry_challenge, WorkerService.report).

* A report's answer carries ``telemetry_challenge`` (64 lowercase hex) only while the machine has an active telemetry grant; without one, or once it ran out or was revoked, it has none
  and nothing is written.
* Each challenge is recorded with the machine and the controller's time of issue; each report gets a new one.
* Only the newest TELEMETRY_CHALLENGES_KEPT challenges are kept per machine, and pruning one machine leaves another's alone.
"""
from __future__ import annotations

import re
import unittest
from datetime import UTC, timedelta

from forgecommand.enrollment import TELEMETRY_CHALLENGES_KEPT
from forgecommand.machine_ca import fingerprint_of
from forgecommand.worker_service import WorkerService
from tests.worker_world import AuthorityWorld, good_report

MACHINE, OTHER = "example-machine", "other-machine"
GRANT = {"endpoint_id": "local-model", "actor": "admin", "admin": True, "reason": "read its memory pressure while qualifying a model"}
HEX64 = re.compile(r"[0-9a-f]{64}")


def iso(value) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


class ChallengeTests(AuthorityWorld):
    def setUp(self) -> None:
        super().setUp()
        self.answer, _ = self.enroll(MACHINE)
        self.who = self.enrollment.authenticate(fingerprint_of(self.answer["certificate_pem"]))
        self.service = WorkerService(self.db, self.enrollment, self.state / "runtime", clock=lambda: self.now)

    def challenges(self, machine_id: str = MACHINE) -> list[dict]:
        return [dict(row) for row in self.db.query("SELECT * FROM machine_telemetry_challenges WHERE machine_id=? ORDER BY issued_at, rowid", (machine_id,))]

    def report(self, who=None) -> dict:
        return self.service.report(who or self.who, good_report())

    def test_no_grant_no_challenge_and_nothing_written(self) -> None:
        answer = self.report()
        self.assertTrue(answer["recorded"])
        self.assertNotIn("telemetry_challenge", answer)
        self.assertEqual([], self.challenges())

    def test_an_active_grant_gets_a_recorded_challenge_on_each_report(self) -> None:
        self.enrollment.grant_telemetry(MACHINE, **GRANT)
        first = self.report()["telemetry_challenge"]
        self.advance(seconds=60)
        second = self.report()["telemetry_challenge"]
        for nonce in (first, second):
            self.assertRegex(nonce, HEX64)
            self.assertEqual(64, len(nonce))
        self.assertNotEqual(first, second)
        rows = self.challenges()
        self.assertEqual([first, second], [row["nonce"] for row in rows])
        self.assertEqual([iso(self.now - timedelta(seconds=60)), iso(self.now)], [row["issued_at"] for row in rows])

    def test_a_grant_that_ran_out_or_was_revoked_gets_no_challenge(self) -> None:
        self.enrollment.grant_telemetry(MACHINE, **{**GRANT, "days": 1})
        self.assertIn("telemetry_challenge", self.report())
        self.advance(days=1)
        self.assertNotIn("telemetry_challenge", self.report(), "expiry is judged on the controller's clock")
        self.enrollment.grant_telemetry(MACHINE, **GRANT)
        self.assertIn("telemetry_challenge", self.report())
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        self.assertNotIn("telemetry_challenge", self.report())
        self.assertEqual(2, len(self.challenges()))

    def test_only_the_newest_challenges_are_kept_per_machine(self) -> None:
        other_answer, _ = self.enroll(OTHER)
        other = self.enrollment.authenticate(fingerprint_of(other_answer["certificate_pem"]))
        self.enrollment.grant_telemetry(MACHINE, **GRANT)
        self.enrollment.grant_telemetry(OTHER, **GRANT)
        kept_other = self.report(other)["telemetry_challenge"]
        issued = []
        for step in range(TELEMETRY_CHALLENGES_KEPT + 5):
            if step % 2:
                self.advance(seconds=60)      # (some share a second: the newest are kept by insertion order within one)
            issued.append(self.report()["telemetry_challenge"])
        self.assertEqual(issued[-TELEMETRY_CHALLENGES_KEPT:], [row["nonce"] for row in self.challenges()])
        self.assertEqual([kept_other], [row["nonce"] for row in self.challenges(OTHER)])


if __name__ == "__main__":
    unittest.main()
