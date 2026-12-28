"""FC-46c: the telemetry grant (Enrollment.grant_telemetry, revoke_telemetry, active_telemetry_grant).

* Only an administrator grants or revokes, and a refusal writes nothing.
* A grant and its revocation leave audit rows; a grant that ran out is ended as EXPIRED by the next grant; a second grant while one is active is refused.
* A machine that has ever held a grant (active, expired or revoked) is exempt from the 30-day waiting limit at renewal (P5-01); a never-granted one is refused as before.
* Refusing or revoking a machine ends its open grant as MACHINE_ENDED.
* A grant is not an approval: a granted quarantined machine renews and reports but is not approved and is offered no work.
"""
from __future__ import annotations

import json
import unittest
from datetime import timedelta
from unittest import mock

from forgecommand.enrollment import EnrollmentError, _iso as iso
from forgecommand.machine_ca import fingerprint_of
from forgecommand.pull_adapter import MachineContactError, PullAdapter
from forgecommand.worker_service import WorkerService
from tests.worker_world import AuthorityWorld, good_report

MACHINE = "example-machine"
GRANT = {"endpoint_id": "local-model", "actor": "admin", "admin": True, "reason": "read its memory pressure while qualifying a model"}


class GrantWorld(AuthorityWorld):
    def setUp(self) -> None:
        super().setUp()
        self.answer, self.identity = self.enroll(MACHINE)

    def grants(self) -> list[dict]:
        return [dict(row) for row in self.db.query("SELECT * FROM machine_telemetry_grants ORDER BY granted_at, grant_id")]

    def audits(self, kind: str) -> list[dict]:
        return [dict(row) for row in self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY occurred_at, rowid", (kind,))]

    def certificates(self) -> int:
        return self.db.query("SELECT COUNT(*) FROM machine_certificates WHERE machine_id=?", (MACHINE,))[0][0]

    def grant(self, **changes):
        return self.enrollment.grant_telemetry(MACHINE, **{**GRANT, **changes})

    def renewal(self) -> str:
        return self.identity.make_request(renewal=True)

    def go_stale(self) -> None:
        self.advance(days=31)


class GrantTests(GrantWorld):
    def test_a_non_administrator_is_refused_and_nothing_is_written(self) -> None:
        audits = len(self.db.query("SELECT * FROM audit_events"))
        with self.assertRaisesRegex(EnrollmentError, "Only an administrator.*Nothing was changed"):
            self.grant(admin=False)
        self.assertEqual([], self.grants())
        self.assertEqual(audits, len(self.db.query("SELECT * FROM audit_events")))
        self.grant()
        with self.assertRaisesRegex(EnrollmentError, "Only an administrator.*Nothing was changed"):
            self.enrollment.revoke_telemetry(MACHINE, actor="operator", admin=False, reason="no")
        self.assertIsNone(self.grants()[0]["ended_at"])
        self.assertEqual([], self.audits("MACHINE_TELEMETRY_REVOKED"))

    def test_a_grant_is_recorded_with_its_audit_row_and_changes_nothing_about_the_machine(self) -> None:
        before = dict(self.db.query("SELECT * FROM machine_identities")[0])
        granted = self.grant()
        self.assertEqual(("tg-", MACHINE, "local-model", "admin"), (granted["grant_id"][:3], granted["machine_id"], granted["endpoint_id"], granted["granted_by"]))
        self.assertIsNone(granted["ended_at"])
        self.assertEqual(iso(self.now), granted["granted_at"])
        self.assertEqual(iso(self.now + timedelta(days=30)), granted["expires_at"], "thirty days unless asked otherwise")
        self.assertEqual(granted["grant_id"], self.enrollment.active_telemetry_grant(MACHINE)["grant_id"])
        self.assertEqual(before, dict(self.db.query("SELECT * FROM machine_identities")[0]))
        rows = self.audits("MACHINE_TELEMETRY_GRANTED")
        self.assertEqual(1, len(rows))
        details = json.loads(rows[0]["details_json"])
        self.assertEqual({"grant_id": granted["grant_id"], "endpoint_id": "local-model", "expires_at": granted["expires_at"]}, details)

    def test_the_inputs_are_checked_before_anything_is_written(self) -> None:
        for changes, words in (({"endpoint_id": ""}, "endpoint"), ({"endpoint_id": "x" * 129}, "endpoint"), ({"days": 0}, "between 1 and 365"), ({"days": 366}, "between 1 and 365"),
                               ({"days": True}, "between 1 and 365"), ({"reason": "  "}, "Say why")):
            with self.subTest(changes=changes), self.assertRaisesRegex(EnrollmentError, words):
                self.grant(**changes)
        with self.assertRaisesRegex(EnrollmentError, "No machine called"):
            self.enrollment.grant_telemetry("no-such-machine", **GRANT)
        self.assertEqual([], self.grants())
        self.assertEqual(iso(self.now + timedelta(days=365)), self.grant(days=365)["expires_at"])

    def test_a_refused_or_revoked_machine_cannot_be_granted(self) -> None:
        self.enrollment.refuse(MACHINE, actor="operator", reason="not ours")
        with self.assertRaisesRegex(EnrollmentError, "refused, so it cannot be given a telemetry grant"):
            self.grant()
        self.assertEqual([], self.grants())

    def test_a_second_grant_while_one_is_active_is_refused(self) -> None:
        first = self.grant()
        with self.assertRaisesRegex(EnrollmentError, "already has an active telemetry grant.*revoke it first"):
            self.grant(endpoint_id="other-model")
        self.assertEqual([first["grant_id"]], [row["grant_id"] for row in self.grants()])
        self.assertEqual(1, len(self.audits("MACHINE_TELEMETRY_GRANTED")))

    def test_revoking_ends_the_grant_and_writes_an_audit_row(self) -> None:
        granted = self.grant()
        self.advance(hours=1)
        ended = self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="the qualification finished")
        self.assertEqual(("REVOKED", "admin", "the qualification finished"), (ended["end_kind"], ended["ended_by"], ended["end_reason"]))
        self.assertIsNone(self.enrollment.active_telemetry_grant(MACHINE))
        rows = self.audits("MACHINE_TELEMETRY_REVOKED")
        self.assertEqual([granted["grant_id"]], [json.loads(row["details_json"])["grant_id"] for row in rows])
        with self.assertRaisesRegex(EnrollmentError, "no open telemetry grant"):
            self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="again")
        again = self.grant()                       # a new grant after a revocation gets a new id
        self.assertNotEqual(granted["grant_id"], again["grant_id"])
        self.assertEqual(["REVOKED", None], [row["end_kind"] for row in self.grants()])

    def test_a_grant_that_ran_out_is_ended_as_expired_by_the_next_grant_in_the_same_call(self) -> None:
        old = self.grant(days=2)
        self.advance(days=2)
        self.assertIsNone(self.enrollment.active_telemetry_grant(MACHINE), "judged by the code: the row is still open")
        self.assertIsNone(self.grants()[0]["ended_at"])
        new = self.grant(endpoint_id="other-model")
        rows = {row["grant_id"]: row for row in self.grants()}
        self.assertEqual(("EXPIRED", "controller"), (rows[old["grant_id"]]["end_kind"], rows[old["grant_id"]]["ended_by"]))
        self.assertEqual(rows[new["grant_id"]]["granted_at"], rows[old["grant_id"]]["ended_at"])
        self.assertIsNone(rows[new["grant_id"]]["ended_at"])
        self.assertEqual(new["grant_id"], self.enrollment.active_telemetry_grant(MACHINE)["grant_id"])


class RenewalTests(GrantWorld):
    def test_a_stale_quarantined_machine_with_an_active_grant_renews(self) -> None:
        self.advance(days=29)
        self.grant(days=10)
        self.advance(days=2)                        # 31 days after enrolling, inside the grant
        before = self.certificates()
        renewed = self.enrollment.renew(MACHINE, self.renewal())
        self.assertEqual(before + 1, self.certificates())
        self.assertEqual("QUARANTINED", self.db.query("SELECT state FROM machine_identities")[0]["state"])
        self.assertTrue(fingerprint_of(renewed["certificate_pem"]))

    def test_a_stale_machine_with_no_grant_is_refused_as_before(self) -> None:
        self.go_stale()
        before = self.certificates()
        with self.assertRaisesRegex(EnrollmentError, "waited 30 days for approval without getting it"):
            self.enrollment.renew(MACHINE, self.renewal())
        self.assertEqual(before, self.certificates())
        self.assertEqual("REFUSED", self.db.query("SELECT state FROM machine_identities")[0]["state"])

    def test_a_stale_machine_whose_grant_ran_out_keeps_renewing_and_stays_quarantined(self) -> None:      # P5-01: a machine that was ever granted is never refused for waiting
        self.advance(days=29)
        granted = self.grant(days=1)
        self.advance(days=2)
        before = self.certificates()
        self.enrollment.renew(MACHINE, self.renewal())
        self.assertEqual(before + 1, self.certificates())
        self.assertEqual("QUARANTINED", self.db.query("SELECT state FROM machine_identities")[0]["state"])
        self.assertEqual(granted["grant_id"], self.grants()[0]["grant_id"])

    def test_a_stale_machine_whose_grant_was_revoked_keeps_renewing_and_stays_quarantined(self) -> None:
        self.advance(days=29)
        self.grant()
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        self.advance(days=2)
        before = self.certificates()
        self.enrollment.renew(MACHINE, self.renewal())
        self.assertEqual(before + 1, self.certificates())
        self.assertEqual("QUARANTINED", self.db.query("SELECT state FROM machine_identities")[0]["state"])

    def test_a_grant_revoked_while_the_certificate_is_signed_still_issues_the_certificate(self) -> None:
        self.advance(days=29)
        self.grant()
        self.advance(days=2)
        real = self.authority.sign_client

        def revoke_then_sign(request_pem: str, machine_id: str):
            self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="revoked mid-signing")
            return real(request_pem, machine_id)

        before = self.certificates()
        with mock.patch.object(self.authority, "sign_client", side_effect=revoke_then_sign) as signing:
            self.enrollment.renew(MACHINE, self.renewal())
        signing.assert_called_once()
        self.assertEqual(before + 1, self.certificates())
        self.assertEqual("QUARANTINED", self.db.query("SELECT state FROM machine_identities")[0]["state"])
        self.assertEqual("REVOKED", self.grants()[0]["end_kind"])

    def test_an_approved_or_young_machine_renews_with_or_without_a_grant(self) -> None:
        before = self.certificates()
        self.enrollment.renew(MACHINE, self.renewal())
        self.assertEqual(before + 1, self.certificates())
        self.grant()
        self.enrollment.renew(MACHINE, self.renewal())
        self.assertEqual(before + 2, self.certificates())


class MachineEndsGrantTests(GrantWorld):
    def test_refusing_a_machine_ends_its_open_grant_as_machine_ended(self) -> None:
        granted = self.grant()
        self.enrollment.refuse(MACHINE, actor="operator", reason="not ours")
        row = self.grants()[0]
        self.assertEqual((granted["grant_id"], "MACHINE_ENDED", "operator"), (row["grant_id"], row["end_kind"], row["ended_by"]))
        self.assertIn("refused", row["end_reason"])
        ended = self.audits("MACHINE_TELEMETRY_ENDED")
        self.assertEqual([granted["grant_id"]], [json.loads(item["details_json"])["grant_id"] for item in ended])
        self.assertIsNone(self.enrollment.active_telemetry_grant(MACHINE))

    def test_revoking_a_machine_ends_its_open_grant_as_machine_ended(self) -> None:
        granted = self.grant()
        self.enrollment.revoke(MACHINE, actor="admin", reason="lost the laptop")
        row = self.grants()[0]
        self.assertEqual((granted["grant_id"], "MACHINE_ENDED", "admin"), (row["grant_id"], row["end_kind"], row["ended_by"]))
        self.assertIn("revoked", row["end_reason"])
        self.assertEqual(1, len(self.audits("MACHINE_TELEMETRY_ENDED")))
        with self.assertRaisesRegex(EnrollmentError, "revoked, so it cannot be given"):
            self.grant()

    def test_refusing_or_revoking_a_machine_without_a_grant_writes_no_grant_audit(self) -> None:
        self.enrollment.revoke(MACHINE, actor="admin", reason="retired")
        self.assertEqual([], self.audits("MACHINE_TELEMETRY_ENDED"))
        self.assertEqual([], self.grants())


class GrantIsNotApprovalTests(GrantWorld):
    def test_a_granted_quarantined_machine_renews_and_reports_but_is_not_approved_and_gets_no_work(self) -> None:
        self.grant()
        fingerprint = fingerprint_of(self.answer["certificate_pem"])
        who = self.enrollment.authenticate(fingerprint)
        self.assertEqual(("QUARANTINED", False, "NONE"), (who["state"], who["approval_pending"], who["qualification"]))
        service = WorkerService(self.db, self.enrollment, self.state / "runtime", clock=lambda: self.now)
        before = self.certificates()
        renewed = service.renew(who, {"certificate_request": self.renewal()})
        self.assertEqual(before + 1, self.certificates())
        self.assertTrue(renewed["certificate_pem"])
        self.assertTrue(service.report(who, good_report())["recorded"])
        # nothing is handed out: an offer needs an approval, and a grant is not one
        self.assertIsNone(service.offer(who, {"free_slots": 1, "wait_seconds": 0})["job"])
        row = self.db.query("SELECT state,approval_json,qualification FROM machine_identities")[0]
        self.assertEqual(("QUARANTINED", None, "NONE"), (row["state"], row["approval_json"], row["qualification"]))
        self.assertEqual("waiting for approval", self.enrollment.machine(MACHINE)["status"])
        with self.assertRaisesRegex(MachineContactError, "is quarantined"):
            PullAdapter(self.db, self.state / "runtime", clock=lambda: self.now).launch(MACHINE, dispatch_id="d-1", runner_id="r-1", packet_digest="0" * 64)


if __name__ == "__main__":
    unittest.main()
