"""P12 S4 evidence (ECO-D-151), tests only: a guard-off report that arrives between the guard check and the write of an opt-in grant.

The action path ``_x_optin`` calls ``_guard_off_grant_refusal`` (guard on: None), then ``ProcessGroupOptIns.change`` writes.  The check is made deterministic: the
real check runs, and only after it returns None does a guard-off report install (the race window), then the action resumes.  The CORRECT behaviour asserted: no grant is
persisted and the next worker answer carries no grant.  It failed at the P12 controller tip da9c539e; P12-S4-R4 closed it with a recheck and a compensating revoke, which
Sol found could fail; P12-S4-R5 (ECO-D-167) replaces that with the per-machine guard order lock: the report now waits for the grant's commit (the ordinary order) and a
grant is never sent to a guard-off worker.  The report-wins order and a failing commit are in tests/test_px11_p12_s4_r5.py.
"""

from __future__ import annotations

import sys
import unittest
from unittest import mock

from forgecommand.admin_machines import AdminMachineSections
from forgecommand.process_group_optin import GRANTED, REVOKED, ProcessGroupOptIns
from tests.test_px11_p12_s4_r5 import WAIT, GuardOrderWorld, _Run
from tests.test_px11_r9_process_group_optin import (
    GUARD_OFF,
    MACHINE,
    REVOKE,
    SET,
    OptInWorld,
    fallback,
    setUpModule,  # noqa: F401  (unittest runs the shared setUpModule)
)  # noqa: F401  (the module-level scratch-database setup)


class _ReportDuringGrant(GuardOrderWorld):
    """A guard-off report sent from another thread at a pause point inside the grant (after its check, or after its write).  Since P12-S4-R5 the report waits for the
    machine's guard order lock until the grant has committed (the ordinary order), so it is never remembered between the check and the commit."""

    def report_at(self, pause: str) -> dict:
        if self.optins.state(MACHINE)["state"] == "granted":
            self.optins.change(MACHINE, grant=False, by="test", reason="reset between attempts")
        self.report(fallback("no_job_cgroup"))  # guard on
        real_check, real_change = AdminMachineSections._guard_off_grant_refusal, ProcessGroupOptIns.change
        seen: dict = {}
        report = _Run("report", lambda: self.report(GUARD_OFF))

        def send_report() -> None:
            waiting = self.watched.expect("report")
            report.start()
            seen["report_waited"] = waiting.wait(WAIT)
            seen["remembered_before_commit"] = self.cache.space_report(MACHINE).get("words") == GUARD_OFF["words"]

        def check(owner: object, target: str) -> str | None:
            problem = real_check(owner, target)
            if pause == "check" and problem is None and sys._getframe(1).f_code.co_name == "_x_optin":
                send_report()
            return problem

        def change(optins: ProcessGroupOptIns, machine_id: str, **kwargs):
            made = real_change(optins, machine_id, **kwargs)
            if pause == "write" and kwargs.get("grant"):
                send_report()
            return made

        with mock.patch.object(AdminMachineSections, "_guard_off_grant_refusal", check), mock.patch.object(ProcessGroupOptIns, "change", change):
            status, body = self.change("alex-phone", SET, MACHINE, {})
        reply = report.finish(self)["process_group_optin"]
        seen.update({"status": status, "outcome": body.get("outcome"), "state": self.optins.state(MACHINE)["state"],
                     "reply_carried": self.grant_carried(reply), "next_carried": self.grant_carried(self.report(GUARD_OFF)["process_group_optin"]) or self.next_carried()})
        return seen

    def assert_ordered(self, seen: dict) -> None:
        self.assertTrue(seen["report_waited"], "the guard-off report waits for the guard order lock")
        self.assertFalse(seen["remembered_before_commit"], "it is not remembered between the check and the commit")
        self.assertEqual(("SUCCEEDED", "granted"), (seen["outcome"], seen["state"]), "the grant committed first: the ordinary order")
        self.assertFalse(seen["reply_carried"] or seen["next_carried"], "no answer carries the grant while guard-off")


class GuardOffRacesGrantTests(_ReportDuringGrant):
    def test_a_guard_off_report_after_the_check_waits_for_the_commit_and_no_grant_is_sent(self) -> None:
        seen = self.report_at("check")
        print(f"EVIDENCE action_status={seen['status']} outcome={seen['outcome']} optin_state_after={seen['state']} report_waited_for_commit={seen['report_waited']} "
              f"next_answer_carried_grant={seen['next_carried']}")
        self.assert_ordered(seen)


class GuardOffRaceRepeatTests(_ReportDuringGrant):
    def test_the_race_after_the_check_twenty_times(self) -> None:
        for attempt in range(20):
            with self.subTest(attempt=attempt):
                self.assert_ordered(self.report_at("check"))
        self.assertEqual(20, len(self.rows(GRANTED)), "each grant committed once")
        self.assertEqual(19, len(self.rows(REVOKED)), "no compensating revoke: only the resets between attempts")

    def test_a_guard_off_report_after_the_write_twenty_times(self) -> None:
        for attempt in range(20):
            with self.subTest(attempt=attempt):
                self.assert_ordered(self.report_at("write"))
        self.assertEqual(20, len(self.rows(GRANTED)))
        self.assertEqual(19, len(self.rows(REVOKED)))


class GuardOffWireTests(OptInWorld):
    def grant(self) -> None:
        self.report(fallback("no_job_cgroup"))
        self.must("alex-phone", SET, MACHINE, {})
        self.assertEqual("granted", self.report(fallback("no_job_cgroup"))["process_group_optin"]["state"])

    def test_the_answer_to_the_report_that_announces_guard_off_carries_no_grant(self) -> None:
        self.grant()
        self.assertIsNone(self.report(GUARD_OFF)["process_group_optin"], "the very report that says guard-off is answered without the grant")

    def test_a_grant_persisted_before_guard_off_is_not_sent_while_guard_off(self) -> None:
        self.grant()
        self.report(GUARD_OFF)
        self.assertEqual("granted", self.optins.state(MACHINE)["state"], "the earlier grant stays on record")
        for _ in range(3):
            self.assertIsNone(self.report(GUARD_OFF)["process_group_optin"])
            self.assertIsNone(self.worker_service.offer(self.session(), {"free_slots": 0})["process_group_optin"], "nor in /worker/next")
        self.assertIsNone(self.optins.wire(MACHINE, report=GUARD_OFF))
        self.assertEqual("granted", self.optins.wire(MACHINE)["state"])
        self.assertEqual("granted", self.report(fallback("no_job_cgroup"))["process_group_optin"]["state"], "guard on again: sent again")

    def test_a_revoke_works_and_is_sent_while_guard_off(self) -> None:
        self.grant()
        self.report(GUARD_OFF)
        self.must("alex-phone", REVOKE, MACHINE, {})
        self.assertEqual("revoked", self.report(GUARD_OFF)["process_group_optin"]["state"])
        self.assertEqual("revoked", self.worker_service.offer(self.session(), {"free_slots": 0})["process_group_optin"]["state"])

    def test_the_action_endpoint_refuses_a_grant_while_guard_off(self) -> None:
        self.report(GUARD_OFF)
        status, body = self.change("alex-phone", SET, MACHINE, {})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual("none", self.optins.state(MACHINE)["state"])
        self.assertEqual([], self.rows(GRANTED, REVOKED), "nothing written")


if __name__ == "__main__":
    unittest.main()
