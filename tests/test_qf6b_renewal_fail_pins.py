"""QF-6b: S5/R6 pinned THROUGH a requalify (renewal) job.

A failed renewal invalidates the old PASS at once: dispatch for that capability is refused with NO_FRESH_EXACT_QUALIFICATION, the Fleet's
head activation event does not move, and an attempt dispatched before the failure is untrusted (its trust refusal names the later FAIL).
A renewal cancelled during its run leaves the old PASS usable.

Everything is a fake or a throwaway root.  The renewal's run is ``FailRecordingRun``, a ``FakeRun`` that, like the real run, writes a FAIL
record for the failed roles through the controller's ``record_qualification`` (mirrors qualification_run.py:2524-2531).  The harnesses are
reused, not copied: ``RequalifyWorld`` / ``FakeRun`` / ``Clock`` from test_fleet_requalify, ``BUILD`` / ``iso`` from test_qualified_dispatch.
"""
from __future__ import annotations

import copy
import unittest
from unittest import mock
from datetime import UTC, datetime, timedelta

from forgecommand import fleet_requalify as fr
from forgecommand import qualification_gate
from forgecommand.config import Settings
from forgecommand.environment_contracts import QualificationRecord, payload_sha256
from tests import fast_fixtures
from tests.test_environment_contracts import qualification_body
from tests.test_fleet_requalify import Clock, FakeRun, RequalifyWorld
from tests.test_qualified_dispatch import BUILD, iso

OLD_PASS_EVENT = "activation-one"     # the event QualifiedWorld.activate writes for the Fleet the renewal starts from


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


def fail_record(world: RequalifyWorld, endpoint_id: str, qid: str, *, roles: list[str], observed: datetime, agent_tool: dict | None = None) -> QualificationRecord:
    """A FAIL record for ``roles`` of one endpoint of the active Fleet, bound the way ``RequalifyWorld.record_for`` binds a PASS."""
    endpoint = next(item for item in world.manifest.envelope.payload["endpoints"] if item["endpoint_id"] == endpoint_id)
    body = copy.deepcopy(qualification_body(world.manifest.digest))
    payload = body["payload"]
    payload.update(qualification_id=qid, endpoint_id=endpoint_id, capability_id=endpoint["capability_id"], roles=roles, kind="QUICK", result="FAIL", max_output=16384,
                   provider=endpoint["provider"], model=endpoint["model"], build=endpoint["build"], resource_profile=endpoint["resource_profile"], catalog_digest=endpoint["catalog_digest"],
                   config_digest=endpoint["config_digest"], harness_digest=endpoint["harness_digest"], observed_at=iso(observed),
                   expires_at=iso(observed + timedelta(days=30)), controller_build=BUILD)
    if agent_tool is not None:
        payload["agent_tool"] = agent_tool
    body["object_id"] = qid
    body["payload_sha256"] = payload_sha256(payload)
    return QualificationRecord.from_object(body)


class FailRecordingRun(FakeRun):
    """FakeRun, plus the one thing the real run does on a failure: write a FAIL record for the failed roles before it returns.

    qualification_run.py:2524-2531 writes ``record_body(..., result="FAIL", roles=sorted(failed))`` via ``controller.record_qualification`` and
    puts its id under ``records.fail``; FakeRun's own fail branch only returns the summary, so this subclass adds the write and the id.
    """

    def __call__(self, request, seams):
        status, summary = super().__call__(request, seams)
        if not self.fail:
            return status, summary
        failed = sorted(self.fail)
        record = fail_record(self.world, request.endpoint_id, f"requal-fail-{len(self.requests)}", roles=failed, observed=datetime.now(UTC))
        stored = seams.root_controller_factory(Settings.from_root(self.world.root)).record_qualification(
            record, actor=request.actor, reason=request.reason, declared_actor=record.envelope.payload["actor"])
        summary["records"]["fail"] = {"qualification_id": stored.envelope.object_id, "payload_sha256": stored.digest, "roles": failed}
        return status, summary


class FailedRenewalPinTests(RequalifyWorld):
    def test_before_any_renewal_the_active_fleet_role_is_dispatch_ready(self) -> None:
        self.active_expiring_in(1)
        verdict = self.verdict()
        self.assertTrue(verdict.qualified)
        self.assertNotEqual("NO_FRESH_EXACT_QUALIFICATION", verdict.reason_code)

    def test_a_failed_renewal_refuses_dispatch_at_once_and_leaves_the_fleet_snapshot_alone(self) -> None:
        clock = self.active_expiring_in(1)
        self.assertEqual(OLD_PASS_EVENT, self.head_event())
        run = FailRecordingRun(self, fail={"implementation": "the check did not pass"})
        started = self.requalifier(run, clock=clock).start("local:uid:1000")
        self.assertEqual(fr.FAILED, started["state"])
        self.assertEqual(OLD_PASS_EVENT, self.head_event(), "the Fleet's snapshot still names the old PASS")
        verdict = self.verdict()
        self.assertFalse(verdict.qualified)
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", verdict.reason_code)
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", self.refused().verdict.reason_code)

    def test_an_attempt_dispatched_before_a_failed_renewal_is_untrusted_and_the_reason_names_the_later_fail(self) -> None:
        clock = self.active_expiring_in(1)
        receipt = self.dispatch()
        fast_fixtures.settle_end_check(self.controller.db, receipt["attempt_id"])
        self.finish_no_change(receipt)
        self.assertIsNone(self.controller._attempt_trust_refusal(receipt["attempt_id"]), "trusted while the PASS stands")
        started = self.requalifier(FailRecordingRun(self, fail={"implementation": "the check did not pass"}), clock=clock).start("local:uid:1000")
        self.assertEqual(fr.FAILED, started["state"])
        reason = self.controller._attempt_trust_refusal(receipt["attempt_id"])
        self.assertIsNotNone(reason)
        self.assertIn("QUALIFICATION_OVERTAKEN_BY_FAIL", reason)

    def test_a_renewal_cancelled_during_its_run_keeps_the_old_pass_usable_and_the_earlier_attempt_trusted(self) -> None:
        clock = self.active_expiring_in(1)
        receipt = self.dispatch()
        fast_fixtures.settle_end_check(self.controller.db, receipt["attempt_id"])
        self.finish_no_change(receipt)
        requalifier = self.requalifier(FakeRun(self, hold=True), clock=clock, start_thread=None)
        started = requalifier.start("local:uid:1000")
        self.assertTrue(self.run.started.wait(10))
        requalifier.cancel("local:uid:1000", started["job_id"])
        requalifier.wait(started["job_id"])
        self.assertEqual(fr.CANCELED, self.job(started["job_id"])["state"])
        self.assertTrue(self.run.canceled)
        self.assertEqual(OLD_PASS_EVENT, self.head_event())
        self.assertTrue(self.verdict().qualified, "dispatch is still ready on the old PASS")
        self.assertIsNone(self.controller._attempt_trust_refusal(receipt["attempt_id"]))


MULTI_ROLES = ("implementation", "review")


class MultiRoleWorld(RequalifyWorld):
    """The active Fleet's one endpoint is qualified for two roles, so one PASS record covers both and a renewal can fail only one of them."""

    def fleet_payload(self) -> dict:
        fleet = super().fleet_payload()
        endpoint = fleet["payload"]["endpoints"][0]
        endpoint["roles"] = list(MULTI_ROLES)
        suite = fleet["payload"]["activation_policy"]["required_suites"][0]
        fleet["payload"]["activation_policy"]["required_suites"] = [{**suite, "role": role} for role in MULTI_ROLES]
        fleet["payload_sha256"] = payload_sha256(fleet["payload"])
        return fleet

    def record(self, manifest_digest, *, roles=("implementation",), **options):
        if tuple(roles) == ("implementation",):
            return super().record(manifest_digest, **options)
        return multi_role_pass(self, manifest_digest, roles=list(roles), **options)


def multi_role_pass(world: RequalifyWorld, manifest_digest: str, *, roles: list[str], qid: str = "qualification-one",
                    observed: datetime | None = None, expires: datetime | None = None) -> QualificationRecord:
    """A PASS for several roles of the one endpoint, bound as ``RequalifyWorld.record_for`` binds a single-role PASS."""
    endpoint = world.manifest.envelope.payload["endpoints"][0]
    body = copy.deepcopy(qualification_body(manifest_digest))
    payload = body["payload"]
    payload.update(qualification_id=qid, endpoint_id=endpoint["endpoint_id"], capability_id=endpoint["capability_id"], roles=roles, kind="QUICK", result="PASS",
                   max_output=16384, provider=endpoint["provider"], model=endpoint["model"], build=endpoint["build"], resource_profile=endpoint["resource_profile"],
                   catalog_digest=endpoint["catalog_digest"], config_digest=endpoint["config_digest"], harness_digest=endpoint["harness_digest"],
                   observed_at=iso(observed or world.now - timedelta(hours=1)), expires_at=iso(expires or world.now + timedelta(days=1)), controller_build=BUILD)
    body["object_id"] = qid
    body["payload_sha256"] = payload_sha256(payload)
    return QualificationRecord.from_object(body)


class MultiRolePassTests(MultiRoleWorld):
    def test_a_multi_role_pass_with_one_role_failing_renewal_refuses_that_role(self) -> None:
        # Sol FC-QUAL-FAST-q6 S5 / QF-6f: a FAIL of "review" alone overtakes a PASS covering "implementation" and "review" for "review".
        self.activate({"roles": MULTI_ROLES, "expires": self.now + timedelta(hours=1)})
        clock = Clock(timedelta(hours=25))
        self.assertTrue(self.verdict(role="review").qualified)
        run = FailRecordingRun(self, roles=MULTI_ROLES, fail={"review": "the check did not pass"})
        started = self.requalifier(run, clock=clock).start("local:uid:1000")
        self.assertEqual(fr.FAILED, started["state"], "the job records the failed role")
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", self.verdict(role="review").reason_code)

    # ---- QF-6f: a later FAIL overtakes a PASS for the roles it names (the overlap), not for the PASS's other roles
    def write_fail(self, roles: list[str], qid: str = "later-fail", *, agent_tool: dict | None = None) -> None:
        endpoint_id = self.manifest.envelope.payload["endpoints"][0]["endpoint_id"]
        record = fail_record(self, endpoint_id, qid, roles=roles, observed=datetime.now(UTC), agent_tool=agent_tool)
        self.controller.record_qualification(record, actor="local:uid:1000", reason="QF-6f test", declared_actor=record.envelope.payload["actor"])

    def activate_multi(self) -> None:
        self.activate({"roles": MULTI_ROLES, "expires": self.now + timedelta(hours=1)})

    def test_a_fail_of_one_role_leaves_the_other_role_of_the_same_pass_dispatchable(self) -> None:
        self.activate_multi()
        self.write_fail(["review"])
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", self.verdict(role="review").reason_code)
        other = self.verdict(role="implementation")
        self.assertTrue(other.qualified, "implementation is not named by the FAIL")
        self.assertEqual("qualification-1", other.qualification_id)

    def test_a_fail_of_the_whole_role_set_still_refuses_every_role(self) -> None:
        self.activate_multi()
        self.write_fail(list(MULTI_ROLES))
        for role in MULTI_ROLES:
            self.assertFalse(self.verdict(role=role).qualified, role)

    def test_a_fail_with_roles_disjoint_from_a_pass_leaves_that_pass_alone(self) -> None:
        expires = self.now + timedelta(hours=1)
        self.activate({"roles": ("implementation",), "expires": expires}, {"roles": ("review",), "expires": expires})
        self.write_fail(["review"])
        self.assertFalse(self.verdict(role="review").qualified, "the equal-role-set FAIL overtakes the review PASS, as before")
        self.assertTrue(self.verdict(role="implementation").qualified, "a FAIL of review alone names nothing of the implementation PASS")
        receipt = self.dispatch()
        fast_fixtures.settle_end_check(self.controller.db, receipt["attempt_id"])
        self.finish_no_change(receipt)
        self.assertIsNone(self.controller._attempt_trust_refusal(receipt["attempt_id"]))

    def test_an_attempt_of_the_failing_role_is_untrusted_and_one_of_another_role_stays_trusted(self) -> None:
        self.activate_multi()
        receipt = self.dispatch()        # a task with no plan runs as the default role, implementation
        fast_fixtures.settle_end_check(self.controller.db, receipt["attempt_id"])
        self.finish_no_change(receipt)
        self.assertEqual("implementation", self.attempt_role(receipt["attempt_id"]))
        self.assertIsNone(self.controller._attempt_trust_refusal(receipt["attempt_id"]))
        self.write_fail(["review"], "fail-review")
        self.assertIsNone(self.controller._attempt_trust_refusal(receipt["attempt_id"]), "the FAIL names review, not this attempt's role")
        self.write_fail(["implementation"], "fail-implementation")
        self.assertIn("QUALIFICATION_OVERTAKEN_BY_FAIL", self.controller._attempt_trust_refusal(receipt["attempt_id"]))

    def test_an_attempt_whose_role_cannot_be_told_is_overtaken_by_any_overlapping_fail(self) -> None:
        self.activate_multi()
        receipt = self.dispatch()
        fast_fixtures.settle_end_check(self.controller.db, receipt["attempt_id"])
        self.finish_no_change(receipt)
        self.write_fail(["review"])
        with mock.patch.object(qualification_gate, "attempt_role", return_value=None):
            self.assertIn("QUALIFICATION_OVERTAKEN_BY_FAIL", self.controller._attempt_trust_refusal(receipt["attempt_id"]))
        with self.controller.db.transaction(immediate=False) as connection:
            self.assertIsNone(qualification_gate.attempt_role(connection, "no-such-attempt"))

    def attempt_role(self, attempt_id: str) -> str | None:
        with self.controller.db.transaction(immediate=False) as connection:
            return qualification_gate.attempt_role(connection, attempt_id)
