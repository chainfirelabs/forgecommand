"""POSTM2-ASSIST-BIND B1: an assistant adapter's binding stays valid across Fleet activations.

The rule (contract r1 section 3): the binding carries while the same Fleet is the newest activation, the bound
activation authorised the binding, every activation since is an ACTIVATED event of that Fleet (R2b), the head
holds the same manifest (R3) and the bound qualification record (R4), and the evidence itself still holds (R5).
"""
from __future__ import annotations

import copy
import os
import re
import time
import unittest
from datetime import UTC, datetime
from unittest import mock

from tests import fast_fixtures
from tests.adapter_world import ADAPTERS, FLEET_TIME, AdapterWorld
from forgecommand.adapter_ledger import AdapterEvidenceLedger
from forgecommand.contract_ledger import ContractLedger
from forgecommand import __version__
from forgecommand.environment_contracts import FleetManifest, QualificationRecord, canonical_json_bytes, payload_sha256
from forgecommand.errors import ConfigurationError
from forgecommand.fleet_lifecycle import _digest  # noqa: PLC2701 - the test recomputes the activation digest the binding records
from tests.test_environment_contracts import fleet_body, qualification_body

ORBIT = ADAPTERS["orbit"][0]
REBIND = f"forgecommand adapter rebind {ORBIT} --plan"
NOT_CURRENT = "activation binding is not the current ACTIVE epoch"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class BindWorld(AdapterWorld):
    adapters = {"orbit": ADAPTERS["orbit"]}

    # ---------------------------------------------------------------- helpers
    def contracts(self) -> ContractLedger:
        return ContractLedger(self.db, audit=self.db.audit, controller_version=__version__, policy_version="test")

    def qualify(self, qid: str, manifest_digest: str, *, observed: str = "2026-09-27T12:00:00+00:00", result: str = "PASS",
                profile: str = "profile-one", capability: str = "capability-one", endpoint: str = "endpoint-one",
                key: str = "orbit") -> QualificationRecord:
        _adapter, _cap, _ep, _qid, provider, model, build, role, *_rest = ADAPTERS[key]
        body = copy.deepcopy(qualification_body(manifest_digest))
        body["object_id"] = qid
        body["payload"].update(qualification_id=qid, deployment_profile_id=profile, capability_id=capability, endpoint_id=endpoint,
                               provider=provider, model=model, build=build, roles=[role], observed_at=observed,
                               expires_at="2999-01-01T00:00:00+00:00", result=result)
        body["payload_sha256"] = payload_sha256(body["payload"])
        return self.contracts().append_qualification(QualificationRecord.from_object(body), actor="operator-one", reason="fixture")

    def manifest_variant(self, fleet_id: str, *, latency: int = 1000, profile: str = "profile-one", capability: str = "capability-one",
                         endpoint: str = "endpoint-one") -> FleetManifest:
        body = copy.deepcopy(fleet_body())
        _adapter, _cap, _ep, _qid, provider, model, build, role, *_rest = ADAPTERS["orbit"]
        item = body["payload"]["endpoints"][0]
        item.update(endpoint_id=endpoint, capability_id=capability, provider=provider, model=model, build=build, roles=[role])
        body["object_id"] = fleet_id
        body["payload"].update(fleet_id=fleet_id, deployment_profile_id=profile, endpoints=[item])
        policy = body["payload"]["activation_policy"]
        policy["confirmation_required"] = False
        policy["required_suites"] = [{"capability_id": capability, "role": role, "suite_id": "quick-suite", "suite_version": "1"}]
        policy["health_policy"]["max_latency_ms"] = latency
        body["payload_sha256"] = payload_sha256(body["payload"])
        return self.contracts().append_fleet(FleetManifest.from_object(body), actor="operator-one", reason="fixture")

    def activate(self, event_id: str, *, fleet_id: str = "fleet-one", manifest_digest: str | None = None) -> dict[str, object]:
        plan = self.fleet.plan_activation(fleet_id=fleet_id, manifest_digest=manifest_digest, confirmation_ids=["confirmation-" + event_id], now=FLEET_TIME)
        self.fleet.record_confirmation(confirmation_id="confirmation-" + event_id, confirmation_type="FLEET_ACTIVATION", fleet_id=fleet_id,
                                       plan_digest=plan["plan_digest"], deployment_profile_id=plan["deployment_profile_id"],
                                       network_posture_digest=_digest(plan["network_posture"]), expires_at="2999-01-01T00:00:00+00:00",
                                       actor="operator-one", reason="fixture")
        return self.fleet.activate(event_id=event_id, plan=plan, confirmation=plan["plan_digest"], actor="operator-one", reason="fixture", now=FLEET_TIME)

    def activate_other_fleet(self, event_id: str) -> dict[str, object]:
        other = self.manifest_variant("fleet-two", capability="capability-three", endpoint="endpoint-three")
        self.qualify("qualification-three", other.digest, capability="capability-three", endpoint="endpoint-three")
        return self.activate(event_id, fleet_id="fleet-two")

    def second_manifest(self) -> FleetManifest:
        """A changed version of fleet-one (a different health policy) with its own qualification record.

        A Fleet id is taken while that Fleet is active, so the changed version can only be imported after a deactivation.
        """
        self.fleet.deactivate(event_id="deactivated-for-v2", fleet_id="fleet-one", actor="operator-one", reason="fixture", now=FLEET_TIME)
        manifest = self.manifest_variant("fleet-one", latency=2000)
        self.qualify("qualification-one-v2", manifest.digest)
        return manifest

    def validate(self, adapter_id: str = ORBIT):
        with self.db.transaction(immediate=False) as connection:
            profile = self.lifecycle._stored_profile(connection, adapter_id, "assistant")  # noqa: SLF001
            return AdapterEvidenceLedger._validate_assistant_binding(connection, profile)  # noqa: SLF001

    def refused_with(self, pattern: str) -> None:
        with self.assertRaisesRegex(ConfigurationError, pattern):
            self.validate()
        self.assertIsNone(self.lifecycle.select("planner"))
        probe = self.lifecycle.probe(ORBIT)["fleet_binding"]
        self.assertFalse(probe["ok"])
        self.assertRegex(probe["detail"], pattern)

    def register_forged(self, adapter_id: str | None = None, **changes: object) -> None:
        profile = self.profile_object("orbit", adapter_id=adapter_id)
        profile["payload"]["qualification_binding"].update(changes)
        profile["payload_sha256"] = payload_sha256(profile["payload"])
        self.lifecycle.register(profile, profile_type="assistant", actor="operator-one", reason="fixture")

    def event(self, event_id: str) -> dict[str, object]:
        row = self.db.query("SELECT event_id, payload_sha256, sequence_id FROM fleet_activation_events WHERE event_id=?", (event_id,))[0]
        return {"activation_event_id": row["event_id"], "activation_event_digest": row["payload_sha256"], "activation_epoch": row["sequence_id"]}


class CarriedBindingTests(BindWorld):
    def test_a_plain_reactivation_keeps_select_conformance_enable_and_invocation_validation_working(self) -> None:
        self.prove("orbit")  # registered and proven against activation-one
        self.activate_fleet("activation-two")  # an attended requalify-style activation: same Fleet, manifest and snapshot
        self.activate_fleet("activation-three")
        carry = self.validate()
        self.assertTrue(carry.carried)  # the validation every invocation start makes
        plan = self.lifecycle.conformance_plan(ORBIT, conformance_id="conformance-after", mode="registry")  # conformance after the activations
        self.lifecycle.conformance_run(plan, confirm=plan["payload_sha256"], profile_type="assistant", actor="operator-one", reason="fixture")
        self.enable("orbit")  # enable (plan, confirm) after two activations, no rebind
        self.assertEqual(ORBIT, self.lifecycle.select("planner").adapter_id)

    def test_probe_after_reactivation_shows_bound_and_current_activation_and_carried(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        before = self.lifecycle.probe(ORBIT)["fleet_binding"]
        self.assertTrue(before["ok"])
        self.assertFalse(before["carried"])
        self.assertEqual(before["bound_activation"], before["current_activation"])
        self.assertNotIn("carries it", before["detail"])
        self.activate_fleet("activation-two")
        after = self.lifecycle.probe(ORBIT)["fleet_binding"]
        self.assertTrue(after["ok"])
        self.assertTrue(after["carried"])
        self.assertEqual("activation-one", after["bound_activation"]["event_id"])
        self.assertEqual("activation-two", after["current_activation"]["event_id"])
        self.assertLess(after["bound_activation"]["sequence"], after["current_activation"]["sequence"])
        bound, current = after["bound_activation"]["sequence"], after["current_activation"]["sequence"]
        self.assertEqual(f"bound to activation {bound}; activation {current} carries it (same Fleet manifest and qualification)", after["detail"])

    def test_the_enablement_plan_pins_the_current_activation_so_an_activation_between_plan_and_confirm_replans(self) -> None:
        self.prove("orbit")
        first = self.lifecycle.enable_plan(ORBIT)
        self.assertEqual("activation-one", first["payload"]["current_activation_event_id"])
        self.activate_fleet("activation-two")
        with self.assertRaisesRegex(ConfigurationError, "does not match the current enablement plan"):
            self.lifecycle.enable(ORBIT, confirm=first["payload_sha256"], actor="operator-one", reason="fixture")
        self.assertEqual(0, self.db.query("SELECT COUNT(*) AS n FROM adapter_enablement_events")[0]["n"])
        second = self.lifecycle.enable_plan(ORBIT)
        self.assertNotEqual(first["payload_sha256"], second["payload_sha256"])
        body = second["payload"]
        self.assertEqual("activation-two", body["current_activation_event_id"])
        self.assertEqual(self.activation["payload_sha256"], body["current_activation_event_digest"])
        self.assertEqual("activation-one", body["activation_event_id"], "the binding fields keep meaning the bound activation")
        self.lifecycle.enable(ORBIT, confirm=second["payload_sha256"], actor="operator-one", reason="fixture")
        stored = self.db.query("SELECT activation_event_id FROM adapter_enablement_events WHERE adapter_id=?", (ORBIT,))[0]
        self.assertEqual("activation-one", stored["activation_event_id"], "the stored event columns are unchanged")

    def test_the_validation_adds_no_full_table_scan_of_activation_events(self) -> None:
        self.prove("orbit")
        for number in range(2, 5):
            self.activate_fleet(f"activation-{number}")
        statements: list[str] = []
        with self.db.transaction(immediate=False) as connection:
            connection.set_trace_callback(statements.append)
            profile = self.lifecycle._stored_profile(connection, ORBIT, "assistant")  # noqa: SLF001
            AdapterEvidenceLedger._validate_assistant_binding(connection, profile)  # noqa: SLF001
            connection.set_trace_callback(None)
        between = [s for s in statements if "FROM fleet_activation_events" in s and "sequence_id>" in s]
        self.assertEqual(1, len(between), "R2b is one keyed range read")
        self.assertRegex(between[0], r"sequence_id>\d+ AND sequence_id<=\d+")


class ActivationRefusalTests(BindWorld):
    def test_a_changed_fleet_manifest_needs_a_rebind(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        second = self.second_manifest()  # a changed version can only be imported after a deactivation
        self.activate("activation-two", manifest_digest=second.digest)
        self.refused_with(f"Fleet was deactivated.*{re.escape(REBIND)}")

    def test_the_head_holding_a_different_manifest_is_refused_as_a_changed_fleet(self) -> None:
        # Through the public activation path a changed manifest always comes with a deactivation (the test above), so R3 is
        # reached only if an earlier guard is bypassed.  The head's payload is rewritten here to exercise R3 on its own.
        self.prove("orbit")
        self.enable("orbit")
        self.activate_fleet("activation-two")
        original = AdapterEvidenceLedger._validate_activation_binding.__globals__["FleetLifecycle"]._activation_row_valid  # noqa: SLF001 - R3 is unreachable through public activation; the test rewrites the head payload through the row check to prove it

        def altered(row):  # type: ignore[no-untyped-def]
            body = dict(original(row))
            if row["event_id"] == "activation-two":
                body["manifest_digest"] = "0" * 64
            return body
        with mock.patch("forgecommand.adapter_ledger.FleetLifecycle._activation_row_valid", staticmethod(altered)):
            with self.assertRaisesRegex(ConfigurationError, f"the Fleet changed.*{re.escape(REBIND)}"):
                self.validate()

    def test_a_requalified_record_that_replaces_the_bound_one_in_the_head_needs_a_rebind(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.qualify("qualification-one-new", self.manifest.digest, observed="2026-09-27T18:00:00+00:00")
        self.activate_fleet("activation-two")  # the new snapshot holds the new record, not the bound one
        self.refused_with(f"qualification evidence changed.*{re.escape(REBIND)}")

    def test_a_deactivation_in_between_needs_a_rebind_even_when_the_same_fleet_is_reactivated(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.deactivate_and_activate_fleet("activation-two")
        self.refused_with(f"Fleet was deactivated.*{re.escape(REBIND)}")

    def test_another_fleets_activation_in_between_needs_a_rebind(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.activate_other_fleet("other-activation")
        self.activate_fleet("activation-three")  # fleet-one is the head again, same manifest and snapshot
        self.refused_with(f"another Fleet was activated.*{re.escape(REBIND)}")

    def test_another_fleet_before_this_fleets_deactivation_is_named_as_another_fleet(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.activate_other_fleet("other-activation")   # another Fleet's events come first in the range ...
        self.fleet.deactivate(event_id="deactivated-other", fleet_id="fleet-two", actor="operator-one", reason="fixture", now=FLEET_TIME)
        self.activate_fleet("activation-three")
        self.fleet.deactivate(event_id="deactivated-one", fleet_id="fleet-one", actor="operator-one", reason="fixture", now=FLEET_TIME)   # ... and this Fleet's deactivation after them
        self.activate_fleet("activation-four")
        self.refused_with(f"another Fleet was activated.*{re.escape(REBIND)}")

    def test_another_fleets_head_refuses(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.activate_other_fleet("other-activation")
        self.refused_with(NOT_CURRENT)

    def test_a_deactivated_head_refuses(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.fleet.deactivate(event_id="deactivated-head", fleet_id="fleet-one", actor="operator-one", reason="fixture", now=FLEET_TIME)
        self.refused_with(NOT_CURRENT)


class EvidenceRefusalTests(BindWorld):
    def test_a_newer_fail_overtakes_the_bound_record_even_with_no_new_activation(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.activate_fleet("activation-two")
        self.assertIsNotNone(self.lifecycle.select("planner"))
        self.qualify("qualification-one-fail", self.manifest.digest, observed="2026-09-27T20:00:00+00:00", result="FAIL")
        self.refused_with("not the newest applicable observation")

    def test_an_expired_record_refuses_after_a_reactivation(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.activate_fleet("activation-two")

        class Later(datetime):
            @classmethod
            def now(cls, tz=None):  # type: ignore[no-untyped-def]
                return datetime(3000, 1, 1, tzinfo=UTC)
        with mock.patch("forgecommand.adapter_ledger.datetime", Later):
            with self.assertRaisesRegex(ConfigurationError, "qualification is unavailable"):
                self.validate()


class ForgedBindingTests(BindWorld):
    def test_a_wrong_digest_wrong_sequence_or_another_chains_event_is_refused(self) -> None:
        self.prove("orbit")
        self.activate_fleet("activation-two")
        self.activate_other_fleet("other-activation")
        self.activate_fleet("activation-four")
        one, two = self.event("activation-one"), self.event("activation-two")
        for label, change in (
            ("wrong digest", {**one, "activation_event_digest": two["activation_event_digest"]}),
            ("wrong sequence", {**one, "activation_epoch": two["activation_epoch"]}),
            ("another chain", self.event("other-activation")),
            ("unknown event", {**one, "activation_event_id": "no-such-event"}),
        ):
            with self.subTest(label), self.assertRaisesRegex(ConfigurationError, NOT_CURRENT):
                self.register_forged(**change)

    def test_a_deactivated_event_cannot_be_the_bound_event(self) -> None:
        self.prove("orbit")
        self.deactivate_and_activate_fleet("activation-two")
        with self.assertRaisesRegex(ConfigurationError, NOT_CURRENT):
            self.register_forged(**self.event("deactivated-before-activation-two"))

    def test_an_authentic_older_event_whose_snapshot_does_not_hold_the_binding_is_refused(self) -> None:
        self.prove("orbit")  # bound to activation-one
        newer = self.qualify("qualification-one-new", self.manifest.digest, observed="2026-09-27T18:00:00+00:00")
        self.activate_fleet("activation-two")  # snapshot holds the new record only
        self.activate_fleet("activation-three")
        # The binding names the new record but the older, authentic activation-one never authorised it.
        with self.assertRaisesRegex(ConfigurationError, "activation qualification snapshot is mismatched"):
            self.register_forged(qualification_id=newer.envelope.object_id, qualification_digest=newer.digest, **self.event("activation-one"))
        # Control: bound to the event that did authorise it, the same binding is accepted.
        self.register_forged("orbit-planner-control", qualification_id=newer.envelope.object_id, qualification_digest=newer.digest, **self.event("activation-two"))

    def test_an_authentic_older_event_whose_manifest_is_not_the_binding_manifest_is_refused(self) -> None:
        self.prove("orbit")
        second = self.second_manifest()  # deactivates fleet-one first
        self.activate("activation-two", manifest_digest=second.digest)
        self.fleet.deactivate(event_id="deactivated-two", fleet_id="fleet-one", actor="operator-one", reason="fixture", now=FLEET_TIME)
        self.activate("activation-three", manifest_digest=self.manifest.digest)  # the original manifest is the head again
        # The binding names the original manifest but is bound to activation-two, which activated the changed one.
        with self.assertRaisesRegex(ConfigurationError, "activation manifest is mismatched"):
            self.register_forged(**self.event("activation-two"))


@unittest.skipUnless(os.environ.get("ASSIST_BIND_MEASURE") == "1", "slow (about 3 minutes); set ASSIST_BIND_MEASURE=1 to record the validation time")
class ValidationTimeMeasurement(BindWorld):
    def test_measure_with_5000_unrelated_records_and_500_activation_events(self) -> None:
        """Records the validation time (contract section 4, S7); asserts only that the carried binding validates at that size."""
        self.prove("orbit")
        self.enable("orbit")
        template = qualification_body(self.manifest.digest)
        rows = []
        for index in range(5000):
            payload = copy.deepcopy(template["payload"])
            qid = f"noise-{index:05d}"
            payload.update(qualification_id=qid, deployment_profile_id="profile-noise", capability_id="capability-noise", endpoint_id="endpoint-noise")
            payload_digest = payload_sha256(payload)
            rows.append((qid, payload_digest, payload))
        with self.db.transaction() as connection:
            for qid, digest, payload in rows:
                columns = ("manifest_digest", "deployment_profile_id", "capability_id", "endpoint_id", "suite_id", "suite_version", "result", "observed_at", "expires_at")
                connection.execute(
                    "INSERT INTO qualification_records(qualification_id,payload_sha256,payload_json,schema_version," + ",".join(columns) + ",recorded_at,recorded_by,reason) VALUES(?,?,?,?,"
                    + ",".join("?" for _ in columns) + ",?,?,?)",
                    (qid, digest, canonical_json_bytes(payload).decode("utf-8"), "1.0", *(payload[c] for c in columns), "2026-09-27T00:00:00+00:00", "operator-one", "noise"))
        for number in range(2, 502):
            self.activate_fleet(f"activation-{number}")
        started = time.perf_counter()
        carry = self.validate()
        elapsed = time.perf_counter() - started
        self.assertTrue(carry.carried)
        print(f"\nASSIST-BIND-MEASURE validation_seconds={elapsed:.3f} records=5000+3 activation_events=501")


if __name__ == "__main__":
    unittest.main()
