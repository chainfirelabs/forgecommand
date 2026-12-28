"""F-053 and F-054: a new Fleet version is activated only with every model's qualification, and every command shown to an operator is runnable.

F-053 (deployment 2026-10-09): an operator's `qualification run --activate` activated a two-model Fleet whose snapshot held only that run's
record, so the second model could take no work although Status said everything was healthy.  The tests rebuild that case with fakes: a
two-endpoint manifest, one record per endpoint, the plan builder, the coverage refusal at activation, the eligibility of a model with no
record, the Status line and the Stage 16f job.  F-054: the commands those surfaces print contain no bare placeholder.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import unittest
from dataclasses import replace
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import attention, fleet_requalify as fr, operator_commands as oc, operator_state as ops, qualification_gate as gate, qualification_run as qrun
from forgecommand.config import Settings, load_object
from forgecommand.environment_contracts import FleetManifest, QualificationEvent, QualificationRecord, payload_sha256
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.test_environment_contracts import fleet_body, qualification_body
from tests.test_fleet_requalify import Clock, FakeRun, RequalifyWorld
from tests.test_qualified_dispatch import BUILD, ENDPOINT, OTHER_BUILD, PRIMARY, iso

LUNA = "local-small"
LUNA_IDENTITY = {"provider": "example-provider", "model": "example-small", "build": "example-small", "resource_profile": "local-gpu",
                 "catalog_digest": "d" * 64, "config_digest": "e" * 64, "harness_digest": "f" * 64}
ROLES = ["implementation", "test"]
FLEET = "fleet-two"  # the target Fleet; the previously active one is fleet-one


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class TwoModelWorld(RequalifyWorld):
    """Fleet version A has one model; version B (same Fleet id) has two, both configured here with their exact identity."""

    def setUp(self) -> None:
        super().setUp()
        self.configure_pane_transport_on_disk()   # FC-48s5: assessments read the configuration from disk (ACP by default), which wants a record naming an agent program; these records name none

    units = {ENDPOINT: {"unit": "inference-local-primary.service"}, LUNA: {"unit": "inference-local-small.service"}}
    variant = "b"

    def build_controller(self) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        for endpoint in body["inference_endpoints"]["endpoints"]:
            if endpoint["endpoint_id"] == LUNA:
                endpoint["model_identity"] = LUNA_IDENTITY["provider"] + "/" + LUNA_IDENTITY["model"]
        path.write_text(json.dumps(body))
        super().build_controller()

    # ---- the manifests
    def fleet_payload(self) -> dict:
        if self.variant == "a":
            return super().fleet_payload()
        fleet = copy.deepcopy(fleet_body())
        payload = fleet["payload"]
        payload["fleet_id"] = FLEET
        fleet["object_id"] = FLEET
        first = payload["endpoints"][0]
        first.update(endpoint_id=ENDPOINT, capability_id="capability-one", url="http://127.0.0.1:8001", roles=list(ROLES), tools=["acp"], max_output=16384, **PRIMARY)
        second = copy.deepcopy(first)
        second.update(endpoint_id=LUNA, capability_id="capability-two", url="http://127.0.0.1:8002", max_output=4096, **LUNA_IDENTITY)
        payload["endpoints"] = [first, second]
        suite = payload["activation_policy"]["required_suites"][0]
        payload["activation_policy"]["required_suites"] = [{**suite, "capability_id": capability, "role": role} for capability in ("capability-one", "capability-two") for role in ROLES]
        payload["activation_policy"]["confirmation_required"] = False
        fleet["payload_sha256"] = payload_sha256(payload)
        return fleet

    def append_fleet(self, variant: str) -> FleetManifest:
        self.variant = variant
        return self.controller.contract_ledger.append_fleet(FleetManifest.from_object(self.fleet_payload()), actor="operator-one", reason="fixture")

    # ---- records
    def rec(self, manifest: FleetManifest, endpoint_id: str, qid: str, *, roles: tuple[str, ...] | list[str] = tuple(ROLES), result: str = "PASS", build: str | None = BUILD,
            observed: datetime | None = None, expires: datetime | None = None, **override) -> QualificationRecord:
        endpoint = next(item for item in manifest.envelope.payload["endpoints"] if item["endpoint_id"] == endpoint_id)
        body = copy.deepcopy(qualification_body(manifest.digest))
        payload = body["payload"]
        payload.update(qualification_id=qid, endpoint_id=endpoint_id, capability_id=endpoint["capability_id"], roles=list(roles), kind="QUICK", result=result, max_output=endpoint["max_output"],
                       provider=endpoint["provider"], model=endpoint["model"], build=endpoint["build"], resource_profile=endpoint["resource_profile"], catalog_digest=endpoint["catalog_digest"],
                       config_digest=endpoint["config_digest"], harness_digest=endpoint["harness_digest"], observed_at=iso(observed or self.now - timedelta(minutes=5)),
                       expires_at=iso(expires or self.now + timedelta(days=30)), controller_build=build)
        payload.update(override)
        body["object_id"] = qid
        body["payload_sha256"] = payload_sha256(payload)
        return QualificationRecord.from_object(body)

    def record_for(self, endpoint_id: str, qid: str, *, observed: datetime, expires: datetime, build: str | None = BUILD):  # the Stage 16f fake run records every role
        return self.rec(self.manifest, endpoint_id, qid, observed=observed, expires=expires, build=build)

    def store(self, record: QualificationRecord) -> dict[str, str]:
        stored = self.controller.contract_ledger.append_qualification(record, actor="operator-one", reason="fixture")
        return {"qualification_id": stored.envelope.object_id, "payload_sha256": stored.digest}

    def plan(self, manifest: FleetManifest, refs: list[dict[str, str]]) -> tuple[dict | None, list[str], str | None]:
        return qrun.plan_for_refs(self.controller, manifest_digest=manifest.digest, fleet_id=FLEET, new_refs=refs, confirmation_ids=["confirm-" + manifest.digest[:8]])

    def activate_plan(self, plan: dict, event_id: str) -> None:
        life = self.controller.fleet_lifecycle
        life.record_confirmation(confirmation_id=plan["confirmation_ids"][0], confirmation_type="FLEET_ACTIVATION", fleet_id=FLEET, plan_digest=plan["plan_digest"],
                                 deployment_profile_id=plan["deployment_profile_id"], network_posture_digest=hashlib.sha256(json.dumps(plan["network_posture"], sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                                 expires_at=iso(self.now + timedelta(days=1)), actor="operator-one", reason="confirm")
        life.activate(event_id=event_id, plan=plan, confirmation=plan["plan_digest"], actor="operator-one", reason="activate")

    def dispatchable(self) -> dict[tuple[str, str], bool]:
        """Whether the dispatch gate would accept each (endpoint, role) of the active Fleet."""
        found: dict[tuple[str, str], bool] = {}
        with self.controller.db.transaction(immediate=False) as connection:
            fleet, _why = gate.load_active_fleet(connection)
            assert fleet is not None
            for endpoint in fleet.manifest.envelope.payload["endpoints"]:
                for role in endpoint["roles"]:
                    record, _code = gate.exact_qualification(connection, fleet, endpoint, role=role, now=datetime.now(UTC), min_kind="QUICK", controller_build=BUILD)
                    found[(endpoint["endpoint_id"], role)] = record is not None
        return found

    def active_snapshot(self) -> list[str]:
        with self.controller.db.transaction(immediate=False) as connection:
            fleet, _why = gate.load_active_fleet(connection)
            assert fleet is not None
            return sorted(fleet.snapshot)

    def activate_a_then_append_b(self) -> FleetManifest:
        """The live starting point: a previous Fleet version is active; the two-model version B is imported."""
        self.variant = "a"
        self.activate({"expires": self.now + timedelta(days=20)})
        return self.append_fleet("b")

    @contextmanager
    def snapshot_without(self, *qualification_ids: str):
        """The active Fleet as the deployment found it: its snapshot lacks these records (they exist in the ledger but were never in the activation)."""
        real = gate.load_active_fleet

        def trimmed(connection):
            fleet, why = real(connection)
            if fleet is not None:
                for qid in qualification_ids:
                    fleet.snapshot.pop(qid, None)
            return fleet, why
        with patch.object(gate, "load_active_fleet", trimmed), patch.object(fr, "load_active_fleet", trimmed):
            yield

    def revoke_record(self, qid: str) -> None:
        row = self.controller.db.query("SELECT payload_sha256 FROM qualification_records WHERE qualification_id=?", (qid,))[0]
        payload = {"event_id": "revoke-" + qid, "event_type": "REVOKED", "actor": "operator-one", "reason": "withdrawn", "record_id": qid, "record_payload_sha256": row["payload_sha256"],
                   "occurred_at": iso(datetime.now(UTC) - timedelta(seconds=1)), "successor_record_id": None, "successor_payload_sha256": None}
        event = QualificationEvent.from_object({"schema_version": "1.0", "object_id": payload["event_id"], "payload": payload, "payload_sha256": payload_sha256(payload)})
        self.controller.revoke_qualification(event, actor="operator-one", reason="withdrawn")


# ------------------------------------------------------------------------------------------------ the snapshot and the coverage rule
class SnapshotTests(TwoModelWorld):
    def test_the_live_case_second_model_qualified_first_then_first_activates_and_both_models_can_take_work(self) -> None:
        manifest = self.activate_a_then_append_b()
        self.manifest = manifest
        second = self.store(self.rec(manifest, LUNA, "qual-luna"))            # qualified against B, not activated
        first = self.store(self.rec(manifest, ENDPOINT, "qual-example-1"))      # the run that activates
        plan, dropped, why = self.plan(manifest, [first])
        self.assertIsNone(why)
        self.assertEqual([], dropped)
        self.assertEqual({"qual-example-1", "qual-luna"}, {item["qualification_id"] for item in plan["qualification_snapshot"]})
        self.assertIn(second["qualification_id"], {item["qualification_id"] for item in plan["qualification_snapshot"]})
        self.activate_plan(plan, "activate-b")
        self.assertEqual(["qual-example-1", "qual-luna"], self.active_snapshot())
        self.assertEqual({(ENDPOINT, "implementation"): True, (ENDPOINT, "test"): True, (LUNA, "implementation"): True, (LUNA, "test"): True}, self.dispatchable())

    def test_without_the_other_models_record_the_plan_is_refused_in_plain_words(self) -> None:
        manifest = self.activate_a_then_append_b()
        first = self.store(self.rec(manifest, ENDPOINT, "qual-example-1"))
        plan, _dropped, why = self.plan(manifest, [first])
        self.assertIsNone(plan)
        self.assertIn(LUNA, why)
        self.assertIn("implementation, test", why)
        self.assertIn("could not take work", why)
        self.assertEqual([], oc.placeholder_tokens(why), why)
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) c FROM fleet_activation_events")[0]["c"], "nothing was activated")

    def test_a_fail_expired_other_build_revoked_or_other_identity_record_is_never_taken(self) -> None:
        manifest = self.activate_a_then_append_b()
        first = self.store(self.rec(manifest, ENDPOINT, "qual-example-1"))
        cases = {
            "an expired PASS": self.rec(manifest, LUNA, "q-expired", observed=self.now - timedelta(days=3), expires=self.now - timedelta(days=1)),
            "a PASS for another controller build": self.rec(manifest, LUNA, "q-build", build=OTHER_BUILD),
            "a PASS for another model identity": self.rec(manifest, LUNA, "q-identity", config_digest="9" * 64),
            "a FAIL": self.rec(manifest, LUNA, "q-fail", result="FAIL"),
        }
        for label, record in cases.items():
            with self.subTest(label):
                try:
                    self.store(record)
                except ConfigurationError:
                    continue  # the ledger itself refuses a record that does not match the manifest identity
                plan, _dropped, why = self.plan(manifest, [first])
                self.assertIsNone(plan, label)
                self.assertIn(LUNA, why)
        good = self.store(self.rec(manifest, LUNA, "q-good", observed=self.now - timedelta(minutes=2)))
        self.assertIsNotNone(self.plan(manifest, [first])[0])
        self.store(self.rec(manifest, LUNA, "q-later-fail", result="FAIL", observed=self.now - timedelta(minutes=1)))
        plan, _dropped, why = self.plan(manifest, [first])
        self.assertIsNone(plan, "a later FAIL overtakes the earlier PASS")
        self.assertIn("could not take work", why)
        self.assertEqual("q-good", good["qualification_id"])
        revoked = self.revoke_record("q-good")
        self.assertIsNone(revoked)
        self.assertIsNone(self.plan(manifest, [first])[0])

    def test_activation_itself_refuses_an_explicit_snapshot_that_leaves_a_required_suite_uncovered(self) -> None:
        manifest = self.activate_a_then_append_b()
        first = self.store(self.rec(manifest, ENDPOINT, "qual-example-1"))
        half = self.store(self.rec(manifest, LUNA, "qual-luna-half", roles=["implementation"]))
        with self.assertRaises(ConfigurationError) as caught:
            self.controller.plan_fleet_activation(fleet_id=FLEET, manifest_digest=manifest.digest, qualification_snapshot=[first, half], confirmation_ids=["c1"])
        message = str(caught.exception)
        self.assertIn(LUNA, message)
        self.assertIn(": test", message)
        self.assertNotIn(ENDPOINT, message.split("Qualify each")[0].split("covers them:")[1])
        self.assertIn("qualification run", message)
        self.assertIn("requalify-fleet", message)
        self.assertEqual([], oc.placeholder_tokens(message), message)

    def test_a_single_model_fleet_still_activates_with_its_one_record(self) -> None:
        self.variant = "a"
        self.activate({"expires": self.now + timedelta(days=20)})
        self.assertTrue(self.verdict().qualified)


# ------------------------------------------------------------------------------------------------ eligibility
class MissingRecordTests(TwoModelWorld):
    def starting_point(self) -> str:
        """Fleet B active with both records, then the snapshot trimmed to the state found live: the second model has no record in it."""
        manifest = self.activate_a_then_append_b()
        self.manifest = manifest
        first = self.store(self.rec(manifest, ENDPOINT, "qual-example-1"))
        self.store(self.rec(manifest, LUNA, "qual-luna"))
        plan, _dropped, why = self.plan(manifest, [first])
        self.assertIsNone(why)
        self.activate_plan(plan, "activate-b")
        return "qual-luna"

    def test_a_model_with_no_record_in_the_snapshot_is_missing_and_eligible(self) -> None:
        dropped = self.starting_point()
        with self.snapshot_without(dropped):
            found = self.assessment()
            again = self.assessment()
        self.assertEqual((fr.MISSING, True), (found["code"], found["eligible"]))
        self.assertEqual({LUNA: fr.MISSING, ENDPOINT: fr.NOTHING_TO_DO}, {entry["endpoint_id"]: entry["cause"] for entry in found["endpoints"]})
        self.assertIn(f"{LUNA} is in the Fleet but cannot take work", found["reason"])
        self.assertIn("implementation, test", found["reason"])
        self.assertEqual(found["digest"], again["digest"], "the precondition digest is stable for the same facts")
        self.assertEqual([], oc.placeholder_tokens(found["reason"]))

    def test_the_digest_moves_when_the_cause_changes(self) -> None:
        dropped = self.starting_point()
        healthy = self.assessment()
        with self.snapshot_without(dropped):
            missing = self.assessment()
        self.assertNotEqual(healthy["digest"], missing["digest"])
        self.assertEqual((fr.NOTHING_TO_DO, False), (healthy["code"], healthy["eligible"]))

    def test_failed_evidence_is_a_retry_the_button_can_run(self) -> None:
        dropped = self.starting_point()
        self.store(self.rec(self.manifest, LUNA, "qual-luna-fail", result="FAIL", observed=self.now - timedelta(minutes=1)))
        with self.snapshot_without(dropped):
            found = self.assessment()
        self.assertEqual((fr.RETRY_FAILED, True), (found["code"], found["eligible"]))
        self.assertEqual([], oc.placeholder_tokens(found["reason"]))

    def test_revoked_evidence_is_a_retry_the_button_can_run(self) -> None:
        dropped = self.starting_point()
        self.revoke_record(dropped)
        with self.snapshot_without(dropped):
            self.assertEqual((fr.RETRY_REVOKED, True), tuple(self.assessment()[key] for key in ("code", "eligible")))
        found = self.assessment()  # still in the snapshot, now revoked
        self.assertEqual((fr.RETRY_REVOKED, True), (found["code"], found["eligible"]))

    def test_the_stage_16f_job_for_a_missing_model_activates_with_every_model_covered(self) -> None:
        dropped = self.starting_point()
        before = self.head_event()
        with self.snapshot_without(dropped):
            requalifier = self.requalifier(FakeRun(self))
            started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started)
        self.assertEqual(fr.MISSING, self.job(started["job_id"])["cause"])
        self.assertEqual({ENDPOINT, LUNA}, {request.endpoint_id for request in self.run.requests})
        self.assertEqual(before, self.head_event())
        plan = self.job(started["job_id"])["plan_bundle"]["plan"]
        self.assertEqual(2, len(plan["qualification_snapshot"]))
        result = requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(fr.ACTIVATED, result["state"])
        self.assertEqual({(ENDPOINT, "implementation"): True, (ENDPOINT, "test"): True, (LUNA, "implementation"): True, (LUNA, "test"): True}, self.dispatchable())
        self.assertEqual((fr.NOTHING_TO_DO, False), tuple(self.assessment()[key] for key in ("code", "eligible")))


# ------------------------------------------------------------------------------------------------ status
class StatusTests(TwoModelWorld):
    def test_an_active_fleet_model_without_a_usable_qualification_needs_action_and_names_the_roles(self) -> None:
        manifest = self.activate_a_then_append_b()
        self.manifest = manifest
        first = self.store(self.rec(manifest, ENDPOINT, "qual-example-1"))
        self.store(self.rec(manifest, LUNA, "qual-luna-impl", roles=["implementation"]))
        self.store(self.rec(manifest, LUNA, "qual-luna-test", roles=["test"]))
        plan, _dropped, why = self.plan(manifest, [first])
        self.assertIsNone(why)
        self.activate_plan(plan, "activate-b")
        settings = replace(Settings.from_root(self.root), omp_execution_transport="herdr-tui")      # FC-48s5: the records here name no agent program, so the pane transport (which needs none) is the one under test
        policies = load_object(settings.policies)
        with self.controller.db.transaction(immediate=False) as connection:
            value, detail = gate.qualification_health(connection, settings, policies, now=datetime.now(UTC))
        self.assertEqual({}, detail["unusable"])
        self.revoke_record("qual-luna-test")
        with self.controller.db.transaction(immediate=False) as connection:
            value, detail = gate.qualification_health(connection, settings, policies, now=datetime.now(UTC))
            items = {item["subject"]: item for item in ops.operator_view(connection, settings=settings)[0]}
        self.assertIn(value, {"unqualified", "not_required_unqualified"})
        self.assertEqual([LUNA], sorted(detail["unusable"]))
        self.assertEqual(["test"], detail["unusable"][LUNA]["roles"])
        item = items["health:qualification"]
        self.assertNotEqual(ops.HEALTHY, item["state"])
        self.assertIn("in the Fleet but cannot take work: no usable qualification for test", item["reason"])
        self.assertIn(f"({LUNA})", item["reason"])
        self.assertIn(f"--endpoint {LUNA}", item["next_action"])
        self.assertIn("--fleet-id " + FLEET, item["next_action"])
        self.assertIn("inference-local-small.service", item["next_action"])
        self.assertEqual([], oc.placeholder_tokens(item["next_action"]), item["next_action"])

    def test_a_missing_model_shows_on_the_dashboard_status_row(self) -> None:
        manifest = self.activate_a_then_append_b()
        self.manifest = manifest
        first = self.store(self.rec(manifest, ENDPOINT, "qual-example-1"))
        self.store(self.rec(manifest, LUNA, "qual-luna"))
        plan, _dropped, _why = self.plan(manifest, [first])
        self.activate_plan(plan, "activate-b")
        settings = Settings.from_root(self.root)
        with self.snapshot_without("qual-luna"), self.controller.db.transaction(immediate=False) as connection:
            summary = ops.status_summary(connection, settings, host={}, servers=[], listener=None, controller={"integrity": "ok"})
        row = next(row for row in summary["rows"] if row["area"] == "qualification")
        self.assertNotEqual("ok", row["level"])
        self.assertIn("cannot take work: no usable qualification for implementation, test", row["sentence"])


# ------------------------------------------------------------------------------------------------ F-054: runnable commands
class CommandTests(TwoModelWorld):
    def test_the_helper_fills_in_what_is_known_and_labels_an_example_otherwise(self) -> None:
        settings = Settings.from_root(self.root)
        known = oc.qualification_run_command(settings, ENDPOINT, "workstation-006", actor="example-user")
        self.assertEqual("forgecommand qualification run --endpoint local-primary --fleet-id workstation-006 --service-unit inference-local-primary.service "
                         "--actor example-user --reason 'Qualified the model for this Fleet after checking it' --activate", known)
        unknown = oc.qualification_run_command(None, "example-model-a", "workstation-006", actor="example-user")
        self.assertIn("--service-unit your-example-model-a-service.service", unknown)
        self.assertIn(oc.EXAMPLE_UNIT_NOTE, unknown)
        self.assertEqual([], oc.placeholder_tokens(known))
        self.assertEqual([], oc.placeholder_tokens(unknown), "a placeholder-looking word inside a labelled example is allowed")
        self.assertEqual(os_user(), oc.os_actor())

    def test_the_checker_catches_bare_placeholders(self) -> None:
        for bad in ("forgecommand qualification run --endpoint ENDPOINT --service-unit UNIT --actor NAME --reason TEXT", 'forgecommand task reject t-1 --reason "<why>"',
                    "forgecommand fleet import --manifest FILE --actor <name>", "forgecommand x --id ID"):
            self.assertTrue(oc.placeholder_tokens(bad), bad)
        for good in ("forgecommand task show task-123", "forgecommand qualification requalify-fleet --actor example-user --reason 'Requalified the Fleet'"):
            self.assertEqual([], oc.placeholder_tokens(good), good)

    def test_every_guided_step_of_the_requalify_assessment_is_runnable(self) -> None:
        # no active Fleet
        self.assertTrue(self.assessment()["steps"])
        texts = list(self.assessment()["steps"])
        # a failed model, and a missing service unit
        manifest = self.activate_a_then_append_b()
        self.manifest = manifest
        first = self.store(self.rec(manifest, ENDPOINT, "qual-example-1"))
        self.store(self.rec(manifest, LUNA, "qual-luna"))
        plan, _dropped, _why = self.plan(manifest, [first])
        self.activate_plan(plan, "activate-b")
        self.store(self.rec(manifest, LUNA, "qual-luna-fail", result="FAIL", observed=self.now - timedelta(minutes=1)))
        with self.snapshot_without("qual-luna"):
            texts += self.assessment()["steps"]
        for code in (fr.NO_ACTIVE_FLEET, fr.IDENTITY_CHANGED, fr.POLICY_MINIMUM, fr.SERVICE_UNIT_UNKNOWN, fr.UNREADABLE, fr.NO_VALID_RECORD):
            texts += fr._guided(code, f"{LUNA}, {ENDPOINT}", FLEET, Settings.from_root(self.root))[1]
            texts += fr._guided(code, "", None, None)[1]
        self.assertTrue(texts)
        for text in texts:
            self.assertEqual([], oc.placeholder_tokens(text), text)

    def test_attention_items_and_health_next_actions_are_runnable(self) -> None:
        manifest = self.activate_a_then_append_b()
        self.manifest = manifest
        first = self.store(self.rec(manifest, ENDPOINT, "qual-example-1"))
        self.store(self.rec(manifest, LUNA, "qual-luna"))
        plan, _dropped, _why = self.plan(manifest, [first])
        self.activate_plan(plan, "activate-b")
        settings = Settings.from_root(self.root)
        commands: list[str] = []
        with self.snapshot_without("qual-luna"), self.controller.db.transaction(immediate=False) as connection:
            for item in attention.collect(connection, settings, dashboard=True):
                commands.append(item.command)
                commands += [choice.command for choice in item.choices if choice.command]
                for _label, value in item.facts:
                    commands += re.findall(r"`([^`]+)`", value)
            commands += [entry["next_action"] for entry in ops.operator_view(connection, settings=settings)[0]]
        self.assertTrue(any("requalify-fleet" in command for command in commands), commands)
        for command in commands:
            self.assertEqual([], oc.placeholder_tokens(command or ""), command)

    def test_no_source_text_recommends_a_command_with_a_bare_placeholder(self) -> None:
        """A guard over every recommended command written into the package: a literal `forgecommand ...` with UNIT, ENDPOINT, NAME, TEXT, FLEET,
        ID or an angle-bracket word.  Option help text and usage lines (argparse) describe syntax and are not recommendations."""
        bare = re.compile(r"forgecommand [^\"'\n]*(?:\b(?:UNIT|ENDPOINT|FLEET|NAME|TEXT|ID|FILE|DIGEST|PATH)\b|<[A-Za-z][^<>\n]*>)")
        found: list[str] = []
        package = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
        for path in sorted(package.glob("*.py")):
            for number, line in enumerate(path.read_text().splitlines(), start=1):
                stripped = line.strip()
                if stripped.startswith("#") or any(word in line for word in ("help=", "metavar=", "add_argument", "usage", "epilog", "description=")):
                    continue
                if bare.search(oc._EXAMPLE.sub("", line)):
                    found.append(f"{path.name}:{number}: {stripped[:160]}")
        self.assertEqual([], found)


def os_user() -> str:
    import getpass
    return re.sub(r"[^A-Za-z0-9._-]", "-", getpass.getuser())[:64].strip("-.") or "operator"


if __name__ == "__main__":
    unittest.main()
