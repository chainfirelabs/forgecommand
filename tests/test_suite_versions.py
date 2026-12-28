"""F-075: a release that raises the built-in suite version can requalify the active Fleet of the previous release.

Stage 17b.1 raised ``forgecommand-quick`` from version 2 to 3.  Every upgrade invalidates the old qualification records (the controller-build binding), so the upgrade's requalification of the
ACTIVE Fleet is mandatory, and that Fleet's manifest still requires version 2.  The full gate had never run "upgrade with an active Fleet that requires the previous suite version", so the
run refused with ``ROLE_NOT_REQUIRED_BY_FLEET`` and the model stayed unusable.  These tests run that path end to end on the same fixtures as ``test_qualification_run`` (a loopback fake model
server, injected telemetry, a fake worker), with the Fleet's manifest requiring version 2 and the controller build changed by the "upgrade".
"""
from __future__ import annotations

import hashlib
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, fleet_requalify as fr, qualification_run as run
from forgecommand import qualification_suite as suite
from forgecommand.config import Settings
from forgecommand.database import CURRENT_SCHEMA_VERSION, read_only_connection
from forgecommand.environment_contracts import payload_sha256
from forgecommand.operator_state import status_summary
from forgecommand.qualification_gate import active_fleet_suite_note, qualified_capability, dispatch_capability_id
from tests import fast_fixtures
from tests import test_qualification_run as base
from tests.test_qualified_dispatch import fix_build

ENDPOINT, FLEET = base.ENDPOINT, base.FLEET
UPGRADED_BUILD = "f" * 64
JOB_ROLES = list(suite.JOB_ROLES)

# The v2 case content, pinned: the digest of the worker role cases and the answer / completion constants as released in suite version 2 (before Stage 17b.1 raised it to 3).
V2_CASE_CONTENT_DIGEST = "ea33a428b51d300adda83ef6dc374d1a186aac29e9889c04fe2404f08535ce1f"
V2_ROLES = ("implementation", "test", "documentation", "refactor", "bounded_repair", "verification")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


def v2_case_content_digest() -> str:
    constants = [getattr(suite, name) for name in ("ANSWER_FACT_QUESTION", "ANSWER_FACT_EXPECTED", "ANSWER_ACTION_REQUEST", "COMPLETION_PROMPT", "COMPLETION_TOKEN", "CHECK", "RISK")]
    return hashlib.sha256((repr(sorted(suite.ROLE_CASES.items())) + repr(constants)).encode()).hexdigest()


class SuiteVersionDefinitionTests(unittest.TestCase):
    def test_this_release_runs_versions_two_to_five_and_drafts_version_five(self) -> None:
        self.assertEqual(("2", "3", "4", "5"), suite.SUPPORTED_SUITE_VERSIONS)
        self.assertEqual("5", suite.SUITE_VERSION)
        self.assertIn(suite.SUITE_VERSION, suite.SUPPORTED_SUITE_VERSIONS)
        self.assertFalse(suite.is_supported_version("1"))

    def test_version_two_is_exactly_version_three_restricted_to_the_roles_two_had(self) -> None:
        """The guard: a later edit of a worker role case or of the answer / completion cases would silently change what version 2 means, so it has to change this pin on purpose."""
        self.assertEqual(V2_CASE_CONTENT_DIGEST, v2_case_content_digest())
        self.assertEqual(V2_ROLES, tuple(suite.ROLE_CASES))
        for role in V2_ROLES + (suite.ANSWER_ROLE,):
            self.assertTrue(suite.version_has_role("2", role), role)
            self.assertTrue(suite.version_has_role("3", role), role)
        for role in suite.JOB_ROLES:
            self.assertFalse(suite.version_has_role("2", role), role)
            self.assertTrue(suite.version_has_role("3", role), role)
        self.assertFalse(suite.has_case("planner", "2"))
        self.assertTrue(suite.has_case("planner"))

    def test_required_suites_default_to_the_current_version_and_can_name_a_supported_one(self) -> None:
        self.assertEqual({"5"}, {item["suite_version"] for item in suite.required_suites("capability", ["implementation"])})
        self.assertEqual({"2"}, {item["suite_version"] for item in suite.required_suites("capability", ["implementation"], "2")})

    def test_only_an_older_supported_version_has_a_newer_suite_note(self) -> None:
        self.assertIsNone(suite.newer_suite_note("5"))
        self.assertIn("failure reasons", suite.newer_suite_note("4") or "")
        self.assertIn("picture-reading", suite.newer_suite_note("3") or "")
        self.assertIsNone(suite.newer_suite_note("1"))
        note = suite.newer_suite_note("2") or ""
        self.assertIn("fleet draft", note)
        self.assertIn("Nothing is forced", note)


class V2World(base.RunWorld):
    """A root whose active Fleet's manifest requires suite version 2, as a previous release drafted it."""

    roles = ["implementation", "verification"]

    def setUp(self) -> None:
        super().setUp()
        self.units()

    def units(self) -> None:
        self.write_config(lambda body: body.update(qualification_service_units={ENDPOINT: {"unit": "model-server.service"}}))
        self.settings = Settings.from_root(self.root)

    def draft_for(self, version: str, fleet_id: str = FLEET) -> dict:
        envelope = self.draft(fleet_id=fleet_id)
        for item in envelope["payload"]["activation_policy"]["required_suites"]:
            item["suite_version"] = version
        envelope["payload_sha256"] = payload_sha256(envelope["payload"])
        return envelope

    def gate(self, role: str, build: str = base.BUILD) -> object:
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return qualified_capability(connection, Settings.from_root(self.root), endpoint_id=ENDPOINT, capability_id=dispatch_capability_id(Settings.from_root(self.root), ENDPOINT), role=role, now=datetime.now(UTC),
                                        min_kind="QUICK", controller_build=build)

    def activate(self, summary: dict, event: str) -> None:
        plan = json.loads(Path(summary["activation_plan"]["path"]).read_text())
        self.controller.confirm_fleet_activation(plan=plan, confirmation_id=summary["activation_plan"]["confirmation_id"], confirmation_type="FLEET_ACTIVATION",
                                                 expires_at="2999-01-01T00:00:00+00:00", actor=base.ACTOR, reason="confirm")
        self.controller.activate_fleet(event_id=event, plan=plan, confirmation=plan["plan_digest"], actor=base.ACTOR, reason="activate")

    def active_fleet_requiring(self, version: str) -> dict:
        """The previous release's state: the Fleet requires ``version``, was qualified on the previous build and is active."""
        self.import_fleet(self.draft_for(version))
        status, summary = self.run_quick()
        self.assertEqual(0, status, summary)
        self.activate(summary, "activate-previous-release")
        self.assertEqual({version}, {self.record(summary)["suite_version"]})
        for role in self.roles:
            self.assertTrue(self.gate(role).qualified, role)
        return summary

    def record(self, summary: dict) -> dict:
        return self.controller.contract_ledger.get_qualification(summary["records"]["pass"]["qualification_id"]).envelope.payload

    def upgrade(self) -> None:
        """The upgrade: a new controller build, which invalidates every earlier record (QUALIFICATION_CONTROLLER_BUILD_MISMATCH)."""
        fix_build(self, UPGRADED_BUILD)
        for role in self.roles:
            self.assertFalse(self.gate(role, UPGRADED_BUILD).qualified, "the upgrade invalidated the old records")


class UpgradeWithAnActiveFleetOnTheOlderSuiteTests(V2World):
    def test_a_release_that_raises_the_suite_version_can_requalify_the_active_fleet_of_the_previous_release(self) -> None:
        """The lesson of F-075, end to end: previous release (version 2, active, qualified), upgrade, then `qualification run --activate` on the current build."""
        previous = self.active_fleet_requiring("2")
        self.upgrade()
        status, summary = self.run_quick()
        self.assertEqual(0, status, summary)
        self.assertEqual(f"{suite.SUITE_ID}/2", summary["suite"])
        self.assertNotEqual(previous["records"]["pass"]["qualification_id"], summary["records"]["pass"]["qualification_id"])
        record = self.record(summary)
        self.assertEqual((suite.SUITE_ID, "2"), (record["suite_id"], record["suite_version"]))
        self.assertEqual(UPGRADED_BUILD, record["controller_build"])
        self.assertEqual("2", self.evidence(summary)["suite_version"])
        self.activate(summary, "activate-after-upgrade")
        for role in self.roles:
            self.assertTrue(self.gate(role, UPGRADED_BUILD).qualified, f"dispatch is allowed for {role} again")

    def test_the_dashboard_requalification_runs_the_version_the_active_fleet_requires(self) -> None:
        self.active_fleet_requiring("2")
        self.upgrade()
        requalifier = fr.FleetRequalifier(lambda: self.controller, start_thread=lambda work: work(), seams_provider=self.seams, sleep=lambda _seconds: None, drain_poll=0.0,
                                          maintenance_blocker=lambda _settings: None)
        with self.controller.db.transaction(immediate=False) as connection:
            found = fr.assess(connection, Settings.from_root(self.root))
        self.assertEqual((fr.BUILD_MISMATCH, True), (found["code"], found["eligible"]), found)
        started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started)
        requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(fr.ACTIVATED, requalifier.snapshot()["job"]["state"])
        for role in self.roles:
            self.assertTrue(self.gate(role, UPGRADED_BUILD).qualified, f"dispatch is allowed for {role} again")
        versions = {json.loads(row["payload_json"])["suite_version"] for row in self.controller.db.query("SELECT payload_json FROM qualification_records")
                    if json.loads(row["payload_json"]).get("controller_build") == UPGRADED_BUILD}
        self.assertEqual({"2"}, versions, "the records the button wrote say version 2, the version the manifest requires")

    def test_the_active_fleet_on_the_older_suite_gets_a_plain_note_in_status_and_the_doctor_and_nothing_is_forced(self) -> None:
        self.active_fleet_requiring("2")
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            note = active_fleet_suite_note(connection)
            self.assertIn(f"{suite.SUITE_ID}/2", note or "")
            self.assertIn("fleet draft", note)
            summary = status_summary(connection, self.settings, host={}, servers=[], listener=None, controller={"version": "x", "schema": 1, "integrity": "ok", "rollout_mode": "SHADOW"})
        row = next(item for item in summary["rows"] if item["area"] == "qualification")
        self.assertIn(note, row["sentence"])
        self.assertEqual("HEALTHY", row["state"], "a note, never a warning")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "doctor"])
        self.assertIn("fleet.suite_version", out.getvalue())
        self.assertIn("Nothing is forced", out.getvalue())
        self.assertNotIn("[DEGRADED] fleet.suite_version", out.getvalue())
        self.assertIn(code, (0, 1))   # the other checks of a throwaway root decide the exit code; the note is healthy

    def test_a_fleet_on_the_current_suite_has_no_note(self) -> None:
        self.import_fleet()
        status, summary = self.run_quick()
        self.assertEqual(0, status, summary)
        self.activate(summary, "activate-current")
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            self.assertIsNone(active_fleet_suite_note(connection))


class SuiteVersionRefusalTests(V2World):
    def refusal(self, **request) -> run.QualificationRefusal:
        with self.assertRaises(run.QualificationRefusal) as caught:
            run.preflight(self.request(**request), self.seams())
        return caught.exception

    def test_a_current_draft_requires_version_five_and_covers_the_job_roles(self) -> None:
        self.roles = ["implementation", *JOB_ROLES]
        self.write_config(self.edit_config)
        envelope = self.draft()
        required = envelope["payload"]["activation_policy"]["required_suites"]
        self.assertEqual({"5"}, {item["suite_version"] for item in required})
        self.assertEqual(["implementation", *JOB_ROLES], [item["role"] for item in required])
        self.import_fleet(envelope)
        pre = run.preflight(self.request(), self.seams())
        self.assertEqual(("5", ["implementation", *JOB_ROLES]), (pre.suite_version, pre.roles))

    def test_the_run_follows_the_version_the_manifest_requires_when_this_build_supports_it(self) -> None:
        self.import_fleet(self.draft_for("2"))
        self.assertEqual("2", run.preflight(self.request(), self.seams()).suite_version)
        self.import_fleet(self.draft_for("3", "fleet-three"))
        self.assertEqual("3", run.preflight(self.request(fleet_id="fleet-three"), self.seams()).suite_version)

    def test_a_version_this_build_does_not_support_fails_closed_and_says_to_draft_the_next_fleet(self) -> None:
        self.import_fleet(self.draft_for("1"))
        refusal = self.refusal()
        self.assertEqual("SUITE_VERSION_UNSUPPORTED", refusal.code)
        message = str(refusal)
        self.assertIn(f"{suite.SUITE_ID}/1", message)
        self.assertIn("cannot run", message)
        self.assertIn("forgecommand fleet draft", message)
        self.assertIn(f"{suite.SUITE_ID}/{suite.SUITE_VERSION}", message)
        self.assertNotIn("is not required by Fleet", message, "never the misleading 'role not required'")

    def test_a_version_two_manifest_that_asks_for_a_job_role_is_refused(self) -> None:
        self.roles = ["implementation", "planner"]
        self.write_config(self.edit_config)
        self.import_fleet(self.draft_for("2"))
        refusal = self.refusal()
        self.assertEqual("SUITE_VERSION_LACKS_ROLE", refusal.code)
        self.assertIn("planner", str(refusal))
        self.assertIn("forgecommand fleet draft", str(refusal))

    def test_one_run_does_not_mix_suite_versions(self) -> None:
        envelope = self.draft_for("3")
        envelope["payload"]["activation_policy"]["required_suites"][0]["suite_version"] = "2"
        envelope["payload_sha256"] = payload_sha256(envelope["payload"])
        self.import_fleet(envelope)
        self.assertEqual("SUITE_VERSION_MIXED", self.refusal().code)
        self.assertEqual("2", run.preflight(self.request(roles=[envelope["payload"]["activation_policy"]["required_suites"][0]["role"]]), self.seams()).suite_version)

    def test_the_dashboard_assessment_does_not_offer_a_button_for_an_unsupported_suite(self) -> None:
        self.active_fleet_requiring("2")
        self.upgrade()
        with patch.object(suite, "SUPPORTED_SUITE_VERSIONS", ("3",)):
            with self.controller.db.transaction(immediate=False) as connection:
                found = fr.assess(connection, Settings.from_root(self.root))
        self.assertEqual((fr.UNSUPPORTED_SUITE, False), (found["code"], found["eligible"]))
        self.assertIn("cannot run", found["reason"])
        self.assertTrue(any("fleet draft" in step for step in found["steps"]), found["steps"])


if __name__ == "__main__":
    unittest.main()
