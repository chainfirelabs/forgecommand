"""FC-25.2 (D-086): agent-created skills are checked when they are promoted, then offered to any operator, who enables them (optionally for the whole installation) only on passing fixture evidence.

* promoting runs the static check (``skills.validate``) in the same request; the entry stays ``registered`` (the status ``validated`` stays reserved) and carries the findings;
* ``GET /api/v1/skills/offers`` lists every agent-created skill that is not enabled, derived on every read (nothing is stored): its checks, its newest fixture evidence and whether it can be enabled now;
* an operator enables it with a current passing run; without one they are told in plain words what is missing and who can run the check; the enable override stays an administrator's.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from forgecommand import skill_lint
from forgecommand.skill_store import by_id
from tests import fast_fixtures
from tests import test_skill_candidates as cand
from tests.admin_world import AdminWorld
from tests.test_registry_rights import RightsWorld

NEW = cand.NEW
OFFERS = "/api/v1/skills/offers"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class OfferWorld(cand.CandidateHelpers, RightsWorld):
    def setUp(self) -> None:
        super().setUp()
        self.identity: str | None = "ab" * 32
        patcher = patch.object(skill_lint, "adapter_identity", lambda settings, kind, **_: self.identity)
        patcher.start()
        self.addCleanup(patcher.stop)

    def preview(self, *args, **kwargs):
        """The candidate helpers have a ``preview`` of their own (a service preview for a principal); a device name is the admin page's preview over HTTP."""
        if args and isinstance(args[0], str) and args[0] in self.people:
            return AdminWorld.preview(self, *args, **kwargs)
        return super().preview(*args, **kwargs)

    def promote_with_fixtures(self) -> dict:
        self.draft(files=cand.WITH_FIXTURES)
        self.approve()
        outcome = self.promote()
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome

    def offers(self, device: str = "team-phone") -> list[dict]:
        status, _headers, body = self.get(OFFERS, self.people[device])
        self.assertEqual(200, status, body)
        return [item for item in body["offers"] if item["kind"] == "agent-created"]          # (FC-45: the starter skills are offers too, tested in tests.test_starter_skills_intent)

    def verdicts(self) -> list:
        return self.db.query("SELECT verdict,adapter_kind FROM skill_lint_verdicts ORDER BY sequence_id")


class ValidateAtPromotionTests(OfferWorld):
    def test_promoting_checks_the_package_in_the_same_request_and_the_entry_stays_registered(self) -> None:
        self.assertEqual([], list(self.verdicts()))
        outcome = self.promote_with_fixtures()
        self.assertTrue(outcome["result"]["lint"], outcome)
        self.assertEqual({"PASS"}, {item["verdict"] for item in outcome["result"]["lint"]})
        self.assertEqual(1, len(self.verdicts()))
        self.assertEqual("registered", by_id(self.registered())[NEW]["status"])          # (the status `validated` stays reserved: a check never changes a status)

    def test_a_check_that_cannot_be_made_does_not_refuse_the_promotion(self) -> None:
        self.identity = None          # (the agent program cannot be identified, so nothing can be checked yet)
        outcome = self.promote_with_fixtures()
        self.assertEqual("SUCCEEDED", outcome["outcome"])
        self.assertEqual([], list(self.verdicts()))
        self.operator_level("read")
        offer = self.offers()[0]
        self.assertEqual("not_checked", offer["validation"]["state"])

    def test_the_rights_to_promote_are_unchanged(self) -> None:
        self.draft(files=cand.WITH_FIXTURES)
        self.approve()
        self.operator_level("edit")
        with self.assertRaises(Exception) as caught:
            self.service.preview(self.principal("team-phone"), "skills.adopt_candidate", NEW, self.params())
        self.assertIn("approve level", str(caught.exception))
        _token, robot = self.token_principal("robot-promote", "automation", "read", "work:submit")
        self.assertIn("Only a person", self.refusal(robot, "skills.adopt_candidate", NEW, self.params()))


class OffersReadTests(OfferWorld):
    def test_nothing_is_offered_until_a_skill_is_promoted_and_an_imported_skill_is_never_offered(self) -> None:
        self.operator_level("read")
        self.assertEqual([], self.offers())
        body = self.get(OFFERS, self.people["team-phone"])[2]
        self.assertIn("No agent-created skill is waiting", body["words"])

    def test_an_offer_shows_its_checks_its_evidence_and_whether_it_can_be_enabled_now(self) -> None:
        self.promote_with_fixtures()
        self.operator_level("read")
        offer = self.offers()[0]
        self.assertEqual((NEW, "registered", f"project:{cand.REPOSITORY}", False), (offer["id"], offer["status"], offer["scope"], offer["installation_wide"]))
        self.assertEqual("passed", offer["validation"]["state"])
        self.assertEqual({"state": "none", "runs": []}, offer["evidence"])
        self.assertFalse(offer["can_enable"])
        self.assertIn("No fixture has been run", offer["words"])
        self.assertIn("An administrator can run its fixtures at the workstation command line", offer["words"])
        self.run_of(NEW, "FAIL")
        offer = self.offers()[0]
        self.assertEqual("not_passing", offer["evidence"]["state"])
        self.assertEqual(["FAIL"], [run["result"] for run in offer["evidence"]["runs"]])
        self.assertFalse(offer["can_enable"])
        self.assertIn("No current fixture run of this package passes", offer["words"])
        self.run_of(NEW, "PASS")
        offer = self.offers()[0]
        self.assertTrue(offer["can_enable"])
        self.assertEqual("passing", offer["evidence"]["state"])
        run = offer["evidence"]["runs"][0]
        self.assertEqual({"fixture", "adapter_kind", "result", "when", "current", "evidence_verifies"}, set(run))
        self.assertTrue(run["current"])
        self.assertNotIn(self.skill_store_path(), json.dumps(offer))

    def skill_store_path(self) -> str:
        return str(self.controller.settings.runtime_dir)

    def test_it_is_derived_on_every_read_and_stores_nothing(self) -> None:
        self.promote_with_fixtures()
        self.operator_level("read")
        before = (self.version(), len(self.intent_rows()), [tuple(row) for row in self.db.query("SELECT COUNT(*) FROM controller_settings_versions")])
        self.offers()
        self.offers()
        self.assertEqual(before, (self.version(), len(self.intent_rows()), [tuple(row) for row in self.db.query("SELECT COUNT(*) FROM controller_settings_versions")]))

    def test_who_may_read_it(self) -> None:
        self.promote_with_fixtures()
        self.operator_level("read")
        self.assertEqual([NEW], [item["id"] for item in self.offers("team-phone")])
        self.assertEqual([NEW], [item["id"] for item in self.offers("alex-phone")])
        for device in ("stray-phone",):
            self.assertEqual(403, self.get(OFFERS, self.people[device])[0])
        token = self.token_principal("robot-offers", "automation", "read", "work:submit")[0]
        self.assertEqual(403, self.get(OFFERS, token)[0])
        self.assertEqual(401, self.get(OFFERS, "")[0])
        self.assertEqual([NEW], [item["id"] for item in self.service.skill_offers(self.workstation)["offers"] if item["kind"] == "agent-created"])

    def test_a_skill_limited_to_a_project_is_offered_to_a_reader_of_that_project_only(self) -> None:
        self.promote_with_fixtures()
        self.operator_level(None)
        self.assertEqual([], self.offers("team-phone"))
        self.operator_level("read")
        self.assertEqual([NEW], [item["id"] for item in self.offers("team-phone")])

    def test_an_enabled_skill_is_no_longer_offered(self) -> None:
        self.promote_with_fixtures()
        self.run_of(NEW, "PASS")
        self.operator_level("edit")
        self.must("team-phone", "skills.change", NEW, {"based_on": self.version(), "status": "enabled"})
        self.assertEqual([], self.offers())


class DocumentedOfferTests(OfferWorld):
    def test_the_documented_offer_has_the_shape_the_read_answers_with(self) -> None:
        from tests.test_step_up import documented_examples
        documented = documented_examples()[3]
        self.promote_with_fixtures()
        self.run_of(NEW, "PASS")
        self.operator_level("read")
        body = self.get(OFFERS, self.people["team-phone"])[2]
        self.assertEqual(set(documented), set(body))
        offer, example = body["offers"][0], documented["offers"][0]
        self.assertEqual(set(example) | {"kind"}, set(offer))          # (FC-45: `kind` is "agent-created" here, "starter" for a starter skill)
        self.assertEqual(set(example["validation"]), set(offer["validation"]))
        self.assertEqual(set(example["validation"]["checks"][0]), set(offer["validation"]["checks"][0]))
        self.assertEqual(set(example["evidence"]), set(offer["evidence"]))
        self.assertEqual(set(example["evidence"]["runs"][0]), set(offer["evidence"]["runs"][0]))
        self.assertEqual(example["words"], offer["words"])
        self.assertIn(example["validation"]["state"], {"passed", "failed", "not_checked"})


class EnableTests(OfferWorld):
    def test_an_operator_without_evidence_is_told_what_is_missing_and_who_can_run_the_check(self) -> None:
        self.promote_with_fixtures()
        self.operator_level("edit")
        status, shown = self.preview("team-phone", "skills.change", NEW, {"based_on": self.version(), "status": "enabled"})
        self.assertEqual(400, status, shown)
        words = json.dumps(shown)
        self.assertIn("is enabled only when a current fixture run", words)
        self.assertIn("only an administrator at the workstation command line can do it", words)
        self.assertIn("forgecommand skill fixture-run", words)
        self.assertEqual("registered", by_id(self.registered())[NEW]["status"])

    def test_with_passing_evidence_an_operator_enables_it_and_it_is_audited_with_their_role(self) -> None:
        self.promote_with_fixtures()
        self.run_of(NEW, "PASS")
        self.operator_level("edit")
        self.must("team-phone", "skills.change", NEW, {"based_on": self.version(), "status": "enabled"})
        self.assertEqual("enabled", by_id(self.registered())[NEW]["status"])
        details = json.loads(self.audit("CLOUD_SETTINGS_CHANGED")[-1]["details_json"])
        self.assertEqual(("operator", self.account_id("team-reviewer")), (details["actor_role"], details["account_id"]))

    def test_an_operator_enables_it_for_the_whole_installation_in_the_same_change(self) -> None:
        self.promote_with_fixtures()
        self.run_of(NEW, "PASS")
        self.operator_level("edit")
        self.must("team-phone", "skills.change", NEW, {"based_on": self.version(), "status": "enabled", "scope": "deployment"})
        entry = by_id(self.registered())[NEW]
        self.assertEqual(("enabled", "deployment"), (entry["status"], entry["scope"]))
        self.assertEqual("agent-created", entry["provenance"]["kind"])

    def test_without_the_edit_level_on_the_skills_project_an_operator_cannot_enable_or_widen_it(self) -> None:
        self.promote_with_fixtures()
        self.run_of(NEW, "PASS")
        for level in (None, "read"):
            self.operator_level(level)
            for params in ({"status": "enabled"}, {"scope": "deployment"}, {"status": "enabled", "scope": "deployment"}):
                with self.subTest(level=level, params=params):
                    status, shown = self.preview("team-phone", "skills.change", NEW, {"based_on": self.version(), **params})
                    self.assertEqual(403, status, shown)
        self.assertEqual("registered", by_id(self.registered())[NEW]["status"])

    def test_the_override_stays_the_administrators_and_an_operator_cannot_use_it(self) -> None:
        self.promote_with_fixtures()
        self.operator_level("approve")
        params = {"based_on": self.version(), "status": "enabled", "override_reason": "Reviewed by hand before the release"}
        status, shown = self.preview("team-phone", "skills.change", NEW, params)
        self.assertEqual(400, status, shown)
        self.assertIn("Only an administrator can enable the agent-created skill", json.dumps(shown))
        status, _headers, body = self.post(self.service.new_envelope("skills.change", NEW, params, precondition_digest="0" * 64), self.people["team-phone"])
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual("registered", by_id(self.registered())[NEW]["status"])
        status, shown = self.preview("alex-phone", "skills.change", NEW, params)          # (an administrator with no admin session is told to start one)
        self.assertEqual(403, status, shown)
        self.assertIn("Start an admin session first", json.dumps(shown))
        self.assertEqual(200, self.start_session()[0])
        self.must("alex-phone", "skills.change", NEW, params)
        self.assertEqual("enabled", by_id(self.registered())[NEW]["status"])

    def test_the_workstation_may_still_override(self) -> None:
        self.promote_with_fixtures()
        outcome = self.enable(self.workstation, NEW, override_reason="Reviewed by hand before the release")
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)

    def test_a_scope_can_only_be_widened_to_the_deployment(self) -> None:
        self.promote_with_fixtures()
        self.operator_level("approve")
        status, shown = self.preview("team-phone", "skills.change", NEW, {"based_on": self.version(), "scope": f"project:{cand.REPOSITORY}"})
        self.assertEqual(400, status, shown)
        self.assertIn("only to deployment", json.dumps(shown))
        status, shown = self.preview("team-phone", "skills.change", NEW, {"based_on": self.version(), "scope": "elsewhere"})          # (a scope that is not one is judged as an administrator's, then refused)
        self.assertEqual(403, status, shown)


if __name__ == "__main__":
    unittest.main()
