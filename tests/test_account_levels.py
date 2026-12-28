"""Stage 17a.1 (D-033): what each action needs on a project, and who may share a project.

Every existing action maps to one level (read < edit < review < approve) and is checked at every level, by the service next to the scope check.
"""
from __future__ import annotations

import json
import os
import unittest

from forgecommand import accounts as acc
from forgecommand import request_authority
from forgecommand.errors import ConductorError
from forgecommand.intents import IntentForbidden
from tests import fast_fixtures
from tests.account_world import LEVELS_FOR, LevelWorld
from tests.intent_world import REPOSITORY
from tests.account_world import SECOND


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class LevelMatrixTests(LevelWorld):
    def test_every_action_is_allowed_exactly_from_its_level_up(self) -> None:
        for level in (None, *acc.LEVELS):
            if level is None:
                self.accounts.revoke(REPOSITORY, "Dana", actor="test")
            else:
                self.grant("Dana", level)
            for intent, needed in LEVELS_FOR.items():
                with self.subTest(level=level, intent=intent):
                    refused = self.refusal("dana-phone", intent)
                    allowed = level is not None and acc.rank(level) >= acc.rank(needed)
                    self.assertEqual(allowed, refused is None, refused)
                    if refused is not None and level is None:
                        self.assertIn("not shared with you", refused)           # nothing says whether the work exists
                    elif refused is not None:
                        self.assertIn(f"needs {needed} access", refused)
                        self.assertIn("Ask the project's owner or an administrator", refused)

    def test_the_owner_the_asker_on_any_device_and_an_admin_may_do_every_action_and_a_stranger_none(self) -> None:
        for device in ("alice-phone", "alice-laptop", "root-phone"):
            for intent in LEVELS_FOR:
                with self.subTest(device=device, intent=intent):
                    self.assertIsNone(self.refusal(device, intent))
        for intent in LEVELS_FOR:   # Bob has no access to Alice's project, even as an operator
            with self.subTest(person="bob", intent=intent):
                self.assertIn("not shared with you", self.refusal("bob-phone", intent) or "")

    def test_the_workstation_identity_may_do_every_action(self) -> None:
        for intent in LEVELS_FOR:
            with self.subTest(intent=intent):
                target, params = self.target(intent)
                self.service._authorize(self.local, self.service.new_envelope(intent, target, params), self.service.specs[intent])   # raises if refused

    def test_once_accounts_exist_a_service_acts_on_no_task_it_did_not_ask_for_and_gains_nothing_on_requests_or_plans(self) -> None:
        """S-X1: a service token's scope says what it may do at all; the level says where.  Once accounts exist it has no level on Alice's work."""
        for intent in ("task.cancel", "task.retry", "task.reject", "task.approve"):
            with self.subTest(intent=intent):
                target, params = self.target(intent)
                with self.assertRaises(IntentForbidden):
                    self.service._authorize(self.robot, self.service.new_envelope(intent, target, params), self.service.specs[intent])
                with self.assertRaises(IntentForbidden):
                    self.service._check_readable(self.robot, intent, target, params)
        for intent in ("request.cancel", "request.clear", "work.discard"):
            with self.subTest(intent=intent):
                target, params = self.target(intent)
                with self.assertRaises(IntentForbidden):
                    self.service._authorize(self.robot, self.service.new_envelope(intent, target, params), self.service.specs[intent])

    def test_a_revoked_grant_stops_working_at_once_and_a_disabled_account_works_nowhere(self) -> None:
        self.grant("Dana", "approve")
        self.assertIsNone(self.refusal("dana-phone", "task.approve"))
        self.accounts.revoke(REPOSITORY, "Dana", actor="test")
        self.assertIn("not shared with you", self.refusal("dana-phone", "task.approve"))
        self.assertEqual([], self.request_ids("dana-phone"))
        self.grant("Dana", "approve")
        self.accounts.set_state("Dana", "disabled", actor="test")
        self.assertIn("is disabled", self.refusal("dana-phone", "task.approve"))
        self.assertEqual(403, self.read("dana-phone", "/api/v1/requests")[0])

    def test_a_grant_on_one_project_gives_nothing_on_another(self) -> None:
        other = self.ask("bob-phone", "Bob's work in the second project", SECOND)
        self.grant("Dana", "approve")   # in the first project only
        self.assertNotIn(other["request_id"], self.request_ids("dana-phone"))
        self.grant("Dana", "read", SECOND)
        self.assertIn(other["request_id"], self.request_ids("dana-phone"))
        envelope = self.service.new_envelope("request.cancel", other["request_id"], {})
        with self.assertRaisesRegex(IntentForbidden, "needs edit access"):
            self.service._authorize(self.principal("dana-phone"), envelope, self.service.specs["request.cancel"])

    def test_every_intent_has_an_access_rule_and_the_rules_are_the_documented_mapping(self) -> None:
        self.assertEqual(set(self.service.specs), set(request_authority.INTENT_ACCESS))
        mapped = {name: need for name, (kind, need) in request_authority.INTENT_ACCESS.items() if kind == "project"}
        self.assertEqual(LEVELS_FOR | {"publication.attest": "approve", "publication.verify": "approve", "task.hold": "edit", "task.finalize_candidate": "approve", "task.release_hold": "edit", "folder.write": "review", "folder.restore": "review", "assessments.retry": "edit", "assessments.waive": "approve", "assessments.stop": "edit"}, mapped)      # (FC-37.15e: stopping an assessment run needs edit, like retrying; FC-37.13d2b1: writing an approved result into a person's folder and putting it back need review; FC-22.3: the dispatch hold has the access of cancelling the task; FC-27.2: retrying an assessment step needs edit, waiving one needs approve)
        self.assertEqual({"controller.pause", "controller.drain", "controller.emergency_stop"},
                         {name for name, (kind, _) in request_authority.INTENT_ACCESS.items() if kind == "stop"})
        self.assertEqual({"controller.resume", "controller.undrain", "controller.clear_emergency_stop", "repository.pause", "repository.resume", "runtime.acknowledge_failure",
                          "machine.abandon", "adapter.enable", "adapter.disable", "adapter.restart", "fleet.requalify", "fleet.activate_requalified", "fleet.requalify_cancel", "fleet.retry_activation", "fleet.change_time_limits", "fleet.release_hold", "fleet.prepare_change", "jobs.assign", "jobs.qualify",
                          "machine.approve", "machine.refuse", "machine.service.restart", "docs.sync", "docs.add", "docs.remove"},
                         {name for name, (kind, _) in request_authority.INTENT_ACCESS.items() if kind == "system"})
        self.assertEqual({f"{group}.{verb}" for group in ("skills", "mcp") for verb in ("add", "change", "remove", "assign", "unassign")} | {"skills.validate", "mcp.probe", "skills.approve_command", "skills.revoke_command", "skills.adopt_variant", "skills.revoke_variant", "skills.adopt_candidate", "skills.add_starter", "assessments.add", "assessments.change", "assessments.remove", "assessments.probe"},      # (FC-27.1: the security-assessment connections, always an administrator's)
                         {name for name, (kind, _) in request_authority.INTENT_ACCESS.items() if kind == "registry"})      # FC-20.3: judged from the stored item (see tests.test_registry_rights)
        self.assertEqual({"plan_template.set", "plan_template.revoke"}, {name for name, (kind, need) in request_authority.INTENT_ACCESS.items() if kind == "plan_template" and need == "approve"})      # FC-21.1: judged from the target and the stored template (see tests.test_plan_templates)
        self.assertEqual({"work_project.rename": "approve", "work_project.member_set": "approve", "work_project.member_remove": "approve", "work_project.repository_link": "edit", "work_project.repository_unlink": "edit", "work_project.pause": "edit", "work_project.resume": "edit", "work_project.end": "approve", "work_project.continue": "approve", "work_project.archive": "approve", "work_project.unarchive": "approve", "work_project.delete": "approve", "work_project.recover": "approve", "work_project.directory_request": "edit", "work_project.directory_revoke": "approve", "work_project.directory_copy_write_off": "approve", "project.instruction.queue": "edit"},
                         {name: need for name, (kind, need) in request_authority.INTENT_ACCESS.items() if kind == "work_project"})      # FC-30: judged by the member's role in the work project (collaborator = edit, owner = approve)
        self.assertEqual({"project.instruction.withdraw": "instruction", "decision.answer": "decision", "preference.set": "own_preference"},
                         {name: kind for name, (kind, _) in request_authority.INTENT_ACCESS.items() if kind in {"instruction", "decision", "own_preference"}})      # FC-30 slice B: judged by the role in the project (and, for a decision, the action it runs)
        kinds = {kind for kind, _ in request_authority.INTENT_ACCESS.values()}
        self.assertEqual({"job.submit", "job.cancel"}, {name for name, (kind, need) in request_authority.INTENT_ACCESS.items() if kind == "job" and need is None})      # FC-21.2: judged by the template and the job's own principal when they act
        self.assertEqual({"changeset.approve": "approve", "changeset.reject": "review", "changeset.stop": "edit"}, {name: need for name, (kind, need) in request_authority.INTENT_ACCESS.items() if kind == "changeset"})      # FC-22.3: stopping a set needs the level a cancel needs, on every member
        self.assertEqual({"ui.layout.save", "ui.layout.reset"}, {name for name, (kind, need) in request_authority.INTENT_ACCESS.items() if kind == "own_layout" and need is None})      # FC-22.2: only the signed-in person's own presentation; the owner is derived (see tests.test_ui_layouts)
        self.assertEqual({"project", "stop", "system", "registry", "plan_template", "job", "own_layout", "submit", "changeset", "clear_finished", "share", "admin", "admin_session", "cloud_access", "self", "work_project", "instruction", "decision", "own_preference", "project_add"}, kinds)      # (every kind has a branch in IntentService._authorize)

    def test_an_intent_without_a_rule_fails_closed(self) -> None:
        original = dict(request_authority.INTENT_ACCESS)
        self.addCleanup(lambda: (request_authority.INTENT_ACCESS.clear(), request_authority.INTENT_ACCESS.update(original)))
        del request_authority.INTENT_ACCESS["request.cancel"]
        self.assertIn("not shared with you", self.refusal("bob-phone", "request.cancel") or "")

    def test_the_level_decides_what_happens_on_a_real_request(self) -> None:
        self.grant("Dana", "read")
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=request.cancel&target={self.waiting['request_id']}", self.people["dana-phone"])
        self.assertEqual(200, status)   # she may read the request, so she may read its state
        envelope = self.service.new_envelope("request.cancel", self.waiting["request_id"], {}, idempotency_key="dana-1", precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["dana-phone"])
        self.assertEqual((403, "forbidden"), (status, body["error"]))
        self.assertIn("needs edit access", body["message"])
        self.assertEqual("READY", self.plan(self.waiting["plan"]["plan_id"], self.people["alice-phone"])["status"])
        self.grant("Dana", "edit")
        status, body = self.attempt("dana-phone", "work.discard", self.waiting["plan"]["plan_id"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("DISCARDED", self.plan(self.waiting["plan"]["plan_id"], self.people["alice-phone"])["status"])
        accepted = self.audit("INTENT_ACCEPTED")[-1]
        self.assertEqual(("dana-phone", "work.discard"), (accepted["actor"], json.loads(accepted["details_json"])["intent_type"]))
        # Review level may send changed work back, but not approve it.
        self.set_state(self.tasks[0], "HUMAN_APPROVAL_REQUIRED")
        self.grant("Dana", "review")
        status, body = self.attempt("dana-phone", "task.approve", self.tasks[0], {"reason": "looks fine"})
        self.assertEqual(403, status)
        self.assertIn("needs approve access", body["message"])
        status, body = self.attempt("dana-phone", "task.reject", self.tasks[0], {"reason": "needs rework"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.set_state(self.tasks[0], "HUMAN_APPROVAL_REQUIRED")
        self.grant("Dana", "approve")
        status, body = self.attempt("dana-phone", "task.approve", self.tasks[0], {"reason": "reviewed the summary"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_the_class_level_checks_agree_with_the_pipeline(self) -> None:
        """A caller that skips the pipeline (a plan or request method called directly) meets the same rule."""
        self.grant("Dana", "read")
        with self.assertRaisesRegex(ConductorError, "needs edit access"):
            self.service.work_plans.discard("dana-phone", False, self.waiting["plan"]["plan_id"], human=True)
        with self.assertRaisesRegex(ConductorError, "needs edit access"):
            self.service.requests.cancel("dana-phone", False, self.running["request_id"], human=True)
        self.grant("Dana", "edit")
        with self.assertRaisesRegex(ConductorError, "needs approve access"):
            self.service.work_plans.confirm("dana-phone", False, self.waiting["plan"]["plan_id"], self.waiting["plan"]["plan_digest"], human=True)

    def test_clear_all_finished_clears_only_what_the_caller_may_edit_and_its_digest_names_only_those(self) -> None:
        cancelled = self.ask("alice-phone", "Cancelled by Alice")
        self.assertEqual("SUCCEEDED", self.attempt("alice-phone", "request.cancel", cancelled["request_id"], {"reason": "Canceled in the test"})[1]["outcome"])
        bobs = self.ask("bob-phone", "Bob's own finished", SECOND)
        self.assertEqual("SUCCEEDED", self.attempt("bob-phone", "request.cancel", bobs["request_id"], {"reason": "Canceled in the test"})[1]["outcome"])
        self.grant("Dana", "read")
        _s, _h, reading = self.get("/api/v1/intents/precondition?type=request.clear_finished&target=all", self.people["dana-phone"])
        self.assertEqual([], reading["facts"]["request_ids"])           # read level may see, not edit: nothing to clear, nothing named
        self.grant("Dana", "edit")
        _s, _h, reading = self.get("/api/v1/intents/precondition?type=request.clear_finished&target=all", self.people["dana-phone"])
        self.assertEqual([cancelled["request_id"]], reading["facts"]["request_ids"])
        self.assertNotIn(bobs["request_id"], json.dumps(reading))
        status, body = self.attempt("dana-phone", "request.clear_finished", "all")
        self.assertEqual((200, [cancelled["request_id"]]), (status, body["result"]["cleared"]))
        self.assertNotIn(bobs["request_id"], self.request_ids("root-phone", "/api/v1/requests?cleared=1"))


class SystemIntentFactsAreForOperatorsTests(LevelWorld):
    def test_a_device_that_belongs_to_nobody_cannot_read_the_facts_of_a_system_control_once_accounts_exist(self) -> None:
        """The precondition of a whole-system control (the safety bar, repositories, machines, the Fleet) describes the system: operators and administrators only."""
        for intent, target in (("controller.resume", "controller"), ("repository.pause", REPOSITORY), ("fleet.requalify", "fleet")):
            with self.subTest(intent=intent):
                with self.assertRaises(IntentForbidden):
                    self.service._check_readable(self.principal("carol-phone"), intent, target, {})
                for device in ("alice-phone", "root-phone"):
                    self.service._check_readable(self.principal(device), intent, target, {})      # an operator and an administrator may


class MachineApprovalNeedsTheProjectsLevelTests(LevelWorld):
    """B-X2: approving a machine for a repository hands that repository's work to the machine, so it needs the approve level on every listed repository."""

    PARAMS = {"trust_zone": "restricted", "repositories": [REPOSITORY], "concurrency": 1}

    def refused(self, device: str, params: dict) -> str | None:
        try:
            self.service.preview(self.principal(device), "machine.approve", "example-machine", params)
        except IntentForbidden as exc:
            return str(exc)
        except ConductorError:
            return None      # (past the level check: the machine itself is not enrolled in this fixture)
        return None

    def test_an_operator_with_no_access_to_the_repository_cannot_approve_a_machine_for_it(self) -> None:
        message = self.refused("dana-phone", self.PARAMS)
        self.assertIsNotNone(message)
        self.assertIn("approve level", message)
        self.assertIn(REPOSITORY, message)

    def test_read_and_edit_are_not_enough_but_approve_the_owner_and_an_administrator_are(self) -> None:
        self.grant("Dana", "edit")
        self.assertIsNotNone(self.refused("dana-phone", self.PARAMS), "edit is not enough")
        self.grant("Dana", "approve")
        self.assertIsNone(self.refused("dana-phone", self.PARAMS))
        self.assertIsNone(self.refused("alice-phone", self.PARAMS), "the owner")
        self.assertIsNone(self.refused("root-phone", self.PARAMS), "an administrator")

    def test_every_listed_repository_is_judged_and_the_execution_applies_the_same_rule(self) -> None:
        two = {**self.PARAMS, "repositories": [REPOSITORY, SECOND]}
        self.assertIn(SECOND, self.refused("alice-phone", two) or "", "owning one repository is not enough for two")
        viewer = self.service.viewer(self.principal("dana-phone"))
        with self.assertRaises(IntentForbidden):
            self.service._x_machine_approve(self.principal("dana-phone"), "example-machine", dict(self.PARAMS))
        self.assertIsNotNone(viewer)


class SharingIntentTests(LevelWorld):
    def share(self, device: str, intent: str, project: str, **params: object) -> tuple[int, dict]:
        digest = self.service.precondition_digest(intent, project, params, principal=self.principal(device))
        envelope = self.service.new_envelope(intent, project, params, idempotency_key="share-" + os.urandom(6).hex(), precondition_digest=digest)
        status, _h, body = self.post(envelope, self.people[device])
        return status, body

    def test_the_owner_shares_and_unshares_a_project_and_a_stranger_cannot(self) -> None:
        status, body = self.share("alice-phone", "share.grant", REPOSITORY, to="Dana", level="edit")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("edit", body["result"]["level"])
        self.assertEqual("edit", self.db.query("SELECT level FROM project_grants")[0]["level"])
        shared = self.audit("PROJECT_SHARED")[-1]
        self.assertEqual(("alice-phone", REPOSITORY), (shared["actor"], shared["repository_id"]))
        status, body = self.share("bob-phone", "share.grant", REPOSITORY, to="Bob", level="read")      # Bob is not the owner
        self.assertEqual((422, "FAILED"), (status, body["outcome"]))
        self.assertIn("Only a project's owner or an administrator can share it", body["error"]["message"])
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM project_grants")[0][0])
        status, body = self.share("dana-phone", "share.revoke", REPOSITORY, to="Dana")                 # nor may a grantee remove herself or others
        self.assertEqual(422, status)
        status, body = self.share("alice-phone", "share.revoke", REPOSITORY, to="Dana")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM project_grants")[0][0])
        self.assertEqual(1, len(self.audit("PROJECT_SHARING_REVOKED")))

    def test_an_admin_may_share_any_project_and_an_unattached_device_may_not_share_anything(self) -> None:
        status, body = self.share("root-phone", "share.grant", SECOND, to="Dana", level="read")     # (Stage 17a.2) an administrator acting on a project that is not theirs needs a live admin session
        self.assertEqual(422, status)
        self.assertIn("Start an admin session first", body["error"]["message"])
        root = self.principal("root-phone")
        self.service.admin_sessions.start(token_id=root.token_id, device="root-phone", account=acc.account_of_principal(self.db, "root-phone"))
        status, body = self.share("root-phone", "share.grant", SECOND, to="Dana", level="read")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        status, body = self.share("carol-phone", "share.grant", REPOSITORY, to="Dana", level="read")
        self.assertEqual(403, status)

    def test_unknown_projects_accounts_and_levels_are_refused_and_change_nothing(self) -> None:
        for project, to, level, words in ((REPOSITORY, "Nobody", "read", "There is no account called"), ("not/a-project", "Dana", "read", "is not a project this controller knows"),
                                          (REPOSITORY, "Dana", "owner", "level is one of")):
            with self.subTest(project=project, to=to, level=level), self.assertRaisesRegex(ConductorError, words):
                self.accounts.grant(project, to, level, actor="x")
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM project_grants")[0][0])

    def test_changing_a_level_is_one_row_and_both_levels_are_audited(self) -> None:
        self.grant("Dana", "read")
        self.grant("Dana", "approve")
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM project_grants")[0][0])
        details = [json.loads(row["details_json"]) for row in self.audit("PROJECT_SHARED")]
        self.assertEqual([(None, "read"), ("read", "approve")], [(item["old_level"], item["level"]) for item in details])
        self.assertTrue(self.accounts.grant(REPOSITORY, "Dana", "approve", actor="x")["unchanged"])

    def test_a_person_cannot_pass_on_more_than_they_have_and_the_levels_have_words(self) -> None:
        for level in acc.LEVELS:
            self.assertTrue(acc.LEVEL_WORDS[level])
        self.assertEqual([1, 2, 3, 4], [acc.rank(level) for level in acc.LEVELS])
        self.assertEqual(0, acc.rank("owner"))
        viewer = self.service.viewer(self.principal("alice-phone"))
        self.assertTrue(viewer.owns(REPOSITORY))
        self.assertEqual(request_authority.APPROVE, viewer.project_level(REPOSITORY))   # an owner has the top level, so can pass on any


if __name__ == "__main__":
    unittest.main()
