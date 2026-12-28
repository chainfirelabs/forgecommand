"""Stage 17b.3a (D-028, D-041): field-level policy, retry and limit changes, and a repository's profile.

Each change names the version it was based on (a stale one is refused), is previewed with every rule it weakens, never stores an invalid document, and affects only new work.  The
workstation-only changes are refused in the service layer for an admin session, the emergency administrator and a device token alike (with the exact workstation command), and
allowed at the workstation.
"""
from __future__ import annotations

import copy
import json
import unittest

from forgecommand.groups import Groups
from forgecommand.policy_admin import VIA_ADMIN_PAGE, VIA_DEVICE, VIA_EMERGENCY, VIA_WORKSTATION, PolicyAdmin, PolicyChangeError, via_of, workstation_command
from forgecommand.policy_store import CAPACITY, POLICIES, RETRY, PolicyOutdated, PolicyStore
from forgecommand.profiles import effective_policy_for
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.intent_world import REPOSITORY

OPERATING = "example-strict-v1"
SECOND = "acme/second"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ChangeWorld(AdminWorld):
    EXTRA_REPOSITORIES = (SECOND,)

    def setUp(self) -> None:
        super().setUp()
        self.admin = PolicyAdmin(self.db, groups=Groups(self.db))
        self.store = PolicyStore(self.db)

    def heads(self):
        return self.admin.heads()

    def run_change(self, op, target, params, *, via=VIA_WORKSTATION, based_on=None):
        key = {"set_retry": RETRY, "set_pool": CAPACITY, "remove_pool": CAPACITY}.get(op, POLICIES)
        params = {"based_on": self.heads()[key] if based_on is None else based_on, **params}
        return self.admin.apply(op, target, params, via=via, actor="local:1000", reason="a test")

    def operating_profile(self, **sections):
        """An operating profile the repositories' profile uses (the shipped file has none)."""
        self.run_change("create_profile", OPERATING, {"layer": "operating"})
        for section, value in sections.items():
            if section == "allowlist":
                self.run_change("set_allowlist", OPERATING, {"dimension": value[0], "values": value[1]})
            elif section == "limit":
                self.run_change("set_limit", OPERATING, {"limit": value[0], "value": value[1]})

    def registry_profile(self):
        return json.loads((self.root / "config" / "repositories.json").read_text())["repositories"][REPOSITORY]["policy_profile"]

    def profile_of(self, repository):
        return self.db.query("SELECT policy_profile FROM repositories WHERE repository_id=?", (repository,))[0][0]


class FieldChangeTests(ChangeWorld):
    def test_a_flag_turned_on_is_a_new_version_and_lists_nothing_weakened(self) -> None:
        plan = self.admin.plan("set_flag", "personal_private", {"based_on": 1, "flag": "human_approval", "value": True}, via=VIA_WORKSTATION)
        self.assertEqual((None, []), (plan.blocked, plan.weakened))
        done = self.run_change("set_flag", "personal_private", {"flag": "human_approval", "value": True})
        self.assertEqual({POLICIES: 2}, done["versions"])
        self.assertTrue(self.store.current(POLICIES).document["profiles"]["personal_private"]["human_approval"])
        self.assertEqual("controller-2", self.store.current(POLICIES).document["version"])
        self.assertEqual(self.store.current(POLICIES).document["version"], self.controller.policy.version)

    def test_a_requirement_turned_off_lists_every_weakened_rule_including_the_repositories_that_use_it(self) -> None:
        plan = self.admin.plan("set_flag", "orchestrator_core", {"based_on": 1, "flag": "restricted_parallelism", "value": False}, via=VIA_WORKSTATION)
        self.assertIsNone(plan.blocked)
        words = " | ".join(item["words"] for item in plan.weakened)
        self.assertIn("profile orchestrator_core: the requirement restricted_parallelism is turned off", words)
        self.assertIn(f"repository {REPOSITORY}: the requirement restricted_parallelism is turned off", words)
        self.assertEqual(sorted([REPOSITORY, SECOND]), plan.affected)
        done = self.run_change("set_flag", "orchestrator_core", {"flag": "restricted_parallelism", "value": False})
        self.assertTrue(done["weakened"])

    def test_a_flag_that_already_has_the_value_changes_nothing(self) -> None:
        plan = self.admin.plan("set_flag", "orchestrator_core", {"based_on": 1, "flag": "human_approval", "value": True}, via=VIA_WORKSTATION)
        self.assertTrue(plan.unchanged)
        self.assertIn("Nothing would change", plan.blocked)

    def test_review_and_unknown_flags(self) -> None:
        loosened = self.admin.plan("set_flag", "personal_private", {"based_on": 1, "flag": "allow_no_model_review", "value": True}, via=VIA_ADMIN_PAGE)
        self.assertIsNone(loosened.blocked, "loosening review is an admin's to do, with the warning")
        self.assertEqual(["permission_granted"], [item["kind"] for item in loosened.weakened if item["where"].startswith("profile")])
        unknown = self.admin.plan("set_flag", "personal_private", {"based_on": 1, "flag": "self_deploys", "value": True}, via=VIA_WORKSTATION)
        self.assertIn("is not a flag a policy profile has", unknown.blocked)
        missing = self.admin.plan("set_flag", "no-such-profile", {"based_on": 1, "flag": "human_approval", "value": True}, via=VIA_WORKSTATION)
        self.assertIn("There is no policy profile called", missing.blocked)

    def test_allowlist_limit_and_flags_of_an_operating_profile(self) -> None:
        self.operating_profile()
        self.run_change("create_profile", "example-copy-v1", {"layer": "policy", "source": "personal_private", "operating": OPERATING})
        self.run_change("set_profile", REPOSITORY, {"profile": "example-copy-v1", "based_on": self.heads()[POLICIES]})
        narrow = self.run_change("set_allowlist", OPERATING, {"dimension": "machine", "values": ["local"]})
        self.assertEqual([], narrow["weakened"], "adding an allowlist restricts")
        wider = self.admin.plan("set_allowlist", OPERATING, {"based_on": self.heads()[POLICIES], "dimension": "machine", "values": ["local", "elsewhere"]}, via=VIA_WORKSTATION)
        self.assertIn("allowlist_widened", {item["kind"] for item in wider.weakened})
        self.assertIn(f"repository {REPOSITORY}", " ".join(item["where"] for item in wider.weakened), "the sample of affected repositories is composed with the existing compose")
        removed = self.admin.plan("set_allowlist", OPERATING, {"based_on": self.heads()[POLICIES], "dimension": "machine", "values": None}, via=VIA_WORKSTATION)
        self.assertIn("allowlist_removed", {item["kind"] for item in removed.weakened})
        self.run_change("set_limit", OPERATING, {"limit": "attempt_limit", "value": 2})
        raised = self.admin.plan("set_limit", OPERATING, {"based_on": self.heads()[POLICIES], "limit": "attempt_limit", "value": 5}, via=VIA_WORKSTATION)
        self.assertEqual({"limit_raised"}, {item["kind"] for item in raised.weakened})
        gone = self.admin.plan("set_limit", OPERATING, {"based_on": self.heads()[POLICIES], "limit": "attempt_limit", "value": None}, via=VIA_WORKSTATION)
        self.assertIn("limit_removed", {item["kind"] for item in gone.weakened})
        self.assertEqual({"attempt_limit": 2}, effective_policy_for(self.controller.policy_body, "example-copy-v1").limits)
        lowered = self.run_change("set_limit", OPERATING, {"limit": "attempt_limit", "value": 1})
        self.assertEqual([], lowered["weakened"])
        self.run_change("set_flag", OPERATING, {"layer": "operating", "flag": "human_approval", "value": True})
        self.assertTrue(effective_policy_for(self.controller.policy_body, "example-copy-v1").flags["human_approval"])

    def test_an_allowlist_or_limit_needs_an_operating_profile(self) -> None:
        plan = self.admin.plan("set_limit", "nothing-v1", {"based_on": 1, "limit": "turn_limit", "value": 3}, via=VIA_WORKSTATION)
        self.assertIn("There is no operating profile called", plan.blocked)
        self.assertIn("Create one", plan.blocked)

    def test_retry_rules_are_edited_by_class_and_a_loosening_is_listed(self) -> None:
        plan = self.admin.plan("set_retry", "TIMEOUT", {"based_on": 1, "max_retries": 5}, via=VIA_WORKSTATION)
        self.assertEqual(["retry_raised"], [item["kind"] for item in plan.weakened])
        done = self.run_change("set_retry", "TIMEOUT", {"max_retries": 1, "delays": [30]})
        self.assertEqual([], done["weakened"])
        self.assertEqual(1, self.controller.retry_policy.rules[__import__("forgecommand.failures", fromlist=["FailureClass"]).FailureClass.TIMEOUT]["max_retries"])
        self.assertEqual((2, "controller-2"), (self.store.current(RETRY).version, self.controller.retry_policy.version))
        loosened = self.admin.plan("set_retry", "UNKNOWN_FAILURE", {"based_on": 2, "action": "DEFER", "max_retries": 1, "delays": [60]}, via=VIA_WORKSTATION)
        self.assertEqual(["retry_action_loosened", "retry_raised"], sorted(item["kind"] for item in loosened.weakened))
        moved_only = self.admin.plan("set_retry", "UNKNOWN_FAILURE", {"based_on": 2, "action": "FAIL"}, via=VIA_WORKSTATION)
        self.assertEqual([], moved_only.weakened, "moving between asking a person and failing is not a loosening")
        broken = self.admin.plan("set_retry", "UNKNOWN_FAILURE", {"based_on": 2, "action": "RETRY"}, via=VIA_WORKSTATION)
        self.assertIn("would not be valid", broken.blocked)
        self.assertIn("never stored", broken.blocked)
        self.assertEqual(2, self.store.head(RETRY))

    def test_the_compact_workstation_retry_file_is_made_explicit_before_one_rule_is_edited(self) -> None:
        from forgecommand.failures import FailureClass
        from forgecommand.policy_store import problems_of
        docs = {POLICIES: copy.deepcopy(self.store.current(POLICIES).document), CAPACITY: copy.deepcopy(self.store.current(CAPACITY).document),
                RETRY: {"schema_version": "1.0", "version": "workstation-v1", "rules": {}}}      # the compact generated file means "no retries at all"
        lines, touched = self.admin._edit("set_retry", "TIMEOUT", {"max_retries": 0, "action": "FAIL"}, docs, None)
        self.assertEqual({RETRY}, touched)
        self.assertEqual({item.value for item in FailureClass}, set(docs[RETRY]["rules"]), "every class is explicit, so the document is a normal one")
        self.assertEqual([], problems_of(RETRY, docs[RETRY]))
        self.assertTrue(all(rule == {"action": "FAIL", "max_retries": 0} for name, rule in docs[RETRY]["rules"].items() if name != "MISSING_RESULT"))
        self.assertEqual("RETRY", docs[RETRY]["rules"]["MISSING_RESULT"]["action"], "RC-RUNNER-EXIT: a missing result is the one class the compact file retries")

    def test_stale_based_on_is_refused_for_every_kind_of_change(self) -> None:
        self.run_change("set_flag", "personal_private", {"flag": "human_approval", "value": True})
        self.run_change("set_retry", "TIMEOUT", {"max_retries": 1})
        self.run_change("set_pool", "example-pool", {"scope": "all", "limit": 3})
        for op, target, params, key in (("set_flag", "personal_private", {"flag": "human_approval", "value": False}, POLICIES),
                                        ("set_retry", "TIMEOUT", {"max_retries": 0}, RETRY), ("set_pool", "example-pool", {"limit": 2}, CAPACITY),
                                        ("remove_pool", "example-pool", {}, CAPACITY), ("set_profile", REPOSITORY, {"profile": "internal_reviewed"}, POLICIES)):
            with self.subTest(op):
                before = self.heads()
                with self.assertRaises(PolicyOutdated) as caught:
                    self.admin.apply(op, target, {"based_on": before[key] - 1, **params}, via=VIA_WORKSTATION, actor="local:1000", reason="stale")
                self.assertIn("changed since you looked", str(caught.exception))
                self.assertEqual(before, self.heads(), "nothing was stored")

    def test_a_missing_based_on_is_refused(self) -> None:
        with self.assertRaisesRegex(PolicyChangeError, "Say which version you looked at"):
            self.admin.plan("set_flag", "personal_private", {"flag": "human_approval", "value": True}, via=VIA_WORKSTATION)

    def test_profiles_are_created_by_copy_under_a_versioned_id_and_deleted_only_when_unused(self) -> None:
        self.run_change("create_profile", "example-copy-v1", {"layer": "policy", "source": "personal_private"})
        self.assertEqual(self.store.current(POLICIES).document["profiles"]["personal_private"], self.store.current(POLICIES).document["profiles"]["example-copy-v1"])
        for bad in ("example-copy", "Example-v1", "example copy-v1"):
            with self.assertRaisesRegex(PolicyChangeError, "versioned id"):
                self.admin.plan("create_profile", bad, {"based_on": self.heads()[POLICIES], "source": "personal_private"}, via=VIA_WORKSTATION)
        duplicate = self.admin.plan("create_profile", "example-copy-v1", {"based_on": self.heads()[POLICIES], "source": "personal_private"}, via=VIA_WORKSTATION)
        self.assertIn("There is already a policy profile called", duplicate.blocked)
        in_use = self.admin.plan("delete_profile", self.profile_of(REPOSITORY), {"based_on": self.heads()[POLICIES]}, via=VIA_WORKSTATION)
        self.assertIn("is used by", in_use.blocked)
        self.assertIn(REPOSITORY, in_use.blocked)
        self.run_change("delete_profile", "example-copy-v1", {})
        self.assertNotIn("example-copy-v1", self.store.current(POLICIES).document["profiles"])
        self.assertIn("example-copy-v1", [row[0] for row in self.db.query("SELECT policy_id FROM policy_profiles")], "the projection keeps the row; past decisions still resolve")

    def test_the_profile_new_projects_use_cannot_be_deleted(self) -> None:
        admin = PolicyAdmin(self.db, groups=Groups(self.db), protected_profiles=lambda: {"personal_private"})
        plan = admin.plan("delete_profile", "personal_private", {"based_on": 1}, via=VIA_WORKSTATION)
        self.assertIn("the one new projects use", plan.blocked)

    def without_profile(self, name):
        document = copy.deepcopy(self.store.current(POLICIES).document)
        del document["profiles"][name]
        return document

    def test_an_import_that_deletes_a_profile_a_repository_uses_is_refused_at_the_preview_and_at_the_apply(self) -> None:
        self.run_change("create_profile", "example-copy-v1", {"layer": "policy", "source": "personal_private"})
        self.run_change("set_profile", SECOND, {"profile": "example-copy-v1"})
        document = self.without_profile("example-copy-v1")
        before = self.heads()
        plan = self.admin.plan_import(document, via=VIA_WORKSTATION)
        self.assertIn("This file would delete the policy profile example-copy-v1 is used by", plan.blocked)
        self.assertIn(SECOND, plan.blocked)
        self.assertIn("forgecommand policy set repo-profile", plan.blocked)
        self.assertIn("Nothing was changed.", plan.blocked)
        with self.assertRaisesRegex(PolicyChangeError, "This file would delete"):
            self.admin.apply_import(document, based_on=before[POLICIES], via=VIA_WORKSTATION, actor="local:1000", reason="import")
        self.assertEqual(before, self.heads())
        self.assertIn("example-copy-v1", self.store.current(POLICIES).document["profiles"])

    def test_an_import_that_deletes_the_profile_new_projects_use_is_refused(self) -> None:
        admin = PolicyAdmin(self.db, groups=Groups(self.db), protected_profiles=lambda: {"personal_private"})
        document = self.without_profile("personal_private")
        plan = admin.plan_import(document, via=VIA_WORKSTATION)
        self.assertIn("the one new projects use", plan.blocked)
        self.assertIn("workspace_policy_profile", plan.blocked)
        with self.assertRaisesRegex(PolicyChangeError, "the one new projects use"):
            admin.apply_import(document, based_on=1, via=VIA_WORKSTATION, actor="local:1000", reason="import")
        self.assertEqual(1, self.heads()[POLICIES])

    def test_an_import_that_deletes_an_unused_profile_still_imports(self) -> None:
        self.run_change("create_profile", "example-copy-v1", {"layer": "policy", "source": "personal_private"})
        document = self.without_profile("example-copy-v1")
        plan = self.admin.plan_import(document, via=VIA_WORKSTATION)
        self.assertIsNone(plan.blocked)
        self.admin.apply_import(document, based_on=plan.heads[POLICIES], via=VIA_WORKSTATION, actor="local:1000", reason="import")
        self.assertNotIn("example-copy-v1", self.store.current(POLICIES).document["profiles"])

    def test_a_repository_assigned_between_the_preview_and_the_apply_is_still_caught(self) -> None:
        self.run_change("create_profile", "example-copy-v1", {"layer": "policy", "source": "personal_private"})
        document = self.without_profile("example-copy-v1")
        plan = self.admin.plan_import(document, via=VIA_WORKSTATION)
        self.assertIsNone(plan.blocked)
        with self.db.transaction() as connection:
            connection.execute("UPDATE repositories SET policy_profile=? WHERE repository_id=?", ("example-copy-v1", SECOND))
        version = self.store.current(POLICIES).version
        with self.assertRaisesRegex(PolicyChangeError, "This file would delete"):
            self.admin.apply_import(document, based_on=plan.heads[POLICIES], via=VIA_WORKSTATION, actor="local:1000", reason="import")
        self.assertEqual(version, self.store.current(POLICIES).version)

    def test_an_operating_profile_in_use_cannot_be_deleted(self) -> None:
        self.operating_profile()
        self.run_change("create_profile", "example-copy-v1", {"layer": "policy", "source": "personal_private", "operating": OPERATING})
        plan = self.admin.plan("delete_profile", OPERATING, {"based_on": self.heads()[POLICIES], "layer": "operating"}, via=VIA_WORKSTATION)
        self.assertIn("example-copy-v1", plan.blocked)

    def test_a_change_that_would_leave_the_document_invalid_is_never_stored(self) -> None:
        from tests import policy_helpers
        # a profile that was imported as it was (a file from before the upgrade) cannot be used; any change would store a document that still has it, so none is stored
        policy_helpers.change_policies(self.db, lambda body: body["profiles"].__setitem__("broken-example", {"workers_can_push": "yes"}), strict=False)
        before = self.heads()
        params = {"based_on": before[POLICIES], "flag": "human_approval", "value": False}
        plan = self.admin.plan("set_flag", "orchestrator_core", params, via=VIA_WORKSTATION)
        self.assertIn("would not be valid after this change", plan.blocked)
        self.assertIn("broken-example", plan.blocked)
        self.assertIn("never stored", plan.blocked)
        with self.assertRaises(PolicyChangeError):
            self.admin.apply("set_flag", "orchestrator_core", params, via=VIA_WORKSTATION, actor="a", reason="x")
        self.assertEqual(before, self.heads())


class WorkstationOnlyTests(ChangeWorld):
    """Every workstation-only change is refused for an admin session, the emergency administrator and a device token, and allowed at the workstation."""

    def principals(self):
        self.service.emergency.initialize(actor="test")
        return {"an admin session": VIA_ADMIN_PAGE, "the emergency administrator": VIA_EMERGENCY, "a device token": VIA_DEVICE}

    def cases(self):
        return (
            ("set_flag", "personal_private", {"flag": "workers_can_push", "value": True}),
            ("set_flag", "personal_private", {"flag": "self_merge", "value": True}),
            ("set_flag", "personal_private", {"flag": "automatic_self_deployment", "value": True}),
            ("set_flag", "personal_private", {"flag": "allow_public_sync", "value": True}),
            ("set_flag", "personal_private", {"flag": "direct_main_push", "value": True}),
            ("set_flag", "orchestrator_core", {"flag": "human_approval_high", "value": False}),
            ("create_profile", "example-pushy-v1", {"layer": "policy", "source": "internal_reviewed"}),
        )

    def test_each_case_is_refused_from_every_principal_with_the_exact_command_and_allowed_at_the_workstation(self) -> None:
        for label, via in self.principals().items():
            for op, target, params in self.cases():
                with self.subTest(label, op=op, flag=params.get("flag")):
                    before = self.heads()
                    full = {"based_on": before[POLICIES], **params}
                    plan = self.admin.plan(op, target, full, via=via)
                    self.assertIn("only at the workstation", plan.blocked)
                    self.assertIn(workstation_command(op, target, full), plan.blocked)
                    self.assertIn("Nothing was changed", plan.blocked)
                    with self.assertRaises(PolicyChangeError) as caught:
                        self.admin.apply(op, target, full, via=via, actor="someone", reason="x")
                    self.assertIn(workstation_command(op, target, full), str(caught.exception))
                    self.assertEqual(before, self.heads(), "refused in the service layer: nothing stored")
        self.assertEqual(1, self.heads()[POLICIES])
        for op, target, params in self.cases():
            if op == "create_profile" and params["source"] == "internal_reviewed":
                continue
            self.run_change(op, target, params, via=VIA_WORKSTATION)
        document = self.store.current(POLICIES).document
        self.assertTrue(document["profiles"]["personal_private"]["workers_can_push"])
        self.assertFalse(document["profiles"]["orchestrator_core"]["human_approval_high"])

    def test_creating_a_profile_that_grants_authority_is_workstation_only_but_one_that_does_not_is_not(self) -> None:
        # internal_reviewed grants controller_can_push; personal_private does too in the shipped file, so copy one that grants nothing
        self.run_change("create_profile", "example-plain-v1", {"layer": "policy", "source": "orchestrator_core"}, via=VIA_WORKSTATION)
        for via in (VIA_ADMIN_PAGE, VIA_EMERGENCY, VIA_DEVICE):
            with self.subTest(via):
                plan = self.admin.plan("create_profile", "example-plain-v2", {"based_on": self.heads()[POLICIES], "source": "example-plain-v1"}, via=via)
                self.assertIsNone(plan.blocked)
                pushy = self.admin.plan("create_profile", "example-pushy-v2", {"based_on": self.heads()[POLICIES], "source": "personal_private"}, via=via)
                self.assertIn("grants controller_can_push", pushy.blocked)

    def test_the_check_catalog_cannot_be_changed_by_any_admin_change_only_by_import_at_the_workstation(self) -> None:
        document = copy.deepcopy(self.store.current(POLICIES).document)
        document["check_catalog"]["checks"][f"{REPOSITORY}/new"] = {"argv": ["/usr/bin/true"], "repository": REPOSITORY}
        for via in (VIA_ADMIN_PAGE, VIA_EMERGENCY, VIA_DEVICE):
            plan = self.admin.plan_import(document, via=via)
            self.assertIn("only at the workstation", plan.blocked)
            self.assertIn("forgecommand policy import policies.json", plan.blocked)
            with self.assertRaises(PolicyChangeError):
                self.admin.apply_import(document, based_on=1, via=via, actor="x", reason="x")
        self.assertEqual(1, self.heads()[POLICIES])
        plan = self.admin.plan_import(document, via=VIA_WORKSTATION)
        self.assertIsNone(plan.blocked)
        self.assertIn("the commands the controller runs as checks (the check catalog) change", plan.reasons)
        self.admin.apply_import(document, based_on=plan.heads[POLICIES], via=VIA_WORKSTATION, actor="local:1000", reason="import")
        self.assertIn(f"{REPOSITORY}/new", self.store.current(POLICIES).document["check_catalog"]["checks"])

    def test_the_security_floor_cannot_be_turned_off_from_anywhere(self) -> None:
        for flag in ("critical_requires_human", "changed_work_requires_human", "shadow_blocks_remote_writes"):
            plan = self.admin.plan("set_flag", "orchestrator_core", {"based_on": 1, "flag": flag, "value": False}, via=VIA_WORKSTATION)
            self.assertIn("is not a flag a policy profile has", plan.blocked)
        document = copy.deepcopy(self.store.current(POLICIES).document)
        document["security_floor"] = {"critical_requires_human": False}
        plan = self.admin.plan_import(document, via=VIA_WORKSTATION)
        self.assertIn("would not be valid", plan.blocked)

    def test_the_principal_kinds_map_to_how_the_request_arrives(self) -> None:
        from types import SimpleNamespace
        self.assertEqual(VIA_WORKSTATION, via_of(SimpleNamespace(auth_method="local")))
        self.assertEqual(VIA_WORKSTATION, via_of(SimpleNamespace(auth_method="socket")))
        self.assertEqual(VIA_EMERGENCY, via_of(SimpleNamespace(auth_method="emergency")))
        self.assertEqual(VIA_ADMIN_PAGE, via_of(SimpleNamespace(auth_method="token", via="session", token_id="x")))
        self.assertEqual(VIA_DEVICE, via_of(SimpleNamespace(auth_method="token", via="token", token_id=None)))


class AssignmentTests(ChangeWorld):
    """REPOSITORY starts on orchestrator_core (the shipped registry): the strictest profile, with human approval of high-risk work and no push authority."""

    def test_an_assignment_that_weakens_rules_lists_them_for_each_repository_and_is_a_versioned_record(self) -> None:
        self.assertEqual("orchestrator_core", self.profile_of(REPOSITORY))
        plan = self.admin.plan("set_profile", REPOSITORY, {"based_on": self.heads()[POLICIES], "profile": "personal_private"}, via=VIA_WORKSTATION)
        self.assertIsNone(plan.blocked)
        words = " ".join(item["words"] for item in plan.weakened)
        self.assertIn(f"repository {REPOSITORY}: the requirement restricted_parallelism is turned off", words)
        self.assertEqual([REPOSITORY], plan.affected)
        done = self.run_change("set_profile", REPOSITORY, {"profile": "personal_private"})
        self.assertEqual([REPOSITORY], done["assigned"])
        self.assertEqual("personal_private", self.profile_of(REPOSITORY))
        rows = self.db.query("SELECT version,profile,was_profile,based_on,via_group FROM repository_profile_assignments WHERE repository_id=? ORDER BY version", (REPOSITORY,))
        self.assertEqual([(1, "personal_private", "orchestrator_core", 0, None)], [tuple(row) for row in rows])
        self.assertEqual("personal_private", self.controller.registry.get(REPOSITORY).policy_profile, "the registry projection uses the assignment")
        self.assertEqual("orchestrator_core", self.registry_profile(), "repositories.json is not rewritten")
        self.run_change("set_profile", REPOSITORY, {"profile": "orchestrator_core"}, via=VIA_WORKSTATION)
        self.assertEqual([(1, "personal_private", "orchestrator_core", 0), (2, "orchestrator_core", "personal_private", 1)],
                         [tuple(row)[:4] for row in self.db.query("SELECT version,profile,was_profile,based_on FROM repository_profile_assignments WHERE repository_id=? ORDER BY version", (REPOSITORY,))])
        self.assertEqual(2, len(self.audit("REPOSITORY_PROFILE_ASSIGNED")))
        self.assertEqual("orchestrator_core", self.db.query("SELECT policy_profile FROM repositories WHERE repository_id=?", (REPOSITORY,))[0][0])

    def test_an_assignment_that_grants_authority_is_refused_from_the_admin_page_and_allowed_at_the_workstation(self) -> None:
        for via in (VIA_ADMIN_PAGE, VIA_EMERGENCY, VIA_DEVICE):
            with self.subTest(via):
                params = {"based_on": self.heads()[POLICIES], "profile": "internal_reviewed"}
                plan = self.admin.plan("set_profile", REPOSITORY, params, via=via)
                self.assertIn("only at the workstation", plan.blocked)
                self.assertIn("grants controller_can_push, which the current profile does not", plan.blocked)
                self.assertIn(f"forgecommand policy set repo-profile {REPOSITORY} internal_reviewed", plan.blocked)
                with self.assertRaises(PolicyChangeError):
                    self.admin.apply("set_profile", REPOSITORY, params, via=via, actor="x", reason="x")
        self.assertEqual("orchestrator_core", self.profile_of(REPOSITORY))
        self.run_change("set_profile", REPOSITORY, {"profile": "internal_reviewed"}, via=VIA_WORKSTATION)
        self.assertEqual("internal_reviewed", self.profile_of(REPOSITORY))

    def test_an_assignment_that_turns_off_human_approval_for_high_risk_work_is_workstation_only(self) -> None:
        plan = self.admin.plan("set_profile", REPOSITORY, {"based_on": 1, "profile": "personal_private"}, via=VIA_ADMIN_PAGE)
        self.assertIn("grants controller_can_push", plan.blocked)
        self.run_change("create_profile", "example-plain-v1", {"layer": "policy", "source": "orchestrator_core"})
        self.run_change("set_flag", "example-plain-v1", {"flag": "human_approval_high", "value": False}, via=VIA_WORKSTATION)
        plan = self.admin.plan("set_profile", REPOSITORY, {"based_on": self.heads()[POLICIES], "profile": "example-plain-v1"}, via=VIA_ADMIN_PAGE)
        self.assertIn("does not require human approval of high-risk work, which the current profile does", plan.blocked)

    def test_the_assignment_survives_a_restart_and_a_registration(self) -> None:
        from forgecommand.controller import Controller
        self.run_change("set_profile", REPOSITORY, {"profile": "personal_private"})
        reopened = Controller.from_root(self.root)
        self.assertEqual("personal_private", reopened.registry.get(REPOSITORY).policy_profile)
        self.assertEqual("personal_private", reopened.db.query("SELECT policy_profile FROM repositories WHERE repository_id=?", (REPOSITORY,))[0][0], "the start did not put the registry file's profile back")
        reopened._sync_configuration()
        self.assertEqual("personal_private", reopened.db.query("SELECT policy_profile FROM repositories WHERE repository_id=?", (REPOSITORY,))[0][0])
        self.assertEqual("personal_private", self.controller.registry.get(REPOSITORY).policy_profile, "a controller that was already running sees the new assignment at its next look")

    def test_an_unknown_profile_or_repository_and_a_no_change_are_refused(self) -> None:
        self.assertIn("There is no policy profile called", self.admin.plan("set_profile", REPOSITORY, {"based_on": 1, "profile": "nope"}, via=VIA_WORKSTATION).blocked)
        self.assertIn("is not a registered repository", self.admin.plan("set_profile", "nope/repo", {"based_on": 1, "profile": "orchestrator_core"}, via=VIA_WORKSTATION).blocked)
        self.assertIn("already uses", self.admin.plan("set_profile", REPOSITORY, {"based_on": 1, "profile": self.profile_of(REPOSITORY)}, via=VIA_WORKSTATION).blocked)

    def test_a_past_decision_keeps_the_policy_it_was_made_under_and_new_work_uses_the_assigned_profile(self) -> None:
        with self.db.transaction() as connection:
            before = self.controller._compose_repository_policy(connection, REPOSITORY)
            digest = self.controller._record_effective_policy(connection, before)
        self.run_change("set_profile", REPOSITORY, {"profile": "internal_reviewed"}, via=VIA_WORKSTATION)
        with self.db.transaction() as connection:
            after = self.controller._compose_repository_policy(connection, REPOSITORY)
            kept = self.controller._load_recorded_effective_policy(connection, digest)
        self.assertEqual("internal_reviewed", after.repository_profile_id)
        self.assertEqual((before.repository_profile_id, digest), (kept.repository_profile_id, kept.digest))


if __name__ == "__main__":
    unittest.main()
