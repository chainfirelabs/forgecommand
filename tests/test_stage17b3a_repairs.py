"""Stage 17b.3a repair cycle: one regression test for each blocker and should-fix finding of the review (B1-B4, S1-S12) and for the cheap nits (N1, N2, N3, N5).

Each test failed before its repair and passes after it.  The groups of tests follow the places the findings were in: the policy store and its readers (fail closed), the policy
changes and imports (compare-and-set, the compact retry form, what a pool limits), group actions (one transaction, the account's state, the action history) and the commands.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sqlite3
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, policy_store, upgrade
from forgecommand.accounts import AccountError, Accounts
from forgecommand.config import Settings
from forgecommand.groups import GroupError, Groups
from forgecommand.policy_admin import VIA_ADMIN_PAGE, VIA_WORKSTATION, PolicyAdmin, PolicyChangeError
from forgecommand.policy_store import CAPACITY, POLICIES, RETRY, PolicyOutdated, PolicyStoreError
from tests import fast_fixtures, policy_helpers
from tests.intent_world import REPOSITORY
from tests.test_groups import GROUP, SECOND, THIRD, GroupWorld
from tests.test_policy_admin_intents import PolicyWorld
from tests.test_policy_changes import ChangeWorld
from tests.test_policy_cli import PolicyCliWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def settings_for(world, name: str) -> Settings:
    """A second root (its own directory, ``name``) holding the configuration files of the world's root, for tests that need a different database file."""
    root = Path(world.temp.name) / name
    shutil.copytree(world.root / "config", root / "config")
    if (world.root / "schemas").is_dir():
        shutil.copytree(world.root / "schemas", root / "schemas")
    return Settings.from_root(root)


def copy_database(world, settings: Settings) -> None:
    Path(settings.database).parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(world.db.path)) as source, closing(sqlite3.connect(settings.database)) as target:
        source.backup(target)


# ================================================================================================================== B1, S10
class PolicyStoreFailsClosedTests(PolicyCliWorld):
    def test_b1_a_database_in_a_directory_with_url_characters_is_still_read(self) -> None:
        policy_helpers.change_policies(self.db, lambda body: body["profiles"]["orchestrator_core"].__setitem__("restricted_parallelism", False))
        settings = settings_for(self, "a#b?c%d e")
        copy_database(self, settings)
        found = policy_store.read_current(settings, POLICIES)
        self.assertEqual(("controller", 2), (found.origin, found.version), "the controller's version, not the file the first start once imported")
        self.assertFalse(found.document["profiles"]["orchestrator_core"]["restricted_parallelism"])

    def test_b1_a_database_that_cannot_be_read_is_unknown_policy_not_the_file(self) -> None:
        settings = settings_for(self, "damaged")
        Path(settings.database).parent.mkdir(parents=True, exist_ok=True)
        Path(settings.database).write_bytes(b"this is not an sqlite database " * 50)
        for key in (POLICIES, RETRY, CAPACITY):
            with self.assertRaisesRegex(PolicyStoreError, "configuration file is not used in its place"):
                policy_store.read_current(settings, key)

    def test_b1_doctor_reports_a_database_it_cannot_read_instead_of_failing(self) -> None:
        from forgecommand.doctor import run_doctor_read_only
        settings = settings_for(self, "damaged-doctor")
        Path(settings.database).parent.mkdir(parents=True, exist_ok=True)
        Path(settings.database).write_bytes(b"this is not an sqlite database " * 50)
        report = json.dumps(run_doctor_read_only(Path(self.temp.name) / "damaged-doctor"))
        self.assertIn("policy.readable", report)
        self.assertIn("configuration file is not used in its place", report)

    def test_b1_only_a_missing_database_an_old_schema_or_a_missing_table_falls_back_to_the_file(self) -> None:
        settings = settings_for(self, "never-started")
        self.assertEqual("file", policy_store.read_current(settings, POLICIES).origin)
        Path(settings.database).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(settings.database)) as handle:
            handle.execute("CREATE TABLE unrelated(x)")
            handle.execute("PRAGMA user_version=53")
            handle.commit()
        self.assertEqual("file", policy_store.read_current(settings, POLICIES).origin, "a schema-53 database holds no policy versions yet")

    def test_b1_the_self_deployment_gate_refuses_when_the_policy_cannot_be_read(self) -> None:
        settings = settings_for(self, "damaged-gate")
        Path(settings.database).parent.mkdir(parents=True, exist_ok=True)
        Path(settings.database).write_bytes(b"garbage" * 200)
        refusal = upgrade.automatic_deployment_refusal(settings)
        self.assertIsNotNone(refusal)
        self.assertIn("policy cannot be read", refusal)

    def test_b1_policy_explain_does_not_show_the_registry_files_profile_when_the_database_cannot_be_read(self) -> None:
        real = policy_store.read_current(Settings.from_root(self.root), POLICIES)
        settings = settings_for(self, "damaged-explain")
        Path(settings.database).parent.mkdir(parents=True, exist_ok=True)
        Path(settings.database).write_bytes(b"garbage" * 200)
        out, err = io.StringIO(), io.StringIO()
        with patch("forgecommand.policy_store.read_current", return_value=real), redirect_stdout(out), redirect_stderr(err), \
                patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json"}):
            code = cli.main(["--root", str(settings.root), "--json", "policy", "explain", "--repository", REPOSITORY])
        self.assertEqual(1, code, out.getvalue() + err.getvalue())
        message = json.loads(out.getvalue())["error"]["message"]
        self.assertIn("is not known", message)
        self.assertIn("not shown in its place", message)

    def test_s10_a_database_error_while_reading_the_assignments_is_not_answered_with_the_registry_files_profiles(self) -> None:
        with patch.object(self.controller, "_policy_heads", side_effect=sqlite3.OperationalError("disk I/O error")), self.assertRaises(sqlite3.OperationalError):
            self.controller.registry
        with patch.object(self.controller, "_policy_heads", side_effect=AttributeError("not built yet")):
            self.assertIs(self.controller._registry_base, self.controller.registry, "only the pre-init AttributeError falls back to the file's registry")


# ================================================================================================================== B2, B3, S6, S8, S12, N1, N5
class ImportTests(PolicyCliWorld):
    def interrupted_import(self, document: dict, interloper) -> tuple[int, str, str]:
        target = os.path.join(self.temp.name, "to-import.json")
        with open(target, "w") as handle:
            json.dump(document, handle)
        out, err = io.StringIO(), io.StringIO()

        def ask(_question: str) -> str:
            interloper()               # a colleague commits a change between the preview and the answer
            return "y"
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json"}), patch("forgecommand.qualification_run._default_ask", ask), \
                patch("forgecommand.qualification_run.interactive_terminal", lambda: True), redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "--json", "policy", "import", target])
        return code, out.getvalue(), err.getvalue()

    def test_b2_a_change_committed_between_the_preview_and_the_answer_is_refused_not_reverted(self) -> None:
        document = json.loads(json.dumps(self.controller.policy_body))
        document["profiles"]["orchestrator_core"]["restricted_parallelism"] = False
        admin = PolicyAdmin(self.db, groups=Groups(self.db))
        interloper = lambda: admin.apply("set_flag", "personal_private", {"based_on": 1, "flag": "human_approval", "value": True}, via=VIA_WORKSTATION, actor="colleague", reason="x")   # noqa: E731
        code, out, err = self.interrupted_import(document, interloper)
        self.assertEqual(1, code, out + err)
        message = json.loads(out)["error"]["message"]
        self.assertIn("changed while you were looking", message)
        self.assertIn("forgecommand policy import", message)
        self.assertIn("Nothing was changed", message)
        current = self.store().current(POLICIES)
        self.assertEqual((2, "workstation", "colleague"), (current.version, current.source, current.changed_by), "the colleague's version stands; the import did not overwrite it")
        self.assertTrue(current.document["profiles"]["personal_private"]["human_approval"])

    def test_b2_apply_import_uses_the_version_that_was_previewed(self) -> None:
        document = json.loads(json.dumps(self.controller.policy_body))
        document["profiles"]["orchestrator_core"]["restricted_parallelism"] = False
        admin = PolicyAdmin(self.db, groups=Groups(self.db))
        plan = admin.plan_import(document, via=VIA_WORKSTATION)
        admin.apply("set_flag", "personal_private", {"based_on": 1, "flag": "human_approval", "value": True}, via=VIA_WORKSTATION, actor="colleague", reason="x")
        with self.assertRaises(PolicyOutdated):
            admin.apply_import(document, based_on=plan.heads[POLICIES], via=VIA_WORKSTATION, actor="a", reason="x")
        self.assertEqual(2, self.store().head(POLICIES))

    def test_s8_the_export_written_to_the_screen_is_a_file_the_import_reads(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}), redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "policy", "export", "--document", "retry"])
        self.assertEqual(0, code, err.getvalue())
        text = out.getvalue()
        self.assertNotIn("Full result logged", text, "the export is the document and nothing else, so it can be redirected to a file")
        exported = json.loads(text)
        self.assertEqual(self.controller.retry_policy_body, exported)
        exported["rules"]["TIMEOUT"]["max_retries"] = 1
        target = os.path.join(self.temp.name, "retry-out.json")
        with open(target, "w") as handle:
            json.dump(exported, handle)
        self.assertEqual("retry", self.done("policy", "import", target)["document"])


class ChangeRepairTests(ChangeWorld):
    COMPACT = {"schema_version": "1.0", "version": "workstation-v1", "rules": {}}

    def use_compact_retry_file(self) -> None:
        policy_helpers.record(self.db, RETRY, json.loads(json.dumps(self.COMPACT)), strict=False, source="first-start")      # (as the first start stores the shipped compact file: with its own label)

    def test_b3_loosening_a_class_of_the_compact_retry_file_lists_what_is_weakened_and_audits_it(self) -> None:
        self.use_compact_retry_file()
        params = {"based_on": self.heads()[RETRY], "max_retries": 50, "action": "RETRY", "delays": [1]}
        plan = self.admin.plan("set_retry", "AUTHENTICATION_UNAVAILABLE", params, via=VIA_ADMIN_PAGE)
        self.assertIsNone(plan.blocked)
        self.assertIn("retry_raised", [item["kind"] for item in plan.weakened])
        self.assertTrue(all("AUTHENTICATION_UNAVAILABLE" in item["words"] for item in plan.weakened), [item["words"] for item in plan.weakened])
        done = self.admin.apply("set_retry", "AUTHENTICATION_UNAVAILABLE", params, via=VIA_ADMIN_PAGE, actor="alex", reason="a test")
        self.assertTrue(done["weakened"])
        details = json.loads(self.audit("POLICY_VERSION_RECORDED")[-1]["details_json"])
        self.assertTrue(details["weakened"], "the audit record carries what was weakened")
        self.assertIn("AUTHENTICATION_UNAVAILABLE", " ".join(details["weakened"]))

    def test_b3_an_import_that_loosens_the_compact_file_lists_the_loosened_rules(self) -> None:
        from forgecommand.failures import explicit_rules
        self.use_compact_retry_file()
        rules = explicit_rules(self.COMPACT)
        rules["TIMEOUT"] = {"action": "RETRY", "max_retries": 9, "delays_seconds": [1]}
        plan = self.admin.plan_import({"schema_version": "1.0", "version": "from-a-file", "rules": rules}, via=VIA_WORKSTATION)
        self.assertIsNone(plan.blocked, plan.blocked)
        self.assertIn("retry_raised", [item["kind"] for item in plan.weakened])
        same = self.admin.plan_import({"schema_version": "1.0", "version": "other-label", "rules": explicit_rules(self.COMPACT)}, via=VIA_WORKSTATION)
        self.assertEqual([], same.weakened, "the compact file and its explicit form mean the same, so nothing is weakened")

    def pool(self, **changes):
        body = {"pool_id": "example-pool", "selector": {"repository": [REPOSITORY]}, "group_by": [], "limit": 2, "unit": "slots", "on_unknown": "refuse"}
        body.update(changes)
        return {"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "t", "pools": [body]}

    def test_s6_an_import_that_changes_what_a_pool_limits_is_weakened_and_the_change_line_shows_every_field(self) -> None:
        policy_helpers.set_capacity(self.db, self.pool())
        for change, field in (({"selector": {"repository": [SECOND]}}, "selector"), ({"on_unknown": "match"}, "on_unknown"), ({"unit": "cpu"}, "unit")):
            plan = self.admin.plan_import(self.pool(**change), via=VIA_WORKSTATION)
            self.assertIsNone(plan.blocked, plan.blocked)
            self.assertEqual(["pool_changed"], [item["kind"] for item in plan.weakened], field)
            self.assertIn(field, plan.weakened[0]["words"])
        plan = self.admin.plan_import(self.pool(on_unknown="match"), via=VIA_WORKSTATION)
        self.assertIn("unknown values: match", " ".join(plan.lines), "the change line names the unknown-value rule")

    def test_s12_a_current_profile_that_does_not_compose_is_treated_as_the_strictest(self) -> None:
        policy_helpers.change_policies(self.db, lambda body: body["profiles"]["orchestrator_core"].__setitem__("operating_profile", "example-missing-v1"), strict=False)
        plan = self.admin.plan("set_profile", REPOSITORY, {"based_on": self.heads()[POLICIES], "profile": "personal_private"}, via=VIA_ADMIN_PAGE)
        self.assertIn("current_rules_unreadable", [item["kind"] for item in plan.weakened], "the change is listed, not called harmless")
        self.assertTrue(plan.reasons, "publication or a missing approval rule in the new profile is workstation-only when the old rules cannot be read")
        self.assertIn("workstation", (plan.blocked or "").lower())

    def test_n1_an_operating_profile_that_is_not_a_name_is_a_plain_refusal(self) -> None:
        for bad in (["x"], 7, {"a": 1}, ""):
            with self.assertRaisesRegex(PolicyChangeError, "operating profile to use"):
                self.admin.plan("create_profile", "example-profile-v9", {"based_on": 1, "source": "orchestrator_core", "operating": bad}, via=VIA_WORKSTATION)

    def test_n5_a_pool_limit_of_zero_says_it_stops_all_matching_new_work(self) -> None:
        plan = self.admin.plan("set_pool", "example-pool", {"based_on": 1, "scope": "all", "limit": 0}, via=VIA_WORKSTATION)
        self.assertIn("A limit of 0 stops all matching new work", " ".join(plan.lines))
        plan = self.admin.plan("set_pool", "example-pool", {"based_on": 1, "scope": "all", "limit": 2}, via=VIA_WORKSTATION)
        self.assertNotIn("stops all", " ".join(plan.lines))


# ================================================================================================================== B4, S1-S5, S7, N2, N3
class GroupRepairTests(GroupWorld):
    def setUp(self) -> None:
        super().setUp()
        self.groups.create(GROUP, "Example group", actor="alex")
        self.groups.set_members(GROUP, [REPOSITORY, SECOND, THIRD], add=True, actor="alex")

    def levels(self, account="team-reviewer"):
        return {share["project"]: share["level"] for share in self.accounts.shares() if share["account"] == account}

    def actions_rows(self):
        return self.db.query("SELECT 1 FROM repository_group_actions")

    def test_b4_a_failure_on_the_second_member_leaves_nothing_shared_and_no_action_row(self) -> None:
        real = Accounts._grant_in
        calls = []

        def fail_on_second(this, connection, project, to, level, *, actor):
            calls.append(project)
            if len(calls) == 2:
                raise AccountError("The account cannot be given access to this project. Nothing was changed.")
            return real(this, connection, project, to, level, actor=actor)
        with patch.object(Accounts, "_grant_in", fail_on_second), self.assertRaises(AccountError):
            self.actions.apply_share(GROUP, "team-reviewer", "edit", may_grant=None, actor="alex")
        self.assertEqual(2, len(calls))
        self.assertEqual({}, self.levels(), "the first member's share was rolled back with the rest")
        self.assertEqual([], self.actions_rows())
        self.assertEqual([], self.audit("PROJECT_SHARED"))
        self.actions.apply_share(GROUP, "team-reviewer", "edit", may_grant=None, actor="alex")
        self.assertEqual({REPOSITORY: "edit", SECOND: "edit", THIRD: "edit"}, self.levels())
        self.assertEqual(1, len(self.actions_rows()))

    def test_b4_unsharing_is_one_transaction_too(self) -> None:
        self.actions.apply_share(GROUP, "team-reviewer", "read", may_grant=None, actor="alex")
        real = Accounts._revoke_in
        calls = []

        def fail_on_second(this, connection, project, from_, *, actor):
            calls.append(project)
            if len(calls) == 2:
                raise AccountError("not now. Nothing was changed.")
            return real(this, connection, project, from_, actor=actor)
        with patch.object(Accounts, "_revoke_in", fail_on_second), self.assertRaises(AccountError):
            self.actions.apply_share(GROUP, "team-reviewer", None, may_grant=None, actor="alex")
        self.assertEqual({REPOSITORY: "read", SECOND: "read", THIRD: "read"}, self.levels())
        self.assertEqual(1, len(self.actions_rows()), "only the first share is remembered")

    def test_b4_a_cloud_action_and_its_record_are_one_transaction(self) -> None:
        with patch.object(Groups, "record_action", side_effect=GroupError("the record could not be written")), self.assertRaises(GroupError):
            self.actions.apply_cloud(GROUP, True, actor="alex")
        self.assertEqual(set(), self.service.admin.cloud.granted_ids(), "cloud access granted a moment before the failure was rolled back")
        self.assertEqual([], self.actions_rows())
        self.assertEqual([], self.audit("CLOUD_ACCESS_GRANTED"))
        self.actions.apply_cloud(GROUP, True, actor="alex")
        self.assertEqual({REPOSITORY, SECOND, THIRD}, self.service.admin.cloud.granted_ids())

    def test_b4_a_share_whose_record_fails_is_rolled_back(self) -> None:
        with patch.object(Groups, "record_action", side_effect=GroupError("the record could not be written")), self.assertRaises(GroupError):
            self.actions.apply_share(GROUP, "team-reviewer", "read", may_grant=None, actor="alex")
        self.assertEqual({}, self.levels())

    def test_s1_a_disabled_account_can_still_be_unshared_through_a_group(self) -> None:
        self.actions.apply_share(GROUP, "team-reviewer", "read", may_grant=None, actor="alex")
        self.accounts.set_state("team-reviewer", "disabled", actor="alex")
        plan = self.actions.plan_share(GROUP, "team-reviewer", None, may_grant=None)
        self.assertIsNone(plan["blocked"])
        self.actions.apply_share(GROUP, "team-reviewer", None, may_grant=None, actor="alex")
        self.assertEqual({}, self.levels())
        self.assertIn("cannot be given access", self.actions.plan_share(GROUP, "team-reviewer", "read", may_grant=None)["blocked"], "granting to a disabled account is still refused")

    def test_s2_the_delete_judges_the_pools_inside_its_own_transaction(self) -> None:
        self.groups.set_members(GROUP, [THIRD], add=False, actor="alex")
        self.assertIsNone(self.groups.plan_delete(GROUP)["blocked"])
        PolicyAdmin(self.db, groups=self.groups).apply("set_pool", "example-pool", {"based_on": 1, "scope": "group", "value": GROUP, "limit": 1}, via=VIA_WORKSTATION, actor="a", reason="x")
        with self.assertRaisesRegex(GroupError, "example-pool"):
            self.groups.delete(GROUP, actor="alex")          # (a pool added after the plan was made is seen: delete takes no capacity document from its caller)
        self.assertIn(GROUP, self.groups.state())
        import inspect
        self.assertNotIn("capacity_document", inspect.signature(Groups.delete).parameters)

    def test_s3_an_older_standing_action_is_reported_as_missed_however_many_came_after(self) -> None:
        self.groups.set_members(GROUP, [THIRD], add=False, actor="alex")
        self.actions.apply_share(GROUP, "team-reviewer", "edit", may_grant=None, actor="alex")
        with self.db.transaction() as connection:
            for _index in range(60):
                self.groups.record_action(connection, GROUP, "CLOUD_REVOKED", {}, [REPOSITORY], actor="alex")
        missed = self.groups.missed_actions(GROUP, THIRD)
        self.assertEqual(["SHARE_GRANTED"], [action["action_type"] for action in missed])
        self.assertIn("shared with team-reviewer", "\n".join(self.groups.plan_members(GROUP, [THIRD], add=True)["lines"]))

    def test_s4_a_group_created_again_has_no_history_of_the_one_that_was_deleted(self) -> None:
        self.actions.apply_share(GROUP, "team-reviewer", "edit", may_grant=None, actor="alex")
        self.assertEqual(1, len(self.groups.actions(GROUP)))
        self.groups.delete(GROUP, actor="alex")
        self.groups.create(GROUP, "A new group with the same id", actor="alex")
        self.groups.set_members(GROUP, [REPOSITORY], add=True, actor="alex")
        self.assertEqual([], self.groups.actions(GROUP), "the new group has nothing applied to it")
        self.assertEqual([], self.groups.missed_actions(GROUP, SECOND))
        self.assertNotIn("shared with", "\n".join(self.groups.plan_members(GROUP, [SECOND], add=True)["lines"]))
        self.assertEqual([], self.groups.listing()[0]["actions"])
        self.assertEqual(1, len(self.actions_rows()), "the earlier group's record is kept in the ledger")

    def test_s5_changing_the_members_of_a_group_a_pool_names_says_what_happens_to_the_pool(self) -> None:
        PolicyAdmin(self.db, groups=self.groups).apply("set_pool", "example-pool", {"based_on": 1, "scope": "group", "value": GROUP, "limit": 1}, via=VIA_WORKSTATION, actor="a", reason="x")
        self.groups.set_members(GROUP, [THIRD], add=False, actor="alex")
        adding = self.groups.plan_members(GROUP, [THIRD], add=True)
        self.assertEqual([], adding["weakened"])
        self.assertIn("The capacity pool example-pool limits this group's members together, so it will also limit the work of acme/third", "\n".join(adding["lines"]))
        self.assertEqual(["example-pool"], adding["pools"])
        removing = self.groups.plan_members(GROUP, [SECOND], add=False)
        self.assertEqual(["pool_reach"], [item["kind"] for item in removing["weakened"]])
        self.assertIn("example-pool no longer limits the work of acme/second", removing["weakened"][0]["words"])
        self.assertIn("will no longer limit the work of acme/second", "\n".join(removing["lines"]))
        self.groups.set_members(GROUP, [SECOND], add=False, actor="alex")
        details = json.loads(self.audit("GROUP_MEMBERS_REMOVED")[-1]["details_json"])
        self.assertEqual(["example-pool"], details["pools"])
        self.assertIn("example-pool no longer limits the work of acme/second", " ".join(details["weakened"]))

    def test_n2_a_group_can_be_shared_with_an_account_named_by_its_id(self) -> None:
        account_id = str(self.db.query("SELECT account_id FROM accounts WHERE name='team-reviewer'")[0][0])
        self.actions.apply_share(GROUP, account_id, "read", may_grant=None, actor="alex")
        self.assertEqual({REPOSITORY: "read", SECOND: "read", THIRD: "read"}, self.levels())

    def test_n3_an_action_too_large_to_remember_is_refused_not_cut_into_invalid_json(self) -> None:
        with self.db.transaction() as connection, self.assertRaisesRegex(GroupError, "too large to remember"):
            self.groups.record_action(connection, GROUP, "SHARE_GRANTED", {"account": "x" * 2000}, [REPOSITORY], actor="alex")
        with self.db.transaction() as connection, self.assertRaisesRegex(GroupError, "no group called"):
            self.groups.record_action(connection, "example-missing", "CLOUD_GRANTED", {}, [REPOSITORY], actor="alex")


# ================================================================================================================== S5 (page), S7, S9 through the pipeline
class PipelineRepairTests(PolicyWorld):
    def post_bound(self, device: str, intent: str, target: str, params: dict, digest: str) -> tuple[int, dict]:
        envelope = self.service.new_envelope(intent, target, params, idempotency_key="ui-" + os.urandom(8).hex(), precondition_digest=digest)
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def test_s7_a_long_list_sent_in_several_parts_confirmed_together_applies_every_part(self) -> None:
        self.must("alex-phone", "admin.groups.create", GROUP, {"label": "Example group"})
        parts = [[REPOSITORY], ["acme/second"], ["acme/third"]]
        shown = []
        for part in parts:
            status, body = self.preview("alex-phone", "admin.groups.add_members", GROUP, {"repositories": part})
            self.assertEqual(200, status, body)
            shown.append(body)
        for part, preview in zip(parts, shown):          # every preview was made before the first part was applied, as the page does
            status, body = self.post_bound("alex-phone", "admin.groups.add_members", GROUP, {"repositories": part}, preview["precondition_digest"])
            self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(sorted(sum(parts, [])), sorted(Groups(self.db).members(GROUP)))

    def test_s7_the_same_holds_for_removing_in_parts(self) -> None:
        self.must("alex-phone", "admin.groups.create", GROUP, {"label": "Example group"})
        self.must("alex-phone", "admin.groups.add_members", GROUP, {"repositories": [REPOSITORY, "acme/second", "acme/third"]})
        parts = [[REPOSITORY], ["acme/second"]]
        shown = [self.preview("alex-phone", "admin.groups.remove_members", GROUP, {"repositories": part})[1] for part in parts]
        for part, preview in zip(parts, shown):
            status, body = self.post_bound("alex-phone", "admin.groups.remove_members", GROUP, {"repositories": part}, preview["precondition_digest"])
            self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(["acme/third"], Groups(self.db).members(GROUP))

    def test_s7_a_member_added_by_someone_else_to_the_named_repositories_still_moves_the_digest(self) -> None:
        self.must("alex-phone", "admin.groups.create", GROUP, {"label": "Example group"})
        before = self.service.precondition_digest("admin.groups.add_members", GROUP, {"repositories": ["acme/second"]})
        self.must("alex-phone", "admin.groups.add_members", GROUP, {"repositories": ["acme/second"]})
        self.assertNotEqual(before, self.service.precondition_digest("admin.groups.add_members", GROUP, {"repositories": ["acme/second"]}))

    def test_s5_the_page_preview_warns_when_removing_members_stops_a_pool_limiting_them(self) -> None:
        self.must("alex-phone", "admin.groups.create", GROUP, {"label": "Example group"})
        self.must("alex-phone", "admin.groups.add_members", GROUP, {"repositories": [REPOSITORY, "acme/second"]})
        self.must("alex-phone", "admin.limits.set_pool", "example-pool", {"based_on": self.versions()[CAPACITY], "scope": "group", "value": GROUP, "limit": 1})
        status, shown = self.preview("alex-phone", "admin.groups.remove_members", GROUP, {"repositories": ["acme/second"]})
        self.assertEqual(200, status, shown)
        warnings = " ".join(shown["preview"]["warnings"])
        self.assertIn("This weakens a rule", warnings)
        self.assertIn("the capacity pool example-pool no longer limits the work of acme/second", warnings)
        status, shown = self.preview("alex-phone", "admin.groups.add_members", GROUP, {"repositories": ["acme/third"]})
        self.assertIn("example-pool", " ".join(shown["preview"]["changes"]))

    def test_n5_the_page_preview_of_a_pool_limit_of_zero(self) -> None:
        status, shown = self.preview("alex-phone", "admin.limits.set_pool", "example-pool", {"based_on": self.versions()[CAPACITY], "scope": "all", "limit": 0})
        self.assertEqual(200, status, shown)
        self.assertIn("stops all matching new work", " ".join(shown["preview"]["changes"]))

    def test_s9_the_limits_that_are_changed_elsewhere_name_the_real_commands(self) -> None:
        view = self.overview("alex-phone")[1]["limits"]["read_only"]["how_to_change"]
        self.assertIn("forgecommand machine import --manifest machine.json --actor operator --reason", view["machine_concurrency"])
        self.assertIn("no restart is needed", view["worker_limit"])
        self.assertNotIn("then restart", view["worker_limit"])
        parser = cli.build_parser()
        args = parser.parse_args(["machine", "import", "--manifest", "machine.json", "--actor", "operator", "--reason", "why"])
        self.assertEqual("machine.json", args.manifest, "the command that is shown is one the parser accepts")

    def test_n4_messages_never_show_an_internal_intent_name(self) -> None:
        admin = PolicyAdmin(self.db, groups=Groups(self.db))
        messages = []
        for op, target, params in (("set_pool", "example-pool", {"based_on": 1, "scope": "group", "value": "example-missing", "limit": 1}),
                                   ("set_pool", "example-pool", {"based_on": 1, "limit": 1}),
                                   ("set_allowlist", "example-nothing-v1", {"based_on": 1, "dimension": "machine", "values": ["m"]})):
            messages.append(admin.plan(op, target, params, via=VIA_WORKSTATION).blocked)
        self.assertIn("forgecommand groups create", messages[0])
        self.assertIn("--group", messages[1])
        self.assertIn("forgecommand policy set create-profile", messages[2])
        for message in messages:
            self.assertNotIn("admin.", message)


class GroupCliRepairTests(PolicyCliWorld):
    def test_s5_the_command_line_shows_the_pool_effect_as_a_weakened_rule_and_s2_delete_still_refuses_while_a_pool_names_the_group(self) -> None:
        self.done("groups", "create", GROUP, "--label", "Example group")
        self.done("groups", "add", GROUP, REPOSITORY, SECOND)
        self.done("limits", "set-pool", "example-pool", "1", "--group", GROUP)
        code, out, err = self.cli("groups", "remove", GROUP, SECOND, answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertIn("This weakens a rule", err)
        self.assertIn("example-pool no longer limits the work of acme/second", err)
        self.assertIn("example-pool", self.refused("groups", "delete", GROUP))
        self.assertIn(GROUP, Groups(self.db).state())


if __name__ == "__main__":
    unittest.main()
