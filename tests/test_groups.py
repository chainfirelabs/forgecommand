"""Stage 17b.3a (D-027, D-041): repository groups.

A group is a named set of registered repositories that administrators define, kept as an append-only event ledger.  A group grants nobody anything.  A change applied to a group
(sharing, cloud access, a policy profile) is previewed with a line for each repository and applies to the group's current members only; a repository added later gains nothing, and
the preview of adding it says which earlier actions it did not receive.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from contextlib import closing

from forgecommand.groups import GroupActions, GroupError, Groups, MAX_GROUPS, action_words
from forgecommand.policy_admin import VIA_WORKSTATION, PolicyAdmin
from forgecommand.policy_store import CAPACITY, POLICIES, PolicyStore
from tests import fast_fixtures, policy_helpers
from tests.admin_world import AdminWorld
from tests.intent_world import REPOSITORY

SECOND = "acme/second"
THIRD = "acme/third"
GROUP = "example-group"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class GroupWorld(AdminWorld):
    EXTRA_REPOSITORIES = (SECOND, THIRD)
    CLOUD_ALLOWED = False          # a fresh install: cloud connections off and no repository granted

    def setUp(self) -> None:
        super().setUp()
        self.groups = Groups(self.db)
        self.actions = GroupActions(self.db, self.groups, self.accounts, self.service.admin.cloud)
        self.ledger = lambda: [tuple(row) for row in self.db.query("SELECT group_id,event_type,repository_id,label,actor FROM repository_group_events ORDER BY event_id")]


class LedgerTests(GroupWorld):
    def test_create_rename_membership_and_delete_are_events_and_audited(self) -> None:
        self.groups.create(GROUP, "Example group", actor="alex")
        self.groups.rename(GROUP, "Example set", actor="alex")
        self.assertEqual([REPOSITORY, SECOND], self.groups.set_members(GROUP, [REPOSITORY, SECOND], add=True, actor="alex")["changed"])
        self.groups.set_members(GROUP, [SECOND], add=False, actor="alex")
        found = self.groups.get(GROUP)
        self.assertEqual(("Example set", [REPOSITORY]), (found["label"], found["members"]))
        self.assertEqual("Example set", self.groups.listing()[0]["label"])
        self.assertEqual([(GROUP, "CREATED", None, "Example group", "alex"), (GROUP, "RENAMED", None, "Example set", "alex"), (GROUP, "MEMBER_ADDED", REPOSITORY, None, "alex"),
                          (GROUP, "MEMBER_ADDED", SECOND, None, "alex"), (GROUP, "MEMBER_REMOVED", SECOND, None, "alex")], self.ledger())
        self.groups.delete(GROUP, actor="alex")
        self.assertEqual({}, self.groups.state())
        for event in ("GROUP_CREATED", "GROUP_RENAMED", "GROUP_MEMBERS_ADDED", "GROUP_MEMBERS_REMOVED", "GROUP_DELETED"):
            self.assertTrue(self.audit(event), event)
        self.assertEqual({"group_id": GROUP, "label": "Example group"}, json.loads(self.audit("GROUP_CREATED")[0]["details_json"]))

    def test_the_ledger_is_append_only(self) -> None:
        self.groups.create(GROUP, "Example group", actor="alex")
        with closing(sqlite3.connect(self.db.path)) as connection:
            for statement in ("UPDATE repository_group_events SET label='x'", "DELETE FROM repository_group_events"):
                with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)

    def test_a_recreated_group_starts_empty(self) -> None:
        self.groups.create(GROUP, "Example group", actor="alex")
        self.groups.set_members(GROUP, [REPOSITORY], add=True, actor="alex")
        self.groups.delete(GROUP, actor="alex")
        self.groups.create(GROUP, "Example group again", actor="alex")
        self.assertEqual([], self.groups.members(GROUP))

    def test_bad_ids_labels_repositories_and_duplicates_are_refused_in_plain_words(self) -> None:
        for bad in ("Example", "1group", "-group", "g" * 49, "", "example_group"):
            with self.subTest(bad), self.assertRaisesRegex(GroupError, "not a group id"):
                self.groups.plan_create(bad, "Label")
        for label in ("", "x" * 81):
            with self.assertRaisesRegex(GroupError, "label"):
                self.groups.plan_create(GROUP, label)
        self.groups.create(GROUP, "Example group", actor="alex")
        self.assertIn("already a group", self.groups.plan_create(GROUP, "Other")["blocked"])
        with self.assertRaisesRegex(GroupError, "already a group"):
            self.groups.create(GROUP, "Other", actor="alex")
        with self.assertRaisesRegex(GroupError, "no group called"):
            self.groups.get("example-other")
        self.assertIn("not registered", self.groups.plan_members(GROUP, ["nobody/nothing"], add=True)["blocked"])
        with self.assertRaisesRegex(GroupError, "not registered"):
            self.groups.set_members(GROUP, ["nobody/nothing"], add=True, actor="alex")
        self.groups.set_members(GROUP, [REPOSITORY], add=True, actor="a")
        self.assertIn("already a member", self.groups.plan_members(GROUP, [REPOSITORY], add=True)["blocked"])

    def test_at_most_a_hundred_groups(self) -> None:
        with self.db.transaction() as connection:
            for index in range(MAX_GROUPS):
                connection.execute("INSERT INTO repository_group_events(group_id,event_type,label,occurred_at,actor) VALUES(?,?,?,?,?)", (f"example-{index}", "CREATED", "x", "t", "a"))
        self.assertIn("most this controller keeps", self.groups.plan_create(GROUP, "One too many")["blocked"])
        with self.assertRaises(GroupError):
            self.groups.create(GROUP, "One too many", actor="a")


class DeleteTests(GroupWorld):
    def setUp(self) -> None:
        super().setUp()
        self.groups.create(GROUP, "Example group", actor="alex")
        self.groups.set_members(GROUP, [REPOSITORY, SECOND], add=True, actor="alex")
        self.admin = PolicyAdmin(self.db, groups=self.groups)

    def capacity(self):
        return PolicyStore(self.db).current(CAPACITY).document

    def test_delete_is_refused_while_a_capacity_pool_names_the_group_and_allowed_after_the_pool_is_removed(self) -> None:
        self.admin.apply("set_pool", "example-pool", {"based_on": 1, "scope": "group", "value": GROUP, "limit": 1}, via=VIA_WORKSTATION, actor="a", reason="x")
        plan = self.groups.plan_delete(GROUP)
        self.assertIn("example-pool", plan["blocked"])
        self.assertIn("forgecommand limits remove-pool example-pool", plan["blocked"])
        with self.assertRaisesRegex(GroupError, "example-pool"):
            self.groups.delete(GROUP, actor="alex")
        self.assertIn(GROUP, self.groups.state())
        self.admin.apply("remove_pool", "example-pool", {"based_on": 2}, via=VIA_WORKSTATION, actor="a", reason="x")
        self.assertIsNone(self.groups.plan_delete(GROUP)["blocked"])
        self.groups.delete(GROUP, actor="alex")
        self.assertNotIn(GROUP, self.groups.state())

    def test_delete_is_refused_while_a_policy_assignment_made_through_the_group_is_current(self) -> None:
        self.admin.apply("set_profile", f"group:{GROUP}", {"based_on": 1, "profile": "personal_private"}, via=VIA_WORKSTATION, actor="a", reason="x")
        plan = self.groups.plan_delete(GROUP)
        self.assertIn("was assigned through this group", plan["blocked"])
        self.assertIn(REPOSITORY, plan["blocked"])
        # assigning one repository its profile on its own records it as assigned on its own; the other still names the group
        single = self.admin.plan("set_profile", REPOSITORY, {"based_on": 1, "profile": "personal_private"}, via=VIA_WORKSTATION)
        self.assertIsNone(single.blocked)
        self.assertIn("no longer through the group", " ".join(single.lines))
        self.admin.apply("set_profile", REPOSITORY, {"based_on": 1, "profile": "personal_private"}, via=VIA_WORKSTATION, actor="a", reason="x")
        self.admin.apply("set_profile", SECOND, {"based_on": 1, "profile": "personal_private"}, via=VIA_WORKSTATION, actor="a", reason="x")
        self.assertIsNone(self.groups.plan_delete(GROUP)["blocked"])
        self.groups.delete(GROUP, actor="alex")

    def test_deleting_a_group_takes_nothing_away(self) -> None:
        self.actions.apply_cloud(GROUP, True, actor="alex")
        self.groups.delete(GROUP, actor="alex")
        self.assertEqual({REPOSITORY, SECOND}, self.service.admin.cloud.granted_ids())


class GroupActionTests(GroupWorld):
    """A group grants nobody anything; a change applies to the current members only; a later member gains nothing."""

    def setUp(self) -> None:
        super().setUp()
        self.groups.create(GROUP, "Example group", actor="alex")
        self.groups.set_members(GROUP, [REPOSITORY, SECOND], add=True, actor="alex")

    def levels(self, account="team-reviewer"):
        return {share["project"]: share["level"] for share in self.accounts.shares() if share["account"] == account}

    def test_a_group_alone_grants_nobody_anything(self) -> None:
        self.assertEqual({}, self.levels())
        self.assertEqual(set(), self.service.admin.cloud.granted_ids())
        self.assertEqual("orchestrator_core", self.db.query("SELECT policy_profile FROM repositories WHERE repository_id=?", (REPOSITORY,))[0][0])

    def test_sharing_a_group_is_per_project_grants_for_the_current_members_only(self) -> None:
        plan = self.actions.plan_share(GROUP, "team-reviewer", "edit", may_grant=None)
        self.assertEqual([f"{SECOND}: no access → edit", f"{REPOSITORY}: no access → edit"], plan["lines"])
        self.assertIn("A repository added to example-group later is not shared", plan["notes"][0])
        self.actions.apply_share(GROUP, "team-reviewer", "edit", may_grant=None, actor="alex")
        self.assertEqual({REPOSITORY: "edit", SECOND: "edit"}, self.levels())
        self.assertEqual(2, len(self.audit("PROJECT_SHARED")))
        self.groups.set_members(GROUP, [THIRD], add=True, actor="alex")
        self.assertNotIn(THIRD, self.levels(), "a repository added later gains nothing")
        self.assertEqual({REPOSITORY: "edit", SECOND: "edit"}, self.levels())

    def test_the_preview_of_adding_a_repository_says_which_earlier_actions_it_did_not_receive(self) -> None:
        self.actions.apply_share(GROUP, "team-reviewer", "edit", may_grant=None, actor="alex")
        self.actions.apply_cloud(GROUP, True, actor="alex")
        PolicyAdmin(self.db, groups=self.groups).apply("set_profile", f"group:{GROUP}", {"based_on": 1, "profile": "personal_private"}, via=VIA_WORKSTATION, actor="alex", reason="x")
        plan = self.groups.plan_members(GROUP, [THIRD], add=True)
        text = "\n".join(plan["lines"] + plan["notes"])
        self.assertIn(f"{THIRD} does not receive: the group's earlier action, shared with team-reviewer at the edit level", text)
        self.assertIn(f"{THIRD} does not receive: the group's earlier action, granted cloud access", text)
        self.assertIn(f"{THIRD} does not receive: the group's earlier action, assigned the policy profile personal_private", text)
        self.assertIn("gains nothing from the group: the actions listed here are not applied to it", text)
        self.groups.set_members(GROUP, [THIRD], add=True, actor="alex")
        self.assertEqual("orchestrator_core", self.db.query("SELECT policy_profile FROM repositories WHERE repository_id=?", (THIRD,))[0][0])
        self.assertNotIn(THIRD, self.service.admin.cloud.granted_ids())
        again = self.groups.plan_members(GROUP, [SECOND], add=True)
        self.assertEqual([], again["change"], "an existing member is not added again, so it is told nothing about missed actions")

    def test_a_revoked_or_replaced_action_is_not_listed_as_missed(self) -> None:
        self.actions.apply_share(GROUP, "team-reviewer", "edit", may_grant=None, actor="alex")
        self.actions.apply_share(GROUP, "team-reviewer", None, may_grant=None, actor="alex")
        self.actions.apply_cloud(GROUP, True, actor="alex")
        self.actions.apply_cloud(GROUP, False, actor="alex")
        self.assertEqual([], self.groups.missed_actions(GROUP, THIRD), "the newest action of each kind is a revoke, and a new member has nothing to be revoked")
        self.actions.apply_share(GROUP, "team-reviewer", "read", may_grant=None, actor="alex")
        self.actions.apply_share(GROUP, "team-reviewer", "review", may_grant=None, actor="alex")
        self.assertEqual(["shared with team-reviewer at the review level"], [action_words(action) for action in self.groups.missed_actions(GROUP, THIRD)])

    def test_the_owner_up_to_own_level_rule_holds_for_every_member_and_one_refusal_stops_the_whole_action(self) -> None:
        refused = {SECOND: "Only a project's owner or an administrator can share it"}
        rule = lambda project, level: refused.get(project)                                 # noqa: E731
        plan = self.actions.plan_share(GROUP, "team-reviewer", "edit", may_grant=rule)
        self.assertIn(f"{SECOND}: Only a project's owner or an administrator can share it", plan["blocked"])
        with self.assertRaisesRegex(GroupError, "nothing is shared at all"):
            self.actions.apply_share(GROUP, "team-reviewer", "edit", may_grant=rule, actor="alex")
        self.assertEqual({}, self.levels(), "never applied to some members only")
        self.assertEqual([], self.db.query("SELECT 1 FROM repository_group_actions"))

    def test_the_real_owner_rule_is_used_for_an_owner_who_owns_only_one_member(self) -> None:
        self.accounts.set_owner(REPOSITORY, "team-reviewer", actor="test")
        self.accounts.create("Dana", "operator", actor="test")
        self.accounts.attach("team-phone", "team-reviewer", actor="test")
        principal = self.tokens.authenticate("Bearer " + self.people["team-phone"])
        rule = self.service._may_grant(principal)
        plan = self.actions.plan_share(GROUP, "Dana", "read", may_grant=rule)
        self.assertIn(SECOND, plan["blocked"])
        self.assertNotIn(REPOSITORY, plan["blocked"].replace("nothing is shared at all", ""))
        self.assertEqual({}, self.levels("Dana"))
        # the owner may give up to the owner's own level on a project it owns (single project, the existing rule), and a level above its own is refused
        self.assertIsNone(rule(REPOSITORY, "approve"))

    def test_unsharing_stops_sharing_the_current_members(self) -> None:
        self.actions.apply_share(GROUP, "team-reviewer", "read", may_grant=None, actor="alex")
        plan = self.actions.plan_share(GROUP, "team-reviewer", None, may_grant=None)
        self.assertEqual([f"{SECOND}: read → no access", f"{REPOSITORY}: read → no access"], plan["lines"])
        self.actions.apply_share(GROUP, "team-reviewer", None, may_grant=None, actor="alex")
        self.assertEqual({}, self.levels())
        self.assertIn("Every current member already has this", self.actions.plan_share(GROUP, "team-reviewer", None, may_grant=None)["blocked"])

    def test_cloud_goes_through_the_existing_plan_grant_and_revoke(self) -> None:
        plan = self.actions.plan_cloud(GROUP, True)
        self.assertEqual([f"{SECOND}: local only → may use cloud connections", f"{REPOSITORY}: local only → may use cloud connections"], plan["lines"])
        self.assertIn("kept but has no effect yet: cloud connections are off", " ".join(plan["notes"]))
        self.assertIn("A repository added to the group later is not changed", plan["notes"][-1])
        self.actions.apply_cloud(GROUP, True, actor="alex")
        self.assertEqual({REPOSITORY, SECOND}, self.service.admin.cloud.granted_ids())
        self.groups.set_members(GROUP, [THIRD], add=True, actor="alex")
        self.assertNotIn(THIRD, self.service.admin.cloud.granted_ids())
        self.actions.apply_cloud(GROUP, False, actor="alex")
        self.assertEqual(set(), self.service.admin.cloud.granted_ids() & {REPOSITORY, SECOND})

    def test_an_empty_group_has_nothing_to_apply_and_an_unknown_or_removed_account_is_refused(self) -> None:
        self.groups.create("example-empty", "Empty", actor="alex")
        with self.assertRaisesRegex(GroupError, "no members yet"):
            self.actions.plan_cloud("example-empty", True)
        with self.assertRaisesRegex(GroupError, "no account called"):
            self.actions.plan_share(GROUP, "nobody", "read", may_grant=None)

    def test_the_action_ledger_remembers_who_was_in_the_group(self) -> None:
        self.actions.apply_cloud(GROUP, True, actor="alex")
        (row,) = self.db.query("SELECT action_type,members_json,actor FROM repository_group_actions")
        self.assertEqual(("CLOUD_GRANTED", sorted([REPOSITORY, SECOND]), "alex"), (row["action_type"], json.loads(row["members_json"]), row["actor"]))
        self.assertTrue(self.audit("GROUP_ACTION_APPLIED"))
        with closing(sqlite3.connect(self.db.path)) as connection, self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("DELETE FROM repository_group_actions")


class WorkstationHelpersTests(GroupWorld):
    def test_the_policy_store_is_untouched_by_group_changes(self) -> None:
        before = PolicyStore(self.db).heads()
        self.groups.create(GROUP, "Example group", actor="alex")
        self.groups.set_members(GROUP, [REPOSITORY], add=True, actor="alex")
        self.assertEqual(before, PolicyStore(self.db).heads())
        policy_helpers.current(self.db, POLICIES)


if __name__ == "__main__":
    unittest.main()
