"""Stage 17b.3a (D-041): a capacity pool on a group limits the running work of the group's current members together.

Membership is read fresh at every claim, so adding or removing a member takes effect at the next claim; a claim that is already running keeps running (a policy change never revokes
one).  The group is a selector and never a stored dimension: a claim's vector holds no group.
"""
from __future__ import annotations

import json
import unittest

from forgecommand import capacity
from forgecommand.capacity import CapacityRefusal, check_claim, validate_policy
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.groups import Groups
from forgecommand.policy_admin import VIA_WORKSTATION, PolicyAdmin
from tests import fast_fixtures
from tests.test_capacity import CapacityFixture, pool, policy, vec
from tests.test_machine_dispatch import REPOSITORY

GROUP = "example-group"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class GroupSelectorTests(unittest.TestCase):
    def test_the_schema_accepts_a_group_selector_and_refuses_it_as_a_grouping(self) -> None:
        body = validate_policy(policy(pool("p", selector={"group": [GROUP]}, limit=2)))
        self.assertEqual({"group": [GROUP]}, body["pools"][0]["selector"])
        with self.assertRaises(ConfigurationError):
            validate_policy(policy(pool("p", group_by=["group"])))

    def test_the_group_is_derived_and_never_a_stored_dimension(self) -> None:
        self.assertNotIn("group", capacity.dimension_names())
        self.assertEqual(14, len(capacity.dimension_names()))
        self.assertNotIn("group", make_vector_dimensions())
        derived = [item for item in capacity.vocabulary()["dimensions"] if item.get("derived")]
        self.assertEqual(["group"], [item["name"] for item in derived])

    def test_members_are_counted_together_and_others_are_not(self) -> None:
        rules = validate_policy(policy(pool("per-group", selector={"group": [GROUP]}, limit=2)))
        groups = {GROUP: frozenset({"example/one", "example/two"})}
        active = [vec(repository="example/one"), vec(repository="example/two")]
        with self.assertRaisesRegex(CapacityRefusal, "capacity_pool_exhausted:per-group"):
            check_claim(rules, vec(repository="example/one"), active, groups)
        check_claim(rules, vec(repository="example/three"), active, groups)                   # not a member: untouched by the pool
        check_claim(rules, vec(repository="example/two"), active[:1], groups)                 # one of two slots in use
        with self.assertRaises(CapacityRefusal):
            check_claim(rules, vec(repository="example/two"), active, groups)

    def test_membership_is_whatever_the_caller_read_just_now(self) -> None:
        rules = validate_policy(policy(pool("per-group", selector={"group": [GROUP]}, limit=1)))
        active = [vec(repository="example/one")]
        check_claim(rules, vec(repository="example/two"), active, {GROUP: frozenset({"example/two"})})        # example/one left the group: its running claim no longer counts
        with self.assertRaises(CapacityRefusal):
            check_claim(rules, vec(repository="example/two"), active, {GROUP: frozenset({"example/one", "example/two"})})
        check_claim(rules, vec(repository="example/two"), active, {})                                          # a group that no longer exists limits nothing

    def test_an_unknown_repository_follows_on_unknown(self) -> None:
        refuse = validate_policy(policy(pool("r", selector={"group": [GROUP]}, limit=5, on_unknown="refuse")))
        with self.assertRaisesRegex(CapacityRefusal, "capacity_pool_unknown:r"):
            check_claim(refuse, vec(repository=None), [], {GROUP: frozenset()})
        match = validate_policy(policy(pool("m", selector={"group": [GROUP]}, limit=1, on_unknown="match")))
        check_claim(match, vec(repository=None), [], {GROUP: frozenset()})
        with self.assertRaises(CapacityRefusal):
            check_claim(match, vec(repository=None), [vec(repository=None)], {GROUP: frozenset()})

    def test_with_no_group_information_a_group_pool_fails_closed_for_a_pool_that_refuses_unknown(self) -> None:
        refuse = validate_policy(policy(pool("r", selector={"group": [GROUP]}, limit=5)))
        with self.assertRaisesRegex(CapacityRefusal, "capacity_pool_unknown:r"):
            check_claim(refuse, vec(repository="example/one"), [])


def make_vector_dimensions() -> dict:
    return capacity.make_vector({"global": "all"}, slots=1)["dimensions"]


class GroupPoolClaimTests(CapacityFixture):
    def setUp(self) -> None:
        super().setUp()
        self.onboard()
        self.groups = Groups(self.controller.db)
        self.groups.create(GROUP, "Example group", actor="test")
        self.groups.set_members(GROUP, [REPOSITORY], add=True, actor="test")
        self.set_policy(policy(pool("per-group", selector={"group": [GROUP]}, limit=1)))

    def test_a_pool_on_a_group_limits_its_members_work_and_reports_usage(self) -> None:
        first = self.dispatch_next("one")
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:per-group"):
            self.dispatch_next("two")
        self.assertEqual(1, self.used("per-group"))
        stored = json.loads(self.claims()[0]["dimension_vector_json"])
        self.assertNotIn("group", stored["dimensions"], "a claim stores no group; membership is read when a pool is judged")
        self.assertTrue(self.controller._release_capability_claim(first["attempt_id"], reason="test"))
        self.assertEqual(0, self.used("per-group"))
        self.dispatch_next("three")

    def test_a_membership_change_takes_effect_at_the_next_claim_and_never_revokes_a_running_one(self) -> None:
        self.dispatch_next("one")
        with self.assertRaises(ConductorError):
            self.dispatch_next("blocked")
        self.groups.set_members(GROUP, [REPOSITORY], add=False, actor="test")           # the repository leaves the group
        self.assertEqual(1, len(self.claims()), "the running claim keeps running")
        self.dispatch_next("after-leaving")                                           # the very next claim is no longer limited by the pool
        self.assertEqual(2, len(self.claims()))
        self.groups.set_members(GROUP, [REPOSITORY], add=True, actor="test")           # back in: both running claims count again
        self.assertEqual(2, self.used("per-group"))
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:per-group"):
            self.dispatch_next("after-returning")

    def test_a_deleted_group_limits_nothing(self) -> None:
        self.dispatch_next("one")
        self.assertEqual("per-group", [item["pool_id"] for item in self.controller.capacity_report()["pools"]][0])
        admin = PolicyAdmin(self.controller.db)
        admin.apply("remove_pool", "per-group", {"based_on": admin.heads()["capacity"]}, via=VIA_WORKSTATION, actor="test", reason="x")
        self.groups.delete(GROUP, actor="test")
        self.dispatch_next("two")


if __name__ == "__main__":
    unittest.main()
