"""P12-01 (rest): a step that may use a skill prefers this machine at selection time.

Skills load only into work that runs on this machine, so with a capability registered here a skill step never picks a remote capability: it waits (READY) when this machine is
busy, instead of going elsewhere and being blocked.  With no capability here the old path is unchanged (the remote pick is blocked with the exact commands).  Real controller and
settings; the capability list is the only thing the tests shape.
"""
from __future__ import annotations

import json
import unittest
from dataclasses import replace
from unittest.mock import patch

from forgecommand import skill_loading
from forgecommand.dispatch import SKILL_NEEDS_THIS_MACHINE
from forgecommand.errors import ConductorError
from forgecommand.machines import LOCAL_MACHINE_ID
from forgecommand.settings_store import unreadable_record
from tests import fast_fixtures
from tests.test_skill_loading import LoadingWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class PreferLocalWorld(LoadingWorld):
    """The fixture: one local and one remote capability, one skill assigned (RC-S3 steering tests reuse it)."""

    def setUp(self) -> None:
        super().setUp()
        self.register("needed")
        self.assign("skill:needed", "deployment")
        self.plan_id, self.task_id = self.plan()
        local = next(item for item in self.controller._capabilities() if item.machine_id == LOCAL_MACHINE_ID)  # noqa: SLF001 - P12-01 rest: the test drives the controller's capability selection directly
        local = replace(local, model_roles=(*local.model_roles, "implementation"))
        self.local = local
        self.remote = replace(local, capability_id="remote-cap", machine_id="machine-two", cost_rank=local.cost_rank - 1)
        with self.controller.db.transaction() as connection:      # (the plan node's capability column is a foreign key, so the remote capability is registered too)
            columns = [row["name"] for row in connection.execute("PRAGMA table_info(worker_capabilities)")]
            selected = ",".join("?" if name in {"capability_id", "machine_id"} else name for name in columns)
            values = [("remote-cap" if name == "capability_id" else "machine-two") for name in columns if name in {"capability_id", "machine_id"}]
            connection.execute(f"INSERT INTO worker_capabilities({','.join(columns)}) SELECT {selected} FROM worker_capabilities WHERE capability_id=?", (*values, local.capability_id))
        patcher = patch("forgecommand.capabilities.machine_exclusion_reasons", return_value=())     # (the remote machine is otherwise eligible)
        patcher.start()
        self.addCleanup(patcher.stop)

    def offer(self, *capabilities) -> None:
        self.controller._capabilities = lambda: list(capabilities)     # type: ignore[method-assign]  # noqa: SLF001 - P12-01 rest: the test fixes the capability list

    def select(self):
        return self.controller._selected_capability_for_task(self.task_id)  # noqa: SLF001 - P12-01 rest: the test drives the controller's capability selection directly

    def events(self, event_type: str) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.controller.db.query("SELECT details_json FROM audit_events WHERE task_id=? AND event_type=?", (self.task_id, event_type))]



class PreferLocalTests(PreferLocalWorld):
    def test_a_skill_step_takes_this_machine_even_when_the_remote_one_ranks_better(self) -> None:
        self.offer(self.local, self.remote)
        self.assertEqual(self.local.capability_id, self.select().capability_id)
        excluded = self.events("DISPATCH_CAPABILITY_EXCLUDED")[-1]["excluded"]
        self.assertEqual([SKILL_NEEDS_THIS_MACHINE], excluded["remote-cap"])

    def test_a_busy_local_capability_makes_the_step_wait_never_go_remote(self) -> None:
        self.offer(self.local, self.remote)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET slot_count=0 WHERE capability_id=?", (self.local.capability_id,))
        self.offer(replace(self.local, slot_count=0), self.remote)
        with self.assertRaises(ConductorError) as caught:
            self.select()
        self.assertIn("no eligible capability for planned task", str(caught.exception))
        self.assertIn(SKILL_NEEDS_THIS_MACHINE, str(caught.exception))
        details = self.controller._capacity_refusal_details(str(caught.exception))  # noqa: SLF001 - P12-01 rest: the test drives the controller's capability selection directly
        self.assertEqual("capacity_exhausted", details["code"])
        self.assertIn("no other machine can take", details["note"])
        self.controller._record_capacity_refusal(self.task_id, str(caught.exception))  # noqa: SLF001 - P12-01 rest: the test drives the controller's capability selection directly
        self.assertIn("no other machine can take", self.events("DISPATCH_REFUSED_CAPACITY")[-1]["note"])
        self.assertEqual("READY", self.state_of(self.task_id))
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM attempts WHERE task_id=?", (self.task_id,))[0][0])

    def test_a_deferral_that_is_not_capacity_says_the_skill_words(self) -> None:
        self.controller._record_dispatch_deferral(self.task_id, f"no eligible capability for planned task t: {self.local.capability_id}: stale; remote-cap: {SKILL_NEEDS_THIS_MACHINE}")  # noqa: SLF001 - P12-01 rest: the test drives the controller's capability selection directly
        self.assertIn("no other machine can take", self.events("DISPATCH_DEFERRED")[-1]["reason"])

    def test_with_no_local_capability_the_remote_pick_is_unchanged(self) -> None:
        self.offer(self.remote)
        self.assertEqual("remote-cap", self.select().capability_id)
        self.assertEqual([], [e for e in self.events("DISPATCH_CAPABILITY_EXCLUDED") if SKILL_NEEDS_THIS_MACHINE in json.dumps(e)])

    def test_a_local_capability_that_can_never_fit_does_not_hold_the_step(self) -> None:
        # (another model role: waiting for it would never end, so the remote pick and its plain refusal stay as they were)
        self.offer(replace(self.local, model_roles=("no-such-role",)), self.remote)
        self.assertEqual("remote-cap", self.select().capability_id)
        self.assertEqual([], [e for e in self.events("DISPATCH_CAPABILITY_EXCLUDED") if SKILL_NEEDS_THIS_MACHINE in json.dumps(e)])

    def test_without_a_skill_the_remote_one_can_win(self) -> None:
        self.unassign("skill:needed", "deployment")
        self.offer(self.local, self.remote)
        self.assertEqual("remote-cap", self.select().capability_id)

    def test_the_predicate(self) -> None:
        ask = lambda: skill_loading.may_load_skills(self.controller.db, self.controller.settings, task_id=self.task_id, project="example/forgecommand", role="implementation")  # noqa: E731
        self.assertTrue(ask())
        self.assign("skill:needed", "project:example/forgecommand", "deny")
        self.assertFalse(ask())
        self.unassign("skill:needed", "project:example/forgecommand")
        self.assertTrue(ask())
        with patch.object(type(self.settings_store), "current", return_value=unreadable_record("damaged")):
            self.assertFalse(ask())


if __name__ == "__main__":
    unittest.main()
