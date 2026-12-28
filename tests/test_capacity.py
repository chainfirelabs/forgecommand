"""Stage 9B: hierarchical capacity pools, claim vectors, abandonment, and read-only reporting."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from forgecommand import capacity
from forgecommand.capacity import CapacityRefusal, check_claim, make_vector, validate_policy
from forgecommand.cli import main
from forgecommand.controller import Controller
from forgecommand.policy_admin import PolicyAdmin
from forgecommand.policy_store import CAPACITY, PolicyInvalid, PolicyStore
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.machines import InspectResult, InspectState
from forgecommand.states import TaskState
from tests.fake_machine_adapter import FakeRemoteMachineAdapter
from tests.test_machine_dispatch import MachineFixture
from tests import fast_fixtures, policy_helpers


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def pool(pool_id: str, *, selector=None, group_by=(), limit=1, on_unknown="refuse", unit=None) -> dict:
    body = {"pool_id": pool_id, "selector": selector or {}, "group_by": list(group_by), "limit": limit, "on_unknown": on_unknown}
    if unit:
        body["unit"] = unit
    return body


def policy(*pools: dict, policy_id: str = "test") -> dict:
    return {"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": policy_id, "pools": list(pools)}


def vec(slots: int = 1, demand=None, **dims) -> dict:
    return make_vector({"global": "all", **dims}, slots=slots, demand=demand)


class PolicyValidationTests(unittest.TestCase):
    def test_exact_fields_and_defaults(self) -> None:
        body = validate_policy(policy(pool("p", selector={"machine": ["a", "b"]}, group_by=["model"], limit=0)))
        self.assertEqual("slots", body["pools"][0]["unit"])
        self.assertEqual(64, len(capacity.policy_digest(body)))
        self.assertEqual({"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "default", "pools": []}, capacity.default_policy())

    def test_invalid_policies_are_rejected_with_plain_messages(self) -> None:
        good = pool("p")
        cases = {
            "unknown top-level": {**policy(good), "extra": 1}, "wrong kind": {**policy(good), "kind": "Other"},
            "wrong version": {**policy(good), "schema_version": "2.0"}, "missing limit": policy({k: v for k, v in good.items() if k != "limit"}),
            "negative limit": policy(pool("p", limit=-1)), "float limit": policy(pool("p", limit=1.5)), "bool limit": policy(pool("p", limit=True)),
            "bad on_unknown": policy(pool("p", on_unknown="ignore")), "unknown dimension": policy(pool("p", selector={"colour": ["x"]})),
            "unknown group_by": policy(pool("p", group_by=["colour"])), "duplicate group_by": policy(pool("p", group_by=["model", "model"])),
            "empty selector values": policy(pool("p", selector={"model": []})), "non-string value": policy(pool("p", selector={"model": [1]})),
            "bad unit": policy(pool("p", unit="bytes")), "duplicate pool": policy(pool("p"), pool("p")), "bad pool id": policy(pool("bad id")),
            "extra pool field": policy({**good, "mode": "x"}), "not an object": [],
        }
        for label, body in cases.items():
            with self.subTest(label), self.assertRaises(ConfigurationError):
                validate_policy(body)

    def test_vocabulary_names_no_provider_or_model(self) -> None:
        names = capacity.dimension_names()
        self.assertEqual(14, len(names))
        self.assertIn("project", names)
        text = (Path(capacity.__file__).read_text() + json.dumps(capacity.vocabulary())).lower()
        for word in ("claude", "opus", "sonnet", "haiku", "codex", "gpt", "qwen", "llama"):
            self.assertNotIn(word, text)

    def test_file_loading(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(("VALID", "builtin-default"), (capacity.load_policy_file(root).state, capacity.load_policy_file(root).source))
            (root / "config").mkdir()
            target = root / "config" / "capacity-policy.json"
            target.write_text(json.dumps(policy(pool("p"))))
            self.assertEqual(("VALID", "file"), (capacity.load_policy_file(root).state, capacity.load_policy_file(root).source))
            for data in (b"not json", b"\xff\xfe", b"[]", json.dumps(policy(pool("p", limit=-1))).encode(), b" " * 70000):
                target.write_bytes(data)
                loaded = capacity.load_policy_file(root)
                self.assertEqual("INVALID", loaded.state, data[:20])
                self.assertIsNone(loaded.body)
                self.assertTrue(loaded.reason)
            target.unlink()
            target.symlink_to(root / "elsewhere.json")
            self.assertEqual("INVALID", capacity.load_policy_file(root).state)


class PoolEvaluationTests(unittest.TestCase):
    def test_selector_limit_and_group_isolation(self) -> None:
        rules = validate_policy(policy(pool("per-model", selector={"machine": ["m1", "m2"]}, group_by=["model"], limit=2)))
        active = [vec(machine="m1", model="a"), vec(machine="m2", model="a"), vec(machine="m1", model="b")]
        check_claim(rules, vec(machine="m1", model="b"), active)  # model b has 1 of 2
        check_claim(rules, vec(machine="other", model="a"), active)  # outside the selector
        with self.assertRaisesRegex(CapacityRefusal, "capacity_pool_exhausted:per-model"):
            check_claim(rules, vec(machine="m2", model="a"), active)  # model a is full across machines
        check_claim(rules, vec(machine="m1", model="c"), active)  # untouched group

    def test_slots_are_summed_not_counted(self) -> None:
        rules = validate_policy(policy(pool("p", limit=3)))
        check_claim(rules, vec(slots=1), [vec(slots=2)])
        with self.assertRaises(CapacityRefusal):
            check_claim(rules, vec(slots=2), [vec(slots=2)])

    def test_zero_limit_blocks_every_matching_claim(self) -> None:
        with self.assertRaisesRegex(CapacityRefusal, "capacity_pool_exhausted:off"):
            check_claim(validate_policy(policy(pool("off", selector={"machine": ["m1"]}, limit=0))), vec(machine="m1"), [])

    def test_quantity_pools_use_requirement_demand_default_zero(self) -> None:
        rules = validate_policy(policy(pool("cpu-cap", selector={"machine": ["m1"]}, limit=8, unit="cpu")))
        active = [vec(machine="m1", demand={"cpu": 6})]
        check_claim(rules, vec(machine="m1"), active)  # no declared demand -> 0
        check_claim(rules, vec(machine="m1", demand={"cpu": 2}), active)
        with self.assertRaisesRegex(CapacityRefusal, "capacity_pool_exhausted:cpu-cap"):
            check_claim(rules, vec(machine="m1", demand={"cpu": 3}), active)
        gpu = validate_policy(policy(pool("gpu-cap", group_by=["machine"], limit=1, unit="gpu")))
        check_claim(gpu, vec(machine="m1", demand={"gpu": 1}), [vec(machine="m2", demand={"gpu": 1})])
        with self.assertRaises(CapacityRefusal):
            check_claim(gpu, vec(machine="m1", demand={"gpu": 1}), [vec(machine="m1", demand={"gpu": 1})])

    def test_selector_on_quantity_capacity_values(self) -> None:
        rules = validate_policy(policy(pool("big-hosts", selector={"cpu": ["64"]}, limit=1)))
        check_claim(rules, vec(cpu="8"), [vec(cpu="64")])
        with self.assertRaises(CapacityRefusal):
            check_claim(rules, vec(cpu="64"), [vec(cpu="64")])

    def test_on_unknown_refuse_versus_match(self) -> None:
        refuse = validate_policy(policy(pool("r", selector={"model": ["a"]}, limit=5, on_unknown="refuse")))
        with self.assertRaisesRegex(CapacityRefusal, "capacity_pool_unknown:r"):
            check_claim(refuse, vec(model=None), [])
        refuse_group = validate_policy(policy(pool("g", group_by=["provider"], limit=5, on_unknown="refuse")))
        with self.assertRaisesRegex(CapacityRefusal, "capacity_pool_unknown:g"):
            check_claim(refuse_group, vec(provider=None), [])
        match = validate_policy(policy(pool("m", selector={"model": ["a"]}, limit=1, on_unknown="match")))
        check_claim(match, vec(model=None), [])  # treated as a member; empty pool has room
        with self.assertRaisesRegex(CapacityRefusal, "capacity_pool_exhausted:m"):
            check_claim(match, vec(model=None), [vec(model="a")])
        # An existing claim with an unknown dimension is counted (never hides usage), even for refuse pools.
        with self.assertRaisesRegex(CapacityRefusal, "capacity_pool_exhausted:r2"):
            check_claim(validate_policy(policy(pool("r2", selector={"model": ["a"]}, limit=1))), vec(model="a"), [vec(model=None)])

    def test_the_unknown_refusals_name_the_guided_command(self) -> None:
        refuse = validate_policy(policy(pool("r", selector={"model": ["a"]}, limit=5, on_unknown="refuse")))
        with self.assertRaisesRegex(CapacityRefusal, r"forgecommand limits set-pool r 5 --on-unknown match"):
            check_claim(refuse, vec(model=None), [])
        quantity = validate_policy(policy(pool("q", limit=4, unit="cpu", on_unknown="refuse")))
        with self.assertRaisesRegex(CapacityRefusal, r"forgecommand limits set-pool q 4 --on-unknown match"):
            check_claim(quantity, {**vec(), "demand": {"slots": 1}}, [])

    def test_the_unknown_demand_refusal_reads_plainly_for_a_slots_pool(self) -> None:
        slots = validate_policy(policy(pool("solo", limit=3, on_unknown="refuse")))
        with self.assertRaises(CapacityRefusal) as raised:
            check_claim(slots, {**vec(), "demand": {"slots": None}}, [])
        message = str(raised.exception)
        self.assertEqual("capacity_pool_unknown:solo", raised.exception.code)
        self.assertTrue(message.startswith("capacity_pool_unknown:solo: "))
        self.assertIn("limits worker slots, and this task's slot demand is unknown", message)
        self.assertNotIn("slots demand", message)
        self.assertNotIn("limits slots", message)
        quantity = validate_policy(policy(pool("q", limit=4, unit="cpu", on_unknown="refuse")))
        with self.assertRaises(CapacityRefusal) as raised:
            check_claim(quantity, {**vec(), "demand": {"slots": 1, "cpu": None}}, [])
        self.assertIn("limits cpu, and this task's cpu demand is unknown", str(raised.exception))

    def test_the_exhausted_refusal_says_1_slot_for_a_limit_of_one(self) -> None:
        one = validate_policy(policy(pool("solo", limit=1)))
        with self.assertRaises(CapacityRefusal) as raised:
            check_claim(one, vec(), [vec()])
        self.assertEqual("capacity_pool_exhausted:solo", raised.exception.code)
        self.assertTrue(str(raised.exception).startswith("capacity_pool_exhausted:solo: "))
        self.assertIn("has 1 of 1 slot in use", str(raised.exception))
        self.assertNotIn("1 slots", str(raised.exception))
        two = validate_policy(policy(pool("pair", limit=2)))
        with self.assertRaises(CapacityRefusal) as raised:
            check_claim(two, vec(), [vec(), vec()])
        self.assertIn("has 2 of 2 slots in use", str(raised.exception))

    def test_default_policy_never_refuses(self) -> None:
        check_claim(validate_policy(capacity.default_policy()), vec(machine="x", model=None), [vec()] * 50)


class CapacityFixture(MachineFixture):
    def set_policy(self, body: dict) -> None:
        """What ``forgecommand policy import`` does with a capacity file: the pools become the controller's newest version, and new claims are judged by them at once."""
        policy_helpers.write_and_import(self.controller, body)

    def task(self, name: str) -> str:
        return self.plan_task(name)

    def claims(self, state: str = "ACTIVE") -> list:
        return self.controller.db.query("SELECT * FROM capability_claims WHERE state=? ORDER BY claim_id", (state,))

    def used(self, pool_id: str | None = None):
        report = self.controller.capacity_report()
        if pool_id is None:
            return report
        found = next(item for item in report["pools"] if item["pool_id"] == pool_id)
        return sum(group["used"] for group in found["groups"])

    def dispatch_next(self, name: str) -> dict:
        return self.controller.dispatch_task(self.task(name))


class PoolEnforcementTests(CapacityFixture):
    def setUp(self) -> None:
        super().setUp()
        self.onboard()

    def test_per_machine_pool_saturates_and_unblocks(self) -> None:
        self.set_policy(policy(pool("machine-cap", selector={"machine": ["remote-one"]}, limit=1)))
        first = self.dispatch_next("one")
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:machine-cap"):
            self.dispatch_next("two")
        self.assertEqual(1, len(self.claims()))
        self.assertEqual(1, self.used("machine-cap"))
        self.assertTrue(self.controller._release_capability_claim(first["attempt_id"], reason="test release"))
        self.assertEqual(0, self.used("machine-cap"))
        self.assertEqual("remote-one", self.dispatch_next("three")["machine_id"])

    def test_per_model_pool_uses_the_capability_model_identity(self) -> None:
        model = self.controller.db.query("SELECT model_identity FROM worker_capabilities WHERE machine_id='remote-one'")[0][0]
        self.set_policy(policy(pool("model-cap", selector={"model": [model]}, limit=1)))
        self.dispatch_next("one")
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:model-cap"):
            self.dispatch_next("two")
        self.set_policy(policy(pool("model-cap", selector={"model": ["some-other-model"]}, limit=0)))
        self.dispatch_next("three")  # the pool no longer matches this model

    def test_global_pool_counts_every_claim_and_a_wider_limit_unblocks(self) -> None:
        self.set_policy(policy(pool("everything", selector={"global": ["all"]}, limit=1)))
        self.dispatch_next("one")
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:everything"):
            self.dispatch_next("two")
        self.set_policy(policy(pool("everything", selector={"global": ["all"]}, limit=2)))
        self.dispatch_next("two-again")
        self.assertEqual(2, len(self.claims()))

    def test_refusal_is_plain_and_creates_no_ownership(self) -> None:
        self.set_policy(policy(pool("full", limit=0)))
        task_id = self.task("blocked")
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task(task_id)
        message = str(caught.exception)
        self.assertIn("capacity_pool_exhausted:full", message)
        self.assertIn("raise the limit", message)
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM leases"))
        self.assertEqual([], self.claims())
        self.assertEqual([], self.adapter.launches)

    def test_group_by_machine_report_and_isolation(self) -> None:
        self.set_policy(policy(pool("per-machine", group_by=["machine"], limit=1)))
        self.dispatch_next("one")
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:per-machine"):
            self.dispatch_next("two")
        report = self.used()
        groups = report["pools"][0]["groups"]
        self.assertEqual([{"key": {"machine": "remote-one"}, "used": 1, "limit": 1, "available": 0}], groups)

    def test_quantity_demand_from_the_requirement_is_counted(self) -> None:
        self.set_policy(policy(pool("gpu-cap", selector={"machine": ["remote-one"]}, limit=1, unit="gpu")))
        first = self.task("gpu-one")
        self._declare_demand(first, gpu=1)
        self.controller.dispatch_task(first)
        second = self.task("gpu-two")
        self._declare_demand(second, gpu=1)
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:gpu-cap"):
            self.controller.dispatch_task(second)
        third = self.task("no-gpu")  # default demand is 0
        self.controller.dispatch_task(third)

    def _declare_demand(self, task_id: str, **demand: int) -> None:
        row = self.one("SELECT capability_requirement_json FROM plan_nodes WHERE task_id=?", (task_id,))
        body = json.loads(row["capability_requirement_json"])
        body["demand"] = {"cpu": 0, "memory": 0, "gpu": 0, **demand}
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE plan_nodes SET capability_requirement_json=? WHERE task_id=?", (json.dumps(body, sort_keys=True), task_id))

    def test_claim_stores_vector_and_policy_digest_and_survives_policy_change(self) -> None:
        self.set_policy(policy(pool("p", selector={"machine": ["remote-one"]}, limit=2)))
        self.dispatch_next("one")
        row = self.claims()[0]
        stored = json.loads(row["dimension_vector_json"])
        self.assertEqual("remote-one", stored["dimensions"]["machine"])
        self.assertEqual("all", stored["dimensions"]["global"])
        self.assertEqual("omp-acp", stored["dimensions"]["runtime"])
        self.assertEqual(self.controller.db.query("SELECT model_identity FROM worker_capabilities WHERE machine_id='remote-one'")[0][0], stored["dimensions"]["model"])
        self.assertEqual("managed", stored["dimensions"]["trust_zone"])
        self.assertEqual("8", stored["dimensions"]["cpu"])
        self.assertEqual({"slots": 1, "cpu": 0, "memory": 0, "gpu": 0}, stored["demand"])
        first_digest = row["capacity_policy_digest"]
        self.assertEqual(64, len(first_digest))
        self.set_policy(policy(pool("p", selector={"machine": ["remote-one"]}, limit=0), policy_id="tightened"))
        again = self.claims()[0]
        self.assertEqual((row["dimension_vector_json"], first_digest, "ACTIVE"), (again["dimension_vector_json"], again["capacity_policy_digest"], again["state"]))
        self.assertEqual(1, self.used("p"))  # the existing claim still counts; nothing was revoked
        with self.assertRaises(ConductorError):
            self.dispatch_next("two")

    def test_an_invalid_capacity_file_is_refused_at_import_and_never_applied_and_claims_go_on_under_the_pools_in_force(self) -> None:
        self.set_policy(policy(pool("p", selector={"machine": ["remote-one"]}, limit=2)))
        self.dispatch_next("held")
        before = [dict(row) for row in self.claims()]
        version = PolicyStore(self.controller.db).head(CAPACITY)
        for label, document in (("schema", policy(pool("p", limit=-4))), ("unknown key", {**policy(pool("p")), "mode": "x"}), ("two pools one id", policy(pool("p"), pool("p")))):
            with self.subTest(label):
                with self.assertRaises(PolicyInvalid) as caught:
                    PolicyAdmin(self.controller.db).apply_import(document, based_on=version, via="workstation", actor="local:1000", reason="bad file")
                self.assertIn("never stored", str(caught.exception))
                self.assertEqual(version, PolicyStore(self.controller.db).head(CAPACITY))
        self.assertEqual("VALID", self.used()["state"])
        self.assertEqual(before, [dict(row) for row in self.claims()])
        self.dispatch_next("after")                                                       # the pools in force still admit work
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='CAPACITY_POLICY_REJECTED'"))

    def test_a_capacity_file_that_was_unusable_when_the_controller_first_started_keeps_refusing_claims_until_a_corrected_file_is_imported(self) -> None:
        import shutil
        other = Path(self.temp.name) / "unusable-start"
        shutil.copytree(self.root / "config", other / "config")
        (other / "config" / "capacity-policy.json").write_text("{nope")
        controller = Controller.from_root(other)
        self.assertIsNone(PolicyStore(controller.db).current(CAPACITY), "an unusable file is not stored")
        latest = controller.db.query("SELECT state,payload_json FROM capacity_policy_activations ORDER BY sequence_id DESC LIMIT 1")[0]
        self.assertEqual(("INVALID", None), (latest["state"], latest["payload_json"]))
        with controller.db.transaction(immediate=False) as connection, self.assertRaisesRegex(ConductorError, "capacity_policy_invalid.*no new work is claimed"):
            capacity.active_policy(connection)
        self.assertEqual("INVALID", controller.capacity_report()["state"])
        self.assertTrue(controller.db.query("SELECT 1 FROM audit_events WHERE event_type='CAPACITY_POLICY_REJECTED'"))
        PolicyAdmin(controller.db).store.change(CAPACITY, capacity.default_policy(), based_on=0, source="import", actor="local:1000", reason="a corrected file")
        controller._sync_capacity_policy()
        self.assertEqual("VALID", controller.capacity_report()["state"])

    def test_activation_ledger_is_append_only_and_records_each_distinct_digest_once(self) -> None:
        start = len(self.controller.db.query("SELECT 1 FROM capacity_policy_activations"))
        self.set_policy(policy(pool("a")))
        self.set_policy(policy(pool("a")))
        self.set_policy(policy(pool("b")))
        rows = self.controller.db.query("SELECT state,source FROM capacity_policy_activations ORDER BY sequence_id")
        self.assertEqual(start + 2, len(rows))
        with self.assertRaisesRegex(Exception, "immutable ledger row"):
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE capacity_policy_activations SET reason='x'")

    def test_reopening_the_controller_does_not_rewrite_the_ledger(self) -> None:
        self.set_policy(policy(pool("a")))
        count = len(self.controller.db.query("SELECT 1 FROM capacity_policy_activations"))
        del self.controller
        self.controller = self._open()
        self.assertEqual(count, len(self.controller.db.query("SELECT 1 FROM capacity_policy_activations")))


class DefaultPolicyEquivalenceTests(CapacityFixture):
    def _saturate(self, tag: str) -> tuple[int, str]:
        admitted = 0
        for index in range(8):
            try:
                self.dispatch_next(f"{tag}{index}")
                admitted += 1
            except ConductorError as exc:
                return admitted, str(exc)
        return admitted, ""

    def _release_all(self) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE capability_claims SET state='RELEASED',released_at='now' WHERE state='ACTIVE'")

    def test_default_policy_admits_exactly_what_the_pre_capacity_controller_admitted(self) -> None:
        self.onboard()
        target = self.root / "config" / "capacity-policy.json"
        self.assertEqual(capacity.default_policy(), json.loads(target.read_text()))
        # Baseline: admission disabled entirely, i.e. today's behavior (per-capability slots and machine eligibility only).
        with patch.object(type(self.controller), "_capacity_admission", return_value=(None, None)):
            baseline, baseline_message = self._saturate("base")
        self._release_all()
        admitted, message = self._saturate("pool")
        self.assertGreater(baseline, 0)
        self.assertEqual(baseline, admitted)
        import re
        def strip(text):
            return re.sub(r"task-\w+-change", "TASK", text)
        self.assertEqual(strip(baseline_message), strip(message))
        self.assertNotIn("capacity_pool", message)
        self.assertEqual({capacity.policy_digest(capacity.default_policy())}, {row["capacity_policy_digest"] for row in self.claims()})

    def test_removing_the_file_is_the_same_default(self) -> None:
        self.onboard()
        (self.root / "config" / "capacity-policy.json").unlink()
        self.controller._sync_capacity_policy()
        with patch.object(type(self.controller), "_capacity_admission", return_value=(None, None)):
            baseline, _ = self._saturate("base")
        self._release_all()
        admitted, message = self._saturate("pool")
        self.assertEqual(baseline, admitted)
        self.assertNotIn("capacity_pool", message)
        self.assertEqual("VALID", self.used()["state"])


class LocalUnknownDimensionTests(CapacityFixture):
    def test_local_machine_capacity_is_unknown_and_follows_on_unknown(self) -> None:
        self.set_policy(policy(pool("cpu-groups", group_by=["cpu"], limit=5, on_unknown="refuse")))
        with self.assertRaisesRegex(ConductorError, "capacity_pool_unknown:cpu-groups"):
            self.dispatch_next("one")
        self.assertEqual([], self.claims())
        self.set_policy(policy(pool("cpu-groups", group_by=["cpu"], limit=5, on_unknown="match")))
        receipt = self.dispatch_next("two")
        self.assertEqual("local", self.one("SELECT machine_id FROM capability_claims")["machine_id"])
        self.assertIsNone(json.loads(self.one("SELECT dimension_vector_json FROM capability_claims")["dimension_vector_json"])["dimensions"]["cpu"])
        self.assertEqual("w1:p1", receipt["herdr_pane_id"])


class TerminalConditionTests(CapacityFixture):
    """Pool usage is derived from ACTIVE claims, so it must fall after every way a claim ends."""

    def setUp(self) -> None:
        super().setUp()
        self.onboard()
        self.set_policy(policy(pool("cap", selector={"machine": ["remote-one"]}, limit=1)))

    def assertFreed(self) -> None:  # noqa: N802 - named like unittest's assertions, as its callers expect
        self.assertEqual(0, self.used("cap"))
        self.assertEqual([], self.claims())
        self.dispatch_next("follow-up")  # a new claim is admitted again
        self.assertEqual(1, self.used("cap"))

    def test_proven_absence_after_a_crash_or_timeout_stalls_and_frees(self) -> None:
        receipt = self.dispatch_next("crash")
        self.assertEqual(1, self.used("cap"))
        self.adapter.runners[("remote-one", receipt["runner_id"])].state = "ABSENT"
        self.expire()
        self.controller.reconcile_runtime()
        self.assertEqual(TaskState.STALLED, self.one("SELECT state FROM tasks")["state"])
        self.assertFreed()

    def test_cancellation_proven_by_the_machine_frees(self) -> None:
        receipt = self.dispatch_next("cancel")
        self.adapter.disconnect("remote-one")
        held = self.controller.cancel_task(receipt["task_id"])
        self.assertEqual(1, self.used("cap"))  # held until the machine proves the stop
        self.assertIn("held", held["capacity"])
        self.adapter.reconnect("remote-one")
        self.controller.cancel_task(receipt["task_id"])  # the stop request is repeated once the machine answers
        self.assertEqual(TaskState.CANCELED, self.one("SELECT state FROM tasks")["state"])
        self.assertFreed()

    def test_dispatch_failure_before_launch_frees(self) -> None:
        task_id = self.task("broken")
        with patch.object(self.controller.git, "branch_name", side_effect=RuntimeError("ownership transaction failed")):
            with self.assertRaises(RuntimeError):
                self.controller.dispatch_task(task_id)
        self.assertEqual(0, self.used("cap"))
        self.assertEqual([], self.claims())
        self.controller.dispatch_task(task_id)

    def test_machine_abandon_frees(self) -> None:
        self.dispatch_next("lost")
        self.expire(); self.adapter.disconnect("remote-one")
        self.controller.reconcile_runtime()
        self.assertEqual(1, self.used("cap"))  # still held while contact is only stale
        self.controller.abandon_machine("remote-one", actor="operator", reason="the host was destroyed")
        self.adapter.reconnect("remote-one")  # a replacement host answers under the same identity
        self.assertFreed()

    def test_conflicting_result_rejection_frees(self) -> None:
        receipt = self.dispatch_next("rejected")
        row = self.one("SELECT * FROM leases WHERE attempt_id=?", (receipt["attempt_id"],))
        context = {"runtime_kind": "machine-adapter", "attempt_id": receipt["attempt_id"], "lease_id": row["lease_id"], "worker_id": row["worker_id"],
                   "repository_id": "example/forgecommand", "task_id": receipt["task_id"], "result_path": "/unused"}
        self.controller._reject_result_artifact(context, ConductorError("remote result rejected"))
        self.assertEqual(TaskState.REWORK, self.one("SELECT state FROM tasks")["state"])
        self.assertFreed()

    def test_restart_recovery_releases_orphaned_claims(self) -> None:
        receipt = self.dispatch_next("orphan")
        with self.controller.db.transaction() as connection:  # lease gone, claim left behind by a crash
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (receipt["attempt_id"],))
        del self.controller
        self.controller = self._open()
        self.controller.machine_adapter = self.adapter
        self.controller.recover()
        self.assertFreed()


class TransferCapacityTests(unittest.TestCase):
    """The completion path of a remote result: ingestion releases the pool usage."""

    def test_verified_transfer_releases_pool_usage(self) -> None:
        from tests.test_result_transfer import TransferFixture

        class Case(TransferFixture):
            def runTest(inner) -> None:  # noqa: N802 - unittest's own hook name
                inner.controller  # dispatched in setUp
                policy_helpers.write_and_import(inner.controller, policy(pool("cap", selector={"machine": ["remote-one"]}, limit=1)))
                inner.assertEqual(1, inner.used_for("cap"))
                inner.exit_with(inner.build())
                inner.assertEqual(1, inner.used_for("cap"))  # held while the result is pending
                inner.assertEqual("VERIFIED", inner.transfer()["outcome"])
                inner.assertEqual(0, inner.used_for("cap"))
                inner.dispatch_next_remote()

            def used_for(inner, pool_id: str) -> int:
                report = inner.controller.capacity_report()
                return sum(g["used"] for g in next(p for p in report["pools"] if p["pool_id"] == pool_id)["groups"])

            def dispatch_next_remote(inner) -> None:
                inner.controller.dispatch_task(inner.plan_task("after-transfer"))

        result = unittest.TextTestRunner(stream=StringIO(), verbosity=0).run(Case())
        self.assertTrue(result.wasSuccessful(), [text for _, text in result.failures + result.errors])


class AbandonMachineTests(CapacityFixture):
    def _lost(self) -> dict:
        self.onboard()
        receipt = self.dispatch_next("lost")
        self.expire(); self.adapter.disconnect("remote-one")
        self.controller.reconcile_runtime()
        self.assertEqual(TaskState.RECONCILE_PENDING, self.one("SELECT state FROM tasks")["state"])
        return receipt

    def test_abandon_releases_capacity_and_hands_the_task_to_a_human(self) -> None:
        receipt = self._lost()
        outcome = self.controller.abandon_machine("remote-one", actor="operator", reason="host destroyed")
        self.assertEqual([f"capclaim-{receipt['attempt_id']}"], [item for item in outcome["released_claims"]])
        self.assertEqual([receipt["task_id"]], outcome["tasks_for_human_review"])
        self.assertFalse(outcome["idempotent"])
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM capability_claims")["state"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM leases")["state"])
        audit = self.one("SELECT actor,reason,details_json FROM audit_events WHERE event_type='MACHINE_ABANDONED'")
        self.assertEqual("operator", audit["actor"])
        details = json.loads(audit["details_json"])
        self.assertFalse(details["remote_contacted"])
        self.assertFalse(details["work_accepted"])
        self.assertEqual([], self.adapter.stops)  # the controller never contacted the lost machine
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type IN ('ATTEMPT_ACCEPTED','TASK_ACCEPTED')"))

    def test_abandon_completes_a_pending_cancellation_instead_of_stranding_it(self) -> None:
        receipt = self._lost()
        self.controller.transition(receipt["task_id"], TaskState.CANCEL_REQUESTED, actor="human", reason="operator asked to stop")
        outcome = self.controller.abandon_machine("remote-one", actor="operator", reason="host destroyed")
        self.assertEqual([receipt["task_id"]], outcome["canceled_tasks"])
        self.assertEqual([], outcome["tasks_for_human_review"])
        self.assertFalse(outcome["idempotent"])
        self.assertEqual(TaskState.CANCELED, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual("CANCELED", self.one("SELECT status FROM attempts")["status"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM leases")["state"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM capability_claims")["state"])
        details = json.loads(self.one("SELECT details_json FROM audit_events WHERE event_type='MACHINE_ABANDONED'")["details_json"])
        self.assertEqual([receipt["task_id"]], details["cancellations_completed"])
        self.assertEqual([], self.adapter.stops)  # still never contacted
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type IN ('ATTEMPT_ACCEPTED','TASK_ACCEPTED')"))
        self.assertTrue(self.controller.abandon_machine("remote-one", actor="operator", reason="again")["idempotent"])
        self.assertEqual(TaskState.CANCELED, self.one("SELECT state FROM tasks")["state"])

    def test_abandon_is_idempotent_and_refuses_local_or_unknown_machines(self) -> None:
        self._lost()
        self.controller.abandon_machine("remote-one", actor="operator", reason="host destroyed")
        events = len(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='MACHINE_ABANDONED'"))
        again = self.controller.abandon_machine("remote-one", actor="operator", reason="host destroyed")
        self.assertTrue(again["idempotent"])
        self.assertEqual(events, len(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='MACHINE_ABANDONED'")))
        with self.assertRaisesRegex(ConductorError, "controller host cannot be abandoned"):
            self.controller.abandon_machine("local", actor="operator", reason="no")
        with self.assertRaisesRegex(ConductorError, "not known"):
            self.controller.abandon_machine("never-imported", actor="operator", reason="no")
        with self.assertRaises(ConfigurationError):
            self.controller.abandon_machine("remote-one", actor="", reason="no")

    def test_abandon_does_not_touch_other_machines_claims(self) -> None:
        self.onboard()
        self.onboard("remote-two")
        receipt = self.dispatch_next("alive")
        other = self.controller.db.query("SELECT capability_id FROM worker_capabilities WHERE machine_id='remote-two'")[0][0]
        self.controller.abandon_machine("remote-two", actor="operator", reason="drill")
        self.assertEqual(1, len(self.claims()))
        self.assertEqual(TaskState.RUNNING, self.one("SELECT state FROM tasks WHERE task_id=?", (receipt["task_id"],))["state"])

    def test_cli_abandon_and_capacity_show(self) -> None:
        self._lost()
        self.set_policy(policy(pool("cap", selector={"machine": ["remote-one"]}, limit=3)))
        del self.controller
        out = StringIO()
        with redirect_stdout(out):
            status = main(["--root", str(self.root), "machine", "abandon", "--machine-id", "remote-one", "--actor", "op", "--reason", "gone"])
        self.assertEqual(0, status)
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self._state())
        out = StringIO()
        with redirect_stdout(out):
            status = main(["--root", str(self.root), "machine", "abandon", "--machine-id", "local", "--actor", "op", "--reason", "gone"])
        self.assertEqual(1, status)
        self.assertIn("controller host cannot be abandoned", out.getvalue())

    def _state(self) -> str:
        import sqlite3
        db = next(self.root.rglob("controller.sqlite3"))
        with sqlite3.connect(db) as connection:
            return connection.execute("SELECT state FROM tasks").fetchone()[0]


class CapacityShowTests(CapacityFixture):
    def run_show(self) -> tuple[int, dict]:
        out = StringIO()
        with redirect_stdout(out):
            status = main(["--root", str(self.root), "capacity", "show"])
        return status, json.loads(out.getvalue())

    def state_files(self) -> dict[str, object]:
        """Logical database content (every table's rows): independent of WAL checkpoint timing from other connections."""
        import gc
        gc.collect()
        database = next((self.root / ".runtime" / "state").glob("controller.sqlite3"))
        with sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True) as connection:
            tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            return {name: [tuple(row) for row in connection.execute(f'SELECT * FROM "{name}"')] for name in tables}

    def test_show_is_read_only_and_reports_derived_usage(self) -> None:
        self.onboard()
        self.set_policy(policy(pool("cap", selector={"machine": ["remote-one"]}, group_by=["machine"], limit=2)))
        self.dispatch_next("one")
        del self.controller
        before = self.state_files()
        status, body = self.run_show()
        self.assertEqual(0, status)
        self.assertEqual("VALID", body["state"])
        self.assertEqual("test", body["policy"]["policy_id"])
        self.assertEqual([{"key": {"machine": "remote-one"}, "used": 1, "limit": 2, "available": 1}], body["pools"][0]["groups"])
        self.assertEqual(before, self.state_files())

    def test_show_reports_invalid_policy_and_missing_database(self) -> None:
        import shutil
        other = Path(self.temp.name) / "unusable-start"                      # (an unusable file at the first start is the one way new claims end up refused)
        shutil.copytree(self.root / "config", other / "config")
        (other / "config" / "capacity-policy.json").write_text("{broken")
        Controller.from_root(other)
        out = StringIO()
        with redirect_stdout(out):
            status = main(["--root", str(other), "capacity", "show"])
        body = json.loads(out.getvalue())
        self.assertEqual("INVALID", body["state"])
        self.assertIn("capacity_policy_invalid", body["reason"])
        with tempfile.TemporaryDirectory() as directory:
            out = StringIO()
            with redirect_stdout(out):
                status = main(["--root", str(Path(directory) / "none"), "capacity", "show"])
            self.assertEqual(1, status)
            self.assertFalse((Path(directory) / "none").exists())

    def test_requirement_demand_round_trips_and_is_omitted_when_zero(self) -> None:
        from forgecommand.capabilities import CapabilityRequirement
        base = dict(repository_id="r", model_role="implementation", required_tools=("read",), minimum_context=1, risk_class="LOW")
        plain = CapabilityRequirement(**base)
        self.assertNotIn("demand", plain.to_object())
        heavy = CapabilityRequirement(**base, gpu_demand=2, cpu_demand=4)
        self.assertEqual({"cpu": 4, "memory": 0, "gpu": 2}, heavy.to_object()["demand"])
        self.assertEqual(heavy, CapabilityRequirement.from_body(heavy.to_object()))
        for bad in ({"gpu": -1}, {"disk": 1}, {"gpu": True}):
            with self.assertRaises(ConfigurationError):
                CapabilityRequirement.from_body({**plain.to_object(), "demand": bad})


if __name__ == "__main__":
    unittest.main()
