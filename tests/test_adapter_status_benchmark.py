"""R25-SHOW-BENCHMARK-ID item 1: ``adapter status`` names the benchmark run recorded on the adapter's current turned-on record, or says there is none.

Read only: the field comes from the newest enablement event, and only while the adapter is turned on.  Real database and lifecycle (the mock adapters of ``tests.adapter_world``).
"""

from __future__ import annotations

import json

from tests import fast_fixtures
from tests.adapter_world import ADAPTERS
from tests.test_adapter_plan_commands import PrintedWorld

ORBIT = ADAPTERS["orbit"][0]
RUN = "example-run-001"
HAS_ONE = f"Benchmark run ID: {RUN}"
HAS_NONE = "Benchmark run ID: none"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StatusBenchmarkTests(PrintedWorld):
    def setUp(self) -> None:
        super().setUp()
        self.prove("orbit")

    def json_field(self) -> object:
        code, raw = self.plain("--json", "adapter", "status", ORBIT)
        self.assertEqual(0, code, raw)
        return json.loads(raw)["adapters"][0]["benchmark_run_id"]

    def plain_status(self) -> str:
        code, printed = self.plain("adapter", "status", ORBIT)
        self.assertEqual(0, code, printed)
        return printed

    def says_nothing(self, printed: str) -> None:
        self.assertNotIn(HAS_ONE, printed)
        self.assertIn(HAS_NONE, printed)

    def turn_on_again(self, run_id: str | None) -> None:
        self.lifecycle.disable(ORBIT, actor="operator-one", reason="fixture")
        self.enable("orbit", benchmark_run_id=run_id)

    def test_a_turned_on_adapter_with_an_id_shows_it(self) -> None:
        self.record_benchmark_runs(RUN)
        self.enable("orbit", benchmark_run_id=RUN)
        self.assertEqual(RUN, self.json_field())
        self.assertIn(HAS_ONE, self.plain_status())
        self.assertEqual(RUN, self.lifecycle.recorded_benchmark_run(ORBIT))

    def test_a_turned_on_adapter_with_none_says_none(self) -> None:
        self.enable("orbit")
        self.assertIsNone(self.json_field())
        printed = self.plain_status()
        self.assertIn(HAS_NONE, printed)
        self.assertIsNone(self.lifecycle.recorded_benchmark_run(ORBIT))

    def test_an_adapter_that_is_not_turned_on_shows_no_id(self) -> None:
        self.assertIsNone(self.json_field())
        self.says_nothing(self.plain_status())
        self.assertIsNone(self.lifecycle.recorded_benchmark_run(ORBIT))
        self.record_benchmark_runs(RUN)
        self.enable("orbit", benchmark_run_id=RUN)
        self.lifecycle.disable(ORBIT, actor="operator-one", reason="fixture")
        self.assertIsNone(self.json_field())
        self.says_nothing(self.plain_status())
        self.assertIsNone(self.lifecycle.recorded_benchmark_run(ORBIT))

    def test_turn_off_then_turn_on_with_none_says_none(self) -> None:
        self.record_benchmark_runs(RUN)
        self.enable("orbit", benchmark_run_id=RUN)
        self.turn_on_again(None)
        self.assertIsNone(self.json_field())
        self.assertIn(HAS_NONE, self.plain_status())

    def test_a_restart_shows_the_carried_id(self) -> None:
        self.record_benchmark_runs(RUN)
        self.enable("orbit", benchmark_run_id=RUN)
        plan = self.lifecycle.restart_plan(ORBIT)
        self.lifecycle.restart(ORBIT, confirm=plan["payload_sha256"], actor="operator-one", reason="fixture")
        self.assertEqual(RUN, self.json_field())
        self.assertIn(HAS_ONE, self.plain_status())

    def test_the_list_of_all_adapters_carries_the_field_for_each(self) -> None:
        code, raw = self.plain("--json", "adapter", "status")
        self.assertEqual(0, code, raw)
        self.assertEqual([None], [row["benchmark_run_id"] for row in json.loads(raw)["adapters"]])
