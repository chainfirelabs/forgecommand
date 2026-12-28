"""FC-PX-11 P3 (ECO-D-138), controller side: the worker's ``space_guard`` report field (space pressure, the DEGRADED state, kept folders the worker released after the pressure interval).

The controller keeps the latest field per machine in memory (evidence for the person, never trusted for a decision), drops a malformed one without refusing the report, and the Admin
page's Machines card shows it (ui-reference/admin.png, the Machines card; the page test is in tests/test_machine_pages.py).
"""
from __future__ import annotations

import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from forgecommand.admin_machines import AdminMachineSections
from forgecommand.project_cache import INVENTORY_FRESH_SECONDS, ProjectCache
from forgecommand.worker_protocol import ProtocolError, validate

DEGRADED = {"version": 1, "state": "degraded", "words": "DEGRADED: processes outlived SIGKILL.", "degraded_jobs": ["job-stuck"],
            "released": [{"job_id": "job-kept", "released_at": 1800000000, "why": "space guard: released"}]}


class SpaceGuardReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)
        self.cache = ProjectCache(None, self.tmp.name, clock=lambda: self.now)      # type: ignore[arg-type]

    def test_the_report_schema_takes_the_field_and_judges_it_on_its_own(self) -> None:
        from tests.test_service_restart_intents import REPORT
        validate("report", {**REPORT, "space_guard": DEGRADED})
        with self.assertRaises(ProtocolError):
            validate("report", {**REPORT, "space_guard_extra": DEGRADED})      # (the report itself stays strict)
        validate("spaceGuardReport", DEGRADED)
        with self.assertRaises(ProtocolError):
            validate("spaceGuardReport", {**DEGRADED, "state": "fine"})

    def test_a_fresh_report_is_kept_and_shown_then_goes_stale_or_is_cleared(self) -> None:
        self.assertTrue(self.cache.remember_space_report("machine-a", DEGRADED))
        kept = self.cache.space_report("machine-a") or {}
        self.assertEqual("degraded", kept.get("state"))
        self.assertEqual(["job-stuck"], kept.get("degraded_jobs"))
        self.assertEqual("job-kept", kept["released"][0]["job_id"])
        self.now += timedelta(seconds=INVENTORY_FRESH_SECONDS + 1)
        self.assertIsNone(self.cache.space_report("machine-a"), "a stale report is not shown")
        self.assertTrue(self.cache.remember_space_report("machine-a", DEGRADED))
        self.assertFalse(self.cache.remember_space_report("machine-a", None), "a report without the field clears it")
        self.assertIsNone(self.cache.space_report("machine-a"))

    def test_a_malformed_field_is_dropped_never_the_report(self) -> None:
        self.cache.remember_space_report("machine-a", DEGRADED)
        self.assertFalse(self.cache.remember_space_report("machine-a", {"version": 1, "state": "degraded"}))
        self.assertIsNone(self.cache.space_report("machine-a"))

    def test_the_machines_overview_carries_it(self) -> None:
        self.cache.remember_space_report("machine-a", DEGRADED)
        sections = AdminMachineSections()
        sections.machine_controller = lambda: SimpleNamespace(project_cache=self.cache)      # type: ignore[assignment]
        self.assertEqual("degraded", (sections._space_guard_of("machine-a") or {}).get("state"))
        self.assertIsNone(sections._space_guard_of("machine-b"))
        sections.machine_controller = lambda: None      # type: ignore[assignment]
        self.assertIsNone(sections._space_guard_of("machine-a"), "no controller in this process: the card shows the machine without it")


GiB = 1024 ** 3
UNQUALIFIED = {
    "cpu_below_minimum": {"qualified": False, "reason": "cpu_below_minimum", "cpus": 1.5, "memory_bytes": 8 * GiB},
    "memory_below_minimum": {"qualified": False, "reason": "memory_below_minimum", "cpus": 4, "memory_bytes": 2 * GiB},
    "limits_unknown": {"qualified": False, "reason": "limits_unknown", "cpus": None, "memory_bytes": None},
    "no_job_cgroup": {"qualified": False, "reason": "no_job_cgroup", "cpus": 4, "memory_bytes": 8 * GiB},      # PX-R8 RULING 1: a worker whose unit has no delegated per-job cgroup
    "no_cgroup_namespace": {"qualified": False, "reason": "no_cgroup_namespace", "cpus": 4, "memory_bytes": 8 * GiB},      # PX-R8 S1: the sandbox cannot take a cgroup namespace at the job group, or a pod-only runtime runs without it
}
QUALIFIED = {"qualified": True, "reason": None, "cpus": 2, "memory_bytes": 4 * GiB}
OK = {"version": 1, "state": "ok", "words": ""}


class SignalBoundTests(unittest.TestCase):
    """PX-R6 (ECO-D-143): the ``signal_bound`` member of the space guard report says whether the 10.5 s stop bound is qualified on the machine (2 effective vCPUs, 4 GiB available to the worker
    service).  The worker sends space_guard whenever it is unqualified, even with nothing else to say; a malformed member drops the whole space_guard field exactly as any malformed field does."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)
        self.cache = ProjectCache(None, self.tmp.name, clock=lambda: self.now)      # type: ignore[arg-type]

    def test_each_unqualified_reason_is_taken_and_kept(self) -> None:
        from tests.test_service_restart_intents import REPORT
        for reason, bound in UNQUALIFIED.items():
            with self.subTest(reason=reason):
                validate("spaceGuardReport", {**OK, "signal_bound": bound})
                validate("report", {**REPORT, "space_guard": {**OK, "signal_bound": bound}})
                self.assertTrue(self.cache.remember_space_report("machine-a", {**OK, "signal_bound": bound}))
                self.assertEqual(bound, (self.cache.space_report("machine-a") or {}).get("signal_bound"))

    def test_qualified_is_taken_and_kept(self) -> None:
        validate("spaceGuardReport", {**OK, "signal_bound": QUALIFIED})
        validate("spaceGuardReport", {**DEGRADED, "signal_bound": QUALIFIED})
        self.assertTrue(self.cache.remember_space_report("machine-a", {**DEGRADED, "signal_bound": QUALIFIED}))
        self.assertIs(True, (self.cache.space_report("machine-a") or {})["signal_bound"]["qualified"])
        validate("spaceGuardReport", OK)      # (an older worker that sends no signal_bound is still read)

    def test_a_malformed_signal_bound_drops_the_field_never_the_report(self) -> None:
        bad = [
            {**QUALIFIED, "reason": "cpu_below_minimum"},                  # reason must be null exactly when qualified
            {**UNQUALIFIED["limits_unknown"], "reason": None},
            {**QUALIFIED, "qualified": "true"},                            # qualified must be a boolean
            {**QUALIFIED, "qualified": 1},
            {**UNQUALIFIED["cpu_below_minimum"], "reason": "too_slow"},    # unknown reason
            {**QUALIFIED, "extra": 1},                                     # additionalProperties false
            {k: v for k, v in QUALIFIED.items() if k != "cpus"},          # every member is required
            {**QUALIFIED, "cpus": "2"},
            {**QUALIFIED, "cpus": -1},
            {**QUALIFIED, "memory_bytes": 4.5},
            {**QUALIFIED, "memory_bytes": True},
            "unqualified",
        ]
        for value in bad:
            with self.subTest(value=value):
                with self.assertRaises(ProtocolError):
                    validate("spaceGuardReport", {**OK, "signal_bound": value})
                self.cache.remember_space_report("machine-a", {**OK, "signal_bound": UNQUALIFIED["limits_unknown"]})
                self.assertFalse(self.cache.remember_space_report("machine-a", {**OK, "signal_bound": value}))
                self.assertIsNone(self.cache.space_report("machine-a"), "a malformed member drops what was kept, as any malformed field does")

    def test_the_machines_overview_carries_it(self) -> None:
        self.cache.remember_space_report("machine-a", {**OK, "signal_bound": UNQUALIFIED["memory_below_minimum"]})
        sections = AdminMachineSections()
        sections.machine_controller = lambda: SimpleNamespace(project_cache=self.cache)      # type: ignore[assignment]
        guard = sections._space_guard_of("machine-a") or {}
        self.assertEqual(UNQUALIFIED["memory_below_minimum"], guard.get("signal_bound"))
        self.assertEqual("ok", guard.get("state"))


if __name__ == "__main__":
    unittest.main()
