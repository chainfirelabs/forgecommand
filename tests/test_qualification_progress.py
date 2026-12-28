"""F-050 and F-055: a restarting model server is waited for, within a bound, and `qualification run` says what it is doing.

Everything here is deterministic: the model server is a loopback fake (or a fake HTTP seam that refuses first), the clock and the sleep are a
fake pair that advances time without waiting, and the worker is the fixture worker.  No real model, service or unit is touched.
"""
from __future__ import annotations

import io
import json
import os
import unittest
from dataclasses import replace
from unittest.mock import patch

from forgecommand import cli, qualification_run as run
from tests import test_qualification_run as base
from tests.test_qualification_activate import Tty
from tests.test_qualification_run import ENDPOINT, FLEET, RunWorld, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)

UNIT_COMMAND = "systemctl --user status model-server.service"


class FakeClock:
    """Time that only moves when something sleeps, so a 2 minute wait takes no real time."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class Flaky:
    """An HTTP seam that fails the first ``failures`` calls to a path, then talks to the real loopback fake server."""

    def __init__(self, failures: dict[str, list[BaseException]] | None = None, always: BaseException | None = None) -> None:
        self.failures = {key: list(value) for key, value in (failures or {}).items()}
        self.always = always
        self.calls: list[tuple[str, str]] = []

    def __call__(self, method: str, url: str, body, timeout: float):
        self.calls.append((method, url))
        if self.always is not None:
            raise self.always
        pending = self.failures.get(method, [])
        if pending:
            raise pending.pop(0)
        return run.default_http(method, url, body, timeout)


class WaitTests(RunWorld):
    def attempt(self, http, **overrides):
        self.import_fleet()
        clock = FakeClock()
        status, summary = self.run_quick(request={"roles": ["verification"], **overrides.pop("request", {})}, http=http, monotonic=clock.monotonic, sleep=clock.sleep, **overrides)
        return status, summary, clock

    def case(self, summary: dict, case_id: str) -> dict:
        return next(item for item in self.evidence(summary)["cases"] if item["id"] == case_id)

    def test_a_catalog_that_refuses_twice_then_answers_passes_and_the_wait_is_recorded(self) -> None:
        http = Flaky({"GET": [ConnectionRefusedError(111, "refused"), ConnectionRefusedError(111, "refused")]})
        status, summary, clock = self.attempt(http)
        self.assertEqual(0, status, summary)
        c1 = self.case(summary, "C1")
        self.assertEqual("PASS", c1["result"])
        wait = c1["details"]["endpoint_wait"]
        self.assertEqual({"outcome": "answered", "waited_seconds": 10, "attempts": 3, "first_error": "ConnectionRefusedError"}, {key: wait[key] for key in ("outcome", "waited_seconds", "attempts", "first_error")})
        self.assertIn("waited 10 s, then it answered", wait["note"])
        self.assertIn("not answering (restarting?)", wait["note"])
        self.assertEqual([5.0, 5.0], [seconds for seconds in clock.slept if seconds])  # the other sleeps are the case poll (0.0)
        self.assertIn(wait["note"], summary["notes"])  # the operator sees it in the result as well
        self.assertEqual(3, sum(1 for method, _ in http.calls if method == "GET"))

    def test_a_completion_that_is_reset_or_times_out_is_tried_again_and_its_latency_is_the_answering_attempt_only(self) -> None:
        http = Flaky({"POST": [ConnectionResetError(104, "reset"), TimeoutError("timed out")]})
        status, summary, _clock = self.attempt(http)
        self.assertEqual(0, status, summary)
        c2 = self.case(summary, "C2")
        self.assertEqual("PASS", c2["result"])
        self.assertEqual("answered", c2["details"]["endpoint_wait"]["outcome"])
        self.assertEqual("ConnectionResetError", c2["details"]["endpoint_wait"]["first_error"])
        self.assertEqual(0, c2["details"]["latency_ms"])  # 10 s of waiting is not the model's latency

    def test_a_server_that_never_answers_fails_after_the_bound_with_the_plain_message_naming_the_unit(self) -> None:
        http = Flaky(always=ConnectionRefusedError(111, "refused"))
        worker = base.FakeWorker()
        status, summary, clock = self.attempt(http, worker=worker)
        self.assertEqual(1, status)
        c1 = self.case(summary, "C1")
        self.assertEqual("FAIL", c1["result"])
        self.assertEqual(f"the model server did not answer for 2 minutes; check that it is running: {UNIT_COMMAND}", c1["reason"])
        wait = c1["details"]["endpoint_wait"]
        self.assertEqual("gave_up", wait["outcome"])
        self.assertEqual(120, wait["waited_seconds"])
        self.assertEqual(240.0, sum(clock.slept))  # bounded: each of the two cases waits 24 times 5 s, then stops
        self.assertEqual(50, len(http.calls))
        self.assertEqual([], worker.played)
        self.assertTrue(all("skipped" in reason for reason in summary["roles"]["failed"].values()))
        self.assertEqual("FAIL", self.case(summary, "C2")["result"])  # the completion case gets its own bounded wait, and fails the same way

    def test_a_system_unit_is_named_without_the_user_flag_and_a_timeout_counts_as_not_answering(self) -> None:
        http = Flaky(always=TimeoutError("timed out"))
        _status, summary, _clock = self.attempt(http, request={"system_service": True})
        self.assertIn("check that it is running: systemctl status model-server.service", self.case(summary, "C1")["reason"])

    def test_a_wrong_model_answers_at_once_with_no_retries(self) -> None:
        self.server.models = ["example-model", "another-model"]
        http = Flaky()
        status, summary, clock = self.attempt(http)
        self.assertEqual(1, status)
        c1 = self.case(summary, "C1")
        self.assertEqual("FAIL", c1["result"])
        self.assertIn("not exactly the served model", c1["reason"])
        self.assertNotIn("endpoint_wait", c1["details"])
        self.assertEqual([], clock.slept)
        self.assertEqual(1, sum(1 for method, _ in http.calls if method == "GET"))

    def test_a_bad_answer_or_an_error_status_fails_at_once_with_no_retries(self) -> None:
        for label, mutate, case_id in (("wrong completion", lambda: setattr(self.server, "reply", "sure, here you go"), "C2"),
                                       ("server error", lambda: setattr(self.server, "status", 500), "C1")):
            with self.subTest(label):
                self.setUp()
                mutate()
                http = Flaky()
                _status, summary, clock = self.attempt(http)
                self.assertEqual("FAIL", self.case(summary, case_id)["result"])
                self.assertEqual([], clock.slept)
                self.assertNotIn("endpoint_wait", self.case(summary, case_id)["details"])

    def test_a_non_connection_failure_is_not_retried(self) -> None:
        http = Flaky(always=ValueError("garbled"))
        _status, summary, clock = self.attempt(http)
        self.assertIn("ValueError", self.case(summary, "C1")["reason"])
        self.assertEqual([], clock.slept)

    def test_a_stopped_run_does_not_keep_waiting(self) -> None:
        self.import_fleet()
        http = Flaky(always=ConnectionRefusedError(111, "refused"))
        clock = FakeClock()
        stops = iter([False, False, True])
        with self.assertRaises(run.RunCanceled):
            self.run_quick(request={"roles": ["verification"]}, http=http, monotonic=clock.monotonic, sleep=clock.sleep, should_cancel=lambda: next(stops, True))
        self.assertLess(len(http.calls), 5)


class ProgressTests(RunWorld):
    def capture(self, **overrides) -> tuple[list[str], dict]:
        self.import_fleet()
        lines: list[str] = []
        status, summary = self.run_quick(request={"roles": ["implementation", "verification"]}, on_progress=run.terminal_progress(lines.append), **{"monotonic": self.measurable_monotonic(), **overrides})
        self.assertEqual(0, status, summary)
        return lines, summary

    def test_every_case_prints_when_it_starts_and_when_it_finishes_in_order(self) -> None:
        lines, _summary = self.capture()
        self.assertEqual("Checking the model list…", lines[0])
        self.assertRegex(lines[1], r"^model list: ok \(\d+\.\d s\)$")
        self.assertEqual("Asking the model for a short test answer…", lines[2])
        self.assertRegex(lines[3], r"^completion: ok \(\d+\.\d s\)$")
        self.assertRegex(lines[4], r"^The short request took \d+\.\d s\. The remaining cases are expected to take about .*a rough guess.*time limit\.$")
        self.assertEqual("implementation: running (up to 2 min)…", lines[5])
        self.assertRegex(lines[6], r"^implementation: passed \(\d+(\.\d)? s\)$")
        self.assertEqual("verification: running (up to 2 min)…", lines[7])
        self.assertRegex(lines[8], r"^verification: passed \(")
        self.assertEqual("All roles' cases are done. Checking the model server's health over the run…", lines[9])
        self.assertRegex(lines[10], r"^The health check finished \(\d+ s\)\.$")
        self.assertEqual(11, len(lines))

    def test_a_failed_case_says_why_on_one_line(self) -> None:
        self.server.reply = "sure, here you go"
        self.import_fleet()
        lines: list[str] = []
        self.run_quick(request={"roles": ["verification"]}, on_progress=run.terminal_progress(lines.append))
        self.assertTrue(any(line.startswith("completion: failed (the completion returned") for line in lines), lines)
        self.assertTrue(any(line.startswith("verification: failed (skipped:") for line in lines), lines)
        self.assertTrue(all("\n" not in line for line in lines))

    def test_a_wait_is_reported_when_it_starts_and_again_when_the_server_answers(self) -> None:
        self.import_fleet()
        lines: list[str] = []
        clock = FakeClock()
        http = Flaky({"GET": [ConnectionRefusedError(111, "refused")] * 8})
        self.run_quick(request={"roles": ["verification"]}, http=http, monotonic=clock.monotonic, sleep=clock.sleep, on_progress=run.terminal_progress(lines.append))
        self.assertIn("The model server was not answering (it may be restarting); waiting up to 2 minutes…", lines)
        self.assertIn("Still waiting for the model server (30 s so far)…", lines)
        self.assertIn("the model server was not answering (restarting?); waited 40 s, then it answered", lines)
        self.assertRegex("\n".join(lines), r"model list: ok")

    def test_a_faulty_callback_never_changes_the_run(self) -> None:
        self.import_fleet()

        def broken(_event: dict) -> None:
            raise RuntimeError("terminal gone")

        status, summary = self.run_quick(request={"roles": ["verification"]}, on_progress=broken)
        self.assertEqual(0, status, summary)

    def test_the_seconds_wording(self) -> None:
        self.assertEqual("0.1 s", run.seconds_words(0.1))
        self.assertEqual("56 s", run.seconds_words(56.2))
        self.assertEqual("2 min 5 s", run.seconds_words(125))
        self.assertEqual("3 min", run.seconds_words(180))


class RequalifierSinkTests(unittest.TestCase):
    def test_the_job_hands_its_own_endpoints_case_events_to_the_sink_and_survives_a_broken_sink(self) -> None:
        from forgecommand import fleet_requalify as fr
        seen: list[dict] = []
        requalifier = fr.FleetRequalifier(lambda: object(), progress_sink=seen.append)
        seams = requalifier._seams(object(), "job", [], {"endpoint_id": "one"})
        seams.on_progress({"event": "case_started", "endpoint_id": "one", "label": "model list"})
        seams.on_progress({"event": "case_started", "endpoint_id": "two", "label": "model list"})  # another model's event is not this job step's
        self.assertEqual(["one"], [event["endpoint_id"] for event in seen])

        def broken(_event: dict) -> None:
            raise RuntimeError("terminal gone")

        quiet = fr.FleetRequalifier(lambda: object(), progress_sink=broken)._seams(object(), "job", [], {"endpoint_id": "one"})
        quiet.on_progress({"event": "case_started", "endpoint_id": "one"})  # does not raise


class CliProgressTests(RunWorld):
    def argv(self) -> list[str]:
        return ["--root", str(self.root), "qualification", "run", "--endpoint", ENDPOINT, "--fleet-id", FLEET, "--service-unit", "model-server.service",
                "--roles", "implementation", "verification", "--actor", base.ACTOR, "--reason", "quick requalification"]

    def run_cli(self, *, tty: bool, output: str, extra: tuple[str, ...] = ()) -> tuple[int, str, str]:
        self.import_fleet()
        out, err = (Tty() if tty else io.StringIO()), io.StringIO()
        seams = self.seams()
        real_execute = run.execute

        def execute(request, passed=None):  # the CLI hands over its progress callback; everything else is this test's fake world
            return real_execute(request, replace(seams, on_progress=getattr(passed, "on_progress", None)))

        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": output}), patch("sys.stdout", out), patch("sys.stderr", err), \
                patch("sys.stdin", Tty() if tty else io.StringIO()), patch.object(run, "execute", execute):
            status = cli.main(self.argv() + list(extra))
        return status, out.getvalue(), err.getvalue()

    def test_an_interactive_terminal_gets_the_lines_on_stderr_in_order(self) -> None:
        status, out, err = self.run_cli(tty=True, output="plain")
        self.assertEqual(cli.EXIT_OK, status)
        order = ["Checking the model list…", "model list: ok", "Asking the model for a short test answer…", "completion: ok",
                 "implementation: running (up to 2 min)…", "implementation: passed", "verification: running (up to 2 min)…", "verification: passed"]
        positions = [err.index(item) for item in order]
        self.assertEqual(sorted(positions), positions)
        for item in order:
            self.assertNotIn(item, out)  # the progress is on stderr only

    def test_json_mode_prints_no_progress_and_the_result_is_unchanged(self) -> None:
        status, out, err = self.run_cli(tty=True, output="json")
        self.assertEqual(cli.EXIT_OK, status)
        for text in ("Checking the model list", "running…", "passed ("):
            self.assertNotIn(text, err)
        result = json.loads(out)
        self.assertEqual("PASS", result["result"])
        self.assertEqual(["implementation", "verification"], result["roles"]["passed"])

    def test_a_non_interactive_run_prints_no_progress(self) -> None:
        status, _out, err = self.run_cli(tty=False, output="plain")
        self.assertEqual(cli.EXIT_OK, status)
        for text in ("Checking the model list", "running…", "passed ("):
            self.assertNotIn(text, err)

    def test_progress_lines_prints_the_lines_without_a_terminal_and_leaves_stdout_alone(self) -> None:
        status, out, err = self.run_cli(tty=False, output="plain", extra=("--progress-lines",))
        self.assertEqual(cli.EXIT_OK, status)
        for text in ("Checking the model list…", "model list: ok", "implementation: running (up to 2 min)…", "verification: passed"):
            self.assertIn(text, err)
            self.assertNotIn(text, out)
        self.assertIn("PASS", out)      # the result is still on stdout

    def test_json_output_still_turns_progress_lines_off(self) -> None:
        status, out, err = self.run_cli(tty=False, output="json", extra=("--progress-lines",))
        self.assertEqual(cli.EXIT_OK, status)
        for text in ("Checking the model list", "running…", "passed ("):
            self.assertNotIn(text, err)
        self.assertEqual("PASS", json.loads(out)["result"])


if __name__ == "__main__":
    unittest.main()
