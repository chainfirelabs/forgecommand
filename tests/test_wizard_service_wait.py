"""the wizard waits for the model host's own report of a service for the endpoint, and probes the endpoint with the existing `model observe` before it binds anything.

Fake command runner and fake clock: nothing is contacted, nothing runs.  The enrollment test uses a scratch controller database.
"""
from __future__ import annotations

import io
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_wizard_enroll import Clock
from tests.test_fc46g_wizard_remote import INPUTS, RemoteRunner
from tests.test_setup_wizard_fleet import outcome
from tests.worker_world import AuthorityWorld, good_report

SERVICE = {"name": "model-a", "unit": "model-a.service", "scope": "user", "endpoint": "local-1", "active": "active"}
OTHER_ENDPOINT = {"name": "model-b", "unit": "model-b.service", "scope": "user", "endpoint": "other-endpoint", "active": "active"}
SERVED = {"endpoint_id": "local-1", "status": "UNCHANGED", "observed": {"served_model_id": "example-model"}, "problems": []}


class WaitRunner(RemoteRunner):
    """The machine's report shows ``services`` only from the ``appear_after``-th ``machine show`` on (the grant check reads it once first)."""

    def __init__(self, home: str, *, appear_after: int = 0, interrupt_at: int | None = None, fresh_after: int = 0) -> None:
        super().__init__(home=home)
        self.appear_after, self.interrupt_at, self.shows, self.fresh_after = appear_after, interrupt_at, 0, fresh_after
        self.fresh_report_at = self.last_report_at              # from the ``fresh_after``-th ``machine show`` on the report is this one; before it, ``stale_report_at``
        self.stale_report_at: object = "2029-12-31T23:59:00+00:00"
        self.final = list(self.services)
        self.services = []

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        if list(args)[:2] == ["machine", "show"]:
            self.shows += 1
            if self.interrupt_at is not None and self.shows >= self.interrupt_at:
                raise KeyboardInterrupt
            self.services = self.final if self.shows > 1 + self.appear_after else []
            self.last_report_at = self.fresh_report_at if self.shows > 1 + self.fresh_after else self.stale_report_at
        return super().capture(args, secret=secret, answer_yes=answer_yes, as_json=as_json)


class WizardCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.home = str(self.root / "home")
        self.clock = Clock()

    def go(self, runner: RemoteRunner, *, confirm: bool = True) -> tuple[int, str, list[str]]:
        out, asked = io.StringIO(), []

        def reply(prompt: str) -> str:
            asked.append(prompt)
            if "Type yes" in prompt:
                return "yes"
            if "Choose" in prompt:
                return "3"
            for words, answer in (("Fleet", "fleet-1"), ("deployment", "deployment-1"), ("short name for", "local-1"), ("network address", "192.168.1.20"), ("machine ID", "example-machine")):
                if words in prompt:
                    return answer
            return ""
        steps = [step for step in steps_module.fleet_steps(clock=self.clock, sleep=self.clock.sleep) if step.name == "qualification"]
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root / "s", runner=runner,
                             answers=sw.Answers(confirmations={"qualification": confirm}, inputs=INPUTS), interactive=False)
        return sw.run_wizard(session), out.getvalue(), asked

    @staticmethod
    def of(runner: RemoteRunner, *prefix: str) -> list[list[str]]:
        return [command for command in runner.argv if command[: len(prefix)] == list(prefix)]


class ServiceWaitTests(WizardCase):
    def test_a_report_that_is_already_there_passes_at_once_and_its_name_is_bound(self) -> None:
        runner = WaitRunner(self.home)
        start = self.clock.now
        code, text, _ = self.go(runner)
        self.assertEqual(start, self.clock.now)                         # no waiting
        self.assertIn("reports the service 'model-a' for 'local-1'", text)
        applies = [c for c in self.of(runner, "setup", "endpoint", "telemetry") if "--confirm" in c]
        self.assertEqual("model-a", applies[0][applies[0].index("--service") + 1])
        runs = self.of(runner, "qualification", "run")
        self.assertEqual("model-a", runs[0][runs[0].index("--machine-service") + 1])

    def test_a_report_that_arrives_after_some_polls_is_waited_for_and_says_what_to_look_for(self) -> None:
        runner = WaitRunner(self.home, appear_after=40)                 # 40 polls of 2 seconds: past one 60 second note
        start = self.clock.now
        code, text, _ = self.go(runner)
        self.assertGreater(self.clock.now - start, 60)
        self.assertEqual(41, runner.shows - 1)
        self.assertIn("forgecommand-worker setup", text)
        self.assertIn("worker started", text)
        self.assertIn("Still waiting for a report", text)
        self.assertIn("reports the service 'model-a'", text)
        self.assertEqual(1, len(self.of(runner, "qualification", "run")))

    def test_no_report_by_the_deadline_is_refused_in_plain_words_and_nothing_is_bound(self) -> None:
        runner = WaitRunner(self.home, appear_after=10 ** 6)
        start = self.clock.now
        code, text, _ = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertGreaterEqual(self.clock.now - start, steps_module._SERVICE_WAIT_SECONDS)
        self.assertIn("within 15 minutes", text)
        self.assertIn("services.json", text)
        self.assertIn("choose retry", text)
        self.assertEqual([], self.of(runner, "model", "observe"))
        self.assertEqual([], [c for c in self.of(runner, "setup", "endpoint", "telemetry") if "--confirm" in c])
        self.assertEqual([], self.of(runner, "qualification", "run"))

    def test_two_services_for_the_endpoint_fail_closed_but_other_endpoints_do_not_count(self) -> None:
        runner = WaitRunner(self.home)
        runner.final = [SERVICE, {**SERVICE, "name": "model-c", "unit": "model-c.service"}]
        code, text, _ = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("reports 2 services", text)
        self.assertEqual([], self.of(runner, "qualification", "run"))
        quiet = WaitRunner(self.home)
        quiet.final = [OTHER_ENDPOINT, SERVICE]
        code, text, _ = self.go(quiet)
        self.assertEqual(1, len(self.of(quiet, "qualification", "run")), text)

    def test_only_a_service_for_another_endpoint_keeps_waiting(self) -> None:
        runner = WaitRunner(self.home)
        runner.final = [OTHER_ENDPOINT]
        code, text, _ = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("within 15 minutes", text)

    def test_an_unusable_service_name_fails_closed(self) -> None:
        runner = WaitRunner(self.home)
        runner.final = [{**SERVICE, "name": "Bad Name"}]
        code, text, _ = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("name is not usable", text)
        self.assertEqual([], self.of(runner, "qualification", "run"))

    def test_an_unreadable_machine_record_three_times_stops_the_wait(self) -> None:
        runner = WaitRunner(self.home)
        original = runner.capture
        shows = []

        def capture(args: Sequence[str], **kwargs: object) -> sw.CommandOutcome:
            if list(args)[:2] == ["machine", "show"]:
                shows.append(1)
                if len(shows) > 1:
                    return outcome(1, {"error": {"code": "X", "message": "unreadable"}})
            return original(args, **kwargs)        # type: ignore[arg-type]
        runner.capture = capture                   # type: ignore[method-assign]
        runner.final = []
        code, text, _ = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("three times in a row", text)

    def test_ctrl_c_during_the_wait_leaves_the_resume_line_and_binds_nothing(self) -> None:
        runner = WaitRunner(self.home, appear_after=10 ** 6, interrupt_at=5)
        code, text, _ = self.go(runner)
        self.assertEqual(sw.EXIT_INTERRUPTED, code)
        self.assertIn("setup wizard --resume", text)
        self.assertIn("Stopped waiting", text)
        self.assertEqual([], self.of(runner, "qualification", "run"))

    def test_no_service_name_is_asked_for_any_more(self) -> None:
        runner = WaitRunner(self.home)
        out, asked = io.StringIO(), []

        def reply(prompt: str) -> str:
            asked.append(prompt)
            return "no" if "(recommended)" in prompt else "yes" if "Type yes" in prompt else "3" if "Choose" in prompt else "example-machine" if "machine" in prompt.lower() and "name" in prompt.lower() else ""
        steps = [step for step in steps_module.fleet_steps(clock=self.clock, sleep=self.clock.sleep) if step.name == "qualification"]
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root / "s", runner=runner, interactive=True, read_line=reply)
        sw.run_wizard(session)
        self.assertEqual(1, len(self.of(runner, "qualification", "run")), out.getvalue())
        self.assertEqual([], [prompt for prompt in asked if "service name" in prompt.lower()])
        self.assertNotIn("machine_service", Path(steps_module.__file__).read_text(encoding="utf-8"))


class FreshReportTests(WizardCase):
    """FC-44j2c: only a report the controller received after the telemetry grant counts."""

    def test_a_stale_report_is_not_used_and_the_next_fresh_one_is(self) -> None:
        runner = WaitRunner(self.home, fresh_after=5)                   # the report names the service all along, but is older than the grant for the first polls
        start = self.clock.now
        code, text, _ = self.go(runner)
        self.assertGreater(self.clock.now - start, 0)
        self.assertEqual(6, runner.shows - 1)
        self.assertEqual(1, text.count("is older than the telemetry grant"))        # said once, not at every poll
        self.assertIn("waiting for the machine's next report", text)
        self.assertIn("about every minute", text)
        self.assertIn("reports the service 'model-a'", text)
        self.assertEqual(1, len(self.of(runner, "qualification", "run")), text)

    def test_only_a_stale_report_until_the_deadline_is_refused_and_nothing_is_bound(self) -> None:
        runner = WaitRunner(self.home, fresh_after=10 ** 6)
        start = self.clock.now
        code, text, _ = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertGreaterEqual(self.clock.now - start, steps_module._SERVICE_WAIT_SECONDS)
        self.assertIn("within 15 minutes", text)
        self.assertIn("older than the telemetry grant", text)
        self.assertIn("choose retry", text)
        self.assertEqual(1, text.count("is older than the telemetry grant ("))
        self.assertEqual([], self.of(runner, "model", "observe"))
        self.assertEqual([], self.of(runner, "qualification", "run"))

    def test_a_report_in_the_same_second_as_the_grant_is_not_fresh(self) -> None:
        runner = WaitRunner(self.home)
        runner.last_report_at = runner.fresh_report_at = runner.granted_at
        runner.stale_report_at = runner.granted_at
        code, text, _ = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("within 15 minutes", text)
        self.assertEqual([], self.of(runner, "qualification", "run"))
        later = WaitRunner(self.home)
        later.fresh_report_at = "2030-01-01T00:00:01+00:00"             # one second later is fresh
        self.clock.now = 1000.0
        code, text, _ = self.go(later)
        self.assertEqual(1, len(self.of(later, "qualification", "run")), text)

    def test_the_comparison_is_of_times_not_of_text(self) -> None:
        runner = WaitRunner(self.home)
        runner.granted_at = "2030-01-01T02:00:00+02:00"                 # 00:00 UTC
        runner.fresh_report_at = "2030-01-01T00:00:30+00:00"            # later as a time, earlier as text
        code, text, _ = self.go(runner)
        self.assertEqual(1, len(self.of(runner, "qualification", "run")), text)

    def test_no_grant_or_a_grant_for_another_endpoint_during_the_wait_is_refused(self) -> None:
        for case in ("none", "other"):
            runner = WaitRunner(self.home)
            original = runner.capture
            shows: list[int] = []

            def capture(args: Sequence[str], _original=original, _case=case, **kwargs: object) -> sw.CommandOutcome:
                if list(args)[:2] == ["machine", "show"]:
                    shows.append(1)
                    if len(shows) > 1:                                  # the grant check passes; the grant is gone by the wait
                        answer = _original(args, **kwargs)              # type: ignore[arg-type]
                        detail = dict(answer.data["enrollment"])
                        detail["telemetry_grant"] = None if _case == "none" else {**detail["telemetry_grant"], "endpoint_id": "other-endpoint"}
                        return outcome(0, {"enrollment": detail})
                return _original(args, **kwargs)                        # type: ignore[arg-type]
            runner.capture = capture                                    # type: ignore[method-assign]
            self.clock.now = 1000.0
            code, text, _ = self.go(runner)
            self.assertNotEqual(0, code, case)
            self.assertIn("shows no telemetry grant", text)
            self.assertIn("machine telemetry-grant", text)
            self.assertIn("choose retry", text)
            self.assertEqual([], self.of(runner, "qualification", "run"))

    def test_a_time_that_cannot_be_read_is_never_used(self) -> None:
        for field, value in (("granted", "not a time"), ("granted", None), ("granted", "2030-01-01T00:00:00"), ("granted", 5),
                             ("report", "not a time"), ("report", "2030-01-01T00:01:00"), ("report", 7)):
            runner = WaitRunner(self.home)
            if field == "granted":
                runner.granted_at = value
            else:
                runner.fresh_report_at = runner.stale_report_at = runner.last_report_at = value
            self.clock.now = 1000.0
            code, text, _ = self.go(runner)
            self.assertNotEqual(0, code, (field, value))
            self.assertIn("three times in a row", text)                  # counted like an unreadable answer: it stops early, it never passes
            self.assertEqual([], self.of(runner, "qualification", "run"), (field, value))

    def test_a_machine_that_has_not_reported_yet_just_keeps_the_wizard_waiting(self) -> None:
        runner = WaitRunner(self.home)
        runner.fresh_report_at = runner.stale_report_at = runner.last_report_at = None
        code, text, _ = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("within 15 minutes", text)
        self.assertNotIn("three times in a row", text)
        self.assertNotIn("is older than the telemetry grant", text)


class ProbeTests(WizardCase):
    """The probe runs after the report and before anything is bound."""

    def test_a_server_that_serves_the_configured_model_passes_before_the_binding_plan(self) -> None:
        for answer in (outcome(1, {"endpoint_id": "local-1", "status": "UNOBSERVABLE", "observed": None, "problems": [{"source": "harness", "reason": "declares no harness"}]}),
                       outcome(0, SERVED)):
            runner = WaitRunner(self.home)
            runner.observe = answer
            code, text, _ = self.go(runner)
            probes = self.of(runner, "model", "observe")
            self.assertEqual(1, len(probes))
            self.assertEqual(["model", "observe", "--endpoint", "local-1", "--model=example-model"], probes[0])
            self.assertIn("it serves 'example-model'", text)
            first_plan = runner.argv.index(self.of(runner, "setup", "endpoint", "telemetry")[0])
            self.assertLess(runner.argv.index(probes[0]), first_plan)
            self.assertEqual(1, len(self.of(runner, "qualification", "run")), text)
            self.clock.now = 1000.0

    def test_a_different_served_model_is_refused(self) -> None:
        runner = WaitRunner(self.home)
        runner.observe = outcome(1, {"endpoint_id": "local-1", "status": "CHANGED", "observed": {"served_model_id": "another-model"}, "problems": []})
        code, text, _ = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("could not confirm", text)
        self.assertIn("the controller must reach the same model", text)
        self.assertIn("choose retry", text)
        self.assertEqual([], self.of(runner, "setup", "endpoint", "telemetry"))
        self.assertEqual([], self.of(runner, "qualification", "run"))

    def test_a_model_the_catalog_does_not_list_is_refused_with_the_commands_reason(self) -> None:
        runner = WaitRunner(self.home)
        runner.observe = outcome(1, {"endpoint_id": "local-1", "status": "UNOBSERVABLE", "observed": None,
                                     "problems": [{"source": "catalog", "reason": "--model 'example-model' is not in the server's catalog (other-model)"}, {"source": "harness", "reason": "x"}]})
        code, text, _ = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("is not in the server's catalog", text)
        self.assertEqual([], self.of(runner, "setup", "endpoint", "telemetry"))

    def test_an_unreachable_or_unreadable_answer_is_refused(self) -> None:
        for answer in (outcome(1, {"endpoint_id": "local-1", "status": "UNOBSERVABLE", "observed": None, "problems": [{"source": "catalog", "reason": "the server did not answer"}]}),
                       outcome(1, {"error": {"code": "ENDPOINT_NOT_CONFIGURED", "message": "Endpoint 'local-1' is not configured."}}),
                       outcome(1, None), outcome(0, {"status": "UNCHANGED"}), outcome(0, {"endpoint_id": "local-1", "problems": "none"})):
            runner = WaitRunner(self.home)
            runner.observe = answer
            code, text, _ = self.go(runner)
            self.assertNotEqual(0, code, answer)
            self.assertEqual([], self.of(runner, "setup", "endpoint", "telemetry"), text)
            self.assertEqual([], self.of(runner, "qualification", "run"))
            self.clock.now = 1000.0

    def test_an_endpoint_row_without_a_served_model_is_refused_before_any_probe(self) -> None:
        runner = WaitRunner(self.home)
        original = runner.capture

        def capture(args: Sequence[str], **kwargs: object) -> sw.CommandOutcome:
            if list(args)[:3] == ["setup", "endpoint", "list"]:
                return outcome(0, {"endpoints": [{"endpoint_id": "local-1", "url": runner.url}]})
            return original(args, **kwargs)        # type: ignore[arg-type]
        runner.capture = capture                   # type: ignore[method-assign]
        code, text, _ = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("does not name the model", text)
        self.assertEqual([], self.of(runner, "model", "observe"))


class MachineShowServicesTests(AuthorityWorld):
    def test_machine_show_carries_the_services_the_machine_last_reported(self) -> None:
        self.enroll()
        self.assertEqual([], self.enrollment.machine("example-machine")["services"])         # none reported yet
        service = {"name": "model-a", "unit": "model-a.service", "scope": "user", "endpoint": "local-model", "active": "active", "main_pid": 1, "since": None, "restarts": 0}
        self.enrollment.record_report("example-machine", good_report(services=[service]))
        self.assertEqual([service], self.enrollment.machine("example-machine")["services"])
        self.enrollment.record_report("example-machine", good_report())
        self.assertEqual([], self.enrollment.machine("example-machine")["services"])


if __name__ == "__main__":
    unittest.main()
