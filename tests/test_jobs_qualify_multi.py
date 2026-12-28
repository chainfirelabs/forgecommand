"""FC-31.4: qualify a connection for several jobs at once, at the command line and through the ``jobs.qualify`` intent.

* ``forgecommand jobs qualify CONNECTION JOB [JOB ...]`` and ``--all-needed``: one run after another, each outcome printed as it finishes, one failure does not stop the others, exit 0 only
  when every job passed; an unknown job is refused before anything runs; the one-job form is the one it has always been.
* ``jobs.qualify`` with ``jobs`` (1 to 4 distinct jobs) or ``job`` (exactly one of the two): every refusal is judged for every job before any run starts; the runs are queued one after
  another in the background; the facts and the Jobs panel show each job's state.
* The Status page rows carry what the "Qualify..." menu needs, for an agent command-line connection only.

The fake tool doubles only: no tool is started and no cloud route is called.
"""
from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from forgecommand import job_intents, jobs_cli
from forgecommand.intents import IntentForbidden, IntentInvalid
from forgecommand.job_qualification import CaseResult
from forgecommand.structured_agents import StructuredAgentUnavailable
from tests import fast_fixtures, job_world
from tests.test_job_intents import JobIntentWorld
from tests.test_job_status import JobStatusWorld
from tests.test_models_jobs_cli import ModelsJobsWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def documents(text: str) -> list[dict]:
    """Every JSON document a command printed, in order."""
    decoder, found, index = json.JSONDecoder(), [], 0
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        value, index = decoder.raw_decode(text, index)
        found.append(value)
    return found


class Recorder:
    """Stands in for the job's cases: records which job was asked, in what order, and answers from a table."""

    def __init__(self, outcomes: dict[str, object] | None = None) -> None:
        self.calls: list[str] = []
        self.outcomes = outcomes or {}
        self.busy = 0
        self.overlap = False

    def __call__(self, job, adapter, **kwargs):
        self.busy += 1
        self.overlap = self.overlap or self.busy > 1            # a second job started before the first one finished
        try:
            self.calls.append(job)
            outcome = self.outcomes.get(job, True)
            if isinstance(outcome, Exception):
                raise outcome
            return [CaseResult("synthetic", bool(outcome), None if outcome else "the answer was wrong")]
        finally:
            self.busy -= 1


class CliWorld(ModelsJobsWorld):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(0, self.add_tool()[0])
        self.turn_cloud_on()

    def run_cli(self, recorder: Recorder, *args: str, **kwargs):
        with patch.object(jobs_cli.jq, "run_job_cases", recorder), patch("forgecommand.job_routes.JobRoutes._adapter", lambda self, *a, **k: (object(), "example-model", {})):
            return self.cli(*args, **kwargs)

    def rows(self) -> list[tuple[str, str, str]]:
        return [(row["connection_id"], row["job"], row["result"]) for row in self.db.query("SELECT connection_id,job,result FROM job_qualifications ORDER BY qualification_id")]


class CliSeveralJobs(CliWorld):
    def test_two_jobs_run_one_after_another_and_both_outcomes_are_printed(self) -> None:
        recorder = Recorder()
        code, out, err = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "reviewer", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual(["planner", "reviewer"], recorder.calls)
        self.assertFalse(recorder.overlap)
        found = documents(out)
        self.assertEqual([("planner", "QUALIFIED", "1 of 2"), ("reviewer", "QUALIFIED", "2 of 2")], [(item["job"], item["status"], item["step"]) for item in found[:2]])
        self.assertEqual({"status": "ALL_QUALIFIED", "connection_id": "tool-one", "outcomes": [{"job": "planner", "status": "QUALIFIED"}, {"job": "reviewer", "status": "QUALIFIED"}]}, found[2])
        self.assertEqual([("tool-one", "planner", "PASS"), ("tool-one", "reviewer", "PASS")], self.rows())

    def test_the_plain_output_names_each_job_as_it_finishes_and_ends_with_one_line_for_each(self) -> None:
        code, out, err = self.run_cli(Recorder(), "jobs", "qualify", "tool-one", "planner", "reviewer", "--yes", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Job 1 of 2, planner: Qualified.", out)
        self.assertIn("Job 2 of 2, reviewer: Qualified.", out)
        self.assertIn("Every job passed.", out)
        self.assertLess(out.index("Job 1 of 2"), out.index("Job 2 of 2"))

    def test_one_failure_does_not_stop_the_others_and_the_exit_status_is_not_zero(self) -> None:
        recorder = Recorder({"planner": False})
        code, out, err = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "reviewer", "answerer", "--yes")
        self.assertEqual(1, code, out + err)
        self.assertEqual(["planner", "reviewer", "answerer"], recorder.calls)
        found = documents(out)
        self.assertEqual(["NOT_QUALIFIED", "QUALIFIED", "QUALIFIED", "SOME_NOT_QUALIFIED"], [item["status"] for item in found])
        self.assertEqual([("tool-one", "planner", "FAIL"), ("tool-one", "reviewer", "PASS"), ("tool-one", "answerer", "PASS")], self.rows())

    def test_a_tool_that_cannot_be_asked_records_nothing_for_that_job_and_the_rest_still_run(self) -> None:
        recorder = Recorder({"planner": StructuredAgentUnavailable("the tool did not answer")})
        code, out, err = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "reviewer", "--yes")
        self.assertEqual(1, code, out + err)
        found = documents(out)
        self.assertEqual("NOT_RUN", found[0]["status"])
        self.assertIn("Nothing was recorded", found[0]["message"])
        self.assertEqual(["NOT_RUN", "QUALIFIED", "SOME_NOT_QUALIFIED"], [item["status"] for item in found])
        self.assertEqual([("tool-one", "reviewer", "PASS")], self.rows())

    def test_an_unknown_job_is_refused_before_anything_runs(self) -> None:
        recorder = Recorder()
        code, out, _ = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "gardener", "--yes")
        self.assertEqual(1, code)
        self.assertIn("JOB_UNKNOWN", out)
        self.assertIn("gardener", out)
        self.assertEqual([], recorder.calls)
        self.assertEqual([], self.rows())

    def test_duplicates_are_folded(self) -> None:
        recorder = Recorder()
        code, out, err = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "planner", "reviewer", "planner", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual(["planner", "reviewer"], recorder.calls)

    def test_no_job_and_both_ways_of_naming_jobs_are_refused_in_words(self) -> None:
        recorder = Recorder()
        code, out, _ = self.run_cli(recorder, "jobs", "qualify", "tool-one", "--yes")
        self.assertEqual((1, True), (code, "JOB_NEEDS_JOB" in out))
        self.assertIn("--all-needed", out)
        code, out, _ = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "--all-needed", "--yes")
        self.assertEqual((1, True), (code, "JOB_QUALIFY_CHOICE" in out))
        self.assertEqual([], recorder.calls)

    def test_the_plan_lists_every_job_and_a_no_stops_everything(self) -> None:
        recorder = Recorder()
        code, out, err = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "reviewer", answers=["n"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual("DECLINED", documents(out)[0]["status"])
        for words in ("1. Planner (planner)", "2. Reviewer (reviewer)", "one after another", "cloud route"):
            self.assertIn(words, err)
        self.assertEqual([], recorder.calls)
        code, out, err = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "reviewer", terminal=False)
        self.assertEqual((1, True), (code, "ACCOUNT_NEEDS_TERMINAL" in out))
        self.assertEqual([], recorder.calls)

    def test_the_one_job_form_is_unchanged(self) -> None:
        recorder = Recorder()
        code, out, err = self.run_cli(recorder, "jobs", "qualify", "tool-one", "reviewer", "--yes")
        self.assertEqual(0, code, out + err)
        found = documents(out)
        self.assertEqual(1, len(found))
        self.assertEqual("QUALIFIED", found[0]["status"])
        self.assertNotIn("step", found[0])
        self.assertNotIn("outcomes", found[0])
        failing = Recorder({"reviewer": False})
        self.assertEqual(1, self.run_cli(failing, "jobs", "qualify", "tool-one", "reviewer", "--yes")[0])


class CliRefusals(CliWorld):
    def test_cloud_off_and_the_lock_run_nothing_for_any_job(self) -> None:
        recorder = Recorder()
        self.cli("settings", "set", "cloud.connections", "off", "--yes")
        code, out, _ = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "reviewer", "--yes")
        self.assertEqual((1, True), (code, "JOB_CLOUD_OFF" in out))
        self.assertIn("cloud connections are off", out)
        self.cli("settings", "set", "cloud.connections", "on", "--yes")
        self.cli("settings", "set", "cloud.air_gapped_lock", "true", "--yes")
        code, out, _ = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "reviewer", "--yes")
        self.assertEqual((1, True), (code, "JOB_CLOUD_OFF" in out))
        self.assertIn("air-gapped lock is on", out)
        self.assertEqual([], recorder.calls)

    def test_a_local_model_points_to_the_fleet_for_every_role(self) -> None:
        self.cli("models", "add", "local-one", "--kind", "local-model", "--endpoint", "local-large", "--yes")
        recorder = Recorder()
        code, out, _ = self.run_cli(recorder, "jobs", "qualify", "local-one", "planner", "reviewer", "--yes")
        self.assertEqual((1, True), (code, "JOB_FLEET_QUALIFIES" in out))
        self.assertIn("--role planner --role reviewer", out)
        self.assertEqual([], recorder.calls)
        code, out, _ = self.run_cli(recorder, "jobs", "qualify", "local-one", "--all-needed", "--yes")
        self.assertEqual((1, True), (code, "JOB_FLEET_QUALIFIES" in out))
        self.assertEqual([], recorder.calls)


class CliAllNeeded(CliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.tool = job_world.tool_connection("tool-one", self.tool_path, label="tool-one")
        job_world.assign(self.db, [self.tool], {"planner": ["tool-one"], "reviewer": ["tool-one"], "answerer": ["tool-one"]})

    def test_it_picks_exactly_the_jobs_that_need_it(self) -> None:
        routes = self.routes()
        job_world.qualify(routes, self.tool, "reviewer")                               # reviewer is current; planner and answerer were never qualified; approval advice does not list it
        recorder = Recorder()
        code, out, err = self.run_cli(recorder, "jobs", "qualify", "tool-one", "--all-needed", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual(["planner", "answerer"], recorder.calls)

    def test_a_qualification_about_to_end_is_picked_too_and_nothing_needed_asks_nothing(self) -> None:
        routes = self.routes()
        routes._clock = lambda: datetime.now(UTC) - timedelta(days=25)                 # 5 days left: inside the warning window
        for job in ("planner", "reviewer", "answerer"):
            job_world.qualify(routes, self.tool, job)
        routes._clock = lambda: datetime.now(UTC)
        recorder = Recorder()
        self.assertEqual(0, self.run_cli(recorder, "jobs", "qualify", "tool-one", "--all-needed", "--yes")[0])
        self.assertEqual(["planner", "reviewer", "answerer"], recorder.calls)
        again = Recorder()
        code, out, _ = self.run_cli(again, "jobs", "qualify", "tool-one", "--all-needed", "--yes")
        self.assertEqual(0, code)
        self.assertEqual("NOTHING_NEEDED", documents(out)[0]["status"])
        self.assertEqual([], again.calls)


class CliRepairs(CliAllNeeded):
    def test_all_needed_that_finds_one_job_is_asked_and_answered_as_the_one_job_form(self) -> None:
        routes = self.routes()
        job_world.qualify(routes, self.tool, "planner")
        job_world.qualify(routes, self.tool, "reviewer")                             # only the answerer is left
        recorder = Recorder()
        code, out, err = self.run_cli(recorder, "jobs", "qualify", "tool-one", "--all-needed", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual(["answerer"], recorder.calls)
        found = documents(out)
        self.assertEqual(1, len(found))
        self.assertNotIn("step", found[0])
        self.assertNotIn("outcomes", found[0])

    def test_flags_may_stand_between_the_job_names_and_a_mistyped_flag_is_still_an_error(self) -> None:
        recorder = Recorder()
        self.assertEqual(0, self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "--yes", "reviewer", "answerer")[0])
        self.assertEqual(["planner", "reviewer", "answerer"], recorder.calls)
        with self.assertRaises(SystemExit):
            self.run_cli(Recorder(), "jobs", "qualify", "tool-one", "planner", "--yess")
        code, out, _ = self.run_cli(Recorder(), "jobs", "qualify", "tool-one", "--all-needed", "planner", "--yes")
        self.assertEqual((1, True), (code, "JOB_QUALIFY_CHOICE" in out))

    def test_a_local_model_with_all_needed_names_the_roles_of_the_jobs_that_list_it(self) -> None:
        self.cli("models", "add", "local-one", "--kind", "local-model", "--endpoint", "local-large", "--yes")
        code, out, _ = self.run_cli(Recorder(), "jobs", "qualify", "local-one", "--all-needed", "--yes")
        self.assertEqual(1, code)
        self.assertNotIn("it lacks", out)
        self.assertIn("setup endpoint roles local-large --role <role>", out)                  # no job lists it yet
        job_world.assign(self.db, [job_world.local_connection("local-one", "local-large")], {"planner": ["local-one"], "answerer": ["local-one"]})
        code, out, _ = self.run_cli(Recorder(), "jobs", "qualify", "local-one", "--all-needed", "--yes")
        self.assertIn("setup endpoint roles local-large --role planner --role answer", out)
        self.assertNotIn("model_roles", out)


class NeedsQualifyingRule(unittest.TestCase):
    def test_one_rule_for_the_command_line_the_rows_and_the_menu(self) -> None:
        from forgecommand import job_qualification as jq
        for state in ("NOT_QUALIFIED", "STALE_IDENTITY", "EXPIRED", "IDENTITY_UNREADABLE"):
            self.assertTrue(jq.needs_qualifying(state), state)
        self.assertTrue(jq.needs_qualifying("QUALIFIED", True))                      # about to end
        self.assertFalse(jq.needs_qualifying("QUALIFIED"))
        self.assertFalse(jq.needs_qualifying("UNREADABLE"))                          # unreadable settings are not mended by qualifying
        self.assertFalse(jq.needs_qualifying("CLOUD_OFF"))

    def test_the_menu_and_all_needed_agree_for_every_state(self) -> None:
        import types
        from forgecommand import operator_state
        for state, expiring in (("QUALIFIED", False), ("QUALIFIED", True), ("EXPIRED", False), ("STALE_IDENTITY", False), ("IDENTITY_UNREADABLE", False), ("UNREADABLE", False)):
            entry = {"position": 0, "connection_id": "tool-one", "label": "Tool one", "kind": "codex-cli", "state": state, "expiring": expiring}
            menu = operator_state._qualify_menu([{"job": "planner", "entries": [entry]}], entry)
            status = types.SimpleNamespace(state=state, expiring=expiring)
            from forgecommand import job_qualification as jq
            self.assertEqual(menu["jobs"][0]["needs"], jq.needs_qualifying(status.state, status.expiring), (state, expiring))


# ------------------------------------------------------------------------------------------------ the intent
class IntentValidation(JobIntentWorld):
    def check(self, params: dict, connection: str = "tool-one"):
        return self.service.preview(self.phone_principal, "jobs.qualify", connection, params)

    def test_jobs_must_be_one_to_four_distinct_known_jobs_and_never_with_job(self) -> None:
        for bad in ({"jobs": []}, {"jobs": ["planner", "planner"]}, {"jobs": ["planner", "gardener"]}, {"jobs": "planner"}, {"jobs": [1]},
                    {"jobs": ["planner", "reviewer", "approval_recommender", "answerer", "planner"]}, {"job": "planner", "jobs": ["reviewer"]}, {}, {"job": "gardener"}, {"jobs": ["planner"], "extra": 1}):
            with self.subTest(bad=bad), self.assertRaises(IntentInvalid):
                self.check(bad)

    def test_one_to_four_distinct_jobs_and_the_old_single_job_are_accepted(self) -> None:
        for good in ({"job": "reviewer"}, {"jobs": ["reviewer"]}, {"jobs": ["planner", "reviewer"]}, {"jobs": ["planner", "reviewer", "approval_recommender", "answerer"]}):
            with self.subTest(good=good):
                self.assertIsNone(self.check(good)["preview"]["blocked"])

    def test_the_preview_lists_every_job_and_says_what_it_does(self) -> None:
        shown = self.check({"jobs": ["planner", "reviewer"]})["preview"]
        text = " ".join(shown["changes"])
        for words in ("1. Planner", "2. Reviewer", "cloud route", "one after another", "No repository data is sent"):
            self.assertIn(words, text)
        self.assertIn("2 jobs", shown["title"])
        self.assertEqual("Qualify the selected jobs", shown["confirm_label"])
        single = self.check({"job": "reviewer"})["preview"]
        self.assertEqual(("Qualify tool-one for the reviewer job", "Qualify it now"), (single["title"], single["confirm_label"]))

    def test_the_facts_of_the_single_form_keep_their_shape(self) -> None:
        facts = self.service.job_intents.facts_qualify("tool-one", {"job": "reviewer"})
        self.assertEqual({"connection", "job", "cloud_state", "settings_version", "running"}, set(facts))
        many = self.service.job_intents.facts_qualify("tool-one", {"jobs": ["planner", "reviewer"]})
        self.assertEqual(["planner", "reviewer"], many["jobs"])
        self.assertEqual((False, []), (many["running"], many["running_jobs"]))

    def test_it_is_still_human_only_and_needs_the_jobs_scope(self) -> None:
        _secret, robot = self.token_principal("robot", "automation", "read", "jobs:assign")
        with self.assertRaises(IntentForbidden):
            self.service.preview(robot, "jobs.qualify", "tool-one", {"jobs": ["planner"]})
        _secret, reader = self.token_principal("reader", "human", "read")
        with self.assertRaises(IntentForbidden):
            self.service.preview(reader, "jobs.qualify", "tool-one", {"jobs": ["planner"]})


class IntentRuns(JobIntentWorld):
    def submit(self, params: dict, connection: str = "tool-one", recorder: Recorder | None = None):
        recorder = recorder or Recorder()
        with patch.object(job_intents.jq, "run_job_cases", recorder), patch("forgecommand.job_routes.JobRoutes._adapter", lambda self, *a, **k: (object(), "example-model", {})):
            return self.service.submit(self.phone_principal, self.service.new_envelope(
                "jobs.qualify", connection, params, precondition_digest=self.service.precondition_digest("jobs.qualify", connection, params, self.phone_principal)))

    def test_jobs_run_one_after_another_and_each_state_shows_in_the_view(self) -> None:
        recorder = Recorder({"reviewer": False})
        sent = self.submit({"jobs": ["planner", "reviewer", "answerer"]}, recorder=recorder)
        self.assertEqual("SUCCEEDED", sent["outcome"])
        self.assertEqual({"started": True, "connection_id": "tool-one", "jobs": ["planner", "reviewer", "answerer"]}, {key: sent["result"][key] for key in ("started", "connection_id", "jobs")})
        self.assertEqual(["planner", "reviewer", "answerer"], recorder.calls)
        self.assertIn('each result appears under "Jobs and their model lists" on the Status page.', sent["result"]["words"])      # the card's own heading
        self.assertFalse(recorder.overlap)
        self.assertEqual([("planner", "PASS"), ("reviewer", "FAIL"), ("answerer", "PASS")], [(row["job"], row["result"]) for row in self.db.query("SELECT job,result FROM job_qualifications ORDER BY qualification_id")])
        view = self.service.job_intents.view_data()
        self.assertEqual([], view["running"])
        words = {item["job"]: item["words"] for item in view["last"]}
        self.assertIn("Qualified", words["planner"])
        self.assertIn("Not qualified", words["reviewer"])
        self.assertIn("Qualified", words["answerer"])

    def test_a_job_that_cannot_be_asked_does_not_stop_the_next(self) -> None:
        recorder = Recorder({"planner": StructuredAgentUnavailable("the tool did not answer")})
        self.submit({"jobs": ["planner", "reviewer"]}, recorder=recorder)
        words = {item["job"]: item["words"] for item in self.service.job_intents.view_data()["last"]}
        self.assertIn("could not be asked", words["planner"])
        self.assertIn("Qualified", words["reviewer"])
        self.assertEqual(["reviewer"], [row["job"] for row in self.db.query("SELECT job FROM job_qualifications")])

    def test_the_single_job_form_still_answers_with_job(self) -> None:
        sent = self.submit({"job": "reviewer"})
        self.assertEqual("SUCCEEDED", sent["outcome"])
        self.assertEqual("reviewer", sent["result"]["job"])
        self.assertNotIn("jobs", sent["result"])

    def test_queued_jobs_are_held_and_shown_as_waiting_until_their_turn(self) -> None:
        held: list = []
        self.service._start_thread = held.append
        self.submit({"jobs": ["planner", "reviewer"]})
        self.assertEqual(1, len(held))                                                  # one background run for the whole request
        view = self.service.job_intents.view_data()
        self.assertEqual([("planner", True), ("reviewer", True)], [(item["job"], item["waiting"]) for item in view["running"]])
        self.assertEqual(["planner", "reviewer"], self.service.job_intents.facts_qualify("tool-one", {"jobs": ["planner", "reviewer"]})["running_jobs"])
        self.assertEqual([], self.db.query("SELECT 1 FROM job_qualifications"))
        blocked = self.service.preview(self.phone_principal, "jobs.qualify", "tool-one", {"jobs": ["answerer"]})["preview"]["blocked"]
        self.assertIn("already being qualified", blocked)                                  # one tool is never asked twice at once
        recorder = Recorder()
        with patch.object(job_intents.jq, "run_job_cases", recorder), patch("forgecommand.job_routes.JobRoutes._adapter", lambda self, *a, **k: (object(), "example-model", {})):
            held[0]()
        self.assertEqual(["planner", "reviewer"], recorder.calls)
        self.assertEqual([], self.service.job_intents.view_data()["running"])


class IntentRace(JobIntentWorld):
    def test_two_requests_arriving_together_cannot_both_start(self) -> None:
        import threading
        from forgecommand.admin import AdminError
        held: list = []
        self.service._start_thread = held.append
        intents = self.service.job_intents
        gate = threading.Barrier(2, timeout=10)
        real_store = intents._store

        class Slow:
            def __init__(self, inner): self.inner = inner
            def current(self):
                record = self.inner.current()
                gate.wait()                                                         # both requests have read the settings before either one registers its jobs
                return record
        intents._store = lambda: Slow(real_store())
        results: list = []

        def go(jobs):
            try:
                intents.execute_qualify(self.phone_principal, "tool-one", {"jobs": jobs})
                results.append("started")
            except AdminError as exc:
                results.append(str(exc))
        threads = [threading.Thread(target=go, args=(jobs,)) for jobs in (["planner"], ["reviewer"])]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        self.assertEqual(1, results.count("started"), results)
        self.assertEqual(1, len(held))                                              # one background run, not two beside each other
        self.assertTrue(any("already being qualified" in item for item in results if item != "started"), results)

    def test_a_run_that_cannot_be_started_holds_nothing(self) -> None:
        def broken(work):
            raise RuntimeError("no thread")
        self.service._start_thread = broken
        with self.assertRaises(RuntimeError):
            self.service.job_intents.execute_qualify(self.phone_principal, "tool-one", {"jobs": ["planner"]})
        self.assertEqual([], self.service.job_intents.view_data()["running"])


class IntentRefusals(JobIntentWorld):
    def blocked(self, params: dict, connection: str = "tool-one") -> str | None:
        return self.service.preview(self.phone_principal, "jobs.qualify", connection, params)["preview"]["blocked"]

    def sent(self, params: dict, connection: str = "tool-one"):
        recorder = Recorder()
        with patch.object(job_intents.jq, "run_job_cases", recorder), patch("forgecommand.job_routes.JobRoutes._adapter", lambda self, *a, **k: (object(), "example-model", {})):
            result = self.service.submit(self.phone_principal, self.service.new_envelope(
                "jobs.qualify", connection, params, precondition_digest=self.service.precondition_digest("jobs.qualify", connection, params, self.phone_principal)))
        return result, recorder

    def test_cloud_off_and_the_lock_refuse_every_job_and_nothing_runs(self) -> None:
        from forgecommand.settings_store import SettingsStore
        store = SettingsStore(self.db)
        store.change({"cloud.connections": "off"}, based_on=store.current().version, actor="test", reason="off", may_remove_lock=True)
        self.assertIn("cloud connections are off", self.blocked({"jobs": ["planner", "reviewer"]}))
        result, recorder = self.sent({"jobs": ["planner", "reviewer"]})
        self.assertEqual("FAILED", result["outcome"])
        self.assertIn("cloud connections are off", result["error"]["message"])
        self.assertEqual([], recorder.calls)
        store.change({"cloud.connections": "on"}, based_on=store.current().version, actor="test", reason="on", may_remove_lock=True)
        store.change({"cloud.air_gapped_lock": True, "cloud.connections": "off"}, based_on=store.current().version, actor="test", reason="lock", may_remove_lock=True)
        self.assertIn("air-gapped lock is on", self.blocked({"jobs": ["planner", "reviewer"]}))
        result, recorder = self.sent({"jobs": ["planner", "reviewer"]})
        self.assertEqual(("FAILED", []), (result["outcome"], recorder.calls))
        self.assertEqual([], self.db.query("SELECT 1 FROM job_qualifications"))

    def test_a_local_model_is_pointed_to_the_fleet_for_every_role_asked(self) -> None:
        job_world.assign(self.db, [job_world.local_connection("local-one", "local-large")], {})
        words = self.blocked({"jobs": ["planner", "reviewer"]}, "local-one")
        self.assertIn("Fleet", words)
        self.assertIn("--role planner --role reviewer", words)
        result, recorder = self.sent({"jobs": ["planner", "reviewer"]}, "local-one")
        self.assertEqual(("FAILED", []), (result["outcome"], recorder.calls))

    def test_one_running_job_refuses_the_whole_request_all_or_nothing(self) -> None:
        held: list = []
        self.service._start_thread = held.append
        self.sent({"job": "reviewer"})                                                    # accepted, waiting in the background
        text = self.blocked({"jobs": ["planner", "reviewer"]})
        self.assertIn("already being qualified for the reviewer job", text)
        result, recorder = self.sent({"jobs": ["planner", "reviewer"]})
        self.assertEqual(("FAILED", []), (result["outcome"], recorder.calls))
        self.assertEqual([("tool-one", "reviewer")], [(item["connection_id"], item["job"]) for item in self.service.job_intents.view_data()["running"]])   # planner was never started
        self.assertIn("already being qualified for this job", self.blocked({"job": "reviewer"}))                                                            # the old wording, the old form

    def test_an_unknown_connection_runs_nothing(self) -> None:
        self.assertIn("is not a model connection", self.blocked({"jobs": ["planner"]}, "ghost"))


# ------------------------------------------------------------------------------------------------ the Status page rows
class StatusRowFacts(JobStatusWorld):
    """The row facts the "Qualify..." menu is built from."""

    def test_an_agent_connection_gets_one_choice_per_job_it_is_listed_in_with_the_needing_ones_marked(self) -> None:
        world = self
        job_world.assign(world.db, [world.tool], {"planner": ["tool-one"], "reviewer": ["tool-one"], "answerer": ["tool-one"]})
        world.qualify("reviewer")
        rows = world.rows()
        menu = rows["job_planner"]["facts"]["qualify"]
        self.assertEqual(("tool-one", ["planner", "reviewer", "answerer"]), (menu["connection_id"], [item["job"] for item in menu["jobs"]]))
        self.assertEqual({"planner": True, "reviewer": False, "answerer": True}, {item["job"]: item["needs"] for item in menu["jobs"]})
        self.assertEqual("forgecommand jobs qualify tool-one planner", rows["job_planner"]["command"])      # the command stays in the row
        self.assertNotIn("qualify", rows["job_reviewer"]["facts"])                                           # a healthy row has no button

    def test_an_expiring_qualification_is_marked_as_needed(self) -> None:
        world = self
        job_world.assign(world.db, [world.tool], {"planner": ["tool-one"], "reviewer": ["tool-one"]})
        world.qualify("planner", days_ago=25)
        world.qualify("reviewer")
        menu = world.rows()["job_planner"]["facts"]["qualify"]
        self.assertEqual({"planner": True, "reviewer": False}, {item["job"]: item["needs"] for item in menu["jobs"]})

    def test_a_row_that_names_several_agent_connections_gets_a_menu_for_each(self) -> None:
        world = self
        second = job_world.tool_connection("tool-two", world.tool_path, label="tool-two")
        job_world.assign(world.db, [world.tool, second, job_world.local_connection("local-one", "local-large")],
                         {"planner": ["local-one", "tool-one", "tool-two"], "reviewer": ["tool-two"]})
        facts = world.rows()["job_planner"]["facts"]
        self.assertEqual("tool-one", facts["qualify"]["connection_id"])             # the local model comes first in the fixes and gets none
        self.assertEqual(["tool-two"], [item["connection_id"] for item in facts["qualify_more"]])
        self.assertEqual(["planner", "reviewer"], [item["job"] for item in facts["qualify_more"][0]["jobs"]])

    def test_a_local_model_row_keeps_its_fleet_fix_and_has_no_menu(self) -> None:
        world = self
        job_world.assign(world.db, [job_world.local_connection("local-one", "local-large")], {"planner": ["local-one"]})
        row = world.rows()["job_planner"]
        self.assertNotIn("qualify", row["facts"])
        self.assertIn("requalify-fleet", json.dumps(row["command"]))

    def test_an_unsupported_kind_and_a_hosted_api_have_no_menu(self) -> None:
        world = self
        job_world.assign(world.db, [job_world.tool_connection("tool-g", world.tool_path, kind="gemini-cli", effort=None)], {"planner": ["tool-g"]})
        self.assertNotIn("qualify", world.rows()["job_planner"]["facts"])


if __name__ == "__main__":
    unittest.main()
