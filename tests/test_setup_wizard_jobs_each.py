"""FC-41.1g2b: the `model-jobs` step for several model servers (G5) and the last screen's list of jobs no model serves (G6, R5).

A fake controller answers only the reads and the `jobs assign` the step makes.  The final check is driven with a fake reader whose `jobs show` answers a test sets.
"""
from __future__ import annotations

import io
import os
import tempfile
import time
import unittest
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_activation import Reader, fleet_list
from tests.test_setup_wizard_fleet import good_record, instant, listing, outcome

JOBS = ("planner", "reviewer", "approval_recommender", "answerer")


PICK = "Type the number of your choice"
CLOUD = {"id": "cloud-agent-1", "kind": "example-agent-tool", "cloud": True}


class JobsWorld(sw.CommandRunner):
    """Two servers, each with its own connection; `jobs assign` sets a whole list, as the real command does."""

    def __init__(self, lists: dict[str, list[str]] | None = None, *, refuse: Sequence[str] = (), decline: Sequence[str] = ()) -> None:
        super().__init__(env={"PATH": ""})
        self.roles = {"alpha": ["implementation", "planner"], "beta": ["implementation", "reviewer", "planner"]}
        self.lists: dict[str, list[str]] = {job: [] for job in JOBS} | (lists or {})
        self.refuse = list(refuse)
        self.decline = list(decline)         # the command's own question is answered no: it exits 0 and the list stays
        self.argv: list[list[str]] = []
        self.out: io.StringIO | None = None
        self.shown_before: list[str] = []    # what was on the screen when each `jobs assign` started

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        return self.capture(args)

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        del secret, answer_yes, as_json
        command = list(args)
        self.argv.append(command)
        if command[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": name, "primary": name == "alpha", "model_roles": roles} for name, roles in self.roles.items()]})
        if command[:2] == ["models", "list"]:
            return outcome(0, {"connections": [{"id": f"conn-{name}", "kind": "local-model", "endpoint_id": name} for name in self.roles] + [CLOUD]})
        if command[:2] == ["jobs", "show"]:
            return outcome(0, {"jobs": [{"job": job, "entries": [{"connection_id": name} for name in self.lists[job]]} for job in JOBS]})
        if command[:2] == ["jobs", "assign"]:
            if self.out is not None:
                self.shown_before.append(self.out.getvalue())
            if command[2] in self.refuse:
                return outcome(1, {"error": {"code": "JOB_NOT_QUALIFIED"}})
            if command[2] not in self.decline:
                self.lists[command[2]] = command[3:]
            return outcome(0, {})
        raise AssertionError(f"unexpected command {command}")

    def assigns(self) -> list[list[str]]:
        return [command for command in self.argv if command[:2] == ["jobs", "assign"]]


class JobsEachTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_step(self, runner: JobsWorld, *, declared: bool = True, picks: Sequence[str] | None = None, interactive: bool = True,
                 resume: bool = False, offered: dict[str, str] | None = None) -> tuple[int, str]:
        """``picks`` answers each job's numbered question in turn (None: every job takes choice 2, "add as the fallback" or, for an empty list,
        "use only"); any other prompt gets X, which leaves the failure menu."""
        out = io.StringIO()
        runner.out = out
        pending = None if picks is None else list(picks)
        self.asked: list[str] = []

        def read_line(prompt: str) -> str:
            self.asked.append(prompt)
            if len(self.asked) > 20:        # a prompt that keeps coming back would fill the memory; end the input instead
                raise EOFError
            if prompt.startswith(PICK):
                if pending is None:
                    reply = "2"
                elif pending:
                    reply = pending.pop(0)
                else:
                    raise AssertionError(f"one question more than expected:\n{out.getvalue()}")
            elif prompt.startswith("Keep "):
                reply = ""
            else:
                reply = "x"
            out.write(prompt + reply + "\n")
            return reply
        step = [item for item in steps_module.fleet_steps() if item.name == "model-jobs"]
        session = sw.Session(steps=step, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner,
                             answers=None, interactive=interactive, read_line=read_line)
        if declared:
            session.offered[steps_module.EXTRA_SERVERS_OFFER] = "beta"
            session.offered[steps_module.EXTRA_ROLES_OFFER + "beta"] = "implementation,reviewer,planner"
        session.offered.update(offered or {})
        if resume:
            session.resume = sw.read_record(self.root)
        return sw.run_wizard(session), out.getvalue()

    def test_each_server_is_assigned_to_its_own_jobs_without_a_pick_question(self) -> None:
        runner = JobsWorld()
        _code, text = self.run_step(runner)
        self.assertEqual({"planner": ["conn-alpha", "conn-beta"], "reviewer": ["conn-beta"], "approval_recommender": [], "answerer": []}, runner.lists)
        self.assertNotIn("Which model connection", text)

    def test_entries_already_in_a_list_are_kept_and_the_new_one_goes_last(self) -> None:
        runner = JobsWorld({"planner": ["hosted-1"]})
        self.run_step(runner)
        self.assertEqual(["hosted-1", "conn-alpha", "conn-beta"], runner.lists["planner"])

    def test_a_list_at_five_is_refused_for_that_job_only_without_a_terminal(self) -> None:
        runner = JobsWorld({"planner": ["a", "b", "c", "d", "e"]})
        code, text = self.run_step(runner, interactive=False)
        self.assertNotEqual(0, code)
        self.assertIn("'conn-alpha' was not assigned to: planner (its list already holds five connections).", text)
        self.assertIn("'conn-beta' was not assigned to: planner (its list already holds five connections).", text)
        self.assertEqual(["conn-beta"], runner.lists["reviewer"])
        self.assertEqual(["a", "b", "c", "d", "e"], runner.lists["planner"])

    def test_a_refusal_for_one_job_names_it_and_the_others_still_go_through(self) -> None:
        runner = JobsWorld(refuse=("reviewer",))
        code, text = self.run_step(runner)
        self.assertNotEqual(0, code)
        self.assertIn("'conn-beta' was not assigned to: reviewer.", text)
        self.assertEqual(["conn-alpha", "conn-beta"], runner.lists["planner"])

    def test_a_rerun_with_everything_assigned_changes_nothing(self) -> None:
        runner = JobsWorld({"planner": ["conn-alpha", "conn-beta"], "reviewer": ["conn-beta"]})
        _code, text = self.run_step(runner)
        self.assertIn("Found: 'conn-alpha' is in the list of every job it can do", text)
        self.assertEqual([], runner.assigns())

    def test_a_server_with_no_connection_stops_the_step_in_words(self) -> None:
        class Lonely(JobsWorld):
            def capture(self, args: Sequence[str], **kwargs: Any) -> sw.CommandOutcome:
                if list(args)[:2] == ["models", "list"]:
                    return outcome(0, {"connections": [{"id": "conn-alpha", "kind": "local-model", "endpoint_id": "alpha"}]})
                return super().capture(args, **kwargs)
        runner = Lonely()
        code, text = self.run_step(runner)
        self.assertNotEqual(0, code)
        self.assertIn("'beta' has no model connection yet", text)
        self.assertEqual([], runner.assigns())


class OneJobAtATimeTests(unittest.TestCase):
    """R22: at a terminal each job is asked on its own, with the choices and their results stated; leaving a job out is a finished choice."""

    setUp = JobsEachTests.setUp
    run_step = JobsEachTests.run_step

    def test_the_count_and_a_heading_for_each_job_come_first_and_enter_leaves_each_job_out(self) -> None:
        runner = JobsWorld({"planner": ["cloud-agent-1"]})
        _code, text = self.run_step(runner, picks=["", "", ""])
        self.assertIn("Setup will ask about 3 jobs, one at a time.", text)
        self.assertLess(text.index("Setup will ask about 3 jobs"), text.index("Job 1 of 3: Planner"))
        self.assertIn("Job 1 of 3: Planner\n  " + "-" * 40, text)
        self.assertIn("Job 3 of 3: Reviewer", text)
        self.assertIn("1. cloud-agent-1: a cloud model, run through an agent command-line tool", text)
        self.assertIn("To place: conn-alpha, a local model on the model server alpha.", text)
        self.assertEqual([], runner.assigns())
        self.assertNotIn("Failed:", text)
        self.assertIn("Done: 'conn-alpha' was left out of: planner, as you chose. `forgecommand jobs assign` changes that later.", text)
        self.assertTrue(all(prompt.endswith("[1]: ") for prompt in self.asked if prompt.startswith(PICK)), self.asked)

    def test_a_list_with_entries_offers_four_choices_each_with_its_result(self) -> None:
        runner = JobsWorld({"planner": ["cloud-agent-1"], "reviewer": ["conn-beta"]})
        _code, text = self.run_step(runner, picks=["", ""])
        for line in ("1) Leave conn-alpha out of Planner. The list stays as it is. (default)",
                     "2) Add conn-alpha as the fallback, after the current entries. The list becomes cloud-agent-1, then conn-alpha.",
                     "3) Use only conn-alpha. cloud-agent-1 is removed from the list.",
                     "4) Put conn-alpha first, then the current entries. The list becomes conn-alpha, then cloud-agent-1."):
            self.assertIn(line, text)

    def test_an_empty_list_and_a_full_list_offer_only_two_choices(self) -> None:
        runner = JobsWorld({"planner": ["a", "b", "c", "d", "e"]})
        _code, text = self.run_step(runner, declared=True, picks=["", "", ""])
        first, rest = text.split("Job 2 of 3", 1)
        self.assertIn("The list already holds 5 connections, the most it can, so none can be added.", first)
        self.assertIn("2) Use only conn-alpha. a, b, c, d, e are removed from the list.", first)
        self.assertNotIn("3) ", first)
        last = rest.split("Job 3 of 3", 1)[1]
        self.assertIn("The Reviewer list is empty now.", last)
        self.assertIn("1) Leave conn-beta out of Reviewer. The list stays empty. (default)", last)
        self.assertIn("2) Use only conn-beta for Reviewer. It becomes the only entry.", last)
        self.assertNotIn("3) ", last)

    def test_a_change_states_yes_and_no_before_the_commands_own_question(self) -> None:
        runner = JobsWorld({"planner": ["cloud-agent-1"], "reviewer": ["conn-beta"]})
        _code, text = self.run_step(runner, picks=["3", "4"])
        self.assertEqual([["jobs", "assign", "planner", "conn-alpha"], ["jobs", "assign", "planner", "conn-beta", "conn-alpha"]], runner.assigns(), text)
        self.assertIn("Yes: the Planner list becomes conn-alpha; cloud-agent-1 is removed.\n  No: Planner keeps cloud-agent-1 unchanged.\n", runner.shown_before[0])
        self.assertTrue(runner.shown_before[0].endswith("No: Planner keeps cloud-agent-1 unchanged.\n"), runner.shown_before[0])
        self.assertTrue(runner.shown_before[1].endswith("Yes: the Planner list becomes conn-beta, then conn-alpha.\n  No: Planner keeps conn-alpha unchanged.\n"))

    def test_saying_no_to_the_commands_own_question_finishes_the_job(self) -> None:
        runner = JobsWorld({"reviewer": ["conn-beta"]}, decline=("planner",))
        _code, text = self.run_step(runner, picks=["2", "2"])
        self.assertEqual(2, len(runner.assigns()), text)
        self.assertNotIn("Failed:", text)
        self.assertIn("Planner: the list is unchanged, so conn-alpha counts as left out. `forgecommand jobs assign` changes that later.", text)
        self.assertIn("Done: 'conn-alpha' was left out of: planner, as you chose.", text)

    def test_an_invalid_number_is_asked_again(self) -> None:
        runner = JobsWorld({"planner": ["conn-alpha"], "reviewer": ["conn-beta"]})
        _code, text = self.run_step(runner, picks=["9", ""])
        self.assertIn("Please type a number from 1 to 4.", text)
        self.assertEqual([], runner.assigns())

    def test_a_resume_keeps_a_leave_out_for_that_connection_and_job_only(self) -> None:
        runner = JobsWorld({"reviewer": ["conn-beta"]}, refuse=("planner",))
        code, text = self.run_step(runner, picks=["", "2"])
        self.assertNotEqual(0, code)
        self.assertIn("'conn-beta' was not assigned to: planner.", text)
        runner = JobsWorld({"reviewer": ["conn-beta"]})
        _code, text = self.run_step(runner, picks=["2"], resume=True)
        self.assertIn("Job 1 of 1: Planner", text)
        self.assertIn("To place: conn-beta", text)
        self.assertNotIn("To place: conn-alpha", text)
        self.assertEqual([["jobs", "assign", "planner", "conn-beta"]], runner.assigns())
        self.assertIn("'conn-alpha' was left out of: planner", text)
        again = JobsWorld({"planner": ["conn-beta"], "reviewer": ["conn-beta"]})
        _code, text = self.run_step(again, picks=[], resume=True)
        self.assertEqual([], again.assigns())
        self.assertNotIn("Failed:", text)

    def test_using_only_one_server_leaves_the_removed_one_out_without_asking_again(self) -> None:
        runner = JobsWorld({"planner": ["conn-beta"], "reviewer": ["conn-beta"]})
        _code, text = self.run_step(runner, picks=["3"])
        self.assertEqual(["conn-alpha"], runner.lists["planner"])
        self.assertNotIn("Failed:", text)
        self.assertIn("'conn-beta' was left out of: planner", text)

    def test_back_asks_a_job_left_out_in_this_attempt_again(self) -> None:
        runner = JobsWorld({"reviewer": ["conn-beta"]})
        _code, text = self.run_step(runner, picks=["", "back", "2", ""])
        self.assertIn("Going back", text)
        self.assertEqual([["jobs", "assign", "planner", "conn-alpha"]], runner.assigns(), text)

    def test_a_waiting_cloud_connection_gets_the_same_layout_and_a_no_stays_unfinished(self) -> None:
        runner = JobsWorld({"planner": ["conn-alpha", "conn-beta"], "reviewer": ["conn-beta"]}, decline=("planner",))
        code, text = self.run_step(runner, picks=[], offered={"deferred_job:planner": "cloud-agent-1|first|"})
        self.assertNotEqual(0, code)
        self.assertIn("Setup will ask about 1 job.", text)
        self.assertIn("Job 1 of 1: Planner", text)
        self.assertIn("To place: cloud-agent-1, a cloud model, run through an agent command-line tool.", text)
        self.assertIn("You already chose to put it first in this list.", text)
        self.assertTrue(runner.shown_before[0].endswith(
            "Yes: the Planner list becomes cloud-agent-1, then conn-alpha, then conn-beta.\n"
            "  No: Planner keeps conn-alpha, then conn-beta unchanged, and this step stays unfinished while cloud-agent-1 waits to join.\n"), runner.shown_before[0])
        self.assertIn("waits to join its list", text)

    def test_without_a_terminal_there_are_headings_and_the_same_commands(self) -> None:
        runner = JobsWorld({"planner": ["cloud-agent-1"]})
        _code, text = self.run_step(runner, interactive=False)
        self.assertEqual([["jobs", "assign", "planner", "cloud-agent-1", "conn-alpha"],
                          ["jobs", "assign", "planner", "cloud-agent-1", "conn-alpha", "conn-beta"], ["jobs", "assign", "reviewer", "conn-beta"]], runner.assigns())
        self.assertIn("Job 3 of 3: Reviewer", text)
        for words in ("Setup will ask about", "Yes: ", "To place: "):
            self.assertNotIn(words, text)


class QualifiedUntilTests(unittest.TestCase):
    def test_the_jobs_assign_done_line_shows_local_time_with_its_zone(self) -> None:
        from forgecommand import render
        result = {"status": "CHANGED", "version": 4, "lines": ["Planner: now the new list"],
                  "jobs": [{"job": "planner", "title": "Planner", "entries": [{"connection_id": "local-server-1", "label": "local-server-1", "position": 0, "in_use": True,
                                                                              "usable": True, "expires_at": "2026-10-07T00:04:00Z"}]}]}
        before = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "XST-02"
            time.tzset()
            lines, _steps = render._connections_change(result)
        finally:
            os.environ.pop("TZ", None) if before is None else os.environ.__setitem__("TZ", before)
            time.tzset()
        self.assertEqual("Done. Planner now uses local-server-1 (usable, qualified until 2026-10-07 2:04 AM XST). Settings version 4.", lines[0])      # (row 79 format)


def jobs_body(**usable: Any) -> dict[str, Any]:
    """`jobs show --json`: per job `usable` and its entries (connection_id, words, usable ...); a job not named here is usable."""
    rows = []
    for job in JOBS:
        state = usable.get(job, True)
        if state is True:
            rows.append({"job": job, "assigned": True, "usable": True, "in_use": 0, "entries": [{"connection_id": "c-1", "words": "qualified", "usable": True}]})
        elif state == "empty":
            rows.append({"job": job, "assigned": False, "usable": False, "in_use": None, "entries": []})
        else:
            rows.append({"job": job, "assigned": True, "usable": False, "in_use": None, "entries": [{"connection_id": "hosted-1", "words": str(state), "usable": False}]})
    return {"version": 1, "readable": True, "cloud_state": "off", "jobs": rows}


class FinalScreenTests(unittest.TestCase):
    def check(self, *, jobs: sw.CommandOutcome | None = None, reader: Reader | None = None) -> sw.FactResult:
        reader = reader or Reader()
        reader.jobs = jobs if jobs is not None else outcome(0, jobs_body())
        return steps_module.final_check(reader)

    def test_every_job_served_is_said_and_setup_is_complete(self) -> None:
        result = self.check()
        self.assertTrue(result.done, result.reason)
        self.assertIn("Every optional job", result.reason)

    def test_an_empty_job_list_is_reported_with_its_fix_and_does_not_block(self) -> None:
        result = self.check(jobs=outcome(0, jobs_body(answerer="empty")))
        self.assertTrue(result.done, result.reason)
        self.assertIn("answerer: no model connection is assigned", result.reason)
        self.assertIn("forgecommand jobs assign answerer followed by the connection id", result.reason)
        self.assertNotIn("planner:", result.reason)

    def test_a_cloud_off_hosted_route_is_not_usable_and_is_reported(self) -> None:
        result = self.check(jobs=outcome(0, jobs_body(planner="cloud connections are off, so cloud routes are not used")))
        self.assertTrue(result.done, result.reason)
        self.assertIn("planner: no assigned connection is usable now (hosted-1: cloud connections are off", result.reason)
        self.assertIn("forgecommand jobs qualify hosted-1 planner", result.reason)

    def test_an_expired_qualification_of_a_listed_connection_is_reported(self) -> None:
        result = self.check(jobs=outcome(0, jobs_body(reviewer="its qualification ended")))
        self.assertIn("reviewer: no assigned connection is usable now", result.reason)

    def test_list_membership_alone_is_never_served(self) -> None:
        body = jobs_body()
        body["jobs"][0]["usable"] = False           # listed, but the controller reports no usable route
        result = self.check(jobs=outcome(0, body))
        self.assertIn("planner: no assigned connection is usable now", result.reason)

    def test_an_unreadable_or_odd_jobs_answer_claims_nothing_served(self) -> None:
        for bad in (outcome(1, {"error": {"code": "X"}}), outcome(0, {"jobs": "no"}), outcome(0, None)):
            result = self.check(jobs=bad)
            self.assertTrue(result.done, result.reason)
            self.assertIn("could not be read, so none is claimed as served", result.reason)
        body = jobs_body()
        del body["jobs"][3]["usable"]
        self.assertIn("answerer: not readable, so not claimed as served", self.check(jobs=outcome(0, body)).reason)

    def test_the_jobs_read_failing_to_run_never_makes_setup_complete_or_fail(self) -> None:
        def broken(args: Sequence[str]) -> sw.CommandOutcome:
            if list(args)[:2] == ["jobs", "show"]:
                raise sw.WizardError("not found")
            return Reader()(args)
        result = steps_module.final_check(broken)
        self.assertTrue(result.done, result.reason)
        self.assertIn("could not be read", result.reason)

    def test_an_inactive_fleet_is_not_complete_and_claims_no_job_served(self) -> None:
        reader = Reader()
        reader.fleets = outcome(0, fleet_list(active=False))
        result = self.check(reader=reader)
        self.assertFalse(result.done)
        self.assertNotIn("usable model route", result.reason)

    def test_implementation_without_a_qualified_endpoint_blocks(self) -> None:
        reader = Reader()
        reader.listing = outcome(0, listing(good_record(roles=["planner"]), roles=("planner",)))
        result = self.check(reader=reader)
        self.assertFalse(result.done)
        self.assertIn("no model does implementation work", result.reason)
        self.assertIn("qualification requalify-fleet", result.reason)

    def test_implementation_with_an_expired_qualification_blocks(self) -> None:
        reader = Reader()
        reader.listing = outcome(0, listing(good_record(expires_at=instant(datetime.now(UTC) - timedelta(seconds=1)))))
        self.assertFalse(self.check(reader=reader).done)


if __name__ == "__main__":
    unittest.main()
