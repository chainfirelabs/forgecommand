"""FC-31.4 tester probes: try to break the several-jobs qualification (CLI, intent, Status page, docs).

Fake tool doubles only: no tool is started, no cloud route is called.  A ``test_defect_*`` test demonstrates a defect in the
implementation under review; it is expected to fail until the defect is repaired.
"""
from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

from forgecommand import job_intents
from forgecommand.job_qualification import CaseResult
from forgecommand.structured_agents import StructuredAgentUnavailable
from tests import fast_fixtures, job_world
from tests import test_jobs_qualify_multi as multi
from tests import test_job_intents as intent_tests
from tests import test_status_qualify_menu_page as menu_page

ROOT = Path(__file__).resolve().parents[1]


def merge_base_sha(repo: Path) -> str | None:
    """The commit this branch left main at: local main first, then origin/main; None when neither gives a merge base."""
    for ref in ("main", "origin/main"):
        found = subprocess.run(["git", "-C", str(repo), "merge-base", "HEAD", ref], capture_output=True, text=True)
        if found.returncode == 0 and found.stdout.strip():
            return found.stdout.strip()
    return None


def added_doc_lines(repo: Path, base: str) -> str:
    """The user guide lines added since base, one per line, each still starting with its plus."""
    added = subprocess.run(["git", "-C", str(repo), "diff", "-U0", base, "--", "docs", ":(exclude)docs/state", ":(exclude)docs/development"],      # user guides only: the history folders quote old names on purpose
                           capture_output=True, text=True, check=True).stdout
    return "\n".join(line for line in added.splitlines() if line.startswith("+") and not line.startswith("+++"))


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Recorder:
    """Records the order the jobs are asked; a job can be made to fail, and the run can be made to overlap-check."""

    def __init__(self, outcomes: dict[str, object] | None = None) -> None:
        self.calls: list[str] = []
        self.outcomes = outcomes or {}
        self.busy = 0
        self.overlap = False

    def __call__(self, job, adapter, **kwargs):
        self.busy += 1
        self.overlap = self.overlap or self.busy > 1
        try:
            if "before_case" in kwargs:
                kwargs["before_case"]()                           # the real runner checks cloud before every case
            self.calls.append(job)
            outcome = self.outcomes.get(job, True)
            if isinstance(outcome, Exception):
                raise outcome
            return [CaseResult("synthetic", bool(outcome), None if outcome else "the answer was wrong")]
        finally:
            self.busy -= 1


# ------------------------------------------------------------------------------------------------ CLI probes
class CliProbe(multi.CliWorld):
    """Subclass only: the implementor's test classes are not re-run from this module."""


class CliExitCodesAndShape(CliProbe):
    def test_exit_codes_all_pass_one_fail_and_all_fail(self) -> None:
        cases = {"all-pass": (Recorder(), 0), "one-fail": (Recorder({"reviewer": False}), 1), "all-fail": (Recorder({"planner": False, "reviewer": False}), 1)}
        for label, (recorder, expected) in cases.items():
            with self.subTest(label=label):
                code, out, err = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "reviewer", "--yes")
                self.assertEqual(expected, code, out + err)
                self.assertEqual(["planner", "reviewer"], recorder.calls)
        self.assertEqual("SOME_NOT_QUALIFIED", multi.documents(out)[-1]["status"])

    def test_the_json_shape_for_several_jobs_is_exact(self) -> None:
        code, out, err = self.run_cli(Recorder({"reviewer": False}), "jobs", "qualify", "tool-one", "planner", "reviewer", "--yes")
        found = multi.documents(out)
        self.assertEqual(3, len(found), out + err)
        self.assertTrue({"step", "status", "job", "identity"} <= set(found[0]), found[0])
        self.assertEqual({"step": "1 of 2", "job": "planner"}, {key: found[0][key] for key in ("step", "job")})
        self.assertEqual({"status", "connection_id", "outcomes"}, set(found[2]))
        self.assertEqual([{"job": "planner", "status": "QUALIFIED"}, {"job": "reviewer", "status": "NOT_QUALIFIED"}], found[2]["outcomes"])

    def test_a_job_that_cannot_be_asked_prints_not_run_with_the_nothing_recorded_words(self) -> None:
        recorder = Recorder({"planner": StructuredAgentUnavailable("the tool did not answer")})
        code, out, _ = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "--yes")
        found = multi.documents(out)
        self.assertEqual(1, code)
        self.assertIn("JOB_QUALIFICATION_UNAVAILABLE", out)
        self.assertIn("Nothing was recorded", out)
        self.assertEqual([], self.rows())

    def test_a_mixed_list_of_known_and_several_unknown_jobs_refuses_before_any_run(self) -> None:
        recorder = Recorder()
        code, out, _ = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "gardener", "bogus", "--yes")
        self.assertEqual(1, code)
        self.assertIn("'gardener', 'bogus' are not jobs", out)
        self.assertEqual([], recorder.calls)
        self.assertEqual([], self.rows())

    def test_an_empty_job_name_is_refused_before_any_run(self) -> None:
        recorder = Recorder()
        code, out, _ = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "", "--yes")
        self.assertEqual(1, code)
        self.assertEqual([], recorder.calls)

    def test_all_needed_with_a_connection_in_no_job_list_asks_nothing_and_exits_zero(self) -> None:
        self.assertEqual(0, self.add_tool("tool-two")[0])
        recorder = Recorder()
        code, out, err = self.run_cli(recorder, "jobs", "qualify", "tool-two", "--all-needed", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual("NOTHING_NEEDED", multi.documents(out)[0]["status"])
        self.assertEqual([], recorder.calls)
        self.assertEqual([], self.rows())

    def test_all_needed_and_named_jobs_together_are_refused_and_nothing_runs(self) -> None:
        recorder = Recorder()
        code, out, _ = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "--all-needed", "--yes")
        self.assertEqual((1, True), (code, "JOB_QUALIFY_CHOICE" in out))
        self.assertEqual([], recorder.calls)

    def test_defect_a_flag_between_job_names_is_accepted(self) -> None:
        recorder = Recorder()
        try:
            code, out, err = self.run_cli(recorder, "jobs", "qualify", "tool-one", "planner", "--yes", "reviewer")
        except SystemExit as exc:
            # defect: argparse binds the job names greedily, so a flag between them ends the list: "unrecognized arguments: reviewer", exit 2, no plain words
            self.fail(f"argparse exited {exc.code} on 'jobs qualify tool-one planner --yes reviewer'; nothing was run and no plain-language refusal was given")
        self.assertEqual(0, code, out + err)
        self.assertEqual(["planner", "reviewer"], recorder.calls)

    def test_defect_all_needed_placed_before_a_job_is_a_usage_error_not_a_refusal(self) -> None:
        recorder = Recorder()
        try:
            code, out, _ = self.run_cli(recorder, "jobs", "qualify", "tool-one", "--all-needed", "planner", "--yes")
        except SystemExit as exc:
            # defect: the intended refusal JOB_QUALIFY_CHOICE is never reached; argparse prints its usage text and exits 2
            self.fail(f"argparse exited {exc.code} on 'jobs qualify tool-one --all-needed planner'; expected the plain JOB_QUALIFY_CHOICE refusal")
        self.assertEqual((1, True), (code, "JOB_QUALIFY_CHOICE" in out))
        self.assertEqual([], recorder.calls)


class CliOneJobForm(CliProbe):
    def test_the_one_job_form_has_no_step_outcomes_or_multi_words(self) -> None:
        code, out, _ = self.run_cli(Recorder(), "jobs", "qualify", "tool-one", "answerer", "--yes")
        self.assertEqual(0, code)
        found = multi.documents(out)
        self.assertEqual(1, len(found))
        self.assertEqual("QUALIFIED", found[0]["status"])
        self.assertNotIn("step", found[0])
        self.assertNotIn("outcomes", found[0])

    def test_defect_all_needed_for_a_local_model_gives_a_garbled_sentence(self) -> None:
        self.cli("models", "add", "local-one", "--kind", "local-model", "--endpoint", "local-large", "--yes")
        code, out, _ = self.run_cli(Recorder(), "jobs", "qualify", "local-one", "--all-needed", "--yes")
        self.assertEqual(1, code)
        # defect: with --all-needed no role is named, so the sentence reads "add the role it lacks to its endpoint"
        self.assertNotIn("it lacks", out)


class CliPlanGrammar(CliProbe):
    def setUp(self) -> None:
        super().setUp()
        self.tool = job_world.tool_connection("tool-one", self.tool_path, label="tool-one")
        job_world.assign(self.db, [self.tool], {"planner": ["tool-one"]})

    def test_defect_all_needed_with_exactly_one_job_plans_in_the_several_jobs_words(self) -> None:
        code, out, err = self.run_cli(Recorder(), "jobs", "qualify", "tool-one", "--all-needed", answers=["n"], terminal=True)
        self.assertEqual(0, code, out + err)
        # defect: one job is planned as "for each of these 1 jobs" with a numbered list of one
        self.assertNotIn("these 1 jobs", err)


# ------------------------------------------------------------------------------------------------ intent probes
class IntentProbe(intent_tests.JobIntentWorld):
    def submit(self, params: dict, recorder: Recorder | None = None):
        recorder = recorder or Recorder()
        from unittest.mock import patch
        with patch.object(job_intents.jq, "run_job_cases", recorder), patch("forgecommand.job_routes.JobRoutes._adapter", lambda self, *a, **k: (object(), "example-model", {})):
            return self.service.submit(self.phone_principal, self.service.new_envelope(
                "jobs.qualify", "tool-one", params, precondition_digest=self.service.precondition_digest("jobs.qualify", "tool-one", params, self.phone_principal)))


class IntentSequence(IntentProbe):
    def test_four_jobs_run_in_the_order_given_and_never_overlap(self) -> None:
        order = ["answerer", "approval_recommender", "planner", "reviewer"]
        recorder = Recorder()
        sent = self.submit({"jobs": order}, recorder)
        self.assertEqual("SUCCEEDED", sent["outcome"], sent)
        self.assertEqual(order, recorder.calls)
        self.assertFalse(recorder.overlap)

    def test_cloud_switched_off_between_jobs_stops_the_rest_and_records_only_what_ran(self) -> None:
        from unittest.mock import patch
        from forgecommand.settings_store import SettingsStore
        store = SettingsStore(self.db)
        calls: list[str] = []

        def fake(job, adapter, **kwargs):
            kwargs["before_case"]()                               # the real runner checks cloud before every case
            calls.append(job)
            if job == "planner":                                  # the person turns cloud connections off while the first job is running
                store.change({"cloud.connections": "off"}, based_on=store.current().version, actor="test", reason="off", may_remove_lock=True)
            return [CaseResult("synthetic", True, None)]

        with patch.object(job_intents.jq, "run_job_cases", fake), patch("forgecommand.job_routes.JobRoutes._adapter", lambda self, *a, **k: (object(), "example-model", {})):
            sent = self.service.submit(self.phone_principal, self.service.new_envelope(
                "jobs.qualify", "tool-one", {"jobs": ["planner", "reviewer"]}, precondition_digest=self.service.precondition_digest("jobs.qualify", "tool-one", {"jobs": ["planner", "reviewer"]}, self.phone_principal)))
        self.assertEqual("SUCCEEDED", sent["outcome"])
        self.assertEqual(["planner"], calls)
        self.assertEqual([("tool-one", "planner")], [(row["connection_id"], row["job"]) for row in self.db.query("SELECT connection_id,job FROM job_qualifications")])
        words = {item["job"]: item["words"] for item in self.service.job_intents.view_data()["last"]}
        self.assertIn("could not be asked", words["reviewer"])
        self.assertEqual([], self.service.job_intents.view_data()["running"])

    def test_a_refused_request_leaves_no_running_state_behind(self) -> None:
        from forgecommand.settings_store import SettingsStore
        store = SettingsStore(self.db)
        store.change({"cloud.connections": "off"}, based_on=store.current().version, actor="test", reason="off", may_remove_lock=True)
        recorder = Recorder()
        sent = self.submit({"jobs": ["planner", "reviewer"]}, recorder)
        self.assertEqual("FAILED", sent["outcome"])
        self.assertEqual([], recorder.calls)
        self.assertEqual([], self.service.job_intents.view_data()["running"])
        self.assertEqual({"running": False, "running_jobs": []}, {key: self.service.job_intents.facts_qualify("tool-one", {"jobs": ["planner", "reviewer"]})[key] for key in ("running", "running_jobs")})


class IntentValidationEdges(IntentProbe):
    def check(self, params: dict):
        return self.service.preview(self.phone_principal, "jobs.qualify", "tool-one", params)

    def test_zero_five_duplicate_non_string_and_unknown_items_each_refuse(self) -> None:
        from forgecommand.intents import IntentInvalid
        bad = [{"jobs": []}, {"jobs": ["planner", "reviewer", "approval_recommender", "answerer", "planner"]}, {"jobs": ["planner", "planner"]},
               {"jobs": [None]}, {"jobs": [True]}, {"jobs": ["gardener"]}, {"jobs": ["planner", ["reviewer"]]}, {"job": ["planner"]}, {"job": None}, {"jobs": None},
               {"job": "planner", "jobs": None}]
        for params in bad:
            with self.subTest(params=params), self.assertRaises(IntentInvalid):
                self.check(params)

    def test_the_refusal_names_the_unknown_item_and_the_known_list(self) -> None:
        from forgecommand.intents import IntentInvalid
        with self.assertRaises(IntentInvalid) as caught:
            self.check({"jobs": ["planner", "gardener"]})
        self.assertIn("'gardener' is not a job", str(caught.exception))


# ------------------------------------------------------------------------------------------------ Status page probes
NODE_LABEL = menu_page.MENU + r"""
(async()=>{
  const out={};
  MENUFACTS.label='<img src=x onerror="alert(1)"><b>Tool one</b>';
  mboot(['jobs.qualify']);await sleep(300);
  qualifyButtons()[0].click();await sleep(20);
  const menu=menuNode();
  out.menuText=menu.textContent;
  out.imgs=all(rowsBox(),n=>n.tag==='img').length;
  out.bolds=all(rowsBox(),n=>n.tag==='b').length;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

NODE_SELECTION = menu_page.MENU + r"""
(async()=>{
  const out={};
  mboot(['jobs.qualify']);await sleep(300);
  qualifyButtons()[0].click();await sleep(20);
  const boxes=checks();
  boxes[0].checked=false;boxes[1].checked=true;
  boxes.forEach(b=>(b.listeners.change||[]).forEach(f=>f({target:b})));
  buttons(menuNode()).find(b=>b.textContent==='Qualify selected').click();await sleep(80);
  const confirm=buttons(sheetNode()).find(b=>b.textContent==='Qualify the selected jobs');
  confirm.click();confirm.click();await sleep(100);
  out.posts=posts.length;out.params=posts[0]?posts[0].params:null;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

NODE_JOBS_PANEL = menu_page.MENU + r"""
(async()=>{
  const out={};
  const JL={schema_version:'1.0',readable:true,cloud_state:'on',max_entries:5,connections:[],last:[],
    jobs:[{job:'planner',title:'Planner',does:'plan requests',list_words:'The planner list',work_waiting:false,entries:[]},
          {job:'reviewer',title:'Reviewer',does:'review changed work',list_words:'The reviewer list',work_waiting:false,entries:[]}],
    running:[{connection_id:'tool-one',job:'planner',since:'2026-10-29T10:00:00+00:00',waiting:false},
             {connection_id:'tool-one',job:'reviewer',since:'2026-10-29T10:00:00+00:00',waiting:true}]};
  const routes={'/api/v1/session':SESSION(['jobs.assign','jobs.qualify']),'/api/v1/health-summary':OKHEALTH({rows:[]}),'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
    '/api/v1/timeline':{data:{events:[],kinds:[],has_more:false},meta:{}},'/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{}},
    '/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},'/api/v1/job-lists':{schema_version:'1.0',jobs:JL}};
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];posts.length=0;
  boot(['SHELL','STATUS'],'/status',routes);await sleep(300);
  const jobs=ids['jobs']||doc.getElementById('jobs');
  out.text=jobs?jobs.textContent:'(no jobs node)';out.panelHidden=ids['jobs-panel']?ids['jobs-panel'].hidden:'none';
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


def run_node(test: unittest.TestCase, scenario: str) -> dict:
    return menu_page.run_status(test, scenario)


class StatusProbes(unittest.TestCase):
    def test_a_connection_label_with_markup_stays_text(self) -> None:
        seen = run_node(self, NODE_LABEL)
        self.assertEqual(0, seen["imgs"], seen)
        self.assertEqual(0, seen["bolds"], seen)
        self.assertIn("<img src=x", seen["menuText"])

    def test_one_intent_carries_exactly_the_checked_jobs_and_a_double_click_sends_one(self) -> None:
        seen = run_node(self, NODE_SELECTION)
        self.assertEqual(1, seen["posts"], seen)
        self.assertEqual({"jobs": ["reviewer", "answerer"]}, seen["params"])

    def test_defect_the_jobs_panel_shows_a_waiting_job_as_asking_now(self) -> None:
        seen = run_node(self, NODE_JOBS_PANEL)
        self.assertIn("Reviewer", seen["text"], seen)                                    # the panel was drawn, so the next line is a real check
        # defect: the panel does not read "waiting" (status.js renderJobs), so the reviewer job, still waiting its turn, is shown as "Asking ... the cases now"
        self.assertNotIn("Asking tool-one the cases now", seen["text"], seen)


# ------------------------------------------------------------------------------------------------ docs probes
class DocsProbes(unittest.TestCase):
    def test_the_expiry_window_the_guide_names_is_the_code_window(self) -> None:
        from forgecommand.connections import EXPIRY_WARNING_DAYS
        self.assertEqual(7, EXPIRY_WARNING_DAYS)
        self.assertIn("ends within 7 days", (ROOT / "docs" / "guides" / "fleet-qualification.md").read_text())

    def test_the_new_sentences_name_no_model_or_vendor(self) -> None:
        base = merge_base_sha(ROOT)
        if base is None:
            self.skipTest("no main or origin/main ref with a merge base, so the lines this branch adds cannot be listed")
        new_lines = added_doc_lines(ROOT, base)
        new_lines = re.sub(r"`(openai-chat|anthropic-messages|google-gemini)`|--api openai-chat", "", new_lines)   # the `models add --api` choices are wire-protocol names the CLI takes, not a model or vendor default
        self.assertEqual([], re.findall(r"\b(codex|claude|gemini|openai|anthropic|gpt)\w*", new_lines, flags=re.IGNORECASE))

    def test_the_guide_does_not_promise_the_status_page_run_is_never_repeated_from_the_cli(self) -> None:
        # the CLI path (jobs_cli._qualify) never consults the controller's in-memory running map, so the served guide must not promise more
        guide = (ROOT / "docs" / "guides" / "fleet-qualification.md").read_text()
        self.assertNotIn("is not started a second time", guide)


if __name__ == "__main__":
    unittest.main()
