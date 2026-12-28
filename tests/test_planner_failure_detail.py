"""Issues 189 and 190: a planner that fails says why, in the route evidence and in plain words, and a long request still reaches the tool."""
import json
import unittest
from unittest.mock import patch

import tests.test_run as base
from forgecommand import agent_routing, failure_detail
from forgecommand.contracts import TaskBrief
from forgecommand.job_routes import JobRoutes
from forgecommand.structured_agents import PLANNER_BRIEF_DIGEST_PLACEHOLDER
from tests import fast_fixtures
from tests.test_assistant_process_supervisor import _Process, _Stream

ACTOR = base.ACTOR
HELPERS = {name: getattr(base.RunServiceTests, name) for name in ("setUp", "tearDown", "listed_service", "fake_supervisor_kwargs", "own_the_controller")}
del base

STAMP = "2026-12-16T12:00:00+00:00"
FAKE_TOKEN = "ghp_" + "a1B2c3D4e" * 4          # a made-up token shaped like a real one
ECHO = "Please rework the example module so that every example entry keeps its own example label"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class _Dead(_Process):
    """A stub agent tool that exits at once with an error on its error stream."""

    def __init__(self, code: int, err: bytes):
        super().__init__(b"")
        self.returncode = code
        self.stderr = _Stream([err])


def _long_request(size: int = 16384) -> str:
    return ((ECHO + ". ") * (size // len(ECHO) + 1))[:size]


class PlannerFailureDetail(unittest.TestCase):
    setUp = HELPERS["setUp"]
    tearDown = HELPERS["tearDown"]
    listed_service = HELPERS["listed_service"]
    fake_supervisor_kwargs = HELPERS["fake_supervisor_kwargs"]
    own_the_controller = HELPERS["own_the_controller"]

    def plan_answer(self, *, steps: int = 1) -> bytes:
        sha = self.controller.git.resolve(self.repo, "main")
        body = TaskBrief.legacy(task_id="run-plan", repository_id="example/forgecommand", objective="change the example module", write_scope=["src/**"],
                                checks=["python3 -m unittest discover -s tests"], created_at=STAMP, submitter_identity="planner").to_object()
        body["context_sources"] = [f"git:{sha}"]
        nodes = [{"node_id": f"step-{index}", "task_type": "implementation", "title": "change", "objective": "change the example module", "dependencies": [],
                  "read_scope": ["src/**"], "write_scope": ["src/**"], "required_tools": ["read", "edit", "write", "bash"], "model_role": "implementation",
                  "minimum_context": 32768, "slots": 1, "checks": ["python3 -m unittest discover -s tests"], "required_inputs": ["brief"],
                  "outputs": [{"artifact_id": f"candidate-{index}", "media_type": "application/json", "description": "candidate"}]} for index in range(steps)]
        spec = {"schema_version": "1.0", "planner_identity": "example-cli/example-model-a", "brief_digest": PLANNER_BRIEF_DIGEST_PLACEHOLDER,
                "repository_id": "example/forgecommand", "nodes": nodes}
        return json.dumps({"kind": "PLAN", "questions": [], "task_brief_json": json.dumps(TaskBrief.from_object(body).to_object(), sort_keys=True),
                           "plan_spec_json": json.dumps(spec, sort_keys=True)}).encode()

    def ask(self, factory, *, size: int = 16384, risk: str = "HIGH"):
        service, _tool, _executable = self.listed_service(local=False)
        kwargs = self.fake_supervisor_kwargs(b"")
        kwargs["process_factory"] = factory
        service.tool_supervisor_kwargs = kwargs
        patched = patch.object(service, "_planner_timestamp", lambda _digest: STAMP)
        patched.start()
        self.addCleanup(patched.stop)
        self.own_the_controller()
        outcome = service.run(_long_request(size), cwd=self.repo, actor=ACTOR, risk=risk)
        rows = self.controller.db.query("SELECT outcome, unavailable_json FROM job_route_evidence ORDER BY evidence_id")
        entries = [item for row in rows for item in json.loads(row["unavailable_json"])]
        return outcome, entries, rows

    # ---- item 1: what a 16 KB request does with each stub
    def test_a_long_request_reaches_the_tool_and_a_valid_plan_is_taken(self):
        outcome, entries, _rows = self.ask(lambda *a, **k: _Process(self.plan_answer()))
        self.assertNotEqual("BLOCKED", outcome.status, outcome.body)
        self.assertEqual([], entries)

    def test_a_stub_that_exits_with_an_error_is_reported_as_that_at_any_request_length(self):
        for size in (200, 16384):
            with self.subTest(size=size):
                outcome, entries, _rows = self.ask(lambda *a, **k: _Dead(1, b"boom: the example service refused\n"), size=size)
                self.assertEqual("BLOCKED", outcome.status)
                self.assertNotIn("validation failure", outcome.body["reason"])
                self.assertEqual(1, entries[0]["detail"]["exit_code"])
                self.assertIn("boom: the example service refused", entries[0]["detail"]["error_tail"])
            self.tearDown()
            self.setUp()

    def test_a_stub_that_prints_text_that_is_not_a_plan_names_the_check(self):
        outcome, entries, _rows = self.ask(lambda *a, **k: _Process(b"I could not make a plan."))
        self.assertEqual("BLOCKED", outcome.status)
        detail = entries[0]["detail"]
        self.assertEqual((0, 24), (detail["exit_code"], detail["output_chars"]))
        self.assertTrue(detail["check"])
        self.assertIn("answered, but its answer was not a plan ForgeCommand could use", outcome.body["reason"])

    def test_a_plan_over_the_task_cap_is_too_big_for_one_plan(self):
        outcome, entries, _rows = self.ask(lambda *a, **k: _Process(self.plan_answer(steps=33)))
        self.assertEqual("BLOCKED", outcome.status)
        self.assertEqual("PLAN_TOO_MANY_TASKS", entries[0]["detail"]["check"])
        reason = outcome.body["reason"]
        self.assertIn("too big for one plan", reason)
        self.assertIn("Split the request into smaller requests", reason)

    def test_a_request_longer_than_a_tool_reads_is_refused_in_plain_words_before_the_tool_starts(self):
        started = []
        outcome, entries, _rows = self.ask(lambda *a, **k: started.append(True) or _Process(self.plan_answer()), size=20000)
        self.assertEqual("BLOCKED", outcome.status)
        self.assertEqual([], started)
        self.assertEqual("REQUEST_TOO_LONG", entries[0]["detail"]["check"])
        self.assertIn("longer than a planner tool reads (16384 characters)", outcome.body["reason"])
        self.assertIn("Split the request into smaller requests", outcome.body["reason"])

    # ---- item 3: the words
    def test_the_words_name_each_tried_planner_and_never_say_none_is_connected(self):
        outcome, _entries, _rows = self.ask(lambda *a, **k: _Dead(2, b"first line\nthe example service is unreachable\n"))
        reason = outcome.body["reason"]
        self.assertIn('The planner tool-a stopped with exit code 2 and said "the example service is unreachable".', reason)
        self.assertIn("first usable planner only", reason)
        self.assertNotIn("no planner is connected or usable", reason)
        self.assertNotIn("[truncated]", reason)
        self.assertNotIn("forgecommand jobs", reason)       # a long command lives behind the help words, not in the card
        self.assertIn("Why planning failed", reason)
        self.assertNotIn("cause", outcome.body)              # a planner was asked, so this is not the "connect a planner" case

    def test_a_request_that_asks_for_no_planner_keeps_the_earlier_words(self):
        trace = agent_routing.Trace("planner", "d" * 64, 0)
        error = agent_routing.NoRoute("planner", trace, entered_empty=True)
        self.assertIn("no planner is assigned", str(error))
        self.assertTrue(error.no_planner)

    # ---- item 2: bounded, redacted, never the request
    def test_the_detail_holds_no_secret_and_no_line_of_the_request(self):
        err = (f"token {FAKE_TOKEN} was refused\n{ECHO}\n" + "line\n" * 40).encode()
        outcome, entries, rows = self.ask(lambda *a, **k: _Dead(3, err))
        stored = rows[0]["unavailable_json"]
        self.assertNotIn(FAKE_TOKEN, stored)
        self.assertNotIn(ECHO, stored)
        self.assertNotIn(FAKE_TOKEN, json.dumps(outcome.body))
        self.assertLessEqual(len(entries[0]["detail"]["error_tail"].splitlines()), 20)

    def test_the_detail_is_bounded_and_the_evidence_stays_valid_json(self):
        tail = "\n".join(f"line {index} " + "x" * 90 for index in range(60))
        detail = failure_detail.failure_detail(exit_code=1, error_output=tail, output_chars=5, check="PLAN_SHAPE_INVALID")
        self.assertLessEqual(len(detail["error_tail"]), failure_detail.TAIL_CHARS)
        self.assertLessEqual(len(detail["error_tail"].splitlines()), 20)
        self.assertTrue(detail["error_tail"].endswith("x" * 90))
        entries = [{"position": index, "connection_id": f"tool-{index}", "reason_code": "StructuredAgentUnavailable", "reason": "x", "detail": dict(detail)} for index in range(5)]
        text = JobRoutes.fitted_json(entries)
        self.assertLessEqual(len(text), 6000)
        self.assertEqual(5, len(json.loads(text)))

    def test_a_detail_that_is_not_ours_is_dropped(self):
        self.assertIsNone(failure_detail.clean_detail("text"))
        self.assertIsNone(failure_detail.clean_detail({"exit_code": "1", "other": "x"}))
        self.assertEqual({"exit_code": 1}, failure_detail.clean_detail({"exit_code": 1, "other": "x"}))
        self.assertEqual("PLAN_SHAPE_INVALID", failure_detail.plan_check_of("structured task contracts are invalid [PLAN_SHAPE_INVALID]"))

    def test_a_group_plan_the_controller_refused_says_why_in_its_own_words(self):
        def sentence(words, job="planner"):
            return agent_routing.tried_sentence(job, agent_routing.SkippedEntry(0, "conn-1", "StructuredAgentMalformed", words))
        said = sentence("a step of repo-a depends on a step of another repository (change-b); steps of different repositories cannot depend on each other")
        self.assertEqual("The planner conn-1 answered with a plan ForgeCommand refused: a step depends on a step of another repository; steps of different repositories cannot depend on each other.", said)
        self.assertNotIn("repo-a", said)
        self.assertIn("exactly repository_id, task_brief and plan_spec", sentence("a member of a group answer must have exactly repository_id, task_brief and plan_spec"))
        self.assertIn("not one of the group's repositories", sentence("'secret-name' is not one of the group's repositories"))
        self.assertNotIn("secret-name", sentence("the answer names 'secret-name', which is not one of the group's repositories"))
        self.assertIn("34 steps in all", sentence("the plans have 34 steps in all, and a set of work may have at most 32"))

    def test_words_that_are_not_the_controllers_fixed_ones_stay_hidden(self):
        said = agent_routing.tried_sentence("planner", agent_routing.SkippedEntry(0, "conn-1", "StructuredAgentMalformed", "the tool wrote: hello from the tool"))
        self.assertEqual("The planner conn-1 answered, but its answer was not a plan ForgeCommand could use.", said)
        self.assertEqual("", agent_routing.controller_refusal_words("the plans have no steps and then the tool said more"))


if __name__ == "__main__":
    unittest.main()
