"""FC-29 B-1: live questions are used only between a controller and a worker that both know about them (worker protocol v1 stays compatible both ways)."""
import json
import threading
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from jsonschema import Draft202012Validator

from forgecommand.runtime import acp_supervisor
from forgecommand.runtime.acp import supervisor_configuration
from forgecommand.worker import runner as runner_module
from forgecommand.worker.client import Response
from forgecommand.worker.runner import WorkerRunner

# The heartbeat body exactly as the protocol defined it before live questions (commit 561bf2f): an older controller refuses anything else.
BASELINE_HEARTBEAT = {
    "type": "object", "additionalProperties": False, "required": ["state"],
    "properties": {
        "state": {"enum": ["running", "finishing", "stopping", "fenced", "holding"]},
        "acknowledged": {"type": "array", "maxItems": 4, "items": {"enum": ["cancel", "interrupt", "recover", "release"]}},
        "activity_seq": {"type": "integer", "minimum": 0},
    },
}
QUESTION = {"question_id": "question-" + "a" * 40, "session_id": "session", "callback_id": '"cb"', "question": "Which color?", "state": "PENDING"}


class FakeController:
    """An older controller refuses a body its schema does not know; a newer one also says it can relay a question."""

    def __init__(self, *, knows_questions: bool) -> None:
        self.knows_questions = knows_questions
        self.bodies: list[dict] = []
        self.validator = Draft202012Validator(BASELINE_HEARTBEAT)

    def post_json(self, path, body, **_kw):
        self.bodies.append(body)
        if not self.knows_questions and not self.validator.is_valid(body):
            return Response(400, {}, json.dumps({"error": {"code": "bad_body", "message": "not valid"}}).encode())      # (the lease would not be extended)
        answer = {"schema_version": "1.0", "lease": "active", "lease_seconds": 120, "commands": []}
        if self.knows_questions:
            answer["live_questions"] = True
        return Response(200, {}, json.dumps(answer).encode())


def job_stub():
    job = SimpleNamespace(job_id="job-1", kind="STEP", state="RUNNING", runner_id="runner", attempt_id="attempt", packet={"task_id": "task"}, pending_acks=set(), live_questions=False,
                          stop_requested=threading.Event(), recover_requested=threading.Event(), finished=threading.Event(), last_ok=0.0, applied=[])
    job.needs_heartbeat = lambda: True
    job.heartbeat_state = lambda: "running"
    job.apply_commands = lambda commands: job.applied.extend(commands)
    return job


class WorkerHeartbeatCompatibilityTests(unittest.TestCase):
    def runner(self, controller, job):
        runner = object.__new__(WorkerRunner)
        runner.jobs, runner.lock, runner.stopping, runner.transport, runner.single, runner.ledger = {job.job_id: job}, threading.RLock(), threading.Event(), controller, None, object()
        runner.fence_if_due = lambda: None
        return runner

    def test_without_the_flag_the_worker_sends_the_baseline_body_and_keeps_its_lease(self) -> None:
        controller, job = FakeController(knows_questions=False), job_stub()
        with patch.object(runner_module, "RuntimeQuestions") as questions:
            questions.return_value.export.return_value = QUESTION         # a question is waiting, but this controller never said it relays them
            runner = self.runner(controller, job)
            runner.heartbeat_once()
            runner.heartbeat_once()
        self.assertEqual(2, len(controller.bodies))
        for body in controller.bodies:
            self.assertNotIn("question", body)
            self.assertTrue(Draft202012Validator(BASELINE_HEARTBEAT).is_valid(body), body)
        self.assertFalse(job.live_questions)
        self.assertFalse(job.recover_requested.is_set() or job.stop_requested.is_set())     # the lease was extended, so the job is not recovered or stopped
        questions.return_value.export.assert_not_called()

    def test_after_the_controller_says_it_relays_questions_the_worker_sends_one(self) -> None:
        controller, job = FakeController(knows_questions=True), job_stub()
        with patch.object(runner_module, "RuntimeQuestions") as questions:
            questions.return_value.export.return_value = QUESTION
            runner = self.runner(controller, job)
            runner.heartbeat_once()       # the first answer carries the flag
            runner.heartbeat_once()
        self.assertNotIn("question", controller.bodies[0])
        self.assertEqual(QUESTION, controller.bodies[1]["question"])
        self.assertTrue(job.live_questions)


    def test_a_controller_that_stops_offering_questions_is_sent_none_after_that(self) -> None:
        """F3: every controller answer decides, so a lease moved to (or answered by) a controller without the flag goes back to the baseline body."""
        controller, job = FakeController(knows_questions=True), job_stub()
        with patch.object(runner_module, "RuntimeQuestions") as questions:
            questions.return_value.export.return_value = QUESTION
            runner = self.runner(controller, job)
            runner.heartbeat_once()
            runner.heartbeat_once()
            self.assertTrue(job.live_questions)
            controller.knows_questions, controller.validator = False, Draft202012Validator({})      # (a controller that still accepts the body but no longer says it relays questions)
            runner.heartbeat_once()          # the last body that still carried a question; this answer has no flag
            runner.heartbeat_once()
        self.assertIn("question", controller.bodies[1])
        self.assertNotIn("question", controller.bodies[3])
        self.assertFalse(job.live_questions)

    def test_the_heartbeat_without_the_flag_validates_against_the_baseline_schema_in_git(self) -> None:
        """The heartbeatRequest definition of commit 561bf2f (before live questions), read from git when this checkout has that history."""
        import subprocess
        done = subprocess.run(["git", "show", "561bf2f:src/forgecommand/schemas/worker-protocol-v1.schema.json"], capture_output=True, text=True, cwd=str(Path(__file__).resolve().parents[1]))
        if done.returncode != 0:
            self.skipTest("commit 561bf2f is not in this checkout")
        baseline = json.loads(done.stdout)["$defs"]["heartbeatRequest"]
        self.assertEqual(BASELINE_HEARTBEAT["properties"].keys(), baseline["properties"].keys())
        controller, job = FakeController(knows_questions=False), job_stub()
        with patch.object(runner_module, "RuntimeQuestions") as questions:
            questions.return_value.export.return_value = QUESTION
            self.runner(controller, job).heartbeat_once()
        self.assertTrue(Draft202012Validator(baseline).is_valid(controller.bodies[0]), controller.bodies[0])


class SupervisorCompatibilityTests(unittest.TestCase):
    PACKET = {"objective": "Tidy", "acceptance_criteria": [], "allowed_write_scope": ["src/**"], "required_checks": [], "result_template": {}}

    def test_the_prompt_invites_questions_only_when_the_controller_offered_them(self) -> None:
        self.assertIn(".forgecommand-question.json", acp_supervisor._agent_prompt(self.PACKET, live_questions=True))
        silent = acp_supervisor._agent_prompt(self.PACKET, live_questions=False)
        self.assertNotIn(".forgecommand-question.json", silent)
        self.assertNotIn(".forgecommand-reply.json", silent)

    def test_the_supervisor_configuration_carries_the_flag_only_when_set(self) -> None:
        launch = SimpleNamespace(arguments=[], environment={}, inference_forward=None, workspace_view=None)
        common = dict(runner_id="r", database="d", ledger=None, token_path="t", control_socket_path="s", worktree="w", worker_identity="i", model_identity="m",
                      agent_executable="a", agent_version="v", agent_tool_sha256="a" * 64, launch=launch, task_packet=self.PACKET)
        self.assertNotIn("live_questions", supervisor_configuration(**common))
        self.assertIs(True, supervisor_configuration(**common, live_questions=True)["live_questions"])


if __name__ == "__main__":
    unittest.main()
