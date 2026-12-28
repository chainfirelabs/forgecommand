"""FC-34.1 (D-089), slice 3: applying an agent configuration to a worker, and keeping worker protocol v1 compatible in both directions.

Acceptance item 8: a new worker with an old controller, and an old worker with a new controller (the same pattern as FC-29 B-1, ``test_runtime_questions_compat``).  The rules:

* A controller sends a configuration only to a worker that advertised support (an entry of the toolchains in its machine report: an existing field), and tells the worker in its accept answer that
  the job's packet carries one.  A worker honours a configuration only when the accept answer says so.
* A controller that has no such feature says nothing (the accept answer is what it was), so a new worker behaves exactly as before.
* A worker that did not advertise support is never sent a configuration: the task stops with a plain explanation (or runs the baseline when the project opted in); it is never dropped silently.
* The report a new worker sends is accepted by the schema an older controller had.
"""
from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from jsonschema import Draft202012Validator

from forgecommand import agent_configurations as agents
from forgecommand.runtime import acp_supervisor
from forgecommand.runtime.acp import supervisor_configuration
from forgecommand.worker import selftest
from forgecommand.worker.executor import JobExecution, JobFailed
from forgecommand.worker_protocol import _schema
from forgecommand.worker_service import WorkerService

INSTRUCTIONS = "Prefer small, reviewable steps."


def packet_with(instructions: str | None = INSTRUCTIONS, **extra) -> dict:
    manifest = {"schema": agents.MANIFEST_SCHEMA, "manifest_digest": "a" * 64, "applied": {}, "not_applied": []}
    if instructions is not None:
        manifest["instructions"] = {"label": agents.LABEL, "text": instructions, "sha256": "b" * 64, "chars": len(instructions)}
    return {"objective": "Tidy", "acceptance_criteria": [], "allowed_write_scope": ["src/**"], "required_checks": [], "result_template": {}, "agent_configuration": manifest, **extra}


class Reply:
    """What a controller's accept answer looks like to the worker."""

    def __init__(self, body) -> None:
        self.body = body

    def json(self):
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


def execution() -> JobExecution:
    job = object.__new__(JobExecution)
    job.live_questions = job.agent_configuration = False
    job.runner = SimpleNamespace(stop_guard_enabled=False)      # like a default runner with the runtime stop guard off: no process-identity gate
    return job


class WorkerHonoursOnlyWhatTheControllerOffered(unittest.TestCase):
    def test_an_older_controller_says_nothing_so_a_new_worker_behaves_as_before(self) -> None:
        old_answer = {"schema_version": "1.0", "lease": "active", "lease_seconds": 120}                     # an accept answer from before live questions and configurations
        job = execution()
        job._read_accept(Reply(old_answer))
        self.assertEqual((False, False), (job.live_questions, job.agent_configuration))
        job._require_offered_configuration({"objective": "Tidy"})                                          # no configuration in the packet: the job is run as it always was
        with self.assertRaises(JobFailed) as caught:                                                       # a packet that somehow carries instructions is refused, never run without them
            job._require_offered_configuration(packet_with())
        self.assertIn("did not offer", str(caught.exception))

    def test_a_controller_that_offers_it_is_honoured_and_a_baseline_record_needs_no_offer(self) -> None:
        job = execution()
        job._read_accept(Reply({"schema_version": "1.0", "lease": "active", "lease_seconds": 120, "live_questions": True, "agent_configuration": True}))
        self.assertEqual((True, True), (job.live_questions, job.agent_configuration))
        job._require_offered_configuration(packet_with())
        plain = execution()
        plain._require_offered_configuration(packet_with(instructions=None))                               # a "fallback to baseline" record carries no instructions: nothing to honour

    def test_the_check_runs_before_anything_is_prepared(self) -> None:
        """The wiring: a job whose packet carries instructions that were not offered fails at the start of its preparation, before a working copy or an agent is touched."""
        job = execution()
        job.note = lambda *args, **kwargs: None
        job._local_packet = lambda: packet_with()
        with self.assertRaises(JobFailed) as caught:
            job._prepare_and_start()
        self.assertIn("did not offer", str(caught.exception))

    def test_every_answer_decides_and_anything_unreadable_is_no(self) -> None:
        job = execution()
        job._read_accept(Reply({"agent_configuration": True}))
        self.assertTrue(job.agent_configuration)
        for answer in ({"agent_configuration": "yes"}, {"agent_configuration": 1}, {}, ValueError("not json"), ["not", "a", "mapping"]):
            job._read_accept(Reply(answer))
            self.assertFalse(job.agent_configuration, answer)

    def test_the_supervisor_configuration_carries_the_flag_only_when_set(self) -> None:
        launch = SimpleNamespace(arguments=[], environment={}, inference_forward=None, workspace_view=None)
        common = dict(runner_id="r", database="d", ledger=None, token_path="t", control_socket_path="s", worktree="w", worker_identity="i", model_identity="m",
                      agent_executable="a", agent_version="v", agent_tool_sha256="a" * 64, launch=launch, task_packet=packet_with())
        self.assertNotIn("agent_configuration", supervisor_configuration(**common))
        self.assertIs(True, supervisor_configuration(**common, agent_configuration=True)["agent_configuration"])


class SupervisorPromptTests(unittest.TestCase):
    PLAIN = {"objective": "Tidy", "acceptance_criteria": [], "allowed_write_scope": ["src/**"], "required_checks": [], "result_template": {}}

    def test_the_prompt_is_byte_identical_without_a_configuration(self) -> None:
        for flag in (False, True):
            self.assertEqual(acp_supervisor._agent_prompt(self.PLAIN), acp_supervisor._agent_prompt(self.PLAIN, agent_configuration=flag))
        self.assertNotIn("agent_configuration", acp_supervisor._agent_prompt(self.PLAIN, agent_configuration=True))

    def test_the_instructions_appear_as_a_labelled_lower_priority_section_only_when_offered(self) -> None:
        packet = packet_with()
        without = acp_supervisor._agent_prompt(packet)
        self.assertNotIn(INSTRUCTIONS, without)
        shown = acp_supervisor._agent_prompt(packet, agent_configuration=True)
        self.assertIn(INSTRUCTIONS, shown)
        self.assertIn("agent_configuration_instructions", shown)
        self.assertIn("it ranks below the repository's own instruction files and below every rule above", shown)
        self.assertIn("never changes required_checks, allowed_write_scope", shown)
        self.assertEqual(acp_supervisor._agent_prompt(self.PLAIN), acp_supervisor._agent_prompt({**packet, "agent_configuration": packet_with(instructions=None)["agent_configuration"]}, agent_configuration=True))

    def test_a_supervisor_not_told_to_honour_a_configuration_refuses_a_packet_that_carries_instructions(self) -> None:
        with self.assertRaises(acp_supervisor.ACPProtocolError) as caught:
            acp_supervisor._configuration_offered({"task_packet": packet_with()})
        self.assertIn("did not offer", str(caught.exception))
        self.assertTrue(acp_supervisor._configuration_offered({"task_packet": packet_with(), "agent_configuration": True}))
        self.assertFalse(acp_supervisor._configuration_offered({"task_packet": self.PLAIN}))
        self.assertFalse(acp_supervisor._configuration_offered({"task_packet": packet_with(instructions=None)}))


class NewControllerOldWorkerTests(unittest.TestCase):
    """The controller side.  An old worker reads only the keys it knows, so the accept answer of every job without a configuration must be exactly the old answer."""

    def service(self, packet: dict | None):
        rows = [] if packet is None else [{"task_packet_json": json.dumps(packet)}]
        service = object.__new__(WorkerService)
        service.db = SimpleNamespace(query=lambda *a, **k: rows)
        return service

    def test_a_job_without_a_configuration_gets_the_answer_it_always_got(self) -> None:
        answer = self.service({"task_id": "t"})._accepted({"attempt_id": "attempt-1"})
        self.assertEqual({"schema_version": "1.0", "lease": "active", "lease_seconds": 120, "live_questions": True}, answer)
        self.assertEqual(answer, self.service(None)._accepted({"attempt_id": "attempt-1"}))
        self.assertEqual(answer, self.service({"task_id": "t"})._accepted({"attempt_id": None}))

    def test_a_job_with_a_configuration_adds_one_key_and_nothing_else(self) -> None:
        answer = self.service({"task_id": "t", "agent_configuration": {"manifest_digest": "a" * 64}})._accepted({"attempt_id": "attempt-1"})
        self.assertEqual({"schema_version": "1.0", "lease": "active", "lease_seconds": 120, "live_questions": True, "agent_configuration": True}, answer)
        # an old worker reads the keys it knows and ignores the one it does not
        self.assertEqual((True, "active"), (answer.get("live_questions") is True, answer["lease"]))

    def test_an_unreadable_packet_offers_nothing(self) -> None:
        service = object.__new__(WorkerService)
        service.db = SimpleNamespace(query=lambda *a, **k: [{"task_packet_json": "{not json"}])
        self.assertFalse(agents.job_carries_configuration(service.db, "attempt-1"))

    def test_a_worker_that_did_not_advertise_support_is_never_sent_a_configuration(self) -> None:
        """The packet is built only for a worker that advertised; this is the controller's whole rule, pure and tested where it is decided (see also test_agent_configurations_apply)."""
        record = agents.make_record(agents.canonical_content({"id": "tidy-worker", "adapter": agents.adapters.WORKER_ADAPTER_ID, "configuration": {"instructions": INSTRUCTIONS}}), 1)
        chosen, _ = agents.resolve({agents.ENABLED: "on", agents.SETTING: [record], agents.SELECTION: agents.canonical_selection(
            {"bindings": [{"level": "task_type", "target": "implementation", "config_id": "tidy-worker"}], "fallback_to_baseline": []})},
            adapter=agents.adapters.WORKER_ADAPTER_ID, role="implementation", task_type="implementation")
        base = dict(local_transport_honours=True, machine_id="old-machine", endpoint_id="e", qualified=True, role="implementation")
        self.assertIsNotNone(agents.worker_incompatibility(chosen, advertised=False, **base))
        self.assertIsNone(agents.worker_incompatibility(chosen, advertised=True, **base))


class NewWorkerOldControllerReportTests(unittest.TestCase):
    """The report a new worker sends is one an older controller's schema accepts: the advertisement is an entry of the existing toolchains field."""

    def baseline_facts_validator(self):
        done = subprocess.run(["git", "show", "561bf2f:src/forgecommand/schemas/worker-protocol-v1.schema.json"], capture_output=True, text=True, cwd=str(Path(__file__).resolve().parents[1]))
        if done.returncode != 0:
            self.skipTest("commit 561bf2f is not in this checkout")
        defs = json.loads(done.stdout)["$defs"]
        return Draft202012Validator({"$ref": "#/$defs/facts", "$defs": defs})

    def facts(self) -> dict:
        with patch.object(selftest, "_version_of", return_value="3.12.0"):
            return selftest.facts()

    def test_a_new_worker_advertises_support_in_its_toolchains_and_the_current_schema_accepts_it(self) -> None:
        facts = self.facts()
        self.assertIn({"name": agents.WORKER_TOOLCHAIN, "version": agents.WORKER_TOOLCHAIN_VERSION}, facts["toolchains"])
        schema = _schema()
        Draft202012Validator({"$ref": "#/$defs/facts", "$defs": schema["$defs"]}).validate(facts)
        advertised = SimpleNamespace(query=lambda *a, **k: [{"facts_json": json.dumps(facts)}])
        self.assertTrue(agents.worker_advertises(advertised, "machine-a"))                                  # and the controller reads exactly what the worker writes

    def test_the_report_validates_against_the_schema_an_older_controller_had_except_for_telemetry(self) -> None:
        """The facts definition of commit 561bf2f (before live questions), read from git when this checkout has that history.

        FC-46 (operator, 2026-11-06: the controller is upgraded first): an older controller refuses a new worker's report, and only for its ``telemetry`` facts and (RC-S2, ECO-D-430) the
        ``features`` it reports."""
        validator, facts = self.baseline_facts_validator(), self.facts()
        errors = list(validator.iter_errors(facts))
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].validator, "additionalProperties")
        self.assertIn("'telemetry'", errors[0].message)
        self.assertIn("'features'", errors[0].message)
        validator.validate({key: value for key, value in facts.items() if key not in ("telemetry", "features")})

    def test_without_the_feature_the_worker_would_have_sent_the_same_report_minus_one_entry(self) -> None:
        facts = self.facts()
        without = {**facts, "toolchains": [item for item in facts["toolchains"] if item["name"] != agents.WORKER_TOOLCHAIN]}
        self.assertEqual(len(facts["toolchains"]) - 1, len(without["toolchains"]))
        self.assertEqual({key for key in facts}, {key for key in without})


if __name__ == "__main__":
    unittest.main()
