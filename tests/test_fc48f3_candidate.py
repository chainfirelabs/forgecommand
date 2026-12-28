"""FC-48f3 (contract D7): the requalify job takes an optional per-machine agent tool candidate, resolves it to a triple before any case runs, stores it in the job record,
and `agent-tool qualify` starts that job.  A failed, cancelled or refused job leaves the active Fleet and tool unchanged; the job ends ready for a person's yes."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import unittest
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import cli, doctor, fleet_requalify as fr, qualification_gate as gate, qualification_run as qrun
from forgecommand.config import Settings
from forgecommand.database import CURRENT_SCHEMA_VERSION, read_only_connection
from forgecommand.environment_contracts import QualificationRecord, payload_sha256
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.runtime.agent_tool_store import AgentToolStore

from tests.agent_tool_seam import store_agent_tool
from tests.test_fleet_requalify import ENDPOINT, FakeRun, RequalifyWorld, setUpModule  # noqa: F401  (the module's scratch databases)
from tests.test_qualified_dispatch import OTHER_BUILD

SOURCE_VERSION = "example-agent/1.0"
NEW_VERSION = "example-agent/2.0"
MACHINE = "example-machine"


def triple_of(version: str, sha256: str) -> dict[str, str]:
    return {"adapter_id": RUNTIME_ADAPTER_ID, "version": version, "sha256": sha256}


class RecordingRun(FakeRun):
    """A fake qualification run that also keeps what the job record said at the moment the case started."""

    def __call__(self, request, seams):
        active = fr.active_job(self.world.controller.db)
        self.recorded = None if active is None else json.loads(json.dumps(active["endpoints"]))
        return super().__call__(request, seams)


class CandidateWorld(RequalifyWorld):
    """An active Fleet on the ACP transport whose records name a stored agent tool, eligible for requalification because the controller was upgraded since."""

    def setUp(self) -> None:
        super().setUp()
        self.settings = Settings.from_root(self.root)
        self.source = Path(self.settings.omp_executable)
        self.store = AgentToolStore(self.root)
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp", omp_executable=str(self.source))   # (the in-memory controller runs the pane transport otherwise)
        self.active_tool = store_agent_tool(self.controller, self.source, version=SOURCE_VERSION)
        self.activate_fleet({"expires": self.now + timedelta(days=20), "agent_tool": triple_of(SOURCE_VERSION, self.active_tool.sha256)})
        self.run = RecordingRun(self)
        self.seams = qrun.Seams(agent_version=lambda _path: SOURCE_VERSION, server_answers=lambda _url, _timeout: 200, remote_telemetry=lambda _settings: object())

    def activate_fleet(self, options) -> None:
        self.activate_as_build(OTHER_BUILD, options)

    def record_for(self, endpoint_id, qid, **options):
        """The fake run's PASS record names the tool the job asked it to qualify, as the real run's record does."""
        payload = dict(super().record_for(endpoint_id, qid, **options).envelope.payload)
        payload["agent_tool"] = dict(self.run.requests[-1].agent_tool_candidate)
        return QualificationRecord.from_object({"schema_version": "1.0", "object_id": qid, "payload": payload, "payload_sha256": payload_sha256(payload)})

    def requalifier(self, run=None, clock=None, **options):
        return super().requalifier(run or self.run, clock, seams_provider=lambda: self.seams, **options)

    def other_tool(self, payload: bytes = b"#!/bin/sh\necho second agent\n", version: str = NEW_VERSION):
        path = self.root / "install-two"
        path.write_bytes(payload)
        path.chmod(0o755)
        return store_agent_tool(self.controller, path, version=version)

    def unchanged(self, head: str) -> None:
        self.assertEqual(head, self.head_event(), "the active Fleet did not change")
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def jobs(self) -> int:
        return self.controller.db.query("SELECT COUNT(*) c FROM fleet_requalify_jobs")[0]["c"]

    def preflight_of(self, request):
        with patch.object(qrun, "_required_suite_version", lambda *_args: qrun.suite.SUITE_VERSION):      # (this world's manifest names a stand-in suite; the preflight under test is the tool binding)
            return qrun.preflight(request, self.seams)


class SourceDefaultTests(CandidateWorld):
    def test_the_default_resolves_the_source_to_a_triple_recorded_before_any_case(self) -> None:
        requalifier = self.requalifier()
        started = requalifier.start("local:uid:1000")
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        expected = {"machine": "controller", "requested": "source", **triple_of(SOURCE_VERSION, digest)}
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"])
        self.assertEqual(expected, started["endpoints"][0]["agent_tool"], "the job view shows the resolved candidate")
        self.assertEqual(expected, self.job(started["job_id"])["endpoints"][0]["agent_tool"])
        self.assertEqual(expected, self.run.recorded[0]["agent_tool"], "the triple was in the job record when the first case started")
        self.assertEqual(triple_of(SOURCE_VERSION, digest), self.run.requests[0].agent_tool_candidate)
        self.assertEqual(digest, self.store.lookup(digest).sha256, "the source was copied into the store before any case")
        self.assertNotIn("path", json.dumps(started["endpoints"][0]["agent_tool"]), "the view carries no path")

    def test_a_job_started_without_a_candidate_still_runs_the_stored_copy_not_the_source(self) -> None:
        self.requalifier().start("local:uid:1000")
        pre = self.preflight_of(self.run.requests[0])
        stored = self.store.lookup(pre.agent_tool["sha256"])
        self.assertEqual(str(stored.program), pre.agent_tool_path)
        self.assertNotEqual(str(self.source), pre.agent_tool_path)


class ControllerCandidateTests(CandidateWorld):
    def test_an_explicit_intact_triple_is_launched_from_the_store_and_the_source_is_not_copied(self) -> None:
        second = self.other_tool()
        triple = triple_of(NEW_VERSION, second.sha256)
        started = self.requalifier().start("local:uid:1000", agent_tool_candidates={"controller": triple})
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"])
        self.assertEqual({"machine": "controller", "requested": "explicit", **triple}, self.run.recorded[0]["agent_tool"])
        pre = self.preflight_of(self.run.requests[0])
        self.assertEqual(triple, pre.agent_tool)
        self.assertEqual(str(second.program), pre.agent_tool_path)
        self.assertNotEqual(str(self.source), pre.agent_tool_path)
        source_digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        if source_digest != self.active_tool.sha256:
            self.assertFalse((self.store.root / source_digest).exists())

    def test_the_throwaway_controller_is_bound_to_the_candidate_and_a_test_seam_is_left_alone(self) -> None:
        second = self.other_tool()
        self.requalifier().start("local:uid:1000", agent_tool_candidates={"controller": triple_of(NEW_VERSION, second.sha256)})
        pre = self.preflight_of(self.run.requests[0])
        bare = SimpleNamespace()
        qrun._bind_case_agent_tool(bare, pre)
        self.assertEqual(pre.agent_tool, bare._remote_agent_tool("task", {}))
        self.assertEqual(second.program, bare._acp_agent_tool(None).program)
        seamed = SimpleNamespace(_remote_agent_tool=lambda *_: "test-seam")
        qrun._bind_case_agent_tool(seamed, pre)
        self.assertEqual("test-seam", seamed._remote_agent_tool("task", {}))

    def test_a_missing_copy_refuses_before_any_case_and_changes_nothing(self) -> None:
        head = self.head_event()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier().start("local:uid:1000", agent_tool_candidates={"controller": triple_of(NEW_VERSION, "ab" * 32)})
        self.assertEqual("AGENT_TOOL_COPY_MISSING", caught.exception.code)
        self.assertIn("Next:", str(caught.exception))
        self.assertIn("nothing was run or changed", str(caught.exception))
        self.assertEqual([], self.run.requests)
        self.assertEqual(0, self.jobs())
        self.unchanged(head)

    def test_a_changed_copy_refuses_before_any_case_and_changes_nothing(self) -> None:
        second = self.other_tool()
        os.chmod(second.directory, 0o700)
        os.chmod(second.program, 0o700)
        second.program.write_bytes(b"#!/bin/sh\necho tampered\n")
        head = self.head_event()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier().start("local:uid:1000", agent_tool_candidates={"controller": triple_of(NEW_VERSION, second.sha256)})
        self.assertEqual("AGENT_TOOL_COPY_CHANGED", caught.exception.code)
        self.assertEqual([], self.run.requests)
        self.assertEqual(0, self.jobs())
        self.unchanged(head)

    def test_a_triple_that_names_another_version_than_the_stored_copy_is_refused_at_the_run_too(self) -> None:
        second = self.other_tool()
        with self.assertRaises(qrun.QualificationRefusal) as caught:
            qrun.explicit_agent_tool(self.settings, triple_of("example-agent/9.9", second.sha256), remote=False, seams=self.seams)
        self.assertEqual("AGENT_TOOL_COPY_CHANGED", caught.exception.code)

    def test_a_candidate_for_a_machine_that_is_not_in_the_job_is_refused(self) -> None:
        head = self.head_event()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier().start("local:uid:1000", agent_tool_candidates={"elsewhere": triple_of(NEW_VERSION, "cd" * 32)})
        self.assertEqual("AGENT_TOOL_MACHINE_UNKNOWN", caught.exception.code)
        self.assertEqual(0, self.jobs())
        self.unchanged(head)

    def test_a_failed_candidate_run_leaves_the_active_activation_and_tool_unchanged(self) -> None:
        second = self.other_tool()
        head = self.head_event()
        failing = RecordingRun(self, fail={"implementation": "the check did not pass"})
        started = self.requalifier(failing).start("local:uid:1000", agent_tool_candidates={"controller": triple_of(NEW_VERSION, second.sha256)})
        self.assertEqual(fr.FAILED, started["state"])
        self.assertEqual(second.sha256, started["endpoints"][0]["agent_tool"]["sha256"], "the job still shows what was tried")
        self.unchanged(head)
        self.assertEqual(self.active_tool.sha256, self.store.lookup(self.active_tool.sha256).sha256)

    def test_a_job_that_passes_stops_ready_and_does_not_switch_anything(self) -> None:
        second = self.other_tool()
        head = self.head_event()
        started = self.requalifier().start("local:uid:1000", agent_tool_candidates={"controller": triple_of(NEW_VERSION, second.sha256)})
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"])
        self.assertEqual(head, self.head_event(), "activation waits for a person")


class WorkerCandidateTests(CandidateWorld):
    units = {ENDPOINT: {"machine": MACHINE, "service": "model-a"}}

    def test_an_explicit_triple_for_a_worker_machine_is_bound_into_that_machines_cases_not_the_controllers(self) -> None:
        triple = triple_of("example-agent/7.0", self.other_tool().sha256)     # (activation checks the controller's own store, so the bytes are stored here too)
        started = self.requalifier().start("local:uid:1000", agent_tool_candidates={MACHINE: triple})
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"])
        self.assertEqual({"machine": MACHINE, "requested": "explicit", **triple}, self.run.recorded[0]["agent_tool"])
        pre = self.preflight_of(self.run.requests[0])
        self.assertEqual(triple, pre.agent_tool)
        self.assertIsNone(pre.agent_tool_path, "nothing local is launched for a worker machine")
        bound = SimpleNamespace()
        qrun._bind_case_agent_tool(bound, pre)
        self.assertEqual(triple, bound._remote_agent_tool("task", {}), "the step packet carries this triple")

    def test_without_a_candidate_a_worker_machine_is_bound_to_the_controllers_source_triple(self) -> None:
        started = self.requalifier().start("local:uid:1000")
        tool = started["endpoints"][0]["agent_tool"]
        self.assertEqual((MACHINE, "source"), (tool["machine"], tool["requested"]))
        self.assertEqual(triple_of(SOURCE_VERSION, hashlib.sha256(self.source.read_bytes()).hexdigest()), self.preflight_of(self.run.requests[0]).agent_tool)


WORKER_ONLY_SHA = "ab" * 32     # bytes only the worker machine holds: the controller's store has no copy


class WorkerOnlyBytesTests(CandidateWorld):
    """FC-48f4: machines may hold different bytes, so a record qualified on a worker machine is dispatch-grade on a valid triple without a controller store lookup."""
    units = {ENDPOINT: {"machine": MACHINE, "service": "model-a"}}

    def grade(self, tool, *, on_worker: bool, settings=None):
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            fleet, _reason = gate.load_active_fleet(connection)
            (qualification_id, digest), = fleet.snapshot.items()
            record = gate.record_from_connection(connection, qualification_id, digest)
            payload = dict(record.envelope.payload)
            payload["agent_tool"] = tool
            changed = QualificationRecord.from_object({"schema_version": "1.0", "object_id": qualification_id, "payload": payload, "payload_sha256": payload_sha256(payload)})
            return gate.record_dispatch_grade(connection, changed, fleet.manifest, self.now, controller_build=OTHER_BUILD, runtime_adapter=RUNTIME_ADAPTER_ID,
                                              store_lookup=self.store.lookup, on_worker=on_worker)

    def test_bytes_only_the_worker_holds_reach_ready_and_activate_and_are_counted_by_status(self) -> None:
        self.assertEqual(MACHINE, gate.endpoint_machine(self.controller.settings, ENDPOINT))
        triple = triple_of("example-agent/7.0", WORKER_ONLY_SHA)
        with self.assertRaises(Exception):
            self.store.lookup(WORKER_ONLY_SHA)
        requalifier = self.requalifier()
        started = requalifier.start("local:uid:1000", agent_tool_candidates={MACHINE: triple})
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started.get("message"))
        self.assertIsNotNone(started["ready"]["plan_digest"])
        result = requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(fr.ACTIVATED, result["state"])
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            counted = doctor.agent_tool_report(connection, replace(self.controller.settings, omp_executable=str(self.source))).active
        self.assertEqual([WORKER_ONLY_SHA], [tool["sha256"] for tool in counted], "status counts exactly what activation accepted")

    def test_a_worker_record_with_a_malformed_triple_is_refused(self) -> None:
        """(The ledger refuses to hold such a record, so the grade is asked about a bare payload: a corrupt row must still fail closed.)"""
        good = triple_of("example-agent/7.0", WORKER_ONLY_SHA)
        self.assertTrue(gate.valid_agent_tool_triple(good, RUNTIME_ADAPTER_ID))
        bads = (dict(good, sha256="AB" * 32), dict(good, sha256="ab" * 31), dict(good, sha256=""), dict(good, sha256=None), dict(good, version=""), dict(good, version=7),
                {key: value for key, value in good.items() if key != "version"}, dict(good, extra="x"), "not-a-triple", [good], None)
        for bad in bads:
            with self.subTest(bad=bad):
                self.assertFalse(gate.valid_agent_tool_triple(bad, RUNTIME_ADAPTER_ID))
                record = SimpleNamespace(envelope=SimpleNamespace(payload={"controller_build": OTHER_BUILD, "agent_tool": bad}))
                with patch.object(gate, "record_usable_on_connection", return_value=True):
                    refusal = gate.record_dispatch_grade(None, record, None, self.now, controller_build=OTHER_BUILD, runtime_adapter=RUNTIME_ADAPTER_ID,
                                                         store_lookup=lambda _sha: None, on_worker=True)
                self.assertIn(refusal, ("AGENT_TOOL_UNRECORDED", "AGENT_TOOL_ADAPTER_MISMATCH"))
        self.assertFalse(gate.valid_agent_tool_triple(dict(good, adapter_id="other-adapter"), RUNTIME_ADAPTER_ID))

    def test_a_controller_record_whose_bytes_are_not_in_the_store_is_still_refused(self) -> None:
        triple = triple_of("example-agent/7.0", WORKER_ONLY_SHA)
        self.assertEqual("AGENT_TOOL_COPY_MISSING", self.grade(triple, on_worker=False))
        self.assertIsNone(self.grade(triple_of(SOURCE_VERSION, self.active_tool.sha256), on_worker=False), "an intact stored copy still passes")

    def test_an_endpoint_with_no_telemetry_source_is_treated_as_the_controller(self) -> None:
        with patch.object(Settings, "telemetry_source", return_value=None):
            self.assertEqual(fr.CONTROLLER_MACHINE, gate.endpoint_machine(self.controller.settings, ENDPOINT))
            self.assertEqual(fr.CONTROLLER_MACHINE, fr.machine_of(self.controller.settings, ENDPOINT))


class QualifyCliTests(CandidateWorld):
    def run_cli(self, *argv: str, fake: FakeRun | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        self.run = fake or RecordingRun(self)
        with patch.object(qrun, "execute", self.run), patch("forgecommand.runtime.acp.installed_omp_version", lambda _path: SOURCE_VERSION), \
                patch("forgecommand.controller.endpoint_healthy", return_value=False), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "--json", "agent-tool", "qualify", *argv])
        return code, out.getvalue(), err.getvalue()

    def test_the_parser_takes_a_small_candidate(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["agent-tool", "qualify", "--machine", MACHINE, "--sha256", "ab" * 32, "--version", NEW_VERSION])
        self.assertEqual(("qualify", MACHINE, "ab" * 32, NEW_VERSION), (args.agent_tool_command, args.machine, args.sha256, args.version))
        bare = parser.parse_args(["agent-tool", "qualify"])
        self.assertEqual((None, None, None), (bare.machine, bare.sha256, bare.version))
        shown = " ".join(action.help or "" for action in parser._subparsers._group_actions[0].choices["agent-tool"]._subparsers._group_actions[0].choices["qualify"]._actions)
        for word in ("claude", "opus", "sonnet", "haiku", "codex", "workstation"):
            self.assertNotIn(word, shown.lower())

    def test_it_starts_the_job_prints_the_candidate_and_says_a_person_must_say_yes(self) -> None:
        head = self.head_event()
        code, out, err = self.run_cli()
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.assertEqual(fr.READY_TO_ACTIVATE, result["state"])
        self.assertTrue(result["job_id"])
        self.assertEqual([{"endpoint_id": ENDPOINT, "machine": "controller", "requested": "source", **triple_of(SOURCE_VERSION, digest)}], result["agent_tools"])
        self.assertIn(digest, err)
        self.assertIn("A person must say yes", err)
        self.assertIn("unchanged", err)
        self.assertEqual(head, self.head_event())
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(result["job_id"])["state"])

    def test_progress_lines_are_asked_for_even_without_a_terminal(self) -> None:
        asked: list[bool] = []
        real = cli._progress_lines

        def spy(**kwargs: object) -> object:
            asked.append(bool(kwargs.get("force")))
            return real(**kwargs)  # type: ignore[arg-type]

        with patch.object(cli, "_progress_lines", spy):
            code, out, err = self.run_cli()
        self.assertEqual(0, code, out + err)
        self.assertEqual([True], asked)      # one line per case reaches a pipe, flushed at once; --json (used here) still prints none

    def test_it_names_a_stored_copy_and_reads_its_version_from_the_store(self) -> None:
        second = self.other_tool()
        code, out, err = self.run_cli("--sha256", second.sha256)
        self.assertEqual(0, code, out + err)
        tool = json.loads(out)["agent_tools"][0]
        self.assertEqual((second.sha256, NEW_VERSION, "explicit"), (tool["sha256"], tool["version"], tool["requested"]))

    def test_a_copy_that_is_not_stored_is_refused_in_words_with_nothing_started(self) -> None:
        code, out, err = self.run_cli("--sha256", "ab" * 32)
        self.assertEqual(1, code)
        self.assertIn("AGENT_TOOL_COPY_MISSING", out + err)
        self.assertEqual(0, self.jobs())

    def test_a_machine_or_version_alone_is_a_usage_refusal(self) -> None:
        code, out, err = self.run_cli("--machine", MACHINE)
        self.assertEqual(1, code)
        self.assertIn("--sha256", out + err)
        self.assertEqual(0, self.jobs())

    def test_a_worker_machine_needs_its_version_named(self) -> None:
        code, out, err = self.run_cli("--machine", MACHINE, "--sha256", "ab" * 32)
        self.assertEqual(1, code)
        self.assertIn("--version", out + err)

    def test_a_failed_run_exits_non_zero_and_changes_nothing(self) -> None:
        head = self.head_event()
        code, out, err = self.run_cli(fake=RecordingRun(self, fail={"implementation": "the check did not pass"}))
        self.assertEqual(1, code)
        self.assertEqual(fr.FAILED, json.loads(out)["state"])
        self.assertEqual(head, self.head_event())


if __name__ == "__main__":
    unittest.main()
