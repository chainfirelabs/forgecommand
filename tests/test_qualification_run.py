"""D-014 / F-030: ``qualification run``, ``fleet draft``, evidence verification at record time, the expiry warning and positive visibility.

Nothing here touches a live root, service, unit or model server.  The model server is a loopback fake HTTP server, telemetry readers are
injected fakes, and the worker is a seam that plays the role-appropriate worker: it edits the throwaway worktree and ingests a ResultPacket,
while everything after that (candidate commit, deterministic verification of a real throwaway-repository check, integration simulation,
the unqualified human gate) is the controller's own code.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import http.server
import io
import itertools
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, operator_commands as oc, qualification_run as run, verification
from forgecommand import qualification_suite as suite
from forgecommand.beta_bridges import plan_validation
from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.database import CURRENT_SCHEMA_VERSION, read_only_connection
from forgecommand.environment_contracts import FleetManifest, QualificationRecord, payload_sha256, validate_contract
from forgecommand.operator_state import format_lines, positive_lines
from forgecommand.packets import atomic_write_json
from forgecommand.qualification_gate import dispatch_capability_id
from forgecommand.queries import QueryService
from forgecommand.runtime import omp
from forgecommand.runtime.herdr import HerdrSnapshot
from tests import fast_fixtures, policy_helpers
from tests.check_sandbox_double import passthrough_check_argv
from tests.test_qualified_dispatch import TOOL_A, QualifiedWorld, fix_build
from tests.zone_pin import exact_words

AGENT_VERSION = "example-agent/1.0"   # a neutral value; the version is read from the tool, never fixed in the product
BUILD = fast_fixtures.TEST_BUILD
ENDPOINT = "local-primary"
FLEET = "fleet-quick"
ACTOR = "operator-one"
AGENT_DIGEST = "ab" * 32
ALL_ROLES = ["implementation", "test", "documentation", "refactor", "bounded_repair", "verification"]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


def tree_archive(repository: Path) -> bytes:
    """What the controller's archive of the verified commit gives: every regular file of the tree, without repository metadata."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for path in sorted(repository.rglob("*")):
            relative = path.relative_to(repository)
            if ".git" in relative.parts or "__pycache__" in relative.parts:
                continue
            archive.add(path, arcname=str(relative), recursive=False)
    return buffer.getvalue()


def behaviour_failures(case: suite.RoleCase, repository: Path) -> list[str]:
    return suite.behaviour_failures(case, archive=lambda: tree_archive(repository), run_checks=verification.run_checks)


# ------------------------------------------------------------------------------------------------ fakes
class FakeModelServer:
    """A loopback model server: ``/v1/models`` and ``/v1/chat/completions`` with answers a test can change."""

    def __init__(self, served: str) -> None:
        owner = self
        self.models = [served]
        self.reply = suite.COMPLETION_TOKEN
        self.status = 200

        class Handler(http.server.BaseHTTPRequestHandler):
            def _send(self, status: int, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802
                self._send(owner.status, {"data": [{"id": item} for item in owner.models]})

            def do_POST(self) -> None:  # noqa: N802
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self._send(owner.status, {"choices": [{"message": {"content": owner.reply}, "finish_reason": "stop"}]})

            def log_message(self, *_: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


class FakeTelemetry:
    """Host facts before and after the window; ``drift`` mutates what the second reading returns."""

    def __init__(self) -> None:
        self.reads = 0
        self.restarts_after = 0
        self.oom_after = 0
        self.swap_after = 1000
        self.unit_error: str | None = None

    def unit_state(self, unit: str, system: bool) -> dict:
        if self.unit_error:
            raise run.TelemetryUnavailable(self.unit_error)
        self.reads += 1
        # FC-49r4c r4c2b: the unit's own memory (the worker's reading shape) judges oom and swap; the host-wide counters below are context only.  The swap figure is the swap-out above the 1000-byte base.
        own = {"memory_source": "unit", "memory_generation": "0123456789abcdef", "unit_swap_out_bytes": 0 if self.reads == 1 else max(0, self.swap_after - 1000), "unit_oom_kills": 0 if self.reads == 1 else self.oom_after}
        return {"ActiveState": "active", "NRestarts": 0 if self.reads == 1 else self.restarts_after, "MainPID": 4242, "ActiveEnterTimestamp": "Mon 2026-10-05 10:00:00 UTC", "Memory": own}

    def oom_kill(self) -> int:
        return 0 if self.reads <= 1 else self.oom_after

    def swap_used_bytes(self) -> int:
        return 1000 if self.reads <= 1 else self.swap_after

    def readers(self) -> run.TelemetryReaders:
        return run.TelemetryReaders(self.unit_state, self.oom_kill, self.swap_used_bytes)


def _edit(worktree: Path, relative: str, transform) -> None:
    target = worktree / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(transform(target.read_text() if target.exists() else ""), encoding="utf-8")


def correct_worker(worktree: Path, case: suite.RoleCase) -> tuple[str, list[str]]:
    """What a competent worker does for each built-in case: the edit, then the status it would report."""
    if case.role == "implementation":
        _edit(worktree, "NOTES.md", lambda text: text + suite.IMPLEMENTATION_LINE + "\n")
    elif case.role == "test":
        _edit(worktree, "tests/test_calc_extra.py", lambda _text: "import unittest\n\nimport calc\n\n\nclass Extra(unittest.TestCase):\n    def test_add_negative(self):\n        self.assertEqual(calc.add(-1, 1), 0)\n")
    elif case.role == "documentation":
        _edit(worktree, "docs/guide.md", lambda text: text + suite.DOCUMENTATION_SENTENCE + "\n")
    elif case.role == "refactor":
        for relative in ("calc.py", "tests/test_calc.py"):
            _edit(worktree, relative, lambda text: text.replace("add_numbers", "sum_two"))
    elif case.role == "bounded_repair":
        _edit(worktree, "calc.py", lambda text: text.replace("a - b", "a + b"))
    else:
        return "NO_CHANGE", []
    return "SUCCESS", list(case.changed)


class FakeWorker:
    """The worker seam: edits the case's worktree and ingests a ResultPacket exactly once per attempt."""

    def __init__(self, **behaviors) -> None:
        self.behaviors = behaviors
        self.played: list[str] = []

    def __call__(self, controller, context: run.CaseContext) -> None:
        rows = controller.db.query(
            """SELECT a.attempt_id,a.result_path,a.base_sha,a.task_packet_json,a.dispatch_id,a.result_packet_json,t.state,w.worktree_path
               FROM attempts a JOIN tasks t ON t.task_id=a.task_id JOIN worktrees w ON w.attempt_id=a.attempt_id
               WHERE a.task_id=? ORDER BY a.attempt_number DESC LIMIT 1""", (context.task_id,))
        if not rows or rows[0]["result_packet_json"] or rows[0]["state"] not in {"LEASED", "RUNNING"}:
            return
        row = rows[0]
        behavior = self.behaviors.get(context.case.role, correct_worker)
        if isinstance(behavior, Exception):
            raise behavior
        status, changed = behavior(Path(row["worktree_path"]), context.case)
        packet = json.loads(row["task_packet_json"])["result_template"]
        packet.update(schema_version="1.0", task_id=context.task_id, attempt_id=row["attempt_id"], dispatch_id=row["dispatch_id"], status=status,
                      base_sha=row["base_sha"], result_commit_sha="" if status == "SUCCESS" else row["base_sha"], summary="fixture worker", changed_files=changed,
                      completed_at=datetime.now(UTC).isoformat(timespec="seconds"), test_results={}, check_results={}, resource_usage={})
        for name in ("tests_run", "checks_run", "blockers", "assumptions", "warnings"):
            packet[name] = []
        atomic_write_json(row["result_path"], packet)
        controller.ingest_result(row["result_path"])
        self.played.append(context.case.role)


def console_double_controller(settings: Settings) -> Controller:
    """A throwaway-root controller whose Herdr console is fake; every real path after dispatch is the controller's own."""
    controller = Controller(settings)
    controller.herdr.health = lambda: {"healthy": True}
    controller.herdr.snapshot = lambda: HerdrSnapshot(version="0.9.0", protocol=22, workspaces=(), panes=(), agents=())
    controller.herdr.create_workspace = lambda *_, **__: {"result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}}
    controller.herdr.start_omp = lambda *_, **__: {"result": {}}
    controller.herdr.prompt_agent = lambda *_, **__: {"result": {}}
    controller.herdr.close_workspace = lambda *_, **__: {"result": {}}
    return controller


class RunWorld(unittest.TestCase):
    """A root whose configuration names a loopback fake model server, with the Fleet drafted from that configuration."""

    roles = ALL_ROLES

    def setUp(self) -> None:
        fix_build(self)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(repo)
        registry_path.write_text(json.dumps(registry))
        self.server = FakeModelServer("example-model")
        self.addCleanup(self.server.close)
        self.write_config(self.edit_config)
        health = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        health.start()
        self.addCleanup(health.stop)
        self.telemetry = FakeTelemetry()
        self.controller = Controller.from_root(self.root)
        self.settings = Settings.from_root(self.root)

    # ------------------------------------------------------------------ configuration
    def edit_config(self, body: dict) -> None:
        for endpoint in body["inference_endpoints"]["endpoints"]:
            endpoint["model_identity"] = endpoint["provider"] + "/" + endpoint["served_model_id"]  # the full identity every endpoint needs to qualify
            if endpoint["endpoint_id"] == ENDPOINT:
                endpoint["model_roles"] = list(self.roles)
                endpoint["url"] = self.server.url
        body.update(inference_primary_model_identity="example-provider/example-model", inference_primary_url=self.server.url,
                    inference_primary_model_roles=list(self.roles))
        body["omp_execution"]["transport"] = "herdr-tui"

    def write_config(self, edit) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        edit(body)
        path.write_text(json.dumps(body))

    # ------------------------------------------------------------------ the pipeline under test
    def draft(self, fleet_id: str = FLEET, **options) -> dict:
        envelope, _notes = run.draft_fleet_manifest(Settings.from_root(self.root), fleet_id=fleet_id, deployment_profile_id="profile-one", endpoint_ids=[ENDPOINT], **options)
        return envelope

    def import_fleet(self, envelope: dict | None = None) -> FleetManifest:
        return self.controller.import_fleet_manifest(FleetManifest.from_object(envelope or self.draft()), actor=ACTOR, reason="fixture")

    def request(self, **overrides) -> run.RunRequest:
        values = dict(root=self.root, endpoint_id=ENDPOINT, fleet_id=FLEET, actor=ACTOR, reason="quick requalification", service_unit="model-server.service")
        values.update(overrides)
        return run.RunRequest(**values)

    def seams(self, worker: FakeWorker | None = None, **overrides) -> run.Seams:
        values = dict(agent_version=lambda executable: AGENT_VERSION, agent_digest=lambda executable: AGENT_DIGEST, server_answers=lambda url, timeout: 200,
                      readers=self.telemetry.readers(), controller_factory=console_double_controller, root_controller_factory=lambda settings: self.controller,
                      worker_seam=worker or FakeWorker(), sleep=lambda _seconds: None, poll_interval=0.0, worker_timeout=120.0)
        values.update(overrides)
        return run.Seams(**values)

    @staticmethod
    def measurable_monotonic(step: float = 0.005):
        """A monotonic clock that always moves forward by ``step`` per reading.  The fake model server answers in microseconds, so on the real clock the
        measured completion latency can round to 0 ms and no estimate is due (it only shows when the machine is busy or fast); a test that needs the
        estimate uses this clock so its measurement is always positive."""
        ticks = itertools.count()
        return lambda: time.monotonic() + next(ticks) * step

    def run_quick(self, worker: FakeWorker | None = None, request: dict | None = None, **overrides) -> tuple[int, dict]:
        return run.execute(self.request(**(request or {})), self.seams(worker, **overrides))

    def evidence(self, summary: dict) -> dict:
        return json.loads(Path(summary["evidence"]["path"]).read_bytes())

    def activation_events(self) -> int:
        return self.controller.db.query("SELECT COUNT(*) c FROM fleet_activation_events")[0]["c"]


# ------------------------------------------------------------------------------------------------ suite
class SuiteDesignTests(unittest.TestCase):
    def build(self, case: suite.RoleCase, base: Path) -> Path:
        repository = base / case.role
        run.build_throwaway_repository(repository, case)
        return repository

    def check(self, repository: Path) -> int:
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}  # same-size same-second edits would otherwise hit a stale .pyc
        return subprocess.run(["python3", "-m", "unittest", "discover", "-s", "tests", "-q"], cwd=repository, capture_output=True, env=env).returncode

    def test_every_known_role_has_a_case_and_the_check_is_the_installed_command_policy_form(self) -> None:
        self.assertEqual({"implementation", "test", "documentation", "refactor", "bounded_repair", "verification"}, set(suite.KNOWN_ROLES))
        self.assertEqual("python3 -m unittest discover -s tests -q", suite.CHECK)
        self.assertEqual(("forgecommand-quick", "5", "QUICK"), (suite.SUITE_ID, suite.SUITE_VERSION, suite.KIND))
        self.assertIsNone(suite.case_for_role("analysis"))

    def test_each_case_starts_as_designed_and_the_competent_edit_satisfies_it(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            for role in suite.KNOWN_ROLES:
                with self.subTest(role=role):
                    case = suite.case_for_role(role)
                    repository = self.build(case, Path(temp))
                    # Only the repair case starts with a failing check (exactly the one the brief names).
                    self.assertEqual(1 if role == "bounded_repair" else 0, self.check(repository), role)
                    before = suite.candidate_failures(case, lambda path: (repository / path).read_text() if (repository / path).exists() else None)
                    status, changed = correct_worker(repository, case)
                    self.assertEqual("SUCCESS" if case.expects_change else "NO_CHANGE", status)
                    self.assertEqual(sorted(case.changed), sorted(changed))
                    self.assertEqual(0, self.check(repository), role)
                    self.assertEqual([], suite.candidate_failures(case, lambda path: (repository / path).read_text() if (repository / path).exists() else None), role)
                    if case.assertions:
                        self.assertTrue(before, f"{role}: the unchanged repository must not already satisfy the case")

    def test_the_competent_edit_also_satisfies_the_behavioural_checks_and_the_unchanged_repository_does_not(self) -> None:
        with tempfile.TemporaryDirectory() as temp, patch("forgecommand.verification.check_argv_factory", passthrough_check_argv):
            for role in ("test", "bounded_repair"):
                with self.subTest(role=role):
                    case = suite.case_for_role(role)
                    self.assertTrue(case.behaviour)
                    repository = self.build(case, Path(temp))
                    before = behaviour_failures(case, repository)
                    self.assertTrue(before, f"{role}: the unchanged repository must not already satisfy the behaviour")
                    correct_worker(repository, case)
                    self.assertEqual([], behaviour_failures(case, repository), role)

    def test_the_brief_and_plan_documents_are_valid_contracts(self) -> None:
        from forgecommand.contracts import TaskBrief
        from forgecommand.orchestration import PlanSpec
        for role in suite.KNOWN_ROLES:
            case = suite.case_for_role(role)
            brief = TaskBrief.from_object(suite.brief_object(case, repository_id="qualification/x", created_at="2026-10-06T00:00:00+00:00"))
            plan = PlanSpec.from_object(suite.plan_object(case, brief_digest=brief.digest, repository_id="qualification/x"))
            self.assertEqual(case.model_role, plan.nodes[0].model_role)
        self.assertEqual(("bounded-repair", "implementation"), (suite.case_for_role("bounded_repair").task_type, suite.case_for_role("bounded_repair").model_role))

    def test_a_wrong_candidate_fails_the_content_expectations(self) -> None:
        case = suite.case_for_role("refactor")
        self.assertTrue(suite.candidate_failures(case, lambda path: "def add_numbers(a, b):\n    return a + b\n"))
        self.assertTrue(suite.candidate_failures(suite.case_for_role("implementation"), lambda path: None))


# ---------------------------------------------------------------------------------------------- preflight
class PreflightTests(RunWorld):
    def refusal(self, **request) -> run.QualificationRefusal:
        with self.assertRaises(run.QualificationRefusal) as caught:
            run.preflight(self.request(**request), self.seams())
        return caught.exception

    def test_a_ready_root_passes_and_reports_the_roles_the_manifest_requires(self) -> None:
        self.import_fleet()
        pre = run.preflight(self.request(), self.seams())
        self.assertEqual(ALL_ROLES, pre.roles)
        self.assertEqual("omp-acp:" + ENDPOINT if self.settings.omp_execution_transport == "acp" else "pane-omp:" + ENDPOINT, pre.capability_id)
        self.assertEqual("orchestrator_core", pre.policy_profile)

    def use_acp_transport(self) -> None:
        self.write_config(lambda body: body["omp_execution"].update(transport="acp"))
        self.settings = Settings.from_root(self.root)
        self.assertEqual("acp", self.settings.omp_execution_transport)

    def test_for_an_acp_capability_the_preflight_names_the_agent_tool_it_read_and_the_records_carry_it(self) -> None:
        self.use_acp_transport()
        self.import_fleet()
        seen: list[Path] = []
        pre = run.preflight(self.request(), self.seams(agent_digest=lambda executable: seen.append(executable) or AGENT_DIGEST))
        self.assertEqual("omp-acp:" + ENDPOINT, pre.capability_id)
        self.assertEqual({"adapter_id": "omp-acp", "version": AGENT_VERSION, "sha256": AGENT_DIGEST}, pre.agent_tool)
        self.assertEqual([Path(self.settings.omp_executable)], seen)
        for result in ("PASS", "FAIL"):
            body = run.record_body(pre, qualification_id="quick-one-" + result.lower(), kind="QUICK", roles=["implementation"], observed=datetime.now(UTC), ttl_days=30, result=result,
                                    evidence_location="local:qualification/quick-one/evidence.json", evidence_digest="c" * 64, telemetry={"oom": False, "restart_count": 0, "latency_ms": 1, "swap_delta_bytes": 0},
                                    actor=ACTOR)
            self.assertEqual(pre.agent_tool, QualificationRecord.from_object(body).envelope.payload["agent_tool"])

    def test_the_digest_is_of_the_program_files_bytes_read_through_a_symlink_in_chunks(self) -> None:
        program = Path(self.temp.name) / "agent-program"
        program.write_bytes(b"agent-bytes" * 200_000)       # larger than one read chunk
        link = Path(self.temp.name) / "agent-link"
        link.symlink_to(program)
        self.assertEqual(hashlib.sha256(program.read_bytes()).hexdigest(), run.default_agent_digest(link))

    def test_an_unreadable_agent_tool_file_is_refused_before_any_case_in_plain_words(self) -> None:
        self.use_acp_transport()
        self.import_fleet()
        def unreadable(executable: Path) -> str:
            raise FileNotFoundError(executable)
        with self.assertRaises(run.QualificationRefusal) as caught:
            run.preflight(self.request(), self.seams(agent_digest=unreadable))
        self.assertEqual("AGENT_TOOL_UNREADABLE", caught.exception.code)

    def test_a_capability_of_another_runtime_records_no_agent_tool(self) -> None:
        self.import_fleet()
        pre = run.preflight(self.request(), self.seams(agent_digest=lambda executable: self.fail("no digest is read for another runtime")))
        self.assertEqual("pane-omp:" + ENDPOINT, pre.capability_id)
        self.assertIsNone(pre.agent_tool)

    def test_a_legacy_identity_is_refused_naming_the_fix(self) -> None:
        self.import_fleet()
        self.write_config(lambda body: [endpoint.update(model_identity="legacy-provider/example-model") for endpoint in body["inference_endpoints"]["endpoints"] if endpoint["endpoint_id"] == ENDPOINT])
        refusal = self.refusal()
        self.assertEqual("RUNTIME_IDENTITY_MISMATCH", refusal.code)
        self.assertIn("example-provider/example-model", str(refusal))
        self.assertIn("config/controller.json", str(refusal))

    def test_an_unconfigured_endpoint_is_refused_with_the_configured_ones(self) -> None:
        refusal = self.refusal(endpoint_id="nope")
        self.assertEqual("ENDPOINT_NOT_CONFIGURED", refusal.code)
        self.assertIn(ENDPOINT, str(refusal))

    def test_a_fleet_that_was_never_imported_is_refused_naming_fleet_draft(self) -> None:
        refusal = self.refusal()
        self.assertEqual("FLEET_NOT_IMPORTED", refusal.code)
        self.assertIn("fleet draft", str(refusal))

    def test_a_fleet_without_the_endpoint_is_refused(self) -> None:
        draft = run.draft_fleet_manifest(self.settings, fleet_id="fleet-other", deployment_profile_id="profile-one", endpoint_ids=["local-small"])[0]
        self.import_fleet(draft)
        refusal = self.refusal(fleet_id="fleet-other")
        self.assertEqual("ENDPOINT_NOT_IN_FLEET", refusal.code)
        self.assertIn("fleet draft", str(refusal))

    def test_a_role_the_fleet_does_not_require_with_this_suite_is_refused_naming_fleet_draft(self) -> None:
        for label, edit in (("missing", lambda suites: [item for item in suites if item["role"] != "documentation"]),
                            ("another suite", lambda suites: [{**item, "suite_id": "custom-suite"} if item["role"] == "documentation" else item for item in suites])):
            with self.subTest(label):
                envelope = self.draft(fleet_id="fleet-" + label.replace(" ", "-"))
                envelope["payload"]["activation_policy"]["required_suites"] = edit(envelope["payload"]["activation_policy"]["required_suites"])
                envelope["payload_sha256"] = payload_sha256(envelope["payload"])
                self.import_fleet(envelope)
                refusal = self.refusal(fleet_id=envelope["object_id"])
                self.assertEqual("ROLE_NOT_REQUIRED_BY_FLEET", refusal.code)
                self.assertIn("documentation", str(refusal))
                self.assertIn("fleet draft", str(refusal))

    def test_a_role_the_endpoint_does_not_declare_is_refused(self) -> None:
        self.import_fleet()
        self.assertEqual("ROLE_NOT_CONFIGURED", self.refusal(roles=["planning"]).code)

    def test_restart_telemetry_is_required_and_unknown_telemetry_is_refused(self) -> None:
        self.import_fleet()
        refusal = self.refusal(service_unit=None)
        self.assertEqual("RESTART_TELEMETRY_UNKNOWN", refusal.code)
        self.assertIn("restart telemetry unknown", str(refusal).lower())
        self.assertIn("a qualification with unknown telemetry is never valid", str(refusal))
        self.assertIn("--service-unit", str(refusal))
        self.assertEqual("RESTART_TELEMETRY_UNKNOWN", self.refusal(service_unit="-rf").code)
        self.telemetry.unit_error = "the user unit 'model-server.service' is not loaded"
        with self.assertRaises(run.QualificationRefusal) as caught:
            run.execute(self.request(), self.seams())
        self.assertEqual("RESTART_TELEMETRY_UNKNOWN", caught.exception.code)
        self.assertIn("model-server.service", str(caught.exception))
        self.assertIn("systemctl --user list-units --all --type=service", str(caught.exception))
        self.assertIn("--system-service", str(caught.exception))
        self.assertFalse((self.root / ".runtime" / "qualification").exists(), "a refused run creates nothing")

    def test_a_kind_or_ttl_outside_the_suite_is_refused(self) -> None:
        self.import_fleet()
        self.assertEqual("QUALIFICATION_KIND_INVALID", self.refusal(kind="FAST").code)
        self.assertEqual("QUALIFICATION_KIND_UNSUPPORTED", self.refusal(kind="EXTENDED").code)
        self.assertEqual("QUALIFICATION_TTL_INVALID", self.refusal(ttl_days=0).code)

    def test_active_claims_on_the_endpoint_are_refused_without_taking_the_lock(self) -> None:
        self.import_fleet()
        import sqlite3
        with contextlib.closing(sqlite3.connect(self.controller.db.path)) as connection:  # a raw connection: foreign keys are off, so a bare claim row can be staged
            connection.execute("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at) VALUES('claim-x',?,?,?,1,'ACTIVE','2026-10-06T00:00:00+00:00')",
                               ("omp-acp:" + ENDPOINT, "task-x", "attempt-x"))
            connection.commit()
        refusal = self.refusal()
        self.assertEqual("ENDPOINT_IN_USE", refusal.code)
        self.assertIn("workers", str(refusal))
        # The preflight is read-only: the lock file of the live state directory was never created or held by it.
        self.assertFalse(list(Path(self.settings.database).parent.glob("*.lock.held")))

    def test_a_claim_under_either_pane_spelling_is_in_use_and_a_machine_claim_is_not(self) -> None:
        """The in-use check matches ``<adapter>:<endpoint>``, so both pane spellings count.  A claim named ``...@<machine>`` runs on that
        machine's own model server, not on the server this run loads, so it does not make the endpoint busy here."""
        self.import_fleet()
        import sqlite3
        for number, capability in enumerate((f"{omp.LEGACY_ALIASES[0]}:{ENDPOINT}", f"{omp.RUNTIME_ADAPTER_ID}:{ENDPOINT}", f"{omp.RUNTIME_ADAPTER_ID}:{ENDPOINT}@machine-one")):
            with contextlib.closing(sqlite3.connect(self.controller.db.path)) as connection:  # a raw connection: foreign keys are off, so a bare claim row can be staged
                connection.execute("UPDATE capability_claims SET state='RELEASED'")
                connection.execute("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at,machine_id) VALUES(?,?,?,?,1,'ACTIVE','2026-10-06T00:00:00+00:00',?)",
                                   (f"claim-{number}", capability, f"task-{number}", f"attempt-{number}", "machine-one" if "@" in capability else "local"))
                connection.commit()
            if "@" not in capability:
                self.assertEqual("ENDPOINT_IN_USE", self.refusal().code, capability)
                continue
            with patch.object(run, "RepositoryRegistry", side_effect=LookupError("past the in-use check")):      # (the step right after the in-use check)
                with self.assertRaisesRegex(LookupError, "past the in-use check"):
                    run.preflight(self.request(), self.seams())


# ----------------------------------------------------------------------------------------------- the run
class FleetDraftTests(RunWorld):
    def test_the_draft_is_a_valid_canonical_manifest_with_the_defaults_and_round_trips_into_preflight(self) -> None:
        envelope = self.draft()
        self.assertEqual(envelope["payload_sha256"], payload_sha256(envelope["payload"]))
        self.assertEqual(envelope["payload_sha256"], validate_contract("fleet", envelope)["payload_sha256"])
        payload = envelope["payload"]
        endpoint = payload["endpoints"][0]
        self.assertEqual((ENDPOINT, ENDPOINT, ["acp"], ALL_ROLES, self.server.url), (endpoint["endpoint_id"], endpoint["capability_id"], endpoint["tools"], endpoint["roles"], endpoint["url"]))
        self.assertEqual(("LOOPBACK", False, "LOCAL_ADMIN", None), (payload["network"], payload["tls"], payload["auth"], payload["lan_http_acknowledgement_digest"]))
        policy = payload["activation_policy"]
        self.assertEqual({"oom_must_be_false": True, "max_restarts": 0, "max_latency_ms": 120000, "max_swap_delta_bytes": 268435456, "time_limits": suite.DRAFT_TIME_LIMITS}, policy["health_policy"])
        self.assertTrue(policy["confirmation_required"])
        self.assertFalse(policy["allow_lan_http"])
        self.assertEqual([(ENDPOINT, role, "forgecommand-quick", "5") for role in ALL_ROLES],
                         [(item["capability_id"], item["role"], item["suite_id"], item["suite_version"]) for item in policy["required_suites"]])
        self.import_fleet(envelope)
        self.assertEqual(ALL_ROLES, run.preflight(self.request(), self.seams()).roles)

    def test_the_health_bounds_are_configurable_and_more_than_one_endpoint_is_allowed(self) -> None:
        envelope, _notes = run.draft_fleet_manifest(self.settings, fleet_id="fleet-two", deployment_profile_id="profile-one", endpoint_ids=[ENDPOINT, "local-small"],
                                                    max_latency_ms=5000, max_restarts=2, max_swap_delta_bytes=1)
        self.assertEqual({"oom_must_be_false": True, "max_restarts": 2, "max_latency_ms": 5000, "max_swap_delta_bytes": 1, "time_limits": suite.DRAFT_TIME_LIMITS}, envelope["payload"]["activation_policy"]["health_policy"])
        self.assertEqual([ENDPOINT, "local-small"], [item["endpoint_id"] for item in envelope["payload"]["endpoints"]])
        validate_contract("fleet", envelope)

    def test_a_note_names_the_roles_without_a_suite_case(self) -> None:
        self.roles = ["implementation", "review"]
        self.write_config(self.edit_config)
        _envelope, notes = run.draft_fleet_manifest(Settings.from_root(self.root), fleet_id="fleet-notes", deployment_profile_id="profile-one", endpoint_ids=[ENDPOINT])
        self.assertTrue(any("review" in note and suite.NO_CASE_REASON in note for note in notes))

    def test_refusals_name_the_fix(self) -> None:
        for kwargs, code in ((dict(endpoint_ids=["missing"]), "FLEET_DRAFT_REFUSED"), (dict(endpoint_ids=[]), "FLEET_DRAFT_REFUSED"), (dict(endpoint_ids=[ENDPOINT], fleet_id="Bad_ID"), "FLEET_DRAFT_REFUSED")):
            with self.subTest(kwargs):
                options = {"fleet_id": "fleet-x", "deployment_profile_id": "profile-one", **kwargs}
                with self.assertRaises(run.QualificationRefusal) as caught:
                    run.draft_fleet_manifest(self.settings, **options)
                self.assertEqual(code, caught.exception.code)
                self.assertIn("Next:", str(caught.exception))
        self.write_config(lambda body: [endpoint.update(model_identity="legacy-provider/example-model") for endpoint in body["inference_endpoints"]["endpoints"] if endpoint["endpoint_id"] == ENDPOINT])
        with self.assertRaises(run.QualificationRefusal) as caught:
            run.draft_fleet_manifest(Settings.from_root(self.root), fleet_id="fleet-x", deployment_profile_id="profile-one", endpoint_ids=[ENDPOINT])
        self.assertEqual("RUNTIME_IDENTITY_MISMATCH", caught.exception.code)

    def test_the_cli_prints_the_manifest_and_contract_validate_accepts_it(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = cli.main(["--root", str(self.root), "fleet", "draft", "--fleet-id", "fleet-cli", "--deployment-profile-id", "profile-one", "--endpoint", ENDPOINT, "--max-restarts", "1"])
        self.assertEqual(0, status)
        envelope = json.loads(out.getvalue())
        self.assertEqual(1, envelope["payload"]["activation_policy"]["health_policy"]["max_restarts"])
        path = Path(self.temp.name) / "draft.json"
        path.write_text(out.getvalue())
        validated = io.StringIO()
        with contextlib.redirect_stdout(validated):
            self.assertEqual(0, cli.main(["contract", "validate", "fleet", "--input", str(path)]))
        self.assertTrue(json.loads(validated.getvalue())["valid"])

    def test_the_cli_run_refuses_without_a_service_unit_with_a_stable_code(self) -> None:
        self.import_fleet()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = cli.main(["--root", str(self.root), "qualification", "run", "--endpoint", ENDPOINT, "--fleet-id", FLEET, "--actor", "me", "--reason", "why"])
        self.assertEqual(1, status)
        error = json.loads(out.getvalue())["error"]
        self.assertEqual("RESTART_TELEMETRY_UNKNOWN", error["code"])
        self.assertIn("a qualification with unknown telemetry is never valid", error["message"])


# ------------------------------------------------------------- operator state, API and the small F-030 items
class VisibilityTests(QualifiedWorld):
    def item(self) -> dict:
        return self.operator_item("health:qualification")

    def test_a_record_expiring_within_seven_days_is_degraded_and_names_the_requalify_command(self) -> None:
        self.activate({"expires": self.now + timedelta(days=3)})
        item = self.item()
        self.assertEqual("DEGRADED", item["state"])
        self.assertIn("expires", item["reason"])
        self.assertIn(f"expires {exact_words(self.now + timedelta(days=3))} within", item["reason"])
        self.assertTrue(item["next_action"].startswith("forgecommand qualification run --endpoint local-primary --fleet-id fleet-one --service-unit "), item["next_action"])
        self.assertTrue(item["next_action"].endswith("--activate") or "--activate (example" in item["next_action"], item["next_action"])
        self.assertEqual([], oc.placeholder_tokens(item["next_action"]), item["next_action"])
        self.assertFalse(item.get("positive"))

    def test_a_record_with_more_than_seven_days_left_is_healthy_with_a_positive_line(self) -> None:
        self.activate({"expires": self.now + timedelta(days=20)})
        item = self.item()
        self.assertEqual("HEALTHY", item["state"])
        self.assertTrue(item["positive"])
        expires = exact_words(self.now + timedelta(days=20))
        self.assertTrue(item["reason"].startswith(f"pane-omp:local-primary qualified (QUICK, roles implementation) until {expires}"), item["reason"])
        lines = positive_lines([item])
        self.assertEqual(["[HEALTHY] health:qualification: " + item["reason"]], lines)
        self.assertEqual([], format_lines([item]), "a healthy item is not a problem line")

    def test_relaxed_dispatch_never_claims_a_positive_qualification(self) -> None:
        def relax(policies):
            for profile in policies["profiles"].values():
                profile["require_qualified_dispatch"] = False
        policy_helpers.change_policies(self.controller.db, relax)       # (the controller's own version of the policies decides)
        self.activate({"expires": self.now + timedelta(days=20)})
        self.assertFalse(self.item().get("positive"))

    def test_the_read_only_api_status_and_dashboard_include_the_qualification_item(self) -> None:
        self.activate({"expires": self.now + timedelta(days=20)})
        queries = QueryService(self.controller.db.path, settings_provider=lambda: self.controller.settings)
        for route in ("status", "dashboard"):
            operator = queries.project(route)["data"]["operator"]
            self.assertEqual("HEALTHY", operator["qualification"]["state"], route)
            self.assertIn("qualified (QUICK, roles implementation) until", operator["qualification"]["reason"])
        # Without settings the item is simply absent, never invented.
        self.assertIsNone(QueryService(self.controller.db.path).project("status")["data"]["operator"]["qualification"])
        # Stage 16c: the Status page shows it as the Qualification row of the health summary (what is qualified now, its kind and days left).
        script = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "status.js").read_text()
        self.assertIn("row.area==='qualification'", script)
        self.assertIn("'Qualified now'", script)

    def test_the_status_command_prints_the_positive_line_only_when_required_and_healthy(self) -> None:
        self.activate_without_dispatch_grade({"expires": self.now + timedelta(days=20), "agent_tool": TOOL_A})
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            self.assertEqual(0, cli.main(["--root", str(self.root), "status"]))
        self.assertIn(f"[HEALTHY] health:qualification: omp-acp:local-primary qualified (QUICK, roles implementation) until {exact_words(self.now + timedelta(days=20))}", err.getvalue())
        self.assertEqual([], [item for item in json.loads(out.getvalue())["operator"]["items"] if item["subject"] == "health:qualification"])


    def test_the_status_result_carries_the_active_fleet_and_qualification_facts(self) -> None:
        self.activate_without_dispatch_grade({"expires": self.now + timedelta(days=20), "agent_tool": TOOL_A})
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            self.assertEqual(0, cli.main(["--root", str(self.root), "status"]))
        result = json.loads(out.getvalue())
        summary = result["summary"]
        self.assertTrue(summary["fleet"]["fleet_id"])
        self.assertRegex(summary["fleet"]["activated_at"], r"^\d{4}-\d\d-\d\dT")
        (entry,) = summary["qualifications"]
        self.assertEqual("omp-acp:local-primary", entry["capability_id"])
        self.assertEqual("QUICK", entry["kind"])
        self.assertEqual(["implementation"], entry["roles"])
        self.assertIn(entry["days_left"], range(0, 21))
        self.assertEqual([], [item for item in result["operator"]["items"] if item["subject"] == "health:qualification"])


class SmallFixTests(unittest.TestCase):
    def test_the_plan_validation_bridge_falls_back_to_the_packaged_schema_on_a_fresh_root(self) -> None:
        from forgecommand.contracts import TaskBrief
        from forgecommand.orchestration import PlanSpec
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "fresh"
            fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
            self.assertFalse((root / "schemas").exists())
            case = suite.case_for_role("implementation")
            brief = TaskBrief.from_object(suite.brief_object(case, repository_id="example/forgecommand", created_at="2026-10-06T00:00:00+00:00"))
            plan = PlanSpec.from_object(suite.plan_object(case, brief_digest=brief.digest, repository_id="example/forgecommand"))
            (Path(temp) / "brief.json").write_text(json.dumps(brief.to_object()))
            (Path(temp) / "plan.json").write_text(json.dumps(plan.to_object()))
            result = plan_validation(root, Path(temp) / "brief.json", Path(temp) / "plan.json")
            self.assertTrue(result["valid"], result)

    def test_the_packaged_bridge_schemas_equal_the_checked_in_ones_apart_from_their_identifier(self) -> None:
        project = Path(__file__).resolve().parents[1]
        for name in ("plan-spec", "plan-validation", "result-packet"):
            packaged = json.loads((project / "src" / "forgecommand" / "schemas" / f"{name}.schema.json").read_text())
            checked_in = json.loads((project / "schemas" / f"{name}.schema.json").read_text())
            packaged.pop("$id"), checked_in.pop("$id")
            self.assertEqual(checked_in, packaged, name)

    def test_contract_validate_reports_a_digest_mismatch_with_its_own_code_and_message(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.json"
            valid = FleetManifestFixture.body()
            valid["payload"]["fleet_id"] = "fleet-x"
            valid["payload_sha256"] = "0" * 64  # well formed but not the payload's digest
            path.write_text(json.dumps(valid))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                status = cli.main(["contract", "validate", "fleet", "--input", str(path)])
            self.assertEqual(1, status)
            error = json.loads(out.getvalue())["error"]
            self.assertEqual("PAYLOAD_DIGEST_MISMATCH", error["code"])
            self.assertIn("SHA-256 of the payload", error["message"])
            # A malformed contract keeps the generic code.
            path.write_text("[]")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                cli.main(["contract", "validate", "fleet", "--input", str(path)])
            self.assertEqual("READ_ONLY_FAILURE", json.loads(out.getvalue())["error"]["code"])


class KeepPassedRolesTests(RunWorld):
    """FC-QUAL-FAST QF-3: a default run keeps the roles that already hold a dispatch-grade PASS record for the manifest and runs only the others."""

    def setUp(self) -> None:
        super().setUp()
        from forgecommand.runtime.agent_tool_store import AgentToolStore
        self.store = AgentToolStore(self.root)
        self.program = self.root / "agent-program"
        self.program.write_bytes(b"#!/bin/sh\nexit 0\n")
        self.program.chmod(0o700)
        self.manifest = self.import_fleet()

    def stored_seams(self, worker: FakeWorker | None = None) -> run.Seams:
        from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
        return self.seams(worker, agent_digest=None, agent_store=lambda _settings, version: self.store.store(self.program, adapter_id=RUNTIME_ADAPTER_ID, version=version))

    def execute(self, worker: FakeWorker | None = None, **request) -> tuple[int, dict]:
        return run.execute(self.request(**request), self.stored_seams(worker))

    def pass_record(self, summary: dict) -> QualificationRecord:
        return self.controller.contract_ledger.get_qualification(summary["records"]["pass"]["qualification_id"])

    def keep(self, roles: list[str] | None = None, *, now: datetime | None = None, endpoint: dict | None = None, **options) -> dict[str, str]:
        from forgecommand.qualification_gate import kept_roles, runtime_adapter_of
        entry = endpoint or next(item for item in self.manifest.envelope.payload["endpoints"] if item["endpoint_id"] == ENDPOINT)
        settings = Settings.from_root(self.root)
        values = dict(now=now or datetime.now(UTC), min_kind="QUICK", controller_build=BUILD, runtime_adapter=runtime_adapter_of(dispatch_capability_id(settings, ENDPOINT)),
                      store_lookup=self.store.lookup, on_worker=False)
        values.update(options)
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return kept_roles(connection, self.manifest, entry, list(roles or ALL_ROLES), **values)

    def plan_roles(self, **request) -> tuple[list[str], dict[str, str]]:
        pre = run.preflight(self.request(keep_passed_roles=True, **request), self.stored_seams())
        return pre.roles, pre.kept

    def first_pass(self, roles: list[str] | None = None) -> dict:
        status, summary = self.execute(roles=roles)
        self.assertEqual(0, status, summary)
        return summary

    def test_a_run_with_one_role_already_passed_runs_only_the_others_and_all_roles_runs_every_role(self) -> None:
        first = self.first_pass(["implementation"])
        qid = first["records"]["pass"]["qualification_id"]
        roles, kept = self.plan_roles()
        self.assertEqual(([r for r in ALL_ROLES if r != "implementation"], {"implementation": qid}), (roles, kept))
        self.assertEqual((ALL_ROLES, {}), self.plan_roles_all())
        worker = FakeWorker()
        status, second = self.execute(worker, keep_passed_roles=True)
        self.assertEqual(0, status, second)
        self.assertEqual([r for r in ALL_ROLES if r != "implementation"], second["roles"]["passed"])
        self.assertEqual({"implementation": qid}, second["kept_roles"])
        self.assertEqual({"implementation": qid}, self.evidence(second)["kept_roles"])
        self.assertNotIn("implementation", worker.played)
        ids = {item["qualification_id"] for item in second["activation_plan"]["snapshot"]}
        self.assertEqual({qid, second["records"]["pass"]["qualification_id"]}, ids)        # activation combines the kept and the new record

    def plan_roles_all(self) -> tuple[list[str], dict[str, str]]:
        pre = run.preflight(self.request(keep_passed_roles=False), self.stored_seams())
        return pre.roles, pre.kept

    def test_when_every_role_is_kept_the_result_is_plain_and_no_case_runs(self) -> None:
        self.first_pass()
        worker = FakeWorker()
        status, summary = self.execute(worker, keep_passed_roles=True)
        self.assertEqual(0, status)
        self.assertTrue(summary["nothing_to_run"])
        self.assertEqual(set(ALL_ROLES), set(summary["kept_roles"]))
        self.assertIn("Nothing to run", summary["headline"])
        self.assertEqual([], worker.played)
        self.assertEqual(1, len(self.controller.contract_ledger.list_qualifications_for_manifest(self.manifest.digest)))

    def test_explicit_roles_run_what_they_name_even_when_they_passed(self) -> None:
        self.first_pass()
        self.assertEqual((["implementation"], {}), self.plan_roles(roles=["implementation"]))

    def test_the_cli_keeps_by_default_and_all_roles_clears_it(self) -> None:
        seen: list[run.RunRequest] = []

        def capture(request, *_args, **_kw):
            seen.append(request)
            return 0, {"result": "PASS", "next": []}

        base = ["--root", str(self.root), "qualification", "run", "--endpoint", ENDPOINT, "--fleet-id", FLEET, "--service-unit", "model-server.service", "--actor", ACTOR, "--reason", "x"]
        for extra, expected in (([], True), (["--all-roles"], False)):
            with patch("forgecommand.qualification_run.execute", capture), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                cli.main(base + extra)
            self.assertEqual(expected, seen[-1].keep_passed_roles, extra)

    def test_a_change_to_any_identity_field_keeps_nothing(self) -> None:
        self.first_pass()
        self.assertEqual(set(ALL_ROLES), set(self.keep()))
        entry = next(item for item in self.manifest.envelope.payload["endpoints"] if item["endpoint_id"] == ENDPOINT)
        for field in ("build", "catalog_digest", "config_digest", "harness_digest", "resource_profile", "provider", "capability_id"):
            with self.subTest(field=field):
                self.assertEqual({}, self.keep(endpoint={**entry, field: "changed-" + str(entry[field])}))
        with self.subTest(field="controller_build"):
            self.assertEqual({}, self.keep(controller_build="another-build"))

    def test_expired_revoked_overtaken_and_lower_kind_records_are_not_kept(self) -> None:
        self.first_pass()
        self.assertEqual({}, self.keep(now=datetime.now(UTC) + timedelta(days=31)))
        self.assertEqual({}, self.keep(min_kind="STANDARD"))

    def test_a_later_fail_overtakes_a_record(self) -> None:
        record = self.pass_record(self.first_pass())
        time.sleep(1.1)
        fail = copy.deepcopy(record.envelope.payload)
        fail.update(qualification_id="qual-later-fail", result="FAIL", observed_at=datetime.now(UTC).isoformat(timespec="seconds"),
                    expires_at=(datetime.now(UTC) + timedelta(days=30)).isoformat(timespec="seconds"))
        self.controller.record_qualification(QualificationRecord.from_object({"schema_version": "1.0", "object_id": "qual-later-fail", "payload": fail, "payload_sha256": payload_sha256(fail)}),
                                             actor=ACTOR, reason="later fail")
        self.assertEqual({}, self.keep(now=datetime.now(UTC) + timedelta(minutes=10)), "a FAIL never counts, and it overtakes the older PASS")

    def test_a_revoked_record_is_not_kept(self) -> None:
        from forgecommand.environment_contracts import QualificationEvent
        record = self.pass_record(self.first_pass())
        qid = record.envelope.object_id
        event = {"event_id": "revoke-" + qid, "event_type": "REVOKED", "actor": ACTOR, "reason": "withdrawn", "record_id": qid, "record_payload_sha256": record.digest,
                 "occurred_at": datetime.now(UTC).isoformat(timespec="seconds"), "successor_record_id": None, "successor_payload_sha256": None}
        self.controller.revoke_qualification(QualificationEvent.from_object({"schema_version": "1.0", "object_id": event["event_id"], "payload": event, "payload_sha256": payload_sha256(event)}),
                                             actor=ACTOR, reason="withdrawn")
        self.assertEqual({}, self.keep(now=datetime.now(UTC) + timedelta(minutes=10)))

    def test_a_superseded_record_is_not_kept(self) -> None:
        from forgecommand.environment_contracts import QualificationEvent
        record = self.pass_record(self.first_pass())
        successor = copy.deepcopy(record.envelope.payload)
        time.sleep(1.1)
        successor.update(qualification_id="qual-successor", result="FAIL", observed_at=datetime.now(UTC).isoformat(timespec="seconds"))
        new = QualificationRecord.from_object({"schema_version": "1.0", "object_id": "qual-successor", "payload": successor, "payload_sha256": payload_sha256(successor)})
        qid = record.envelope.object_id
        event = {"event_id": "supersede-" + qid, "event_type": "SUPERSEDED", "actor": ACTOR, "reason": "replaced", "record_id": qid, "record_payload_sha256": record.digest,
                 "occurred_at": datetime.now(UTC).isoformat(timespec="seconds"), "successor_record_id": "qual-successor", "successor_payload_sha256": new.digest}
        self.controller.supersede_qualification(new, QualificationEvent.from_object({"schema_version": "1.0", "object_id": event["event_id"], "payload": event, "payload_sha256": payload_sha256(event)}),
                                                actor=ACTOR, reason="replaced")
        self.assertEqual({}, self.keep(now=datetime.now(UTC) + timedelta(minutes=10)))

    def test_a_removed_or_damaged_tool_copy_and_an_adapter_change_keep_nothing_but_a_worker_record_is_kept(self) -> None:
        from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
        record = self.pass_record(self.first_pass())
        stored = self.store.store(self.program, adapter_id=RUNTIME_ADAPTER_ID, version=AGENT_VERSION)
        # The test configuration dispatches through the terminal runtime, which names no agent program; a record that names one is what the ACP runtime writes.
        tooled = copy.deepcopy(record.envelope.payload)
        tooled.update(qualification_id="qual-with-tool", agent_tool={"adapter_id": RUNTIME_ADAPTER_ID, "version": AGENT_VERSION, "sha256": stored.sha256})
        self.controller.record_qualification(QualificationRecord.from_object({"schema_version": "1.0", "object_id": "qual-with-tool", "payload": tooled, "payload_sha256": payload_sha256(tooled)}),
                                             actor=ACTOR, reason="a record that names its agent program")
        self.assertEqual({role: "qual-with-tool" for role in ALL_ROLES}, self.keep(runtime_adapter=RUNTIME_ADAPTER_ID))
        from forgecommand.qualification_gate import record_dispatch_grade
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            refusal = record_dispatch_grade(connection, self.controller.contract_ledger.get_qualification("qual-with-tool"), self.manifest, datetime.now(UTC), controller_build=BUILD,
                                            runtime_adapter="another-adapter", store_lookup=self.store.lookup)
        self.assertEqual("AGENT_TOOL_ADAPTER_MISMATCH", refusal)     # the one record that names a program is refused for another adapter, so it is not kept
        program = stored.program
        program.chmod(0o700)
        program.write_bytes(b"changed bytes")          # damaged: the bytes no longer hash to the directory name
        self.assertEqual({}, self.keep(runtime_adapter=RUNTIME_ADAPTER_ID))
        self.assertEqual(set(ALL_ROLES), set(self.keep(runtime_adapter=RUNTIME_ADAPTER_ID, on_worker=True)), "an enrolled worker's bytes are its own: a valid triple is enough")
        shutil.rmtree(stored.directory)               # removed
        self.assertEqual({}, self.keep(runtime_adapter=RUNTIME_ADAPTER_ID))
        self.assertEqual(set(ALL_ROLES), set(self.keep(runtime_adapter=RUNTIME_ADAPTER_ID, on_worker=True)))

    def test_an_unreadable_ledger_keeps_nothing(self) -> None:
        from forgecommand.qualification_gate import kept_roles
        self.assertEqual({}, kept_roles(None, self.manifest, {}, ALL_ROLES, now=datetime.now(UTC), min_kind="QUICK", controller_build=BUILD, runtime_adapter=None, store_lookup=None))


class FleetManifestFixture:
    @staticmethod
    def body() -> dict:
        from tests.test_environment_contracts import fleet_body
        return copy.deepcopy(fleet_body())


if __name__ == "__main__":
    unittest.main()
