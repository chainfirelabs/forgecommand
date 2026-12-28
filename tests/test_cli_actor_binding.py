"""The write commands outside the direct-authority set record the local principal, never a typed or environment name (ECO-D-277).

A typed ``--actor`` stays a label only.  Each test uses a scratch root and the neutral names alice and mallory."""
import tests  # noqa: F401  (private home and runtime folders for the suite)
import argparse
import inspect
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

from forgecommand import cli, model_change as mc
from forgecommand.contracts import TaskBrief
from forgecommand.intents import IntentAuthenticationError
from forgecommand.orchestration import PlanSpec
from forgecommand.runtime.herdr import HerdrSnapshot
from tests import fast_fixtures, test_operations
from tests.test_model_change import IMAGE_ONE, REF_ONE, UNIT, CliWorld
from tests.test_qualification_run import ENDPOINT

PRINCIPAL = f"local-uid-{os.geteuid()}"
SPOOFED_ENV = {"USER": "mallory", "LOGNAME": "mallory"}


def _state_dir(base: Path, mode: int = 0o700) -> Path:
    state = base / "state"
    state.mkdir(mode=0o700)
    os.chmod(state, mode)
    return state


class RecordedLocalActorTests(unittest.TestCase):
    def test_an_owned_state_folder_gives_the_ledger_form_of_the_local_principal(self) -> None:
        from forgecommand.intents import recorded_local_actor
        with tempfile.TemporaryDirectory() as temporary, mock.patch.dict(os.environ, SPOOFED_ENV):
            self.assertEqual(PRINCIPAL, recorded_local_actor(_state_dir(Path(temporary))))

    def test_a_missing_state_folder_gives_the_effective_uid(self) -> None:
        from forgecommand.intents import recorded_local_actor
        with tempfile.TemporaryDirectory() as temporary:
            self.assertEqual(PRINCIPAL, recorded_local_actor(Path(temporary) / "not-created"))

    def test_a_world_writable_state_folder_is_refused(self) -> None:
        from forgecommand.intents import recorded_local_actor
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(IntentAuthenticationError):
                recorded_local_actor(_state_dir(Path(temporary), 0o777))


class _Settings:
    def __init__(self, state: Path) -> None:
        self.database = state / "controller.sqlite3"
        self.root = state.parent


class _Controller:
    def __init__(self, state: Path) -> None:
        self.settings = _Settings(state)
        self.db = object()


class AgentToolActorTests(unittest.TestCase):
    def test_qualify_without_actor_records_the_principal_not_the_environment_user(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, mock.patch.dict(os.environ, SPOOFED_ENV):
            controller = _Controller(_state_dir(Path(temporary)))
            requalifier = mock.Mock()
            requalifier.start.return_value = {"job_id": "job-1"}
            shown = {"job_id": "job-1", "state": "FAILED", "message": "example", "endpoints": []}
            args = argparse.Namespace(actor=None, reason="example reason")
            with mock.patch("forgecommand.cli._agent_tool_candidates", return_value={}), \
                    mock.patch("forgecommand.fleet_requalify.FleetRequalifier", return_value=requalifier), \
                    mock.patch("forgecommand.fleet_requalify.get_job", return_value={}), \
                    mock.patch("forgecommand.fleet_requalify.view", return_value=shown), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                cli._run_agent_tool_qualify(args, controller)  # noqa: SLF001
            self.assertEqual(PRINCIPAL, requalifier.start.call_args.args[0])

    def test_activate_without_actor_records_the_principal_not_the_environment_user(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, mock.patch.dict(os.environ, SPOOFED_ENV):
            controller = _Controller(_state_dir(Path(temporary)))
            requalifier = mock.Mock()
            args = argparse.Namespace(actor=None, job_id="job-1")
            with mock.patch("forgecommand.cli._agent_tool_activate_needs_terminal"), \
                    mock.patch("forgecommand.fleet_requalify.FleetRequalifier", return_value=requalifier), \
                    mock.patch("forgecommand.fleet_requalify.get_job", return_value=None), \
                    mock.patch("forgecommand.fleet_requalify.view", return_value=None), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaises(cli._CliRefusal):  # noqa: SLF001
                    cli._run_agent_tool_activate(args, controller)  # noqa: SLF001
            self.assertEqual(PRINCIPAL, requalifier.activate.call_args.args[0])

    def test_activate_refuses_when_the_state_folder_is_world_writable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            controller = _Controller(_state_dir(Path(temporary), 0o777))
            requalifier = mock.Mock()
            args = argparse.Namespace(actor=None, job_id="job-1")
            with mock.patch("forgecommand.cli._agent_tool_activate_needs_terminal"), \
                    mock.patch("forgecommand.fleet_requalify.FleetRequalifier", return_value=requalifier):
                with self.assertRaises(IntentAuthenticationError):
                    cli._run_agent_tool_activate(args, controller)  # noqa: SLF001
            requalifier.activate.assert_not_called()


class ConformanceRunActorTests(unittest.TestCase):
    def _run(self, state: Path, run_plan: mock.Mock) -> int:
        plan = state.parent / "plan.json"
        plan.write_text("{}")
        args = argparse.Namespace(command="assistant-adapter", conformance_command="run", plan=str(plan), confirm="0" * 64,
                                  database=str(state / "adapters.sqlite3"), actor="alice", reason="checked the example adapter")
        with mock.patch("forgecommand.adapter_conformance.run_plan", run_plan), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return cli._run_adapter_conformance(args)  # noqa: SLF001

    def test_the_run_records_the_principal_and_keeps_the_typed_name_as_a_label(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run_plan = mock.Mock(return_value={"status": "PASSED"})
            self.assertEqual(0, self._run(_state_dir(Path(temporary)), run_plan))
            self.assertEqual(PRINCIPAL, run_plan.call_args.kwargs["actor"])
            self.assertIn("checked the example adapter", run_plan.call_args.kwargs["reason"])
            self.assertIn("alice", run_plan.call_args.kwargs["reason"])

    def test_the_run_is_refused_when_the_database_folder_is_world_writable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run_plan = mock.Mock(return_value={"status": "PASSED"})
            self.assertEqual(1, self._run(_state_dir(Path(temporary), 0o777), run_plan))
            run_plan.assert_not_called()


_OMP = {"omp_executable": "/opt/omp/bin/omp", "omp_configuration_root": "/opt/omp/config"}


class SetupApplyActorTests(unittest.TestCase):
    def _planned(self, base: Path) -> dict:
        from forgecommand.workstation_setup import deployment_profile, inspect as setup_inspect, plan
        inspected = setup_inspect(deployment_profile(), **_OMP, config_root=base / "config", state_root=base / "state", repository_roots=[],
                                  launcher_path=base / "bin" / "forgecommand-workstation", unit_path=base / ".config" / "systemd/user" / "forgecommand-workstation.service",
                                  env={"HOME": str(base)})
        return plan(inspected, mode="CLEAN")

    def _apply(self, base: Path, planned: dict, actor: str | None) -> tuple[int, dict, str]:
        plan_path = base / "plan.json"
        plan_path.write_text(json.dumps(planned))
        args = argparse.Namespace(setup_command="apply", plan=str(plan_path), confirm=planned["payload_sha256"],
                                  confirm_id=list(planned["payload"]["confirmations"]), actor=actor)
        captured = []
        stderr = io.StringIO()
        with mock.patch("forgecommand.cli.emit", side_effect=captured.append), redirect_stderr(stderr), mock.patch.dict(os.environ, SPOOFED_ENV):
            status = cli._run_setup(args)  # noqa: SLF001
        return status, (captured[0] if captured else {}), stderr.getvalue()

    def test_the_parser_no_longer_defaults_the_actor_to_a_fixed_name(self) -> None:
        args = cli.build_parser().parse_args(["setup", "apply", "--plan", "plan.json", "--confirm", "0" * 64])
        self.assertIsNone(args.actor)

    def test_apply_records_the_principal_and_keeps_the_typed_name_only_as_a_label(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            status, result, stderr = self._apply(base, self._planned(base), "alice")
            self.assertEqual(0, status)
            self.assertEqual("APPLIED", result["status"])
            self.assertEqual(PRINCIPAL, result["record"]["payload"]["actor"])
            self.assertIn("alice", stderr)

    def test_a_resumed_apply_started_under_the_old_actor_form_still_resumes(self) -> None:
        import forgecommand.workstation_setup as setup

        class SimulatedProcessDeath(BaseException):
            pass

        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            planned = self._planned(base)
            original = setup._journal_event  # noqa: SLF001

            def die_after_first_mutation(*args, **kwargs):
                if args[4] == "MUTATION_APPLIED":
                    original(*args, **kwargs)
                    raise SimulatedProcessDeath()
                return original(*args, **kwargs)
            with mock.patch("forgecommand.workstation_setup._journal_event", side_effect=die_after_first_mutation):
                with self.assertRaises(SimulatedProcessDeath):
                    setup.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"], actor="local-operator")
            status, result, _ = self._apply(base, planned, None)
            self.assertEqual(0, status)
            self.assertEqual("APPLIED", result["status"])
            self.assertEqual(PRINCIPAL, result["record"]["payload"]["actor"])

    def test_apply_is_refused_when_the_state_root_is_world_writable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            planned = self._planned(base)
            _state_dir(base, 0o777)
            with mock.patch("forgecommand.cli.setup_apply") as applied:
                status, _, _ = self._apply(base, planned, "alice")
            self.assertEqual(1, status)
            applied.assert_not_called()


class TaskCreationActorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.root = base / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        repo = base / "repo"
        subprocess.run(["git", "init", "-q", "-b", "main", repo], check=True)
        subprocess.run(["git", "-C", repo, "config", "user.name", "Example"], check=True)
        subprocess.run(["git", "-C", repo, "config", "user.email", "example@example.invalid"], check=True)
        (repo / "README.md").write_text("example\n")
        subprocess.run(["git", "-C", repo, "add", "README.md"], check=True)
        subprocess.run(["git", "-C", repo, "commit", "-qm", "base"], check=True)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(repo)
        registry_path.write_text(json.dumps(registry))
        brief = TaskBrief.legacy(task_id="actor-brief", repository_id="example/forgecommand", objective="record who asked", write_scope=["src/**"],
                                 checks=[], created_at=datetime(2026, 9, 19, tzinfo=UTC).isoformat())
        self.brief_path = base / "brief.json"
        self.brief_path.write_text(json.dumps(brief.to_object()))
        plan = PlanSpec.from_object({
            "schema_version": "1.0", "planner_identity": "example-planner", "brief_digest": brief.digest, "repository_id": brief.repository_id,
            "nodes": [{"node_id": "a", "task_type": "implementation", "title": "a", "objective": "Implement a", "dependencies": [],
                       "read_scope": ["**"], "write_scope": ["src/a/**"], "required_tools": ["read", "edit", "write", "bash"],
                       "model_role": "implementation", "minimum_context": 32768, "slots": 1, "checks": [],
                       "required_inputs": ["brief", "repository_context"],
                       "outputs": [{"artifact_id": "a-candidate", "media_type": "application/vnd.git.commit", "description": "a"}]}],
        })
        self.plan_path = base / "plan.json"
        self.plan_path.write_text(json.dumps(plan.to_object()))

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _created_actors(self) -> set[str]:
        from forgecommand.config import Settings
        from forgecommand.database import Database
        database = Database(Settings.from_root(self.root).database)
        return {row["actor"] for row in database.query("SELECT actor FROM audit_events WHERE event_type='TASK_CREATED'")}

    def test_task_add_brief_records_the_principal(self) -> None:
        with mock.patch.dict(os.environ, SPOOFED_ENV), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(0, cli.main(["--root", str(self.root), "task", "add", "--brief", str(self.brief_path)]))
        self.assertEqual({PRINCIPAL}, self._created_actors())

    @mock.patch("forgecommand.controller.endpoint_healthy", return_value=True)
    @mock.patch("forgecommand.runtime.herdr.HerdrRuntime.health", return_value={"healthy": True})
    @mock.patch("forgecommand.runtime.herdr.HerdrRuntime.snapshot", return_value=HerdrSnapshot("0.9.0", 22, (), (), ()))
    def test_objective_submit_records_the_principal(self, _snapshot, _health, _endpoint) -> None:
        with mock.patch.dict(os.environ, SPOOFED_ENV), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(0, cli.main(["--root", str(self.root), "objective", "submit", "--brief", str(self.brief_path), "--plan", str(self.plan_path)]))
        self.assertEqual({PRINCIPAL}, self._created_actors())

    def test_other_callers_keep_the_fixed_default(self) -> None:
        from forgecommand.controller import Controller
        for method in (Controller.add_task, Controller.add_task_from_brief, Controller.submit_objective, Controller.persist_objective):
            with self.subTest(method=method.__name__):
                self.assertEqual("human", inspect.signature(method).parameters["actor"].default)


DIGEST = "a" * 64


class _Args(argparse.Namespace):
    """Command arguments where a flag the test does not give reads as None."""

    def __getattr__(self, name: str) -> None:
        return None


class _Plan(dict):
    """A plan where a field the test does not give reads as a mock, so only the fields a site checks need values."""

    def __missing__(self, key: str) -> mock.MagicMock:
        return mock.MagicMock()


def _actor_of(writer: mock.Mock) -> str | None:
    return writer.call_args.kwargs["actor"] if writer.called else None


class SetupRepoRestoreActorTests(unittest.TestCase):
    """The setup, repo and restore writes record the principal that owns the state folder they write to.

    Each case returns the actor the write recorded, or None when nothing was written.  With USER and LOGNAME set to
    mallory, an owned folder must give the principal; a world-writable folder must stop the write."""

    def _telemetry(self, base: Path, mode: int) -> str | None:
        from forgecommand import setup_endpoint as module
        settings = _Settings(_state_dir(base, mode))
        with mock.patch.object(module, "build_telemetry", return_value=_Plan(digest=DIGEST)), mock.patch.object(module, "apply", return_value={}) as writer:
            module._run_telemetry(_Args(endpoint_id="example", machine="example-machine", service="example-service"), settings, DIGEST)  # noqa: SLF001
        return _actor_of(writer)

    def _remove(self, base: Path, mode: int) -> str | None:
        from forgecommand import setup_endpoint_remove as module
        settings = _Settings(_state_dir(base, mode))
        with mock.patch.object(module, "build", return_value=_Plan(digest=DIGEST)), mock.patch.object(module, "apply", return_value={}) as writer:
            module.run(_Args(endpoint_id="example"), settings, DIGEST)
        return _actor_of(writer)

    def _roles(self, base: Path, mode: int) -> str | None:
        from forgecommand import setup_endpoint_roles as module
        settings = _Settings(_state_dir(base, mode))
        with mock.patch.object(module, "build", return_value=_Plan(digest=DIGEST)), mock.patch.object(module, "_tier_notes", return_value=([], [])), \
                mock.patch.object(module, "_repair_wait", return_value=None), mock.patch.object(module, "_fleet_next", return_value=[]), \
                mock.patch.object(module, "apply", return_value={}) as writer:
            module.run(_Args(endpoint_id="example", root=str(base)), settings, DIGEST)
        return _actor_of(writer)

    def _add_roles(self, base: Path, mode: int) -> str | None:
        from forgecommand import setup_endpoint_add_roles as module
        settings = _Settings(_state_dir(base, mode))
        with mock.patch.object(module, "build", return_value=_Plan(digest=DIGEST, roles_added=["example"])), mock.patch.object(module, "_steps", return_value=[]), \
                mock.patch.object(module, "_qualify_steps", return_value=[]), mock.patch("forgecommand.qualification_run.interactive_terminal", return_value=False), \
                mock.patch.object(module, "confirm", return_value={"done": {}, "changed": "example"}) as writer:
            module.run(_Args(endpoint_id="example", role=["example"]), settings, DIGEST)
        return _actor_of(writer)

    def _network(self, base: Path, mode: int) -> str | None:
        from forgecommand import setup_endpoint_network as module
        settings = _Settings(_state_dir(base, mode))
        with mock.patch.object(module, "build_clear", return_value=_Plan(digest=DIGEST)), mock.patch.object(module, "apply", return_value={}) as writer:
            module.run(_Args(root=str(base)), settings, DIGEST)
        return _actor_of(writer)

    def _tls(self, base: Path, mode: int) -> str | None:
        from forgecommand import setup_endpoint_tls as module
        settings = _Settings(_state_dir(base, mode))
        with mock.patch.object(module.mc, "default_seams"), mock.patch.object(module, "build", return_value=_Plan(digest=DIGEST)), \
                mock.patch.object(module, "apply", return_value={}) as writer:
            module.run(_Args(endpoint_id="example", root=str(base)), settings, DIGEST)
        return _actor_of(writer)

    def _setting_repair(self, base: Path, mode: int) -> str | None:
        from forgecommand import setup_setting as module
        settings = _Settings(_state_dir(base, mode))
        plan = _Plan(digest=DIGEST, unchanged=False, _after=b"{}", inputs={})
        with mock.patch.object(module, "build_repair", return_value=plan), mock.patch.object(module, "Settings") as loaded, \
                mock.patch.object(module.se, "apply", return_value={}) as writer:
            loaded.from_body.return_value = settings
            module._run(_Args(key="repair", root=str(base), confirm=DIGEST))  # noqa: SLF001
        return _actor_of(writer)

    def _restore(self, base: Path, mode: int) -> str | None:
        from forgecommand import setup_restore as module
        _state_dir(base, mode)
        plan = _Plan(status="PLAN", digest=DIGEST, _runtime=str(base))
        with mock.patch.object(module, "apply", return_value={"damaged_copy": None}) as writer:
            module._finish(cli, module.KINDS["controller"], base, plan, DIGEST, _Args(), "example")  # noqa: SLF001
        return _actor_of(writer)

    def _repo_add(self, base: Path, mode: int) -> str | None:
        from contextlib import nullcontext

        from forgecommand import repo_register as module
        settings = _Settings(_state_dir(base, mode))
        with mock.patch.object(module.Settings, "from_root", return_value=settings), mock.patch.object(module, "_hold_controller_lock", side_effect=lambda *_: nullcontext()), \
                mock.patch.object(module, "_absolute", side_effect=str), mock.patch.object(module, "build", return_value=_Plan(digest=DIGEST)), \
                mock.patch.object(module, "public", return_value={}), mock.patch.object(module, "_in_container", return_value=False), \
                mock.patch.object(module, "apply", return_value={}) as writer:
            module.run(_Args(path="example", root=str(base), confirm=DIGEST))
        return _actor_of(writer)

    def _repo_add_init(self, base: Path, mode: int) -> str | None:
        from contextlib import nullcontext

        from forgecommand import repo_add_init as module
        settings = _Settings(_state_dir(base, mode))
        with mock.patch.object(module, "prepare"), mock.patch.object(module, "_stale"), mock.patch.object(module, "_perform", return_value=(1, 2)), \
                mock.patch.object(module, "_post_plan"), mock.patch.object(module, "_undo", return_value=None), \
                mock.patch.object(module, "apply", return_value={}) as writer:
            module._confirm_stopped(settings, _Args(), "example", DIGEST, nullcontext())  # noqa: SLF001
        return _actor_of(writer)

    def _use_folder_audit(self, base: Path, mode: int) -> str | None:
        import sqlite3
        from contextlib import closing

        from forgecommand import restore_use_folder as module
        from forgecommand.config import DEFAULT_RUNTIME_DIR
        (base / DEFAULT_RUNTIME_DIR).mkdir(mode=0o700)
        state = _state_dir(base / DEFAULT_RUNTIME_DIR, mode)
        from forgecommand.database import Database
        Database(state / "controller.sqlite3").migrate()          # the folder put in use already holds a database
        os.chmod(state, mode)                                      # (opening it made the folder 0700; put back the mode under test)
        module._audit(base, {"aside": "example", "carry_items": [], "carry_config": []}, "example reason")  # noqa: SLF001
        if not (state / "controller.sqlite3").exists():
            return None
        with closing(sqlite3.connect(state / "controller.sqlite3")) as connection:
            rows = connection.execute("SELECT actor FROM audit_events WHERE event_type=?", (module.EVENT,)).fetchall()
        return rows[0][0] if rows else None

    CASES = ("_telemetry", "_remove", "_roles", "_add_roles", "_network", "_tls", "_setting_repair", "_restore", "_repo_add", "_repo_add_init", "_use_folder_audit")

    def _recorded(self, case: str, mode: int) -> str | None:
        with tempfile.TemporaryDirectory() as temporary, mock.patch.dict(os.environ, SPOOFED_ENV), mock.patch("forgecommand.cli.emit"), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            try:
                return getattr(self, case)(Path(temporary), mode)
            except Exception:  # noqa: BLE001 - a refused write is what the world-writable case expects; the assertion below decides
                return None

    def test_each_write_records_the_principal_not_the_environment_name(self) -> None:
        for case in self.CASES:
            with self.subTest(case=case):
                self.assertEqual(PRINCIPAL, self._recorded(case, 0o700))

    def test_each_write_stops_when_its_state_folder_is_world_writable(self) -> None:
        for case in self.CASES:
            with self.subTest(case=case):
                self.assertIsNone(self._recorded(case, 0o777))


class ModelCommandActorTests(CliWorld):
    """`model change` and `model rollback` record the principal; the typed --actor stays a label for suggested commands."""

    LABEL = "alice"

    def setUp(self) -> None:
        fast_fixtures.use_scratch_databases(self, assume_qualified=False)
        super().setUp()

    def model(self, *extra: str, answers: tuple[str, ...] = ()) -> tuple[int, dict]:
        status, out, _ = self.invoke(self.argv("model", *extra, "--actor", self.LABEL, "--reason", "r"), tty=bool(answers), answers=answers)
        return status, self.body(out)

    def test_a_plan_records_the_principal(self) -> None:
        self.change_server()
        status, written = self.model("change", "--endpoint", ENDPOINT, "--service-unit", UNIT, "--plan-only")
        self.assertEqual((cli.EXIT_CONFIRMATION_REQUIRED, "PLAN_WRITTEN"), (status, written["status"]), written)
        self.assertEqual(PRINCIPAL, json.loads(Path(written["plan_path"]).read_text())["actor"])

    def test_a_plan_written_with_a_typed_name_still_resumes_and_the_change_records_the_principal(self) -> None:
        self.change_server()
        plan, _ = self.plan(actor=self.LABEL)  # the plan form written before the actor was bound
        status, result = self.model("change", "--resume", plan["plan_id"], "--service-unit", UNIT, answers=("y", "y"))
        self.assertEqual((0, "ACTIVATED"), (status, result["status"]), result)
        rows = self.controller.db.query("SELECT actor FROM audit_events WHERE event_type=?", (mc.EVENT_APPLIED,))
        self.assertEqual([PRINCIPAL], [row[0] for row in rows])

    def test_a_sources_only_change_records_the_principal(self) -> None:
        renamed = "inference-test-renamed"
        self.write_engine(IMAGE_ONE, REF_ONE, name=renamed)
        status, result = self.model("change", "--endpoint", ENDPOINT, "--harness-container", renamed, "--engine", "docker", "--replace-sources", answers=("y",))
        self.assertEqual((0, "SOURCES_CHANGED"), (status, result["status"]), result)
        self.assertEqual(PRINCIPAL, json.loads(Path(result["record"]).read_text())["actor"])

    def test_a_rollback_confirms_the_previous_fleet_as_the_principal(self) -> None:
        self.full_change()
        self.revert_server()
        status, result = self.model("rollback", "--endpoint", ENDPOINT, answers=("y",))
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)
        rows = self.controller.db.query("SELECT actor FROM fleet_confirmation_records WHERE confirmation_id LIKE ?", ("confirm-rollback-%",))
        self.assertTrue(rows)
        self.assertEqual({PRINCIPAL}, {row[0] for row in rows})


class OperationsActorTests(test_operations.OperationsWorld):
    """ECO-D-296 D: backup, gc, upgrade and restore record the local principal, run through the real CLI entry with USER and LOGNAME set to another name."""

    def setUp(self) -> None:
        super().setUp()
        patcher = mock.patch.dict(os.environ, SPOOFED_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_cli(self, *words: str, root: Path | None = None) -> dict:
        code, result = test_operations.run_cli(root or self.root, *words)
        self.assertEqual(0, code, result)
        return result

    def test_backup_create_records_the_principal(self) -> None:
        created = self.run_cli("backup", "create", "--dest", str(Path(self.temp.name) / "made"))
        rows = self.db.query("SELECT recorded_by FROM backup_records WHERE backup_name=?", (created["name"],))
        self.assertEqual([PRINCIPAL], [row[0] for row in rows])

    def test_a_scheduled_backup_records_the_principal(self) -> None:
        created = self.run_cli("backup", "create", "--scheduled", "--keep", "3", "--dest", str(Path(self.temp.name) / "scheduled"))
        rows = self.db.query("SELECT kind, recorded_by FROM backup_records WHERE backup_name=?", (created["name"],))
        self.assertEqual([("SCHEDULED", PRINCIPAL)], [tuple(row) for row in rows])

    def test_backup_create_is_refused_when_the_state_folder_is_world_writable(self) -> None:
        state = Path(self.settings().database).parent
        os.chmod(state, 0o777)
        self.addCleanup(os.chmod, state, 0o700)
        code, refused = test_operations.run_cli(self.root, "backup", "create", "--dest", str(Path(self.temp.name) / "refused"))
        self.assertNotEqual(0, code, refused)
        self.assertEqual([], self.db.query("SELECT recorded_by FROM backup_records"))

    def test_gc_apply_records_the_principal(self) -> None:
        state = Path(self.settings().database).parent
        for version in (30, 38):
            sibling = state / f"controller.sqlite3.pre-v{version}-20200101T000000000000Z.sqlite"
            shutil.copyfile(self.settings().database, sibling)
            os.utime(sibling, (1_500_000_000, 1_500_000_000))
        policy_path = self.root / "config" / "retention-policy.json"
        policy = json.loads(policy_path.read_text())
        policy["classes"]["backups"].update(enabled=True, min_age_days=1)
        policy_path.write_text(json.dumps(policy))
        plan = self.run_cli("gc", "plan")
        self.assertTrue(plan["delete"], plan)
        self.assertEqual(len(plan["delete"]), self.run_cli("gc", "apply", "--confirm", plan["plan_digest"])["DELETED"])
        rows = self.db.query("SELECT recorded_by FROM cleanup_ledger WHERE plan_digest=?", (plan["plan_digest"],))
        self.assertEqual({PRINCIPAL}, {row[0] for row in rows})

    def test_upgrade_apply_records_the_principal(self) -> None:
        self.downgrade_to_30()
        self.quiesce()
        plan = self.run_cli("upgrade", "plan")
        applied = self.run_cli("upgrade", "apply", "--confirm", plan["plan_digest"])
        self.assertEqual("APPLIED", applied["status"])
        upgraded = self.db.query("SELECT recorded_by FROM upgrade_records")
        audited = self.db.query("SELECT actor FROM audit_events WHERE event_type='UPGRADE_APPLIED'")
        backed_up = self.db.query("SELECT recorded_by FROM backup_records WHERE kind='PRE_UPGRADE'")
        self.assertEqual(([PRINCIPAL], [PRINCIPAL], [PRINCIPAL]), ([row[0] for row in upgraded], [row[0] for row in audited], [row[0] for row in backed_up]))

    def test_restore_apply_records_the_principal(self) -> None:
        from forgecommand.config import Settings
        from forgecommand.database import Database
        created = self.run_cli("backup", "create", "--dest", str(Path(self.temp.name) / "to-restore"), "--include-config")
        target = Path(self.temp.name) / "restored"
        plan = self.run_cli("restore", "plan", "--from", created["backup"], "--into", str(target))
        self.run_cli("restore", "apply", "--from", created["backup"], "--into", str(target), "--confirm", plan["plan_digest"], "--accept-unauthenticated")
        rows = Database(Settings.from_root(target).database).query("SELECT actor FROM audit_events WHERE event_type='RESTORE_APPLIED'")
        self.assertEqual([PRINCIPAL], [row[0] for row in rows])

    def test_the_operations_parsers_take_no_actor_flag(self) -> None:
        """None of the four commands takes --actor, so there is no label to keep: the record names only the principal."""
        parser = cli.build_parser()
        for words in (["backup", "create", "--actor", "mallory"], ["gc", "apply", "--confirm", DIGEST, "--actor", "mallory"],
                      ["upgrade", "apply", "--actor", "mallory"], ["restore", "apply", "--from", "x", "--into", "y", "--confirm", DIGEST, "--actor", "mallory"]):
            with self.subTest(command=words[0]), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(words)


class GroupWritableUmaskTests(unittest.TestCase):
    """With umask 0002 a new folder is group-writable by default, and the CLI refuses a state folder its group can write.

    Each path that can create the state folder before the database does must create it, and every folder above it that is
    missing, 0700."""

    def setUp(self) -> None:
        previous = os.umask(0o002)
        self.addCleanup(os.umask, previous)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.state = self.root / ".runtime" / "state"

    def assert_private_and_accepted(self) -> None:
        from forgecommand.intents import local_principal
        for folder in (self.root / ".runtime", self.state):
            self.assertEqual(0o700, folder.stat().st_mode & 0o777, folder)
        self.assertEqual(f"local:uid:{os.geteuid()}", local_principal(self.state).principal_id)

    def test_a_private_folder_inside_a_missing_state_folder_makes_the_state_folder_private(self) -> None:
        mc.make_private_directory(self.state / "inference-trust")
        self.assert_private_and_accepted()

    def test_the_machine_authority_on_a_fresh_install_makes_the_state_folder_private(self) -> None:
        from forgecommand.machine_ca import MachineAuthority
        MachineAuthority(self.state).ensure()
        self.assert_private_and_accepted()

    def test_a_document_folder_inside_a_missing_state_folder_makes_the_state_folder_private(self) -> None:
        from forgecommand.documents import make_private_directory
        make_private_directory(self.state / "documents")
        self.assert_private_and_accepted()


if __name__ == "__main__":
    unittest.main()
