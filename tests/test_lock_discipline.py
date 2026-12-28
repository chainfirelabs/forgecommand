"""Fable review slice B: lock discipline and read-only CLI (FR-04, FR-34, FR-37, plus the FR-23 interaction).

Every test uses a temporary controller root and temporary Git repositories.  A "second process" holding the controller
lock is a short-lived child Python process that is always reaped by a cleanup; nothing here touches a live controller,
service, database, or network.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, doctor
from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.controller_lock import acquire_controller_lock, held_by_this_process, lock_is_held
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database, ReadOnlyDatabase
from forgecommand.errors import ConductorError, ConfigurationError
from tests import test_controller as controller_tests
from tests.intent_world import IntentWorld, REPOSITORY
from tests.schema_downgrade import drop_schema40_objects
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

SRC = str(Path(__file__).resolve().parents[1] / "src")
HOLDER = (
    "import sys\n"
    "from forgecommand.controller_lock import acquire_controller_lock\n"
    "lock = acquire_controller_lock(sys.argv[1], purpose=sys.argv[2])\n"
    "print('ready', flush=True)\n"
    "sys.stdin.read()\n"
)


def run_cli(root: Path, *arguments: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(["--root", str(root), *arguments])
    return code, out.getvalue(), err.getvalue()


def envelope(text: str) -> dict:
    body = json.loads(text)
    return body


class LockWorld(IntentWorld):
    """IntentWorld (a real controller root with tasks T1..T4) plus helpers to hold the lock from another process."""

    def settings(self) -> Settings:
        return Settings.from_root(self.root)

    def database_path(self) -> Path:
        return Path(self.settings().database)

    def hold_lock_elsewhere(self, purpose: str = "serve") -> subprocess.Popen:
        env = {**os.environ, "PYTHONPATH": SRC, "PYTHONDONTWRITEBYTECODE": "1"}
        child = subprocess.Popen([sys.executable, "-c", HOLDER, str(self.state_dir), purpose], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, text=True, env=env)

        def reap() -> None:
            with contextlib.suppress(Exception):
                child.stdin.close()
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            child.stdout.close()

        self.addCleanup(reap)
        self.assertEqual("ready", child.stdout.readline().strip())
        self.assertTrue(lock_is_held(self.state_dir))
        return child

    def at_rest(self) -> str:
        """Checkpoint so the main file holds everything, then fingerprint it."""
        with closing(sqlite3.connect(self.database_path())) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return hashlib.sha256(self.database_path().read_bytes()).hexdigest()

    def downgrade_to_39(self) -> None:
        with closing(sqlite3.connect(self.database_path())) as connection:
            drop_schema40_objects(connection)
            connection.execute("PRAGMA user_version=39")
            connection.commit()

    def version(self) -> int:
        with closing(sqlite3.connect(f"{self.database_path().as_uri()}?mode=ro", uri=True)) as connection:
            return int(connection.execute("PRAGMA user_version").fetchone()[0])


# ------------------------------------------------------------------------------------------------ FR-04(a)
INSPECTION_COMMANDS: list[tuple[str, ...]] = [
    ("tasks",), ("blockers",), ("workers",), ("repos",), ("repo", "list"), ("repo", "show", REPOSITORY), ("task", "show", "T1"),
    ("capabilities",), ("explain",), ("objective", "list"), ("objective", "show", "plan-x"),
    ("fleet", "status", "--fleet-id", "fleet-x"), ("qualification", "status", "--record-id", "q-x", "--fleet-id", "fleet-x"),
    ("override", "plan", "--task-id", "T1", "--fleet-id", "fleet-x", "--requested-capability-id", "a", "--selected-capability-id", "b"),
    ("override", "resolve", "--task-id", "T1", "--fleet-id", "fleet-x", "--requested-capability-id", "a"),
    ("environment", "authority"), ("environment", "execution-status", "exec-x"), ("environment", "eligibility", "exec-x", "node-x"),
    ("publication", "status", "intent-x"), ("publication", "commands", "intent-x"),
]


class InspectionIsReadOnlyTests(LockWorld):
    def no_writer(self):
        """Every way a read verb could previously have written: migration, configuration sync, or a Controller write."""
        stack = contextlib.ExitStack()
        for target in ("forgecommand.database.Database.migrate", "forgecommand.controller.Controller._sync_configuration",
                       "forgecommand.controller.Controller._sync_capacity_policy"):
            stack.enter_context(patch(target, side_effect=AssertionError(f"{target} must not run for a read verb")))
        self.addCleanup(stack.close)

    def test_every_inspection_verb_leaves_the_database_byte_identical_and_never_migrates_or_syncs(self) -> None:
        before = self.at_rest()
        self.no_writer()
        for arguments in INSPECTION_COMMANDS:
            with self.subTest(arguments):
                code, out, _err = run_cli(self.root, *arguments)
                body = json.loads(out)
                self.assertIn(code, (0, 1), out)
                if code == 1:  # an unknown id is a plain refusal in the one envelope, never a traceback or a write error
                    self.assertEqual({"code", "message"}, set(body["error"]))
                    self.assertNotIn("readonly", body["error"]["message"].lower())
                self.assertEqual(before, self.at_rest())

    def test_output_keys_stay_compatible_with_the_controller_projection(self) -> None:
        self.no_writer()
        def controller_rows(sql):
            return json.loads(json.dumps([dict(row) for row in self.controller.db.query(sql)], default=str))
        for arguments, sql in ((("tasks",), "SELECT * FROM tasks ORDER BY priority,created_at"),
                               (("repos",), "SELECT * FROM repositories ORDER BY repository_id"),
                               (("workers",), "SELECT * FROM workers ORDER BY worker_id"),
                               (("repo", "list"), "SELECT * FROM repositories ORDER BY repository_id")):
            with self.subTest(arguments):
                code, out, _err = run_cli(self.root, *arguments)
                self.assertEqual(0, code)
                self.assertEqual(controller_rows(sql), json.loads(out))
        code, out, _err = run_cli(self.root, "task", "show", "T1")
        self.assertEqual(0, code)
        detail = json.loads(out)
        self.assertEqual(("T1", "READY" if detail["state"] == "READY" else detail["state"], []), (detail["task_id"], detail["state"], detail["acp_failed_runtimes"]))
        code, out, _err = run_cli(self.root, "repo", "show", REPOSITORY)
        self.assertEqual((0, REPOSITORY), (code, json.loads(out)["repository_id"]))
        self.assertEqual(0, run_cli(self.root, "objective", "list")[0])

    def test_a_missing_database_is_refused_without_creating_anything(self) -> None:
        empty = self.root.parent / "empty-root"
        import shutil
        fast_fixtures.copy_config(self.root / "config", empty / "config")
        self.no_writer()
        for arguments in INSPECTION_COMMANDS:
            if arguments == ("explain",):
                continue  # explain reads no database at all
            with self.subTest(arguments):
                code, out, _err = run_cli(empty, *arguments)
                self.assertEqual(1, code)
                self.assertEqual("DATABASE_MISSING", json.loads(out)["error"]["code"])
                self.assertFalse((empty / ".runtime").exists())
        code, out, _err = run_cli(empty, "explain")
        self.assertEqual(0, code)
        self.assertIn("rollout_mode", json.loads(out))
        self.assertFalse((empty / ".runtime").exists())

    def test_a_schema_mismatch_is_refused_plainly_and_the_file_is_untouched(self) -> None:
        self.downgrade_to_39()
        before = self.at_rest()
        self.no_writer()
        for arguments in INSPECTION_COMMANDS:
            if arguments == ("explain",):
                continue
            with self.subTest(arguments):
                code, out, _err = run_cli(self.root, *arguments)
                body = json.loads(out)
                self.assertEqual((1, "SCHEMA_MISMATCH"), (code, body["error"]["code"]))
                self.assertIn("39", body["error"]["message"])
                self.assertIn("never upgrades", body["error"]["message"])
                self.assertEqual(before, self.at_rest())
        self.assertEqual(39, self.version())

    def test_repo_show_unknown_is_a_plain_not_found_never_an_index_error(self) -> None:
        self.no_writer()
        code, out, _err = run_cli(self.root, "repo", "show", "nosuch")
        body = json.loads(out)
        self.assertEqual((1, "NOT_FOUND"), (code, body["error"]["code"]))
        self.assertIn("nosuch", body["error"]["message"])
        self.assertNotIn("IndexError", out)
        self.assertNotIn("Traceback", out)

    def test_read_only_database_refuses_every_write_and_cannot_be_migrated(self) -> None:
        database = ReadOnlyDatabase(self.database_path())
        with self.assertRaises(sqlite3.OperationalError):
            with database.transaction() as connection:
                connection.execute("UPDATE tasks SET state='FAILED' WHERE task_id='T1'")
        with self.assertRaises(sqlite3.OperationalError):
            with database.transaction(immediate=False) as connection:
                connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('x','y','z')")
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks WHERE task_id='T1'")[0]["state"],
                         database.query("SELECT state FROM tasks WHERE task_id='T1'")[0]["state"])
        with self.assertRaises(ConfigurationError):
            database.migrate()
        with self.assertRaises(ConfigurationError):
            ReadOnlyDatabase(self.root / "nowhere" / "controller.sqlite3")
        self.assertFalse((self.root / "nowhere").exists())

    def test_controller_read_only_mode_skips_migration_and_synchronization(self) -> None:
        self.no_writer()
        reader = Controller.from_root(self.root, read_only=True)
        self.assertTrue(reader.read_only)
        self.assertEqual(4, len(reader.db.query("SELECT 1 FROM tasks")))
        with self.assertRaises(sqlite3.OperationalError):
            reader.set_switch("paused", True)


# ------------------------------------------------------------------------------------------------ FR-04(b), FR-34
class MigrationLockTests(LockWorld):
    def test_a_current_database_never_takes_the_lock(self) -> None:
        with patch("forgecommand.controller_lock.acquire_controller_lock", side_effect=AssertionError("no lock for a current database")):
            Database(self.database_path()).migrate()
            Controller.from_root(self.root)

    def test_a_needed_upgrade_takes_the_migrate_lock_and_releases_it(self) -> None:
        self.downgrade_to_39()
        calls: list[str] = []
        real = acquire_controller_lock

        def spy(state_dir, *, purpose="serve"):
            calls.append(purpose)
            return real(state_dir, purpose=purpose)

        with patch("forgecommand.controller_lock.acquire_controller_lock", spy):
            Controller.from_root(self.root)
        self.assertEqual(["migrate"], calls)
        self.assertEqual(CURRENT_SCHEMA_VERSION, self.version())
        self.assertFalse(lock_is_held(self.state_dir))

    def test_controller_construction_on_a_schema_39_database_refuses_while_another_process_holds_the_lock(self) -> None:
        self.downgrade_to_39()
        before = self.at_rest()
        self.hold_lock_elsewhere("serve")
        with self.assertRaisesRegex(ConfigurationError, r"holds the controller lock.*Nothing was changed"):
            Controller.from_root(self.root)
        self.assertEqual(39, self.version())
        self.assertEqual(before, self.at_rest())

    def test_a_cli_command_on_a_schema_39_database_refuses_while_serve_holds_the_lock(self) -> None:
        self.downgrade_to_39()
        self.hold_lock_elsewhere("serve")
        # pause is lock-exempt, so it reaches Controller construction, whose migration must refuse (not upgrade underneath serve)
        code, out, _err = run_cli(self.root, "pause")
        self.assertEqual(1, code)
        self.assertIn("holds the controller lock", json.loads(out)["error"]["message"])
        self.assertEqual(39, self.version())

    def test_the_lock_owner_may_migrate_under_its_own_lock(self) -> None:
        self.downgrade_to_39()
        with acquire_controller_lock(self.state_dir, purpose="serve"):
            self.assertTrue(held_by_this_process(self.state_dir))
            Controller.from_root(self.root)  # serve opens its own controller after winning the lock
        self.assertFalse(held_by_this_process(self.state_dir))
        self.assertEqual(CURRENT_SCHEMA_VERSION, self.version())

    def test_token_list_is_read_only_and_issue_revoke_refuse_a_schema_mismatch(self) -> None:
        before = self.at_rest()
        with patch("forgecommand.database.Database.migrate", side_effect=AssertionError("token list must not migrate")):
            code, out, _err = run_cli(self.root, "token", "list")
        self.assertEqual(0, code)
        self.assertIn("tokens", json.loads(out))
        self.assertEqual(before, self.at_rest())
        self.downgrade_to_39()
        before = self.at_rest()
        for arguments in (("token", "list"), ("token", "issue", "--principal", "p", "--kind", "human", "--scope", "read", "--expires-in", "12h"),
                          ("token", "revoke", "token-x")):
            with self.subTest(arguments):
                code, out, _err = run_cli(self.root, *arguments)
                self.assertEqual((1, "SCHEMA_MISMATCH"), (code, json.loads(out)["error"]["code"]))
                self.assertEqual(before, self.at_rest())
        self.assertEqual(39, self.version())

    def test_token_list_refuses_a_missing_database_without_creating_it(self) -> None:
        import shutil
        empty = self.root.parent / "no-db-root"
        fast_fixtures.copy_config(self.root / "config", empty / "config")
        code, out, _err = run_cli(empty, "token", "list")
        self.assertEqual(1, code)
        self.assertIn("error", json.loads(out))
        self.assertFalse((empty / ".runtime").exists())


# ------------------------------------------------------------------------------------------------ FR-04(c)
HEAVY_COMMANDS: list[tuple[str, ...]] = [
    ("task", "dispatch", "T1"), ("integrate",), ("integrate", "T1"), ("recover",), ("ingest-result", "/nonexistent/result.json"),
    ("verify-attempt", "attempt-x"),
    ("capabilities", "--refresh"), ("run", "do something"),
    ("verify-docs", "job-x", "a" * 40), ("dispatch-docs", "job-x"), ("objective", "submit", "--brief", "/nonexistent/brief.json"),
    ("environment", "advance", "exec-x", "--actor", "a", "--reason", "r"),
]
# Commands an operator must be able to run beside a live serve: each is an intent/transaction that re-checks state in BEGIN IMMEDIATE.
EXEMPT_OPERATOR_COMMANDS: list[tuple[str, ...]] = [
    ("task", "approve", "T1", "--reason", "ok"), ("task", "reject", "T1", "--reason", "no"), ("task", "retry", "T1", "--reason", "again"),
    ("task", "cancel", "T1", "--reason", "why"), ("machine", "abandon", "--machine-id", "m", "--actor", "a", "--reason", "r"),
    ("publication", "attest", "intent-x", "--attestation-file", "/nonexistent/a.txt", "--actor", "a", "--reason", "r", "--idempotency-key", "k"),
    ("publication", "verify", "intent-x", "--actor", "a", "--reason", "r", "--idempotency-key", "k"),
    ("environment", "approve-local", "--plan", "/nonexistent/p.json", "--confirm", "a" * 64, "--actor", "a", "--reason", "r"),
]


class StateChangingCommandsTests(LockWorld):
    def test_every_heavy_command_refuses_while_serve_holds_the_lock(self) -> None:
        self.hold_lock_elsewhere("serve")
        before = self.at_rest()
        with patch("forgecommand.controller.Controller.from_root", side_effect=AssertionError("must refuse before opening a Controller")):
            for arguments in HEAVY_COMMANDS:
                with self.subTest(arguments):
                    code, out, _err = run_cli(self.root, *arguments)
                    body = json.loads(out)
                    self.assertEqual((1, "CONTROLLER_BUSY"), (code, body["error"]["code"]), out)
                    if arguments == ("capabilities", "--refresh"):  # the running controller already re-checks every minute
                        self.assertIn("re-checks capability and model-server health every minute", body["error"]["message"])
                    elif arguments[0] == "run":      # M2-FIRSTDAY (HO-RUN-03): run is not routed through the socket, so its refusal names the routes that work
                        self.assertIn("Work page", body["error"]["message"])
                        self.assertIn("systemctl --user stop forgecommand-workstation.service", body["error"]["message"])
                    else:
                        self.assertIn("control socket", body["error"]["message"])
                    self.assertIn("Nothing was changed", body["error"]["message"])
        self.assertEqual(before, self.at_rest())

    def set_state(self, task_id: str, state: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, task_id))

    def state(self, task_id: str) -> str:
        return str(self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def test_finalize_candidate_is_an_intent_and_is_not_refused_as_busy_while_serve_holds_the_lock(self) -> None:
        """PX-1i-3: the command submits task.finalize_candidate, so it leaves the exclusive-lock set (a bad manifest is refused in its own words, never CONTROLLER_BUSY)."""
        self.hold_lock_elsewhere("serve")
        code, out, _err = run_cli(self.root, "task", "finalize-candidate", "attempt-x", "--manifest", "/nonexistent/m.json")
        self.assertEqual(1, code)
        error = json.loads(out)["error"]
        self.assertNotEqual("CONTROLLER_BUSY", error["code"], out)
        self.assertIn("manifest", error["message"])

    def test_operator_decisions_succeed_audited_while_serve_holds_the_lock(self) -> None:
        self.set_state("T1", "HUMAN_APPROVAL_REQUIRED")
        self.set_state("T2", "HUMAN_APPROVAL_REQUIRED")
        self.set_state("T3", "REWORK")
        self.hold_lock_elsewhere("serve")
        approved_before = len(self.audit("TASK_APPROVED"))
        for arguments, task, expected in ((("task", "approve", "T1", "--reason", "looks right"), "T1", "HUMAN_APPROVAL_REQUIRED"),
                                          (("task", "reject", "T2", "--reason", "needs rework"), "T2", "QUEUED"),      # (queued again at once: HO-WEB-15)
                                          (("task", "retry", "T3", "--reason", "try again"), "T3", "QUEUED"),
                                          (("task", "cancel", "T4", "--reason", "why"), "T4", "CANCELED")):
            with self.subTest(arguments):
                code, out, _err = run_cli(self.root, *arguments)
                self.assertEqual(0, code, out)
                self.assertEqual(expected, self.state(task))
        # approve in SHADOW is audit-only; reject/retry/cancel are audited state edges
        self.assertEqual(approved_before + 1, len(self.audit("TASK_APPROVED")))
        edges = {(row["task_id"], json.loads(row["details_json"])["to"]) for row in self.audit("TASK_STATE_CHANGED")}
        self.assertTrue({("T2", "REWORK"), ("T3", "QUEUED"), ("T4", "CANCELED")} <= edges, edges)
        self.assertEqual(4, len(self.intent_rows()))

    def test_machine_abandon_and_publication_commands_reach_the_controller_while_serve_holds_the_lock(self) -> None:
        from forgecommand.machines import MachineRegistry
        from tests.test_machine_registry import _manifest
        MachineRegistry(self.db).import_manifest(_manifest("m"), actor="operator", reason="onboard")
        self.hold_lock_elsewhere("serve")
        code, out, _err = run_cli(self.root, "machine", "abandon", "--machine-id", "m", "--actor", "op", "--reason", "gone")
        self.assertEqual(0, code, out)
        self.assertTrue(json.loads(out)["idempotent"])  # nothing was held; the point is that the lock did not refuse it
        for arguments in EXEMPT_OPERATOR_COMMANDS[5:]:
            with self.subTest(arguments):
                code, out, _err = run_cli(self.root, *arguments)
                body = json.loads(out)
                self.assertEqual(1, code)
                self.assertNotEqual("CONTROLLER_BUSY", body["error"]["code"], out)  # refused by the controller's own checks, not the lock

    def test_approve_and_cancel_beside_a_running_maintenance_cycle_do_not_corrupt_state(self) -> None:
        from forgecommand import service
        self.set_state("T1", "HUMAN_APPROVAL_REQUIRED")
        self.set_state("T2", "HUMAN_APPROVAL_REQUIRED")
        self.set_state("T3", "REWORK")
        self.hold_lock_elsewhere("serve")  # stands in for serve's lock; the cycle below is serve's maintenance work
        stop, cycles, faults = threading.Event(), [], []

        def maintenance() -> None:
            while not stop.is_set() or not cycles:
                try:
                    service.run_maintenance_cycle(self.controller)
                    cycles.append(1)
                except Exception as exc:  # noqa: BLE001
                    faults.append(exc)
                    return

        worker = threading.Thread(target=maintenance)
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            worker.start()
            try:
                for arguments in (("task", "approve", "T1", "--reason", "ok"), ("task", "reject", "T2", "--reason", "no"),
                                  ("task", "retry", "T3", "--reason", "again"), ("task", "cancel", "T4", "--reason", "why")):
                    code, out, _err = run_cli(self.root, *arguments)
                    self.assertEqual(0, code, out)
            finally:
                stop.set()
                worker.join(timeout=120)
        self.assertFalse(worker.is_alive())
        self.assertEqual([], faults)
        self.assertGreaterEqual(len(cycles), 1)
        self.assertEqual("CANCELED", self.state("T4"))
        self.assertIn(self.state("T2"), {"QUEUED", "READY"})  # (a reject with attempts left is queued again at once, HO-WEB-15)
        self.assertIn(self.state("T3"), {"QUEUED", "READY"})
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state("T1"))
        self.assertEqual("ok", self.db.query("PRAGMA integrity_check")[0][0])
        self.assertEqual([], self.db.query("PRAGMA foreign_key_check"))
        # every task's state edges are an unbroken, legal chain
        for task_id in ("T2", "T3", "T4"):
            chain = [json.loads(row["details_json"]) for row in self.audit("TASK_STATE_CHANGED") if row["task_id"] == task_id]
            for before, after in zip(chain, chain[1:]):
                self.assertEqual(before["to"], after["from"], chain)

    def test_another_cli_command_holding_the_lock_is_told_to_wait_not_to_use_the_socket(self) -> None:
        self.hold_lock_elsewhere("cli:recover")
        code, out, _err = run_cli(self.root, "task", "dispatch", "T1")
        message = json.loads(out)["error"]["message"]
        self.assertEqual(1, code)
        self.assertIn("Wait for that command to finish", message)
        self.assertNotIn("control socket", message)

    def test_a_free_lock_is_taken_for_the_whole_command_and_released_afterwards(self) -> None:
        observed: list[tuple[bool, bool]] = []
        real = Controller.recover

        def watch(controller):
            observed.append((held_by_this_process(self.state_dir), bool(lock_is_held(self.state_dir))))
            return real(controller)

        with patch.object(Controller, "recover", watch):
            code, out, _err = run_cli(self.root, "recover")
        self.assertEqual(0, code, out)
        self.assertEqual([(True, True)], observed)
        self.assertFalse(held_by_this_process(self.state_dir))
        self.assertFalse(lock_is_held(self.state_dir))

    def test_the_lock_is_released_when_the_command_fails(self) -> None:
        with patch.object(Controller, "recover", side_effect=ConductorError("boom")):
            code, out, _err = run_cli(self.root, "recover")
        self.assertEqual((1, "REFUSED"), (code, json.loads(out)["error"]["code"]))
        self.assertFalse(lock_is_held(self.state_dir))

    def test_operator_switches_stay_reachable_while_serve_holds_the_lock(self) -> None:
        self.hold_lock_elsewhere("serve")
        for arguments, key, value in ((("emergency-stop",), "emergency_stop", True), (("pause",), "paused", True), (("workers-drain",), "workers_drain", True),
                                      (("clear-emergency-stop", "--reason", "reviewed"), "emergency_stop", False), (("resume",), "paused", False)):
            with self.subTest(arguments):
                code, out, _err = run_cli(self.root, *arguments)
                self.assertEqual(0, code, out)
                self.assertEqual(value, self.flag(key))
        self.assertEqual(0, run_cli(self.root, "repo", "pause", REPOSITORY)[0])

    def test_cli_recover_cannot_finalize_a_live_intent_while_serve_is_mid_intent(self) -> None:
        """FR-23 interaction: recover() finalizes expired PENDING intents, so it must never run beside serve's executor."""
        with self.db.transaction() as connection:
            connection.execute(
                """INSERT INTO controller_intents(intent_id,principal_id,principal_kind,auth_method,intent_type,target,request_digest,
                       idempotency_key,issued_at,expires_at,created_at,outcome)
                   VALUES('intent-mid-flight','local:uid:1000','human','local','task.cancel','T1',?,'key-mid','2026-01-01T00:00:00+00:00',
                          '2026-01-01T00:10:00+00:00','2026-01-01T00:00:00+00:00','PENDING')""", ("a" * 64,))
        holder = self.hold_lock_elsewhere("serve")
        code, out, _err = run_cli(self.root, "recover")
        self.assertEqual((1, "CONTROLLER_BUSY"), (code, json.loads(out)["error"]["code"]))
        self.assertEqual("PENDING", self.db.query("SELECT outcome FROM controller_intents WHERE intent_id='intent-mid-flight'")[0]["outcome"])
        self.assertEqual([], self.audit("INTENT_INTERRUPTED"))
        # once serve is gone, the same command is allowed and finalizes the (now genuinely orphaned) intent
        holder.stdin.close()
        holder.wait(timeout=15)
        code, out, _err = run_cli(self.root, "recover")
        self.assertEqual(0, code, out)
        self.assertEqual("FAILED", self.db.query("SELECT outcome FROM controller_intents WHERE intent_id='intent-mid-flight'")[0]["outcome"])


# ------------------------------------------------------------------------------------------------ FR-04(d)
class AtomicAttemptClaimTests(controller_tests.ControllerTests):
    def prepare(self, task_id: str = "D"):
        self.controller.add_task(task_id=task_id, repository_id="example/forgecommand", objective="edit", risk_class="LOW")
        self.controller.refresh_ready()
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {"result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}}
        self.controller.herdr.start_omp = lambda *args, **kwargs: {"result": {}}
        self.controller.herdr.prompt_agent = lambda *args, **kwargs: {"result": {}}

    def attempts(self, task_id: str = "D") -> list:
        return self.controller.db.query("SELECT attempt_id,status FROM attempts WHERE task_id=? ORDER BY attempt_number", (task_id,))

    def owned_rows(self) -> tuple[int, int, int]:
        def count(table):
            return self.controller.db.query(f"SELECT COUNT(*) FROM {table}")[0][0]
        return count("workers"), count("worktrees"), count("leases")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_concurrent_loser_exits_with_no_cleanup_side_effects(self, _health) -> None:
        self.prepare()
        packet = self.controller.create_attempt("D")
        attempt_id = packet["attempt_id"]
        self.assertTrue(self.controller._claim_attempt_for_dispatch(attempt_id))  # the winner
        self.assertEqual("DISPATCHING", self.attempts()[0]["status"])
        with patch.object(self.controller, "create_attempt", return_value=packet), \
                patch.object(self.controller.git, "create_worktree", side_effect=AssertionError("loser did Git work")), \
                patch.object(self.controller, "_acquire_capability_claim", side_effect=AssertionError("loser took a claim")), \
                patch.object(self.controller, "_release_capability_claim", side_effect=AssertionError("loser released the winner's claim")), \
                patch.object(self.controller, "record_failure", side_effect=AssertionError("loser recorded a failure")):
            with self.assertRaisesRegex(ConductorError, "already in progress"):
                self.controller.dispatch_task("D")
        self.assertEqual([(attempt_id, "DISPATCHING")], [(row["attempt_id"], row["status"]) for row in self.attempts()])
        self.assertEqual((0, 0, 0), self.owned_rows())
        self.assertEqual("READY", self.controller.db.query("SELECT state FROM tasks WHERE task_id='D'")[0]["state"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type IN ('DISPATCH_FAILED','DISPATCH_STOP_UNPROVEN')"))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_second_dispatch_never_creates_a_second_attempt_and_recovery_resets_a_stranded_claim(self, _health) -> None:
        self.prepare()
        attempt_id = self.controller.create_attempt("D")["attempt_id"]
        self.assertTrue(self.controller._claim_attempt_for_dispatch(attempt_id))
        with self.assertRaisesRegex(ConductorError, "already in progress"):
            self.controller.dispatch_task("D")
        self.assertEqual(1, len(self.attempts()))
        # the claimant died: recovery (which runs only under the controller lock) hands the packet back
        recovery = self.controller.recover()
        self.assertEqual([attempt_id], recovery["interrupted_dispatches_reset"])
        self.assertEqual("CREATED", self.attempts()[0]["status"])
        receipt = self.controller.dispatch_task("D")
        self.assertEqual((attempt_id, "RUNNING", False), (receipt["attempt_id"], receipt["state"], receipt["idempotent_replay"]))
        self.assertEqual(1, len(self.attempts()))
        self.assertEqual((1, 1, 1), self.owned_rows())

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_failure_before_any_lease_returns_the_packet_to_created_for_a_clean_retry(self, _health) -> None:
        self.prepare()
        with patch.object(self.controller.git, "create_worktree", side_effect=ConductorError("disk full")):
            with self.assertRaises(ConductorError):
                self.controller.dispatch_task("D")
        self.assertEqual(["CREATED"], [row["status"] for row in self.attempts()])
        self.assertEqual("READY", self.controller.db.query("SELECT state FROM tasks WHERE task_id='D'")[0]["state"])
        receipt = self.controller.dispatch_task("D")
        self.assertEqual("RUNNING", receipt["state"])
        self.assertEqual(1, len(self.attempts()))

    # ---- P6-01: a start that failed or was cut short after Git made the branch and working copy can be started again
    def leftover_paths(self, attempt_id: str) -> tuple[str, Path]:
        number = int(self.controller.db.query("SELECT attempt_number FROM attempts WHERE attempt_id=?", (attempt_id,))[0]["attempt_number"])
        branch = self.controller.git.branch_name("D", number)
        key = "".join(c if c.isalnum() else "-" for c in "example/forgecommand")
        return branch, self.controller.settings.worktrees_dir / key / "D" / f"attempt-{number}"

    def make_leftover(self, packet: dict) -> tuple[str, Path]:
        branch, path = self.leftover_paths(packet["attempt_id"])
        self.controller.git.create_worktree(self.repo, path, branch, packet["base_sha"])
        return branch, path

    def git_out(self, *args: str, cwd: Path | None = None) -> str:
        return subprocess.run(["git", "-C", str(cwd or self.repo), "-c", "user.name=t", "-c", "user.email=t@example.test", *args],
                              capture_output=True, text=True, check=True).stdout

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_failure_after_the_worktree_is_made_removes_it_so_the_retry_succeeds(self, _health) -> None:
        self.prepare()
        real = self.controller.omp.prepare
        calls: list[int] = []

        def flaky(*args, **kwargs):
            if not calls:
                calls.append(1)
                raise RuntimeError("disk full")
            return real(*args, **kwargs)

        with patch.object(self.controller.omp, "prepare", side_effect=flaky):
            with self.assertRaisesRegex(ConductorError, "before any worker was started"):
                self.controller.dispatch_task("D")
            attempt = self.attempts()[0]
            self.assertEqual("CREATED", attempt["status"])
            branch, path = self.leftover_paths(attempt["attempt_id"])
            self.assertFalse(path.exists())
            self.assertEqual("", self.git_out("branch", "--list", branch).strip())
            self.assertEqual(1, self.git_out("worktree", "list", "--porcelain").count("worktree "))
            self.assertEqual((0, 0, 0), self.owned_rows())
            receipt = self.controller.dispatch_task("D")
        self.assertEqual("RUNNING", receipt["state"])
        self.assertEqual(attempt["attempt_id"], receipt["attempt_id"])
        self.assertEqual((1, 1, 1), self.owned_rows())
        self.assertTrue(path.exists())

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_failure_that_fails_the_removal_too_keeps_the_leftover_and_the_next_start_clears_it(self, _health) -> None:
        self.prepare()
        real = self.controller.omp.prepare
        calls: list[int] = []

        def flaky(*args, **kwargs):
            if not calls:
                calls.append(1)
                raise RuntimeError("disk full")
            return real(*args, **kwargs)

        with patch.object(self.controller.omp, "prepare", side_effect=flaky), \
                patch.object(self.controller.git, "remove_untouched_worktree", side_effect=[False, ConductorError("busy")]):   # (the start's own check finds nothing; the removal after the failure cannot)
            with self.assertRaisesRegex(ConductorError, "could not be removed"):
                self.controller.dispatch_task("D")
        branch, path = self.leftover_paths(self.attempts()[0]["attempt_id"])
        self.assertTrue(path.exists())
        self.assertNotEqual("", self.git_out("branch", "--list", branch).strip())
        self.assertEqual("RUNNING", self.controller.dispatch_task("D")["state"])
        self.assertEqual((1, 1, 1), self.owned_rows())

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_stop_after_git_made_the_worktree_is_reset_and_the_attempt_dispatches_again(self, _health) -> None:
        self.prepare()
        packet = self.controller.create_attempt("D")
        self.assertTrue(self.controller._claim_attempt_for_dispatch(packet["attempt_id"]))
        branch, path = self.make_leftover(packet)      # the controller stopped here: no worktrees row, attempt still DISPATCHING
        self.assertEqual("DISPATCHING", self.attempts()[0]["status"])
        self.assertEqual([packet["attempt_id"]], self.controller.recover()["interrupted_dispatches_reset"])
        self.assertTrue(path.exists())
        receipt = self.controller.dispatch_task("D")
        self.assertEqual((packet["attempt_id"], "RUNNING"), (receipt["attempt_id"], receipt["state"]))
        self.assertEqual((1, 1, 1), self.owned_rows())
        self.assertEqual(packet["base_sha"], self.git_out("rev-parse", branch).strip())

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_leftover_branch_with_a_commit_is_never_removed_and_the_refusal_is_recorded(self, _health) -> None:
        self.prepare()
        packet = self.controller.create_attempt("D")
        branch, path = self.make_leftover(packet)
        self.git_out("commit", "--allow-empty", "-m", "someone's work", cwd=path)
        tip = self.git_out("rev-parse", branch).strip()
        self.assertNotEqual(packet["base_sha"], tip)
        with self.assertRaisesRegex(ConductorError, "cannot start.*not provably unused") as refused:
            self.controller.dispatch_task("D")
        self.controller._record_dispatch_deferral("D", str(refused.exception))      # what the serve loop does with a refused start
        self.assertEqual(tip, self.git_out("rev-parse", branch).strip())
        self.assertTrue(path.exists())
        self.assertEqual((0, 0, 0), self.owned_rows())
        self.assertEqual("READY", self.controller.db.query("SELECT state FROM tasks WHERE task_id='D'")[0]["state"])
        rows = self.controller.db.query("SELECT details_json FROM audit_events WHERE task_id='D' AND event_type='DISPATCH_DEFERRED'")
        self.assertEqual(1, len(rows))
        self.assertIn("cannot start", json.loads(rows[0]["details_json"])["reason"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_leftover_at_the_base_commit_with_uncommitted_changes_is_kept(self, _health) -> None:
        self.prepare()
        packet = self.controller.create_attempt("D")
        branch, path = self.make_leftover(packet)
        (path / "by-hand.txt").write_text("someone's edit")
        with self.assertRaisesRegex(ConductorError, "never committed"):
            self.controller.dispatch_task("D")
        self.assertEqual("someone's edit", (path / "by-hand.txt").read_text())
        self.assertNotEqual("", self.git_out("branch", "--list", branch).strip())
        self.assertEqual((0, 0, 0), self.owned_rows())

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_leftover_path_that_is_not_the_branchs_worktree_is_kept(self, _health) -> None:
        self.prepare()
        packet = self.controller.create_attempt("D")
        branch, path = self.leftover_paths(packet["attempt_id"])
        path.mkdir(parents=True)
        (path / "keep.txt").write_text("not ours")
        with self.assertRaisesRegex(ConductorError, "cannot start"):
            self.controller.dispatch_task("D")
        self.assertEqual("not ours", (path / "keep.txt").read_text())

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_two_threads_dispatching_one_task_produce_exactly_one_attempt_and_lease(self, _health) -> None:
        self.prepare()
        barrier = threading.Barrier(2)
        outcomes: list[object] = []

        def attempt() -> None:
            barrier.wait()
            try:
                outcomes.append(self.controller.dispatch_task("D"))
            except ConductorError as exc:
                outcomes.append(exc)

        threads = [threading.Thread(target=attempt) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertEqual(2, len(outcomes))
        winners = [item for item in outcomes if isinstance(item, dict) and not item.get("idempotent_replay")]
        self.assertEqual(1, len(winners))
        self.assertEqual(1, len(self.attempts()))
        self.assertEqual((1, 1, 1), self.owned_rows())
        self.assertEqual("RUNNING", self.controller.db.query("SELECT state FROM tasks WHERE task_id='D'")[0]["state"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_cancel_marks_a_stranded_dispatching_attempt_canceled(self, _health) -> None:
        self.prepare()
        attempt_id = self.controller.create_attempt("D")["attempt_id"]
        self.assertTrue(self.controller._claim_attempt_for_dispatch(attempt_id))
        self.controller.cancel_task("D")
        self.assertEqual("CANCELED", self.attempts()[0]["status"])


# ------------------------------------------------------------------------------------------------ FR-34 restore ordering
class RestoreStopsBeforeMigratingTests(LockWorld):
    def test_emergency_stop_is_durable_on_the_copy_before_any_migration_step(self) -> None:
        from forgecommand import backups
        created = backups.create_backup(self.settings(), dest_dir=Path(self.temp.name) / "backups", include_config=True)
        target = Path(self.temp.name) / "restored"
        plan = backups.restore_plan(created["backup"], target, local_root=self.root)
        seen: list[str | None] = []
        real = Database.migrate

        def spy(database, *, explicit_upgrade=False):
            with closing(sqlite3.connect(f"{database.path.as_uri()}?mode=ro", uri=True)) as peek:
                row = peek.execute("SELECT value FROM controller_metadata WHERE key='emergency_stop'").fetchone()
            seen.append(None if row is None else row[0])
            return real(database, explicit_upgrade=explicit_upgrade)

        with patch.object(Database, "migrate", spy):
            applied = backups.restore_apply(created["backup"], target, confirm=plan["plan_digest"], local_root=self.root)
        self.assertEqual(["true"], seen)
        self.assertTrue(applied["emergency_stop"])


# ------------------------------------------------------------------------------------------------ FR-37
class ExitCodeTableTests(LockWorld):
    def test_the_documented_table_is_what_the_code_defines(self) -> None:
        self.assertEqual({"ok": 0, "refused": 1, "usage": 2, "internal": 3, "confirmation_required": 4}, cli.EXIT_CODES)
        # doctor follows the same table: healthy 0, anything unhealthy 1 (its JSON status says DEGRADED or BLOCKED), internal 3
        self.assertEqual({"HEALTHY": 0, "DEGRADED": 1, "BLOCKED": 1, "INTERNAL_ERROR": 3}, doctor.EXIT_CODES)
        self.assertTrue(set(doctor.EXIT_CODES.values()) <= set(cli.EXIT_CODES.values()))

    def test_ok_usage_and_refused_share_one_envelope(self) -> None:
        self.assertEqual(0, run_cli(self.root, "tasks")[0])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as usage:
            cli.main(["--root", str(self.root), "tasks", "--bogus"])
        self.assertEqual(2, usage.exception.code)
        for refused in (("repo", "show", "nosuch"), ("task", "show", "nosuch")):
            with self.subTest(refused):
                code, out, _err = run_cli(self.root, *refused)
                self.assertEqual(1, code)
                self.assertEqual({"schema_version", "error"}, set(json.loads(out)))
                self.assertEqual({"code", "message"}, set(json.loads(out)["error"]))
        self.downgrade_to_39()
        code, out, _err = run_cli(self.root, "status")
        self.assertEqual((1, "SCHEMA_MISMATCH"), (code, json.loads(out)["error"]["code"]))

    def test_internal_errors_exit_3_and_confirmation_required_exits_4(self) -> None:
        with patch.object(Controller, "recover", side_effect=KeyError("missing record")):
            code, out, _err = run_cli(self.root, "recover")
        self.assertEqual((3, "INTERNAL_ERROR"), (code, json.loads(out)["error"]["code"]))
        self.assertNotIn("Traceback", out)
        code, out, _err = run_cli(self.root, "gc", "apply", "--confirm", "0" * 64)
        self.assertEqual((4, "CONFIRMATION_REQUIRED"), (code, json.loads(out)["error"]["code"]))

    def test_refusals_never_exit_2_which_is_reserved_for_usage(self) -> None:
        for arguments in (("backup", "verify", "/nonexistent/backup"), ("repo", "show", "nosuch"), ("gc", "apply", "--confirm", "x" * 64)):
            with self.subTest(arguments):
                code, out, _err = run_cli(self.root, *arguments)
                self.assertIn(code, (1, 4))
                self.assertIn("error", json.loads(out))


if __name__ == "__main__":
    unittest.main()
