"""ACP worker runtime start, shutdown proofs, lease expiry, and runtime reconciliation (FR-43: moved verbatim from controller.py)."""
from __future__ import annotations

import json
import os
import re
import signal
import sqlite3
import stat
import logging
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from .project_cache import UNCHARGED_ATTEMPT_STATUS
from . import __version__
from . import skill_commands as skill_commands_module
from .database import utc_now
from .machines import LOCAL_MACHINE_ID
from .errors import ConductorError, PacketValidationError
from .failures import FailureClass
from .runtime.acp import (RUNTIME_ADAPTER_ID, RUNTIME_SESSION_REUSED, RUNTIME_WRITE_OUTSIDE_SCOPE, SESSION_REUSED_NEXT_STEP, SESSION_REUSED_WORDS, ACPProcessRunner, OMPACPLaunch, ProcessIdentity,
                          sha256 as acp_sha256)
from .evidence import bounded_redacted
from .runtime.agent_tool_store import StoredTool
from .runtime.omp_natives import CACHE_DIRECTORY, NativesMount, OmpNativesCache
from .runner_cleanup import STARTUP_GRACE_SECONDS, SweepReport, sweep_runner_directories
from .runner_dirs import namespace_directories, remove_runner_directory, runner_directory
from .runtime.workspace_view import remove_view, view_directory
from .states import TaskState, validate_transition
from .controller_seams import process_absent, process_identity, process_matches


_BOOT_ID_SHAPE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

LOG = logging.getLogger(__name__)


class AcpRuntimeMixin:
    def _acp_runner_directory(self, runner_id: str) -> Path:
        """Private, verified runner directory path (FR-16); the base is created 0700, the runner directory is not.

        Every dispatch that creates a runner first removes the directories of runners that provably ended (F-044), so a
        killed run never accumulates leftovers.  The sweep never blocks or fails a dispatch.
        """
        try:
            self.sweep_runner_directories()
        except Exception as exc:  # noqa: BLE001 - housekeeping must not stop a dispatch
            self.record_phase_fault("sweep_runner_directories", exc)
        return runner_directory(self.settings.root, runner_id)

    def sweep_runner_directories(self, *, dry_run: bool = False, own_only: bool = False, only: list[str] | None = None,
                                 grace_seconds: float = STARTUP_GRACE_SECONDS, namespaces: list[Path] | None = None) -> SweepReport:
        """Remove runner directories whose recorded runner identity is provably absent; keep and report the rest (F-044).

        By default every controller namespace of this user is swept (leftovers of killed qualification runs live in their
        throwaway roots' namespaces); ``own_only`` limits it to this controller root's namespaces.  Safe beside a running
        controller: a directory is removed only after a fresh proof that no process, lock, or recorded identity is alive.
        """
        chosen = namespaces if namespaces is not None else (namespace_directories(self.settings.root) if own_only else None)
        return sweep_runner_directories(self.settings, dry_run=dry_run, namespaces=chosen, only=only, grace_seconds=grace_seconds)

    def _acp_natives_mount(self, runner_id: str, omp_version: str, program: Path | None = None) -> NativesMount:
        """OMP's native modules for one runner: the shared read-only on-disk cache, or a private on-disk copy (never tmpfs).

        ``program`` is the agent program the run will start (FC-48c: dispatch passes ForgeCommand's stored copy); without it, the configured one (the environment path)."""
        override = getattr(self, "natives_cache_root", None)  # a throwaway qualification root shares the live root's cache
        cache_root = Path(override) if override is not None else Path(self.settings.runtime_dir) / CACHE_DIRECTORY
        omp = Path(program) if program is not None else Path(self.settings.omp_executable)
        cache = getattr(self, "_natives_cache", None)
        if cache is None or cache.cache_root != cache_root or cache.omp != omp:
            cache = OmpNativesCache(runtime_dir=Path(self.settings.runtime_dir), omp_executable=omp, cache_root=cache_root)
            self._natives_cache = cache
        return cache.mount_for(runner_id, omp_version)

    def reap_acp_runner_directories(self, *, limit: int = 200, force: bool = False) -> list[str]:
        """Remove runner directories of runs whose shutdown is already proven and whose capacity is released (FR-16).

        Re-uses the existing proof of stop (`_acp_process_and_terminals_stopped`), additionally requires every claim and
        lease of the attempt to be released, and never touches a run that may still be alive.  Idempotent, and rate-limited
        because the maintenance loop calls it every cycle.
        """
        now = time.monotonic()
        if not force and now - getattr(self, "_runner_reap_at", -3600.0) < 60.0:
            return []
        self._runner_reap_at = now
        removed: list[str] = []
        rows = self.db.query(
            """SELECT r.runner_id,r.attempt_id,r.control_socket_path FROM runtime_runs r
               WHERE r.runtime_kind='omp-acp' AND r.machine_id='local' AND r.state IN ('EXITED','FAILED','LOST')
                 AND r.completed_at IS NOT NULL AND r.control_socket_path IS NOT NULL
               ORDER BY r.completed_at DESC LIMIT ?""", (int(limit),))
        for row in rows:
            try:
                runner_dir = Path(str(row["control_socket_path"])).parent
                workspace_view = view_directory(self.settings.runtime_dir, str(row["runner_id"]))
                runner_present = runner_dir.is_dir() and not runner_dir.is_symlink()
                if not runner_present and not (workspace_view.is_dir() and not workspace_view.is_symlink()):
                    continue
                active = self.db.query(
                    """SELECT 1 FROM capability_claims WHERE attempt_id=? AND state='ACTIVE'
                       UNION ALL SELECT 1 FROM leases WHERE attempt_id=? AND state IN ('ACTIVE','SUSPENDED')""",
                    (row["attempt_id"], row["attempt_id"]))
                if active or not self._acp_process_and_terminals_stopped(row["attempt_id"]):
                    continue
                # F-076: the worker's disposable copy of its work area goes with the run (never the worktree).
                view_removed = remove_view(workspace_view)
                if (runner_present and remove_runner_directory(runner_dir, str(row["runner_id"]))) or view_removed:
                    removed.append(str(row["runner_id"]))
            except Exception as exc:  # noqa: BLE001 - one bad directory never stops the sweep
                self.record_row_fault("reap_acp_runner_directories", row, exc)
        # F-076: a view whose dispatch never recorded a run (the controller stopped between building the launch and recording
        # ownership) has nothing to protect; remove it once it is a day old.  A recorded run is handled above.
        try:
            views = Path(self.settings.runtime_dir) / "views"
            if views.is_dir() and not views.is_symlink():
                for entry in views.iterdir():
                    if time.time() - entry.lstat().st_mtime < 86400 or self.db.query("SELECT 1 FROM runtime_runs WHERE runner_id=?", (entry.name,)):
                        continue
                    if remove_view(entry):
                        removed.append(entry.name)
        except Exception as exc:  # noqa: BLE001
            self.record_phase_fault("reap_acp_runner_directories.views", exc)
        # F-044: directories whose supervisor was killed (so the record never became terminal) are removed on the same
        # cadence once the process, lock, and recorded identity prove the runner gone.
        try:
            removed.extend(str(item["runner_id"]) for item in self.sweep_runner_directories(own_only=True).removed)
        except Exception as exc:  # noqa: BLE001
            self.record_phase_fault("reap_acp_runner_directories.sweep", exc)
        return removed

    def _start_acp_runtime(
        self, *, runner_id: str, token: bytes, launch: OMPACPLaunch, prompt: str,
        control_socket_path: Path, task_packet: dict[str, Any], worktree: Path,
        worker_identity: str, model_identity: str, directory_grants: tuple[Any, ...] = (), agent_tool: StoredTool,
        tool_gateway_socket: Path | None = None,
    ) -> tuple[str, None]:
        """Start a detached controller-owned ACP supervisor and await READY/RUNNING.

        The CLI process never owns ACP stdio or callback threads.  If it exits,
        the durable runner remains reattachable through its authenticated Unix
        socket; the spawned supervisor holds the exclusive attempt lock.
        """
        runner_dir = control_socket_path.parent
        config_path = runner_dir / "supervisor.json"
        if config_path.exists() or config_path.is_symlink():
            raise ConductorError("ACP supervisor configuration path already exists")
        # FC-48c/48c2: the run is bound to ForgeCommand's own stored copy; the supervisor rehashes it right before the program starts.
        program, version, program_sha = str(agent_tool.program), agent_tool.version, agent_tool.sha256
        body = {
            "runner_id": runner_id,
            "database": str(self.settings.database),
            "token_path": str(runner_dir / "token"),
            "control_socket_path": str(control_socket_path),
            "prompt": prompt,
            "worktree": str(worktree),
            "worker_identity": worker_identity,
            "model_identity": model_identity,
            "omp_executable": program,
            "omp_version": version,
            "agent_tool_sha256": program_sha,
            "launch_arguments": list(launch.arguments),
            "launch_environment": launch.environment,
            "inference_forward": launch.inference_forward,
            "workspace_view": launch.workspace_view,
            "task_packet": task_packet,
            "live_questions": True,       # (FC-29 B-1: the controller's own database is the channel, so the controller that launches the run always offers it)
            # Stage 18a: the live activity feed of this attempt, recorded in the controller's own database.
            "activity": {"attempt_id": str(task_packet["attempt_id"]), "source": "local"},
        }
        if isinstance(task_packet.get("agent_configuration"), dict):
            body["agent_configuration"] = True      # FC-34.1: the controller's own supervisor honours a configuration the controller chose; a packet with none adds no key
        if tool_gateway_socket is not None:
            body["tool_gateway"] = {"socket_path": str(tool_gateway_socket)}      # FC-20.4b3c: named only for a step whose packet froze callable tool connections (a packet with none adds no key)
        if directory_grants:
            body["directory_grants"] = [item.to_config() for item in directory_grants]      # FC-32.2: each shared directory with the device and inode dispatch saw; the supervisor opens it itself and checks them (a packet with none adds no key)
        if getattr(self.settings, "directory_grant_roots", ()):
            body["directory_grant_roots"] = list(self.settings.directory_grant_roots)       # FC-32.2: lets the controller's own supervisor check an agent's request to read a directory (absent: it cannot be asked for)
        if skill_commands_module.from_capabilities(task_packet.get("capabilities")):
            body["skill_assets_root"] = str(self.settings.runtime_dir)      # FC-23.1: where the supervisor reads its own verified copy of an approved script (a packet with none is as it was)
        encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        fd = os.open(config_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, encoded)
            os.fsync(fd)
        finally:
            os.close(fd)
        directory_fd = os.open(runner_dir, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        log_path = runner_dir / "supervisor.log"
        log_fd = os.open(log_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        # The controller root is durable control-plane storage and can be a
        # clean temporary directory during qualification.  The detached
        # supervisor must instead import the exact package that launched this
        # controller, rather than assuming ``<controller-root>/src`` exists.
        environment = {
            "PATH": "/usr/bin:/bin",
            "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        # Record launch intent before Popen. If the controller stops after
        # this point, STARTING without a PID is ambiguous and retains its
        # capacity claim until recovery proves what happened.
        if not self.acp_store.transition(
            runner_id, "PREPARED", "STARTING", evidence={"launch_intent": True},
        ):
            os.close(log_fd)
            raise ConductorError("ACP runtime could not record launch intent")
        process: Any | None = None
        try:
            process = self._acp_supervisor_popen(
                [sys.executable, "-P", "-m", "forgecommand.runtime.acp_supervisor", "--config", str(config_path)],
                stdin=subprocess.DEVNULL, stdout=log_fd, stderr=log_fd, close_fds=True,
                start_new_session=True, env=environment,
            )
            identity = process_identity(process.pid)
            if identity is None or not self.acp_store.bind_starting_process(runner_id, identity):
                raise ConductorError("ACP supervisor identity could not be durably bound")
        except Exception:
            if process is None:
                # Popen itself proved no child was created. This can follow
                # the ordinary dispatch cleanup path.
                with self.db.transaction() as connection:
                    connection.execute(
                        """UPDATE runtime_runs SET state='FAILED',completed_at=?,evidence_json=?
                           WHERE runner_id=? AND state='STARTING' AND pid IS NULL""",
                        (
                            utc_now(),
                            json.dumps({"reason": "ACP supervisor did not start", "spawn_not_started": True}, sort_keys=True),
                            runner_id,
                        ),
                    )
            else:
                # The controller launched this exact process. Stop it before
                # propagating the failure; an unproven stop remains protected.
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=2)
                except Exception:
                    pass
            raise
        finally:
            os.close(log_fd)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            rows = self.db.query(
                "SELECT state,session_id FROM runtime_runs WHERE runner_id=?", (runner_id,)
            )
            if rows and rows[0]["state"] == "RUNNING" and rows[0]["session_id"]:
                self._keep_launched_supervisor(process)
                return str(rows[0]["session_id"]), None
            if not rows or rows[0]["state"] in {"FAILED", "LOST", "EXITED"} or process.poll() is not None:
                break
            time.sleep(0.05)
        if process.poll() is None:
            # This PID was created by this controller invocation; it is not a
            # recovered PID and can be stopped as dispatch setup failed.
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=2)
        else:
            # This supervisor was started by this dispatch and is already
            # reaped.  Marking its pre-start record failed is safe; it avoids
            # protecting capacity for a process that never acquired it.
            with self.db.transaction() as connection:
                connection.execute(
                    """UPDATE runtime_runs SET state='FAILED',completed_at=?,evidence_json=?
                       WHERE runner_id=? AND state IN ('PREPARED','STARTING','READY','RUNNING')""",
                    (utc_now(), json.dumps({"reason": "ACP supervisor exited during startup"}, sort_keys=True), runner_id),
                )
        started = self._agent_start_failure(runner_id)
        if started is not None:
            raise started
        raise ConductorError("ACP supervisor did not reach prompt-accepted RUNNING state")

    def _agent_start_failure(self, runner_id: str) -> ConductorError | None:
        """HO-RUN-11: the run's agent ended before it answered.  The refusal quotes the first line of its error output and its exit status and
        names the next step; ``agent_start_failed`` lets dispatch class it as the runtime being unavailable, not as a controller fault."""
        try:
            rows = self.db.query("SELECT evidence_json FROM runtime_runs WHERE runner_id=?", (runner_id,))
            evidence = json.loads(rows[0]["evidence_json"] or "{}") if rows else {}
        except Exception:  # noqa: BLE001 - without readable evidence the generic refusal stands
            return None
        if isinstance(evidence, dict) and evidence.get("failure_kind") == RUNTIME_SESSION_REUSED:
            reused = ConductorError(f"{SESSION_REUSED_WORDS} {SESSION_REUSED_NEXT_STEP}")
            reused.runtime_cause = RUNTIME_SESSION_REUSED      # FUN-01: dispatch records the named cause, not an unrecorded controller fault
            return reused
        if not isinstance(evidence, dict) or evidence.get("failure_kind") != "AGENT_START_FAILED":
            return None
        first = next((line.strip() for line in str(evidence.get("stderr_tail") or "").splitlines() if line.strip()), "")
        status = f" with exit status {evidence['exit_code']}" if isinstance(evidence.get("exit_code"), int) else ""
        said = f": {first[:300]}" if first else " without any error output"
        failed = ConductorError(f"the agent tool ended at start{status}{said}. {evidence.get('next_step') or ''}".strip())
        failed.agent_start_failed = True
        return failed

    @staticmethod
    def _load_acp_runner_token(*, control_socket_path: str | None, expected_digest: str | None) -> bytes:
        """Read a controller-owned per-run token without trusting a symlink.

        The token is an authentication capability, never audit evidence.  A
        missing, altered, or incorrectly permissioned token is therefore an
        ambiguous runtime state, not an invitation to kill a PID by number.
        """
        if not control_socket_path or not expected_digest:
            raise ConductorError("ACP runner control evidence is incomplete")
        token_path = Path(control_socket_path).parent / "token"
        try:
            fd = os.open(token_path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as exc:
            raise ConductorError("ACP runner token is unavailable") from exc
        try:
            details = os.fstat(fd)
            if not stat.S_ISREG(details.st_mode) or stat.S_IMODE(details.st_mode) != 0o600:
                raise ConductorError("ACP runner token has unsafe filesystem permissions")
            token = os.read(fd, 128)
        finally:
            os.close(fd)
        if len(token) != 32 or acp_sha256(token) != expected_digest:
            raise ConductorError("ACP runner token does not match durable control evidence")
        return token

    @staticmethod
    def _current_boot_id() -> str | None:
        """The machine's current boot id, or None when it cannot be read (then nothing is concluded from it)."""
        try:
            value = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii")
            value = value[:-1] if value.endswith("\n") else value      # exactly one trailing newline is the kernel's own; anything else is malformed
        except (OSError, UnicodeError):
            return None
        # Only a well-formed kernel boot id is a boot identity: a truncated or odd value would make every run look like it came from an earlier boot.
        return value if _BOOT_ID_SHAPE.fullmatch(value) else None

    def _acp_failure_shutdown_proven(
        self, *, runner_id: str, state: str, pid: Any, evidence_json: Any, boot_id: Any = None,
    ) -> bool:
        """Recognize only supervisor-recorded, identity-proven failure cleanup.

        A ``machine_restart`` record is accepted without the process-absent check only
        while the row's recorded boot id still differs from the current one: the recorded
        pid may then belong to an unrelated new process, which is never signalled."""
        if state != "FAILED":
            return False
        try:
            evidence = json.loads(evidence_json or "{}")
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(evidence, dict) or evidence.get("runner_shutdown_proven") is not True:
            return False
        restart = False
        if evidence.get("ended_by") == "machine_restart":
            current = self._current_boot_id()
            restart = bool(current and isinstance(boot_id, str) and boot_id and boot_id != current)
        declared = False
        if evidence.get("ended_by") == "declared_by_person":
            # A person declared the run ended after the supervisor was provably gone on this boot.  The proof is checked again
            # here and never by signalling: the recorded pid must be absent, or now belong to a process with a different start time.
            declared = (
                isinstance(pid, int) and evidence.get("recorded_pid") == pid
                and isinstance(evidence.get("recorded_boot_id"), str) and isinstance(evidence.get("recorded_process_start_ticks"), str)
                and (process_absent(pid) or (
                    process_identity(pid) is not None
                    and not process_matches(pid, evidence["recorded_boot_id"], evidence["recorded_process_start_ticks"])))
            )
        if not restart and not declared and (not isinstance(pid, int) or not process_absent(pid)):
            return False
        terminals = self.db.query(
            """SELECT 1 FROM terminal_operations WHERE runner_id=?
               AND state IN ('PREPARED','RUNNING') LIMIT 1""",
            (runner_id,),
        )
        return not terminals

    def end_runs_from_previous_boot(self) -> list[str]:
        """Fail local ACP runs that were recorded under an earlier boot of this machine.

        A different, non-empty recorded boot id proves the supervisor, its agent and every
        terminal ended with that boot.  An unreadable current boot id changes nothing.
        Returns the runner ids ended."""
        current = self._current_boot_id()
        if current is None:
            return []
        ended: list[str] = []
        with self.db.transaction() as connection:
            rows = connection.execute(
                """SELECT runner_id,task_id,attempt_id,boot_id FROM runtime_runs
                   WHERE runtime_kind=? AND machine_id='local'
                   AND state IN ('PREPARED','STARTING','READY','RUNNING','CANCEL_REQUESTED')
                   AND boot_id IS NOT NULL AND boot_id<>'' AND boot_id<>?""", (RUNTIME_ADAPTER_ID, current),
            ).fetchall()
            for row in rows:
                if not _BOOT_ID_SHAPE.fullmatch(str(row["boot_id"])):
                    continue        # only a real kernel boot id proves a restart; anything else is unknown and fails closed
                now = utc_now()
                evidence = {
                    "reason": "The machine restarted while this step was running, so its agent stopped.",
                    "runner_shutdown_proven": True, "ended_by": "machine_restart",
                    "recorded_boot_id": row["boot_id"], "current_boot_id": current,
                }
                connection.execute(
                    "UPDATE runtime_runs SET state='FAILED',completed_at=?,evidence_json=? WHERE runner_id=?",
                    (now, json.dumps(evidence, sort_keys=True), row["runner_id"]),
                )
                connection.execute(
                    """UPDATE terminal_operations SET state='KILLED',completed_at=?,termination_reason='machine_restart'
                       WHERE runner_id=? AND state IN ('PREPARED','RUNNING')""", (now, row["runner_id"]),
                )
                task = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
                self.db.audit(
                    connection, actor="controller", event_type="ACP_RUN_ENDED_BY_MACHINE_RESTART",
                    reason=evidence["reason"], controller_version=__version__, policy_version=self.policy.version,
                    repository_id=task["repository_id"] if task else None, task_id=row["task_id"],
                    attempt_id=row["attempt_id"],
                    details={"runner_id": row["runner_id"], "recorded_boot_id": row["boot_id"], "current_boot_id": current},
                )
                ended.append(str(row["runner_id"]))
        return ended

    _DECLARABLE_STATES = ("PREPARED", "STARTING", "READY", "RUNNING", "CANCEL_REQUESTED")

    def _leftover_process_ids(self, directories: list[Path]) -> list[int]:
        """Process ids of this user (other than this one) whose command line names one of ``directories``.

        Containment is the proof that nothing outlives the supervisor (every supervisor child runs in a bubblewrap sandbox that dies with its parent);
        this scan is an extra check.  It fails closed: when ``/proc`` cannot be listed, or a same-user process cannot be read for a reason other than
        having just exited, it raises ``ConductorError`` rather than reporting that nothing is left.  A process of another user cannot be seen from here."""
        needles = [str(item).encode() for item in directories if str(item)]
        found: list[int] = []
        try:
            entries = os.listdir("/proc")
        except OSError as exc:
            raise ConductorError("The controller cannot list the processes on this machine, so it cannot check that nothing is still running with this run's working files. Nothing was changed; try again.") from exc
        uid, me = os.getuid(), os.getpid()
        for entry in entries:
            if not entry.isdigit() or int(entry) == me:
                continue
            try:
                if os.stat(f"/proc/{entry}").st_uid != uid:
                    continue
                with open(f"/proc/{entry}/cmdline", "rb") as handle:
                    command = handle.read(65536)
            except (FileNotFoundError, ProcessLookupError):
                continue        # the process exited while it was being looked at
            except OSError as exc:
                raise ConductorError(f"The controller cannot read process {entry}, so it cannot check that nothing is still running with this run's working files. Nothing was changed; try again.") from exc
            if any(needle in command for needle in needles):
                found.append(int(entry))
        return sorted(found)

    def declared_end_assessment(self, runner_id: str, *, connection: sqlite3.Connection | None = None) -> dict[str, Any]:
        """Whether an administrator may declare this local ACP run ended, and the plain reason when not.

        Eligible only when the supervisor is provably gone on THIS boot (so every sandbox it started, which the kernel ties to it, is gone too):
        the recorded boot id is the current one, and the recorded pid is absent or now belongs to a process that started at another time.
        Nothing is signalled.  Returns ``eligible``, ``refusal`` (or None) and the identifying facts."""
        def fetch(sql: str, args: tuple[Any, ...]) -> list[Any]:
            return connection.execute(sql, args).fetchall() if connection is not None else self.db.query(sql, args)
        rows = fetch(
            """SELECT r.runner_id,r.task_id,r.attempt_id,r.state,r.runtime_kind,r.machine_id,r.pid,r.boot_id,r.process_start_ticks,r.control_socket_path,
                      t.state task_state,t.repository_id,l.lease_id
               FROM runtime_runs r JOIN tasks t ON t.task_id=r.task_id
               LEFT JOIN leases l ON l.attempt_id=r.attempt_id AND l.state='ACTIVE'
               WHERE r.runner_id=?""", (runner_id,))
        if not rows:
            return {"eligible": False, "refusal": f"No agent run {runner_id[:64]!r} is known to the controller. Nothing was changed."}
        row = rows[0]
        info = {"runner_id": runner_id, "task_id": row["task_id"], "attempt_id": row["attempt_id"], "run_state": row["state"], "task_state": row["task_state"],
                "repository_id": row["repository_id"], "lease_id": row["lease_id"], "pid": row["pid"], "boot_id": row["boot_id"],
                "process_start_ticks": row["process_start_ticks"]}

        def refuse(words: str) -> dict[str, Any]:
            return {"eligible": False, "refusal": words, **info}
        if row["runtime_kind"] != RUNTIME_ADAPTER_ID or row["machine_id"] != LOCAL_MACHINE_ID:
            return refuse("Only a run on this machine can be declared ended here. A run on another machine is ended by declaring that machine lost (forgecommand machine abandon). Nothing was changed.")
        if row["state"] not in self._DECLARABLE_STATES:
            return refuse(f"This run has already ended (it is {str(row['state']).lower().replace('_', ' ')}), so there is nothing to declare. Nothing was changed.")
        current = self._current_boot_id()
        if current is None:
            return refuse("The controller cannot read this machine's boot identity, so it cannot tell whether the run's program stopped. Nothing was changed; try again once the machine's state can be read.")
        if row["boot_id"] != current:
            return refuse("This run was recorded before the machine last restarted. The controller ends such a run by itself the next time it checks, so there is nothing to declare. Nothing was changed.")
        pid, ticks = row["pid"], row["process_start_ticks"]
        if not isinstance(pid, int) or not ticks:
            return refuse("The run never recorded which program was running it, so its end cannot be confirmed from here. Cancel the task instead, or ask for help: nothing was changed.")
        if process_matches(pid, row["boot_id"], ticks):
            return refuse(f"The program that runs this agent (process {pid}) is still running, so the run has not ended. Use Cancel to stop it safely. Nothing was changed.")
        if not (process_absent(pid) or process_identity(pid) is not None):
            return refuse(f"The controller cannot read the state of process {pid}, so it cannot confirm the run ended. Nothing was changed; try again.")
        directories: list[Path] = [view_directory(self.settings.runtime_dir, runner_id)]
        if row["control_socket_path"]:
            directories.append(Path(str(row["control_socket_path"])).parent)
        try:
            leftover = self._leftover_process_ids(directories)
        except ConductorError as exc:
            return refuse(str(exc))
        if leftover:
            listed = ", ".join(str(item) for item in leftover[:10])
            return refuse(f"Something is still running with this run's working files (process {listed}), so it cannot be declared ended. Stop that process yourself, then try again. "
                          "The controller can see only this user's processes. Nothing was changed.")
        return {"eligible": True, "refusal": None, **info}

    def declare_run_ended(self, runner_id: str, *, actor: str, reason: str, actor_name: str | None = None) -> dict[str, Any]:
        """An administrator's declaration that a local ACP run ended without recording proof (its supervisor was killed or ran out of memory).

        The run is recorded FAILED with ``runner_shutdown_proven`` and its open terminals KILLED; the normal failed-run release then frees the lease and the
        slot and moves the task on.  The eligibility is judged again inside the write transaction.  Nothing is signalled."""
        text = " ".join(str(reason).split())[:500]
        who = (actor_name or actor)[:128]
        with self.db.transaction() as connection:
            found = self.declared_end_assessment(runner_id, connection=connection)
            if not found["eligible"]:
                raise ConductorError(str(found["refusal"]))
            now = utc_now()
            evidence = {
                "reason": f"Declared ended by {who}: {text}", "runner_shutdown_proven": True, "ended_by": "declared_by_person",
                "actor": actor, "person_reason": text, "recorded_pid": found["pid"], "recorded_process_start_ticks": found["process_start_ticks"],
                "recorded_boot_id": found["boot_id"],
            }
            changed = connection.execute(
                f"UPDATE runtime_runs SET state='FAILED',completed_at=?,evidence_json=? WHERE runner_id=? AND state IN ({','.join('?' * len(self._DECLARABLE_STATES))})",
                (now, json.dumps(evidence, sort_keys=True), runner_id, *self._DECLARABLE_STATES),
            ).rowcount
            if changed != 1:
                raise ConductorError("The run changed while it was being declared ended. Nothing was changed; look at the task again.")
            connection.execute(
                """UPDATE terminal_operations SET state='KILLED',completed_at=?,termination_reason='declared_by_person'
                   WHERE runner_id=? AND state IN ('PREPARED','RUNNING')""", (now, runner_id),
            )
            self.db.audit(
                connection, actor=actor, event_type="ACP_RUN_DECLARED_ENDED", reason=evidence["reason"], controller_version=__version__,
                policy_version=self.policy.version, repository_id=found["repository_id"], task_id=found["task_id"], attempt_id=found["attempt_id"],
                details={"runner_id": runner_id, "person_reason": text, "recorded_pid": found["pid"], "recorded_boot_id": found["boot_id"],
                         "recorded_process_start_ticks": found["process_start_ticks"]},
            )
        # The existing release path for a proven failure frees the lease and the slot and moves the task on.  Only this attempt is settled: a
        # declaration from the command line runs beside a live service and must not reconcile, ingest or advance anything else.
        self.reconcile_runtime(attempt_id=found["attempt_id"])
        task_state = self.db.query("SELECT state FROM tasks WHERE task_id=?", (found["task_id"],))[0]["state"]
        if task_state == TaskState.CANCEL_REQUESTED:
            self.cancel_task(found["task_id"])      # a cancellation that was waiting for this proof now completes
            task_state = self.db.query("SELECT state FROM tasks WHERE task_id=?", (found["task_id"],))[0]["state"]
        return {"runner_id": runner_id, "task_id": found["task_id"], "run_state": "FAILED", "task_state": task_state,
                "message": "The run is recorded as ended, its capacity is released and the task has moved on."}

    @staticmethod
    def _acp_prelaunch_spawn_failure_proven(*, state: str, pid: Any, evidence_json: Any) -> bool:
        """Recognize only the controller's exact failed-``Popen`` record.

        A supervisor that has been launched can exit before it records an ACP
        session while an OMP child is still alive.  Its absent PID or a generic
        startup failure reason therefore proves nothing about the child.  The
        sole no-PID cleanup case is the exact record written when ``Popen``
        itself raises before a supervisor process can exist.
        """
        if state != "FAILED" or pid is not None:
            return False
        try:
            evidence = json.loads(evidence_json or "{}")
        except (TypeError, json.JSONDecodeError):
            return False
        return evidence == {
            "reason": "ACP supervisor did not start",
            "spawn_not_started": True,
        }

    FINALIZED_VERIFICATION_PER_TICK = 4      # (PX-1i I7) finalized results ATTEMPTED per maintenance tick (a failure counts), oldest finalization first

    def verify_finalized_results(self) -> list[str]:
        """PX-1i r1 I7 / r2: a result a PERSON finalized (the tick that released its run left it at RESULT_PENDING) gets the same verification `verify-attempt` runs.

        Person-finalized means, in one query: the attempt's COMMITTED finalization (candidate_sha equal to the attempt's result_commit_sha) has a CANDIDATE_FINALIZED audit row
        that is correlated (intent_id) to a SUCCEEDED ``task.finalize_candidate`` intent whose target is this task (PX-1i r3, I7r3: or one still PENDING, because the CANDIDATE_FINALIZED row is
        the effect and a crash between it and the intent's completion must not strand a person's finalization; a FAILED intent is never swept; and no other CANDIDATE_FINALIZED row may carry the
        same intent_id for a different attempt or commit), whose principal is a human principal (a signed-in person, or the
        workstation operator through the local socket), and whose exact ledger
        actor equals that row's actor.  No actor prefix proves anything; a finalization with no such intent (the controller's own automation, the qualification and saga paths,
        a forged audit row) is not swept (`verify-attempt` still works for it).  The task being RESULT_PENDING is the idempotency key: the start audit row is written in the
        same transaction as verify_attempt's state change (and, when verification throws, in the rejection's), so state and audit never separate.  At most
        FINALIZED_VERIFICATION_PER_TICK attempts are tried per tick, chosen in SQL after provenance.  Returns the attempts that began verification."""
        from .intents import ledger_actor
        rows = self.db.query(
            """SELECT a.attempt_id,a.task_id,a.result_path,a.result_commit_sha,t.repository_id,MIN(e.audit_id) audit_id,e.actor,ci.principal_id,
                      (SELECT l.lease_id FROM leases l WHERE l.attempt_id=a.attempt_id ORDER BY l.lease_started DESC LIMIT 1) lease_id,
                      (SELECT l.worker_id FROM leases l WHERE l.attempt_id=a.attempt_id ORDER BY l.lease_started DESC LIMIT 1) worker_id,
                      (SELECT w.runtime_kind FROM leases l JOIN workers w ON w.worker_id=l.worker_id WHERE l.attempt_id=a.attempt_id ORDER BY l.lease_started DESC LIMIT 1) runtime_kind
                 FROM tasks t JOIN attempts a ON a.task_id=t.task_id AND a.attempt_number=t.current_attempt
                 JOIN candidate_finalizations f ON f.attempt_id=a.attempt_id AND f.state='COMMITTED' AND f.candidate_sha=a.result_commit_sha
                 JOIN audit_events e ON e.attempt_id=a.attempt_id AND e.event_type='CANDIDATE_FINALIZED' AND e.commit_sha=a.result_commit_sha
                 JOIN controller_intents ci ON ci.intent_id=e.intent_id AND ci.intent_type='task.finalize_candidate' AND ci.target=t.task_id AND ci.outcome IN ('SUCCEEDED','PENDING')
                WHERE t.state='RESULT_PENDING' AND a.result_commit_sha IS NOT NULL AND a.result_commit_sha<>''
                  AND e.actor=replace(replace(ci.principal_id,':','-'),'@','-')
                  AND ci.principal_kind='human'
                  AND (EXISTS (SELECT 1 FROM operator_principals p WHERE p.principal_id=ci.principal_id AND p.principal_kind='human')
                       OR (ci.auth_method IN ('local','socket') AND ci.principal_id GLOB 'local:uid:[0-9]*'))      -- (the workstation operator: no principal row; 'local:' is reserved for it)
                  AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.attempt_id=a.attempt_id AND l.state='ACTIVE')
                  AND NOT EXISTS (SELECT 1 FROM audit_events e2 WHERE e2.intent_id=ci.intent_id AND e2.event_type='CANDIDATE_FINALIZED'
                                   AND (e2.attempt_id IS NOT a.attempt_id OR e2.commit_sha IS NOT a.result_commit_sha))      -- (I7r3: one intent, one attempt and commit)
                GROUP BY a.attempt_id
                ORDER BY MIN(f.completed_at), MIN(e.audit_id) LIMIT ?""", (self.FINALIZED_VERIFICATION_PER_TICK,))
        started: list[str] = []
        for row in rows:
            actor = str(row["actor"] or "")
            if actor != ledger_actor(str(row["principal_id"])):      # (the SQL spelling of the same rule; the exact function has the last word)
                continue
            audit_failed: list[BaseException] = []

            def start_audit(connection: Any, outcome: str | None = None, *, _row: Any = row, _actor: str = actor, _failed: list[BaseException] = audit_failed) -> None:
                """The one FINALIZED_RESULT_VERIFICATION_STARTED row of this attempt and commit, written in the caller's own transaction (a second call finds the first and writes nothing)."""
                try:
                    if connection.execute("SELECT 1 FROM audit_events WHERE attempt_id=? AND event_type='FINALIZED_RESULT_VERIFICATION_STARTED' AND commit_sha=?",
                                          (_row["attempt_id"], _row["result_commit_sha"])).fetchone() is not None:
                        return
                    self.db.audit(connection, actor="controller", event_type="FINALIZED_RESULT_VERIFICATION_STARTED",
                                  reason="a person finalized this result; the controller started its verification",
                                  controller_version=__version__, policy_version=self.policy.version, repository_id=_row["repository_id"],
                                  task_id=_row["task_id"], attempt_id=_row["attempt_id"], commit_sha=_row["result_commit_sha"],
                                  details={"finalized_by": _actor, "commit_sha": _row["result_commit_sha"], "attempt_id": _row["attempt_id"],
                                           **({"outcome": outcome} if outcome else {})})
                except BaseException as exc:      # (the caller's transaction rolls back: nothing changed, so the next tick tries again)
                    _failed.append(exc)
                    raise
            try:
                self.verify_attempt(row["attempt_id"], checks="job", start_audit=start_audit)
            except Exception as exc:  # noqa: BLE001
                if audit_failed:
                    LOG.warning("the start record of a finalized result's verification could not be written; nothing changed and the next tick tries again: %s", audit_failed[0])
                    continue
                try:
                    self._reject_or_defer_result("verify_finalized_results", row, exc,
                                                 start_audit=lambda connection: start_audit(connection, "REJECTED"))
                except Exception:  # noqa: BLE001
                    LOG.exception("a finalized result could not be recorded as rejected; nothing changed and the next tick tries again")
                continue
            started.append(row["attempt_id"])
        return started

    def _active_runtime_rows(self, attempt_id: str | None = None) -> list[Any]:
        return self.db.query(
            """SELECT w.worker_id,w.runtime_kind,w.herdr_pane_id,l.lease_id,l.lease_expires,a.result_path,a.result_packet_json,
                      a.result_commit_sha,a.base_sha,a.attempt_id,a.status attempt_status,t.task_id,t.state,t.repository_id,r.runner_id,r.state runtime_state,
                      r.pid,r.boot_id,r.process_start_ticks,r.control_socket_path,r.token_digest,r.session_id,
                      r.cancellation_evidence_json,r.evidence_json
               FROM workers w JOIN leases l ON l.worker_id=w.worker_id
               JOIN attempts a ON a.attempt_id=l.attempt_id JOIN tasks t ON t.task_id=l.task_id
               LEFT JOIN runtime_runs r ON r.attempt_id=a.attempt_id AND r.runtime_kind='omp-acp'
               WHERE l.state='ACTIVE' AND l.machine_id='local' AND w.machine_id='local'"""
            + (" AND a.attempt_id=?" if attempt_id is not None else "") + " ORDER BY l.lease_started",
            (attempt_id,) if attempt_id is not None else (),
        )

    def _tui_pane_release_proof(self, pane_id: Any) -> tuple[bool, str]:
        """Prove a herdr-tui worker pane is gone from a fresh runtime snapshot.

        Absence is the only accepted proof.  An unrecorded pane identity, an
        unreachable or malformed snapshot, or a pane that is still listed
        (whatever status it reports) is ambiguous and fails closed.
        """
        if pane_id is None or str(pane_id) == "":
            return False, "WORKER_PANE_IDENTITY_UNRECORDED"
        try:
            if self.herdr is None:   # the optional pane-based runtime is off, so a pane cannot be proven gone
                return False, "RUNTIME_SNAPSHOT_UNAVAILABLE"
            snapshot = self.herdr.snapshot()
            listed = {str(item.get("pane_id")) for item in (*snapshot.panes, *snapshot.agents) if isinstance(item, dict)}
        except Exception:
            return False, "RUNTIME_SNAPSHOT_UNAVAILABLE"
        if str(pane_id) in listed:
            return False, "WORKER_PANE_STILL_PRESENT"
        return True, "WORKER_PANE_ABSENT"

    def _record_release_withheld(
        self, lease_id: str, *, attempt_id: str, task_id: str, pane_id: Any, code: str, requested_reason: str,
    ) -> None:
        """Durably record, once per attempt and cause, why capacity stays held."""
        with self.db.transaction() as connection:
            repeated = connection.execute(
                "SELECT 1 FROM audit_events WHERE event_type='CAPACITY_RELEASE_WITHHELD' AND attempt_id=? "
                "AND json_extract(details_json,'$.proof_code')=? LIMIT 1",
                (attempt_id, code),
            ).fetchone()
            if repeated is not None:
                return
            task = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            self.db.audit(
                connection, actor="controller", event_type="CAPACITY_RELEASE_WITHHELD",
                reason="worker is not proven gone; capacity claim stays active",
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=None if task is None else task["repository_id"], task_id=task_id, attempt_id=attempt_id,
                details={
                    "lease_id": lease_id, "pane_id": None if pane_id is None else str(pane_id),
                    "proof_code": code, "requested_reason": requested_reason[:200],
                },
            )

    @staticmethod
    def _run_failed_outside_scope(connection: sqlite3.Connection, attempt_id: str) -> bool:
        """FUN-10: the attempt's failed run kept the structured cause ``RUNTIME_WRITE_OUTSIDE_SCOPE`` (the supervisor wrote it from the error's own ``failure_kind``)."""
        found = connection.execute("SELECT evidence_json FROM runtime_runs WHERE attempt_id=? AND state='FAILED' ORDER BY rowid DESC LIMIT 1", (attempt_id,)).fetchone()
        try:
            evidence = json.loads(found[0] or "{}") if found is not None else {}
        except ValueError:
            return False
        return isinstance(evidence, dict) and evidence.get("failure_kind") == RUNTIME_WRITE_OUTSIDE_SCOPE

    def _stall_active_lease(
        self,
        lease_id: str,
        *,
        reason: str,
        lease_state: str = "EXPIRED",
        worker_state: str = "STALLED",
        attempt_status: str = "STALLED",
        machine_proof: str | None = None,
        silent_machine: str | None = None,
        uncharged: bool = False,
        inside: Callable[[sqlite3.Connection], None] | None = None,
    ) -> bool:
        preflight = self.db.query(
            """SELECT l.attempt_id,l.state lease_state,w.runtime_kind,w.herdr_pane_id,l.task_id,l.machine_id FROM leases l
               JOIN workers w ON w.worker_id=l.worker_id WHERE l.lease_id=?""",
            (lease_id,),
        )
        remote = bool(preflight) and preflight[0]["machine_id"] != LOCAL_MACHINE_ID
        if remote:
            # Local /proc, pane, and socket evidence says nothing about a
            # remote machine.  Only the adapter's own proof of absence (the
            # caller supplies it) may release remote capacity.
            if machine_proof is None and silent_machine is None:
                self._record_release_withheld(
                    lease_id, attempt_id=str(preflight[0]["attempt_id"]), task_id=str(preflight[0]["task_id"]),
                    pane_id=None, code="REMOTE_ABSENCE_UNPROVEN", requested_reason=reason,
                )
                return False
        elif preflight and preflight[0]["runtime_kind"] == "omp-acp" and not self._acp_runtime_shutdown_proven(
            preflight[0]["attempt_id"], require_normal_exit=False,
        ):
            # ACP capacity is never released merely because an outer recovery
            # path thinks the runner is missing.  The detached process and
            # every terminal it started must be durably known stopped first.
            return False
        if not remote and preflight and preflight[0]["runtime_kind"] != "omp-acp" and preflight[0]["lease_state"] == "ACTIVE":
            # herdr-tui capacity follows the same rule: an expired lease or a
            # pane that reports ``done`` is not evidence the worker process is
            # gone.  Without proof the claim stays ACTIVE and the reason is
            # recorded where operators can see it.
            proven, code = self._tui_pane_release_proof(preflight[0]["herdr_pane_id"])
            if not proven:
                self._record_release_withheld(
                    lease_id, attempt_id=str(preflight[0]["attempt_id"]), task_id=str(preflight[0]["task_id"]),
                    pane_id=preflight[0]["herdr_pane_id"], code=code, requested_reason=reason,
                )
                return False
        with self.db.transaction() as connection:
            row = connection.execute(
                """SELECT l.state lease_state,l.worker_id,l.attempt_id,l.task_id,t.state task_state,
                          t.repository_id,w.worktree_id
                   FROM leases l JOIN tasks t ON t.task_id=l.task_id
                   JOIN worktrees w ON w.worktree_id=l.worktree_id WHERE l.lease_id=?""",
                (lease_id,),
            ).fetchone()
            if row is None or row["lease_state"] not in (("ACTIVE", "SUSPENDED") if remote else ("ACTIVE",)):
                return False
            connection.execute("UPDATE leases SET state=? WHERE lease_id=?", (lease_state, lease_id))
            connection.execute(
                "UPDATE workers SET state=?,last_seen=? WHERE worker_id=?",
                (worker_state, utc_now(), row["worker_id"]),
            )
            connection.execute(
                "UPDATE worktrees SET state='PRESERVED' WHERE worktree_id=?", (row["worktree_id"],)
            )
            connection.execute(
                "UPDATE attempts SET status=? WHERE attempt_id=?", (attempt_status, row["attempt_id"])
            )
            connection.execute(
                "UPDATE capability_claims SET state='RELEASED',released_at=? WHERE attempt_id=? AND state='ACTIVE'",
                (utc_now(), row["attempt_id"]),
            )
            stalled = row["task_state"] in {TaskState.LEASED, TaskState.RUNNING, TaskState.RECONCILE_PENDING}
            if stalled:
                validate_transition(TaskState(row["task_state"]), TaskState.STALLED)
                connection.execute(
                    "UPDATE tasks SET state=?,updated_at=? WHERE task_id=?",
                    (TaskState.STALLED, utc_now(), row["task_id"]),
                )
            stall_audit_id = self.db.audit(
                connection, actor="controller", event_type=attempt_status, reason=reason,
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=row["repository_id"], task_id=row["task_id"],
                attempt_id=row["attempt_id"],
                details={
                    "lease_id": lease_id, "lease_state": lease_state,
                    "worker_state": worker_state, "worktree_preserved": True,
                    **({"cause": RUNTIME_WRITE_OUTSIDE_SCOPE} if self._run_failed_outside_scope(connection, row["attempt_id"]) else {}),
                    **({"machine_absence_proof": machine_proof} if machine_proof else {}),
                    **({"machine_silent": True, "silent_machine_policy": silent_machine} if silent_machine else {}),
                },
            )
            if stalled:
                self._append_presentation_event(
                    connection, category="BLOCKED", condition="BLOCKED", source_kind="TASK_STATE",
                    source_id=str(stall_audit_id), repository_id=row["repository_id"], task_id=row["task_id"],
                    attempt_id=row["attempt_id"],
                )
            # The retry decision belongs to the same transaction as the stall,
            # so a crash can never leave a STALLED task without its decision.
            if connection.execute(
                "SELECT 1 FROM environment_execution_nodes WHERE task_id=?", (row["task_id"],),
            ).fetchone() is not None:
                # Environment tasks are coordinator-owned and bypass generic
                # retries.  Leave the stall for environment reconciliation
                # (``environment_advance`` reports it as a pending gate) and
                # record that routing instead of raising out of the pass.
                self.db.audit(
                    connection, actor="controller", event_type="ENVIRONMENT_TASK_STALL_ROUTED",
                    reason="environment task stalled; generic retry bypassed for environment reconciliation",
                    controller_version=__version__, policy_version=self.policy.version,
                    repository_id=row["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                    details={"lease_id": lease_id, "attempt_status": attempt_status, "generic_retry": "bypassed"},
                )
            else:
                failure_class = FailureClass.TIMEOUT if silent_machine else {
                    "LEASE_EXPIRED": FailureClass.TIMEOUT,
                    "MISSING_RESULT": FailureClass.MISSING_RESULT,
                    UNCHARGED_ATTEMPT_STATUS: FailureClass.MISSING_RESULT,
                }.get(attempt_status, FailureClass.UNKNOWN_FAILURE)
                self._record_failure_in_transaction(
                    connection, task_id=row["task_id"], attempt_id=row["attempt_id"],
                    failure_class=failure_class, reason=reason, observed=datetime.now(UTC), silent_machine=silent_machine, uncharged=uncharged,
                )
            if inside is not None:
                inside(connection)    # (whatever must change together with the stall: one transaction, so a crash never leaves half of it)
        return True

    def _release_rejected_acp_ownership(self, row: Any) -> bool:
        """Release a rejected ACP run after shutdown without rewriting evidence."""
        if not self._acp_runtime_shutdown_proven(row["attempt_id"], require_normal_exit=False):
            return False
        try:
            self._bound_result_path(row["result_path"], row["result_path"])
        except PacketValidationError:
            # The rejected artifact itself is evidence.  If it vanished or was
            # substituted, keep capacity protected for operator reconciliation.
            return False
        with self.db.transaction() as connection:
            task = connection.execute(
                "SELECT state,repository_id FROM tasks WHERE task_id=?", (row["task_id"],)
            ).fetchone()
            attempt = connection.execute(
                "SELECT status FROM attempts WHERE attempt_id=?", (row["attempt_id"],)
            ).fetchone()
            lease = connection.execute(
                "SELECT state FROM leases WHERE lease_id=?", (row["lease_id"],)
            ).fetchone()
            runtime = connection.execute(
                "SELECT state,completed_at,evidence_json FROM runtime_runs WHERE runner_id=? AND attempt_id=?",
                (row["runner_id"], row["attempt_id"]),
            ).fetchone()
            active_terminal = connection.execute(
                """SELECT 1 FROM terminal_operations WHERE runner_id=?
                   AND state IN ('PREPARED','RUNNING') LIMIT 1""",
                (row["runner_id"],),
            ).fetchone()
            if (
                task is None or task["state"] != TaskState.REWORK
                or attempt is None or attempt["status"] != "RESULT_REJECTED"
                or lease is None or lease["state"] != "ACTIVE"
                or runtime is None or runtime["state"] not in {"EXITED", "FAILED", "LOST"}
                or not runtime["completed_at"] or active_terminal
            ):
                return False
            connection.execute("UPDATE leases SET state='RELEASED' WHERE lease_id=?", (row["lease_id"],))
            connection.execute(
                """UPDATE capability_claims SET state='RELEASED',released_at=?
                   WHERE attempt_id=? AND state='ACTIVE'""",
                (utc_now(), row["attempt_id"]),
            )
            self.db.audit(
                connection, actor="controller", event_type="ACP_REJECTED_RUNNER_STOPPED",
                reason="rejected ResultPacket retained its original failure after proven ACP shutdown",
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=task["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                details={"lease_id": row["lease_id"], "failure_evidence_preserved": True},
            )
        return True

    def _reconcile_authenticated_failed_acp_runtimes(self) -> list[str]:
        """Classify result-less, fully stopped ACP failures during recovery.

        `recover()` is result-first: a ResultPacket already present for an
        active attempt is ingested before this helper runs.  A failed ACP
        supervisor without a result can free capacity only through the same
        authenticated runner-and-terminal proof used by live reconciliation.
        The lease transition records the one canonical MISSING_RESULT retry
        decision; replay sees no active lease and is therefore idempotent.
        """
        reconciled: list[str] = []
        for row in self._active_runtime_rows():
            try:
                if (
                    row["runtime_kind"] != "omp-acp"
                    or row["runtime_state"] != "FAILED"
                    or row["state"] not in {TaskState.LEASED, TaskState.RUNNING}
                    or Path(row["result_path"]).exists()
                ):
                    continue
                if not self._acp_runtime_shutdown_proven(
                    row["attempt_id"], require_normal_exit=False,
                ):
                    continue
                if self._stall_active_lease(
                    row["lease_id"],
                    reason="authenticated ACP supervisor failure without a ResultPacket",
                    lease_state="RELEASED",
                    worker_state="MISSING_RESULT",
                    attempt_status="MISSING_RESULT",
                ):
                    reconciled.append(row["worker_id"])
            except Exception as exc:
                self.record_row_fault("reconcile_failed_acp_runtimes.row", row, exc)
        return reconciled

    def _acp_process_and_terminals_stopped(self, attempt_id: str) -> bool:
        """Prove the ACP supervisor and all mediated terminals have stopped.

        A missing supervisor PID alone is never enough: the supervisor may
        have crashed after creating its OMP child.  Every caller of this shared
        predicate therefore gets the same narrow release conditions.
        """
        rows = self.db.query(
            """SELECT runner_id,state,pid,boot_id,process_start_ticks,completed_at,evidence_json
               FROM runtime_runs WHERE attempt_id=? AND runtime_kind='omp-acp' AND machine_id='local'""",
            (attempt_id,),
        )
        if len(rows) != 1:
            return False
        runtime = rows[0]
        active_terminal = self.db.query(
            """SELECT 1 FROM terminal_operations WHERE runner_id=?
               AND state IN ('PREPARED','RUNNING') LIMIT 1""",
            (runtime["runner_id"],),
        )
        if active_terminal:
            return False
        if self._acp_prelaunch_spawn_failure_proven(
            state=str(runtime["state"]), pid=runtime["pid"], evidence_json=runtime["evidence_json"],
        ):
            return True
        if self._acp_failure_shutdown_proven(
            runner_id=str(runtime["runner_id"]), state=str(runtime["state"]), pid=runtime["pid"],
            evidence_json=runtime["evidence_json"], boot_id=runtime["boot_id"],
        ) and self._runner_end_recorded(runtime["evidence_json"]):
            return True
        if process_identity(runtime["pid"] or 0) is not None or not process_absent(runtime["pid"]):
            return False
        if (
            runtime["state"] == "EXITED"
            and runtime["completed_at"]
            and isinstance(runtime["pid"], int)
        ):
            return True
        return self._acp_failure_shutdown_proven(
            runner_id=str(runtime["runner_id"]), state=str(runtime["state"]), pid=runtime["pid"],
            evidence_json=runtime["evidence_json"], boot_id=runtime["boot_id"],
        )

    def _acp_restart_proven_row(self, row: Any) -> bool:
        """True for an ended-by-machine-restart or declared-ended record that still proves the supervisor gone without trusting the recorded pid."""
        return bool(
            self._runner_end_recorded(row["evidence_json"])
            and self._acp_failure_shutdown_proven(
                runner_id=str(row["runner_id"]), state=str(row["runtime_state"]), pid=row["pid"],
                evidence_json=row["evidence_json"], boot_id=row["boot_id"],
            )
        )

    @staticmethod
    def _runner_end_recorded(evidence_json: Any) -> bool:
        try:
            evidence = json.loads(evidence_json or "{}")
        except (TypeError, json.JSONDecodeError):
            return False
        return isinstance(evidence, dict) and evidence.get("ended_by") in {"machine_restart", "declared_by_person"}

    def _acp_runtime_shutdown_proven(self, attempt_id: str, *, require_normal_exit: bool) -> bool:
        """Return true only for a terminal, identity-proven ACP runtime."""
        rows = self.db.query(
            """SELECT state,completed_at FROM runtime_runs WHERE attempt_id=? AND runtime_kind='omp-acp' AND machine_id='local'""",
            (attempt_id,),
        )
        if len(rows) != 1:
            return False
        state = rows[0]["state"]
        if not rows[0]["completed_at"]:
            return False
        if require_normal_exit:
            if state != "EXITED":
                return False
        elif state not in {"EXITED", "FAILED", "LOST"}:
            return False
        return self._acp_process_and_terminals_stopped(attempt_id)

    def expire_stale_leases(self) -> list[str]:
        self.end_runs_from_previous_boot()
        expired: list[str] = []
        now = utc_now()
        for row in self._active_runtime_rows():
            try:
                if row["state"] == TaskState.CANCEL_REQUESTED:
                    result_path = Path(row["result_path"])
                    if result_path.exists():
                        try:
                            self._capture_cancel_requested_result(row)
                        except Exception:
                            # Cancellation evidence is preserved by the capture
                            # helper (or left in place if malformed).  Lease expiry
                            # has no acceptance authority and must continue its
                            # maintenance pass rather than crash on this race.
                            pass
                    continue
                if row["runtime_kind"] == "omp-acp":
                    if process_matches(row["pid"], row["boot_id"], row["process_start_ticks"]):
                        # A live ACP PID without a proven control-channel attachment
                        # remains capacity-owning until explicit reconciliation.
                        continue
                    if not self._acp_process_and_terminals_stopped(row["attempt_id"]):
                        # PID reuse, unreadable /proc, or a terminal without a
                        # completed operation record is ambiguous and fails closed.
                        continue
                    if row["state"] == TaskState.RESULT_PENDING and Path(row["result_path"]).exists():
                        # Valid result reconciliation owns normal ACP completion.
                        continue
                    with self.db.transaction() as connection:
                        connection.execute(
                            """UPDATE runtime_runs SET state='LOST',completed_at=?,evidence_json=?
                               WHERE runner_id=? AND state IN ('PREPARED','STARTING','READY','RUNNING')""",
                            (utc_now(), json.dumps({"reason": "runner PID no longer exists"}, sort_keys=True), row["runner_id"]),
                        )
                    if row["state"] == TaskState.REWORK and row["attempt_status"] == "RESULT_REJECTED":
                        self._release_rejected_acp_ownership(row)
                        continue
                if row["lease_expires"] >= now or Path(row["result_path"]).exists():
                    if row["runtime_kind"] != "omp-acp" or row["state"] != TaskState.REWORK:
                        continue
                if self._stall_active_lease(
                    row["lease_id"], reason="non-LLM heartbeat lease expired",
                    lease_state="EXPIRED", worker_state="STALLED", attempt_status="LEASE_EXPIRED",
                ):
                    expired.append(row["lease_id"])
            except Exception as exc:
                self.record_row_fault("expire_stale_leases.row", row, exc)
        return expired

    def _release_result_pending_acp_ownership(self, row: Any) -> bool:
        """Release ACP capacity only after exact runner death is proven.

        A structured ResultPacket is evidence, not a right to free the
        executor.  This method is called only after reconciliation observes the
        persisted supervisor identity absent; it deliberately does not inspect
        or verify the result itself.  The runtime record must be a normal ``EXITED``
        or a ``FAILED`` record of a machine restart / person's declaration whose proof
        holds (checked here, before the write, and compared again inside it).
        """
        ended_proven = row["runtime_state"] == "FAILED" and self._acp_restart_proven_row(row)
        with self.db.transaction() as connection:
            current = connection.execute(
                "SELECT state FROM tasks WHERE task_id=?", (row["task_id"],)
            ).fetchone()
            lease = connection.execute(
                "SELECT state FROM leases WHERE lease_id=?", (row["lease_id"],)
            ).fetchone()
            if current is None or current["state"] != TaskState.RESULT_PENDING or lease is None:
                return False
            if lease["state"] != "ACTIVE":
                return False
            runtime = connection.execute(
                "SELECT state,completed_at,evidence_json FROM runtime_runs WHERE runner_id=? AND attempt_id=?",
                (row["runner_id"], row["attempt_id"]),
            ).fetchone()
            active_terminal = connection.execute(
                "SELECT 1 FROM terminal_operations WHERE runner_id=? AND state IN ('PREPARED','RUNNING') LIMIT 1",
                (row["runner_id"],),
            ).fetchone()
            if runtime is None or not runtime["completed_at"] or active_terminal:
                return False
            if runtime["state"] != "EXITED" and not (
                runtime["state"] == "FAILED" and ended_proven and runtime["evidence_json"] == row["evidence_json"]
            ):
                return False
            connection.execute("UPDATE leases SET state='RELEASED' WHERE lease_id=?", (row["lease_id"],))
            connection.execute(
                "UPDATE capability_claims SET state='RELEASED',released_at=? WHERE attempt_id=? AND state='ACTIVE'",
                (utc_now(), row["attempt_id"]),
            )
            connection.execute(
                "UPDATE workers SET state='RESULT_PENDING',last_seen=? WHERE worker_id=?",
                (utc_now(), row["worker_id"]),
            )
            self.db.audit(
                connection, actor="controller", event_type="ACP_RESULT_RUNNER_STOPPED",
                reason="structured result retained until exact ACP runner death was reconciled",
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=row["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                details={"runner_id": row["runner_id"], "worktree_preserved": True},
            )
        return True

    def _acp_verification_ready(self, attempt_id: str) -> None:
        """Require durable normal completion before any ACP result is verified."""
        self.reap_launched_supervisors()
        rows = self.db.query(
            """SELECT runner_id,state runtime_state,pid,boot_id,process_start_ticks,completed_at,evidence_json
               FROM runtime_runs WHERE attempt_id=? AND runtime_kind='omp-acp' AND machine_id='local'""",
            (attempt_id,),
        )
        if not rows:
            return
        runtime = rows[0]
        exited = runtime["runtime_state"] == "EXITED" or (runtime["runtime_state"] == "FAILED" and self._acp_restart_proven_row(runtime))
        if not exited or not runtime["completed_at"]:
            raise ConductorError("ACP result awaits durable normal runner completion")
        if not self._acp_process_and_terminals_stopped(attempt_id):
            raise ConductorError("ACP runner identity remains live or ambiguous; verification is protected")

    def _release_acp_result_ownership_for_verification(self, attempt_id: str) -> None:
        """Make the sole ACP verification entry point release safe ownership.

        Direct CLI verification and periodic reconciliation must observe the
        same order: durable normal runner exit, terminal-stop proof, lease and
        capacity release, then deterministic verification.
        """
        runtime = self.db.query(
            "SELECT 1 FROM runtime_runs WHERE attempt_id=? AND runtime_kind='omp-acp' AND machine_id='local'",
            (attempt_id,),
        )
        if not runtime:
            return
        self._acp_verification_ready(attempt_id)
        rows = [row for row in self._active_runtime_rows() if row["attempt_id"] == attempt_id]
        if not rows:
            return
        if len(rows) != 1 or not self._release_result_pending_acp_ownership(rows[0]):
            raise ConductorError("ACP result ownership has not been durably released for verification")

    def _keep_launched_supervisor(self, process: Any) -> None:
        """Hold the handle of a supervisor this controller started, so it can be collected when it exits (F-078).

        Python collects a finished child only through its own handle or when it next starts a child; without that the supervisor stays a zombie."""
        launched = self.__dict__.setdefault("_acp_launched_supervisors", [])
        launched.append(process)

    def reap_launched_supervisors(self) -> int:
        """Collect every supervisor this controller started that has exited (only those exact children); returns how many were collected."""
        launched = self.__dict__.get("_acp_launched_supervisors") or []
        still: list[Any] = []
        collected = 0
        for process in launched:
            try:
                finished = process.poll() is not None
            except Exception:   # noqa: BLE001 - a handle that cannot be polled is dropped; the liveness proof never depends on it
                finished = True
            if finished:
                collected += 1
            else:
                still.append(process)
        self.__dict__["_acp_launched_supervisors"] = still
        return collected

    def reconcile_runtime(self, *, attempt_id: str | None = None) -> dict[str, list[str]]:
        """Reconcile active runs.  With ``attempt_id`` only that attempt's row is settled and the machine-wide sweeps (previous-boot end,
        remote machines, lease expiry) are skipped, so a caller that must not touch other work (a declaration) can use the same per-row code."""
        self.reap_launched_supervisors()
        if attempt_id is None:
            self.isolated_phase("reconcile_runtime.end_runs_from_previous_boot", self.end_runs_from_previous_boot, default=[])
        ingested, verified, rejected, heartbeats, missing, missing_results = [], [], [], [], [], []
        try:
            if attempt_id is not None or self.herdr is None:   # a single attempt's reconciliation needs no panes; the optional pane runtime may also be off
                snapshot, agents, runtime_unavailable = None, {}, False
            else:
                snapshot = self.herdr.snapshot()
                agents = {str(agent.get("pane_id")): agent for agent in snapshot.agents}
                runtime_unavailable = False
        except Exception:
            agents = {}
            runtime_unavailable = True
        for row in self._active_runtime_rows(attempt_id):
            try:
                if row["state"] == TaskState.CANCEL_REQUESTED:
                    continue
                if row["runtime_kind"] == "omp-acp" and row["state"] == TaskState.RESULT_PENDING:
                    observed = process_identity(row["pid"] or 0)
                    # A run ended by a machine restart or declared ended by a person is proven gone without trusting the recorded pid (which may be
                    # absent or reused), so a result it left follows the same release-then-verify path as a normal exit.
                    ended_proven = row["runtime_state"] == "FAILED" and self._acp_restart_proven_row(row)
                    if ended_proven or (row["runtime_state"] == "EXITED" and observed is None and process_absent(row["pid"])):
                        if self._release_result_pending_acp_ownership(row):
                            if self._awaits_controller_candidate_finalization(row):
                                # Only a successful LOW/MEDIUM `run` plan receives
                                # this controller continuation.  Legacy/manual
                                # attempts keep the explicit human finalization
                                # command and cannot acquire automation by replay.
                                if self._needs_automated_review(row["attempt_id"]):
                                    try:
                                        self.continue_automated_pipeline(row["attempt_id"])
                                        verified.append(row["attempt_id"])
                                    except Exception as exc:
                                        if self._reject_or_defer_result("reconcile_runtime.continue_automated_pipeline", row, exc):
                                            rejected.append(row["attempt_id"])
                                continue
                            try:
                                self.verify_attempt(row["attempt_id"], checks="job")      # CHECKING: not yet (the tick's sweep collects); the result is handled, not rejected
                                verified.append(row["attempt_id"])
                            except Exception as exc:
                                if self._reject_or_defer_result("reconcile_runtime.verify_released_result", row, exc):
                                    rejected.append(row["attempt_id"])
                        else:
                            missing.append(f"{row['worker_id']}:ACP_TERMINAL_STOP_UNPROVEN")
                        continue
                    if row["runtime_state"] == "FAILED" and observed is None and process_absent(row["pid"]):
                        active_terminal = self.db.query(
                            "SELECT 1 FROM terminal_operations WHERE runner_id=? AND state IN ('PREPARED','RUNNING') LIMIT 1",
                            (row["runner_id"],),
                        )
                        if active_terminal:
                            missing.append(f"{row['worker_id']}:ACP_TERMINAL_STOP_UNPROVEN")
                            continue
                        self._stall_active_lease(
                            row["lease_id"], reason="ACP supervisor failed after publishing result evidence",
                            lease_state="RELEASED", worker_state="FAILED", attempt_status="MISSING_RESULT",
                        )
                        missing_results.append(row["worker_id"])
                        continue
                    if process_matches(row["pid"], row["boot_id"], row["process_start_ticks"]):
                        self.leases.heartbeat(row["lease_id"], "idle", "acp", {"runner_id": row["runner_id"], "result_pending": True})
                        heartbeats.append(row["worker_id"])
                    else:
                        missing.append(f"{row['worker_id']}:ACP_EXIT_UNPROVEN")
                    continue
                result_path = Path(row["result_path"])
                if result_path.exists() and row["state"] in {TaskState.LEASED, TaskState.RUNNING}:
                    try:
                        self.ingest_result(result_path)
                        ingested.append(row["attempt_id"])
                        if row["runtime_kind"] == "omp-acp":
                            continue
                        self.verify_attempt(row["attempt_id"], checks="job")      # CHECKING: not yet (the tick's sweep collects)
                        verified.append(row["attempt_id"])
                    except Exception as exc:
                        if self._reject_or_defer_result("reconcile_runtime.ingest_result", row, exc):
                            rejected.append(row["attempt_id"])
                    continue
                if row["runtime_kind"] == "omp-acp":
                    observed = process_identity(row["pid"] or 0)
                    if observed is None or self._acp_restart_proven_row(row):
                        if not self._acp_process_and_terminals_stopped(row["attempt_id"]):
                            missing.append(f"{row['worker_id']}:ACP_TERMINAL_STOP_UNPROVEN")
                            continue
                        with self.db.transaction() as connection:
                            connection.execute(
                                "UPDATE runtime_runs SET state='LOST',completed_at=?,evidence_json=? WHERE runner_id=? AND state IN ('STARTING','READY','RUNNING')",
                                (utc_now(), json.dumps({"reason": "runner PID no longer exists"}, sort_keys=True), row["runner_id"]),
                            )
                        if row["state"] == TaskState.REWORK and row["attempt_status"] == "RESULT_REJECTED":
                            if not self._release_rejected_acp_ownership(row):
                                missing.append(f"{row['worker_id']}:ACP_REJECTED_OWNERSHIP_UNPROVEN")
                            continue
                        self._stall_active_lease(
                            row["lease_id"], reason="ACP runner disappeared without publishing a ResultPacket",
                            lease_state="RELEASED", worker_state="MISSING_RESULT", attempt_status="MISSING_RESULT",
                        )
                        missing_results.append(row["worker_id"])
                    elif process_matches(row["pid"], row["boot_id"], row["process_start_ticks"]):
                        try:
                            token = self._load_acp_runner_token(
                                control_socket_path=row["control_socket_path"], expected_digest=row["token_digest"],
                            )
                            ACPProcessRunner.request_control(
                                path=Path(str(row["control_socket_path"])), token=token,
                                runner_id=str(row["runner_id"]),
                                expected=ProcessIdentity(
                                    int(row["pid"]), str(row["boot_id"]), str(row["process_start_ticks"]),
                                ), operation="status",
                            )
                        except Exception:
                            missing.append(f"{row['worker_id']}:ACP_CONTROL_UNAVAILABLE")
                            continue
                        self.leases.heartbeat(row["lease_id"], "thinking", "acp", {"runner_id": row["runner_id"]})
                        heartbeats.append(row["worker_id"])
                    else:
                        missing.append(f"{row['worker_id']}:ACP_PID_IDENTITY_AMBIGUOUS")
                    continue
                if runtime_unavailable:
                    continue
                agent = agents.get(str(row["herdr_pane_id"]))
                if agent is None:
                    missing.append(row["worker_id"])
                    continue
                status = str(agent.get("agent_status", "unknown"))
                if status == "done":
                    if self._stall_active_lease(
                        row["lease_id"],
                        reason="Herdr worker completed without publishing a ResultPacket",
                        lease_state="RELEASED", worker_state="MISSING_RESULT", attempt_status="MISSING_RESULT",
                    ):
                        missing_results.append(row["worker_id"])
                    else:
                        # ``done`` is untrusted terminal output while the pane is
                        # still listed: the claim stays active and visible.
                        missing.append(f"{row['worker_id']}:DONE_PANE_NOT_PROVEN_GONE")
                    continue
                activities = {
                    "working": "thinking", "blocked": "blocked", "idle": "idle",
                    "waiting": "awaiting_inference", "tool": "tools",
                }
                activity = activities.get(status)
                if activity is None:
                    missing.append(f"{row['worker_id']}:UNKNOWN_STATUS:{status}")
                    continue
                self.leases.heartbeat(row["lease_id"], activity, "herdr", {"agent_status": status})
                heartbeats.append(row["worker_id"])
            except Exception as exc:
                self.record_row_fault("reconcile_runtime.row", row, exc)
        if attempt_id is None:
            machine_reconciliation = self.isolated_phase("reconcile_runtime.remote_machines", self.reconcile_remote_machines, default={}) or {}
            expired = self.isolated_phase("reconcile_runtime.expire_stale_leases", self.expire_stale_leases, default=[]) or []
        else:
            machine_reconciliation, expired = {}, []
        if runtime_unavailable:
            missing.insert(0, "HERDR_UNAVAILABLE")
        return {
            "ingested_results": ingested,
            "verified_attempts": verified,
            "rejected_results": rejected,
            "heartbeats": heartbeats,
            "missing_workers": missing,
            "missing_results": missing_results,
            "expired_leases": expired,
            "machine_reconciliation": machine_reconciliation,
        }

    @staticmethod
    def _acp_failure_projection(row: Any) -> dict[str, Any]:
        """Present bounded supervisor-failure evidence without changing state."""
        reason: str | None = None
        shutdown_proven: bool | None = None
        try:
            evidence = json.loads(row["evidence_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            evidence = None
        if isinstance(evidence, dict):
            value = evidence.get("reason")
            if isinstance(value, str):
                # Failure text is untrusted worker/runtime output: redact it before it is bounded (FR-13).
                reason = str(bounded_redacted(value, maximum_string=512))
            value = evidence.get("runner_shutdown_proven")
            if isinstance(value, bool):
                shutdown_proven = value
        return {
            "runner_id": row["runner_id"], "task_id": row["task_id"],
            "attempt_id": row["attempt_id"], "state": row["state"],
            "completed_at": row["completed_at"], "reason": reason,
            "runner_shutdown_proven": shutdown_proven,
        }

    def _failed_acp_runtime_rows(self, task_id: str | None = None) -> list[Any]:
        sql = """SELECT runner_id,task_id,attempt_id,state,completed_at,evidence_json
                   FROM runtime_runs WHERE runtime_kind='omp-acp' AND state='FAILED'"""
        parameters: tuple[Any, ...] = ()
        if task_id is not None:
            sql += " AND task_id=?"
            parameters = (task_id,)
        sql += " ORDER BY completed_at DESC,runner_id DESC LIMIT 20"
        return self.db.query(sql, parameters)
