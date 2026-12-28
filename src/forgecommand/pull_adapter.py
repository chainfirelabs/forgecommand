"""The pull adapter: how the controller reaches an enrolled machine that connects out to it (Stage 18a, D-037, D-043).

It is the built-in ``MachineAdapter`` that ``serve`` installs.  It makes **no network call of its own**: a worker connects to the worker listener, and the listener writes what the
worker says into ``worker_jobs`` and its artifact tables.  This adapter only reads and writes those rows (and the controller-owned staging folder next to them):

* ``prepare_inputs`` stages what a worker needs (the task packet, the exact base commit as a git bundle, and for a managed machine the request's documents), each with its sha256;
* ``launch`` records that the job is offered (idempotent on the dispatch id) - the worker picks it up the next time it asks;
* ``inspect`` maps the job's evidence to the controller's vocabulary: a fresh heartbeat is RUNNING, a finished job with its result manifest is EXITED with that manifest's digest, a
  stop proof (or a job nobody took in time) is ABSENT, and anything else is UNKNOWN;
* ``request_stop`` turns a cancel or an interrupt into a command the worker receives with its next heartbeat;
* ``describe_result`` and ``fetch_result_artifact`` hand the existing result-transfer machinery what the worker uploaded.

Everything a worker said is evidence.  Nothing here changes a task: only the controller's maintenance does that, from this evidence.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO, Callable, Mapping, Sequence

from . import folders_flag, skills_flag
from .database import Database
from .errors import ConductorError
from .project_cache import bundle_prerequisites
from .machines import InspectResult, InspectState, LaunchReceipt, MachineContactError, ReadinessObservation, load_machine_snapshot
from .result_transfer import ResultManifest
from .worker_protocol import (ACCEPT_WINDOW_SECONDS, COMMANDS, MAX_DOCUMENT_BYTES, MAX_INPUT_BUNDLE_BYTES, MAX_SKILLS_BYTES, READINESS_VALID_SECONDS, ARTIFACT_NAMES)

STAGING_DIRECTORY = "worker-staging"
MANAGED_ZONES = frozenset({"managed", "trusted"})
CONTACT_FRESH_SECONDS = 180
BUNDLE_TIMEOUT_SECONDS = 600
_SHIP_REF = "refs/forgecommand/ship/"


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def staging_root(runtime_dir: str | Path) -> Path:
    """The controller-owned staging folder (0700, never a link)."""
    base = Path(runtime_dir) / STAGING_DIRECTORY
    if base.is_symlink():
        raise ConductorError("the worker staging folder is a link; refusing to use it")
    base.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(base, 0o700)
    return base


def job_directory(runtime_dir: str | Path, job_id: str) -> Path:
    base = staging_root(runtime_dir)
    directory = base / job_id
    if directory.parent != base or directory.is_symlink():
        raise ConductorError("a worker job folder must be a plain folder inside the staging folder")
    return directory


def file_sha256(path: Path) -> tuple[str, int]:
    digest, total = hashlib.sha256(), 0
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ConductorError("a staged file is not a regular file")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
                total += len(chunk)
    finally:
        os.close(descriptor)
    return digest.hexdigest(), total


def write_private(path: Path, data: bytes) -> tuple[str, int]:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view, offset = memoryview(data), 0
        while offset < len(data):
            offset += os.write(descriptor, view[offset:])
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return hashlib.sha256(data).hexdigest(), len(data)


def load_manifest(text: str) -> ResultManifest | None:
    """The result manifest a job row holds (its canonical form), or None when it does not read back."""
    try:
        body = json.loads(text)
        body.pop("kind", None)
        return ResultManifest(**body)
    except (TypeError, ValueError, AttributeError):
        return None


def _capability_evidence(capability: Any) -> dict[str, Any]:
    """The evidence a registered capability carries (a database row's ``evidence_json`` or a mapping's ``evidence``)."""
    try:
        raw = capability["evidence_json"]
    except (KeyError, IndexError):
        raw = capability.get("evidence") if hasattr(capability, "get") else None
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raw = None
    return raw if isinstance(raw, dict) else {}


class PullAdapter:
    """The machine adapter for machines that connect out.  Pass the objects it needs; it holds no controller reference."""

    def __init__(self, database: Database, runtime_dir: str | Path, *, git: Any = None, registry: Any = None, documents: Callable[[], Any] | None = None,
                 clock: Callable[[], datetime] | None = None, project_cache: Any = None, skills: Callable[[], Any] | None = None,
                 features: Callable[[str, str | None], frozenset[str]] | None = None) -> None:
        self._skills = skills          # RC-S1: the controller's SkillStore (None: no skill is ever staged)
        self._features = features      # RC-S1: (machine_id, job_id) -> the features a managed machine may use, with consent for ``skills`` (None: no machine receives skills)
        self.project_cache = project_cache      # FC-PX-11: the controller's ProjectCache (None: every bundle is a full one)
        if project_cache is not None:
            project_cache.adapter = self
        self.db = database
        self.runtime_dir = Path(runtime_dir)
        self.git = git
        self.registry = registry
        self._documents = documents
        self._clock = clock or (lambda: datetime.now(UTC))

    # ---- time
    def now(self) -> datetime:
        return self._clock().astimezone(UTC)

    def _stamp(self, offset: float = 0.0) -> str:
        return _iso(self.now() + timedelta(seconds=offset))

    # ---- identity checks
    def _identity(self, machine_id: str) -> sqlite3.Row:
        rows = self.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not rows:
            raise MachineContactError(f"machine {machine_id!r} has not enrolled")
        return rows[0]

    def machine_trust_zone(self, machine_id: str) -> str | None:
        rows = self.db.query("SELECT approval_json FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not rows or not rows[0]["approval_json"]:
            return None
        return json.loads(rows[0]["approval_json"]).get("trust_zone")

    def receives_documents(self, machine_id: str) -> bool:
        """Documents go only to machines an administrator marked managed when approving them (D-044)."""
        return self.machine_trust_zone(machine_id) in MANAGED_ZONES

    def receives_skills(self, machine_id: str, job_id: str | None = None) -> bool:
        """RC-S1: skill text goes only to a machine an administrator marked managed whose accepted report lists the ``skills`` feature (both, or none is sent)."""
        if self._features is None or self._skills is None or not self.receives_documents(machine_id):
            return False
        if skills_flag.is_flagged(self.db, machine_id):      # (RC-S3b: two mismatches in a row; the live row is read each time)
            return False
        return "skills" in self._features(machine_id, job_id)

    def _display_name(self, machine_id: str) -> str | None:
        """The display name a machine's manifest gives it, or ``None`` when none can be read (the refusal then says "another machine")."""
        try:
            with self.db.transaction(immediate=False) as connection:
                snapshot = load_machine_snapshot(connection, machine_id)
            return str(snapshot.machine.display_name or "") or None if snapshot is not None else None
        except Exception:  # noqa: BLE001 - a name that cannot be read must never hide the refusal itself
            return None
    def receives_folders(self, machine_id: str, job_id: str | None = None) -> bool:
        """RC-F1: a copy of a shared folder goes only to a machine an administrator marked managed whose accepted report lists the ``folders`` feature (each grant's own
        remote-use consent is judged by the dispatcher)."""
        if self._features is None or not self.receives_documents(machine_id):
            return False
        if folders_flag.is_flagged(self.db, machine_id):      # (RC-F3d: two folder mismatches in a row; the live row is read each time)
            return False
        return "folders" in self._features(machine_id, job_id)

    def snapshot_storage(self, machine_id: str) -> str | None:
        """RC-F1 (R2-S3): where the machine's latest report says a new copy would be kept, ``memory`` or ``disk``; ``None`` when it does not say.  A prediction only."""
        rows = self.db.query("SELECT facts_json FROM machine_identities WHERE machine_id=?", (machine_id,))
        try:
            facts = json.loads(rows[0]["facts_json"]) if rows and rows[0]["facts_json"] else None
        except (TypeError, ValueError, KeyError, IndexError):
            return None
        value = facts.get("snapshot_storage") if isinstance(facts, Mapping) else None
        return value if value in ("memory", "disk") else None

    def _stage_folders(self, machine_id: str, job_id: str, packet: Mapping[str, Any], target: Path) -> dict[str, Any] | None:
        """RC-F1: move the snapshot frames the dispatcher staged into the job's ``folders`` input, after checking them against the packet; only for a machine that receives folders."""
        from . import folder_snapshot          # (late: folder_snapshot reaches directory_grants, which this adapter does not need otherwise)
        snapshots = packet.get("directory_snapshots")
        if not snapshots:
            return None
        if not self.receives_folders(machine_id, job_id):
            raise ConductorError("The step carries a copy of a shared folder, and this machine does not receive folders, so the step was not started. Run the step on this machine.")
        folder_snapshot.move_staged(folder_snapshot.staging_path(self.runtime_dir, job_id), target, snapshots)
        digest, size = file_sha256(target)
        return {"name": "folders", "sha256": digest, "bytes": size}

    def _stage_skills(self, machine_id: str, job_id: str, capabilities: Any, target: Path) -> dict[str, Any] | None:
        """RC-S1: write the ``skills`` input for a packet that lists skills, or ``None`` when it lists none.  A machine that does not receive skills stops the step with the
        words a local refusal uses; a package that is missing, damaged or no longer the frozen one raises ``CapabilityUnavailable`` before anything is sent."""
        from . import skill_loading          # (late: skill_loading reaches the settings and runtime modules, which this adapter does not need otherwise)
        if not skill_loading.has_skills(capabilities):
            return None
        if not self.receives_skills(machine_id, job_id):
            skill_loading.refuse_remote(capabilities, self._display_name(machine_id))
        placed = skill_loading.placement(self._skills(), capabilities)       # (every digest checked, and compared with the frozen listing)
        files = [{"path": path, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "data": base64.b64encode(data).decode("ascii")} for path, data in placed]
        encoded = json.dumps({"files": files}, sort_keys=True).encode("utf-8")
        if len(encoded) > MAX_SKILLS_BYTES:
            raise ConductorError(f"The step's skill files are too large to send to a machine (over {MAX_SKILLS_BYTES // (1024 * 1024)} MiB), so the step was not started. "
                                 "Run the step on this machine, or remove a skill from the step.")
        digest, size = write_private(target, encoded)
        return {"name": "skills", "sha256": digest, "bytes": size}

    # ---- staging
    def build_bundle(self, repository_id: str, base_sha: str, job_id: str, target: Path, prerequisites: Sequence[str] = ()) -> tuple[str, int]:
        """A bundle of ``base_sha`` for a job, cut against ``prerequisites`` (none: a full one); used by the project cache for the one replacement of a job's bundle."""
        return self._bundle(self.registry.get(repository_id), base_sha, job_id, target, prerequisites)

    def _is_ancestor(self, repository: Any, sha: str, base_sha: str) -> bool:
        if self.git is None:
            return False
        return bool(self.git.is_ancestor(Path(repository.local_checkout), sha, base_sha))

    def _bundle(self, repository: Any, base_sha: str, job_id: str, target: Path, prerequisites: Sequence[str] = ()) -> tuple[str, int]:
        if self.git is None:
            raise ConductorError("the controller cannot make a bundle here (no version-control helper)")
        checkout = Path(repository.local_checkout)
        ref = f"{_SHIP_REF}{job_id}"
        completed = self.git._run_hardened(checkout, "update-ref", ref, base_sha, check=False, timeout=60)
        if completed.returncode != 0:
            raise ConductorError("the controller could not name the commit to ship to the machine; nothing was started")
        try:
            made = self.git._run_hardened(checkout, "bundle", "create", str(target), ref, *(f"^{item}" for item in prerequisites), check=False, timeout=BUNDLE_TIMEOUT_SECONDS)
        finally:
            self.git._run_hardened(checkout, "update-ref", "-d", ref, check=False, timeout=60)
        if made.returncode != 0 or not target.is_file():
            with contextlib.suppress(OSError):
                target.unlink()
            raise ConductorError("the controller could not bundle the commit for the machine (" + made.stderr.decode("utf-8", "replace")[-160:].strip() + "); nothing was started")
        os.chmod(target, 0o600)
        if prerequisites and sorted(bundle_prerequisites(target)) != sorted(prerequisites):
            target.unlink()
            raise ConductorError("the incremental bundle does not list exactly the prerequisites chosen for it; nothing was started")
        digest, size = file_sha256(target)
        if size > MAX_INPUT_BUNDLE_BYTES:
            target.unlink()
            raise ConductorError(f"the repository is larger than the {MAX_INPUT_BUNDLE_BYTES // (1024 * 1024)} MiB the controller ships to a machine in one bundle, so this step cannot run on a machine; "
                                 "it was not started")
        return digest, size

    def prepare_inputs(self, machine_id: str, *, packet: Mapping[str, Any], capability: Mapping[str, Any]) -> dict[str, Any]:
        """Stage the packet, the base commit's bundle and (for a managed machine) the request's documents.  Raises a plain error before anything is owned."""
        identity = self._identity(machine_id)
        if identity["state"] != "APPROVED":
            raise ConductorError(f"machine {machine_id!r} is {str(identity['state']).lower()}, so it is given no work; nothing was started")
        job_id = str(packet["dispatch_id"])
        directory = job_directory(self.runtime_dir, job_id)
        manifest_path = directory / "inputs.json"
        if manifest_path.is_file():   # prepared before (a retry of the same dispatch): reuse exactly what was staged
            from . import folder_snapshot          # (late, as in _stage_folders)
            folder_snapshot.drop_staged(self.runtime_dir, job_id)      # RC-F2: a retry returns early, so the staged copy of the folders (outside the job folder) goes here too
            return json.loads(manifest_path.read_text(encoding="utf-8"))
        # A restage clears only what it rewrites: inputs/ and a half-written inputs.json.  artifacts/ holds what the machine already delivered and stays.
        staged_inputs = directory / "inputs"
        if staged_inputs.is_symlink():
            staged_inputs.unlink()
        else:
            shutil.rmtree(staged_inputs, ignore_errors=True)
        manifest_path.unlink(missing_ok=True)
        staged_inputs.mkdir(parents=True, mode=0o700)
        (directory / "artifacts").mkdir(mode=0o700, exist_ok=True)
        try:
            body = json.dumps(dict(packet), sort_keys=True).encode("utf-8")
            if len(body) > MAX_DOCUMENT_BYTES:
                raise ConductorError("the task packet is too large to send to a machine")
            inputs: list[dict[str, Any]] = []
            digest, size = write_private(directory / "inputs" / "packet", body)
            inputs.append({"name": "packet", "sha256": digest, "bytes": size})
            repository = self.registry.get(str(packet["repository_id"]))
            chosen: list[str] = []
            if self.project_cache is not None and self.git is not None and self.project_cache.stageable(machine_id):
                # FC-PX-11: shipped AND reported AND an ancestor of the new base in the controller's own checkout; empty means today's full bundle
                chosen = self.project_cache.select_prerequisites(machine_id, str(packet["repository_id"]), str(packet["base_sha"]),
                                                                 lambda sha: self._is_ancestor(repository, sha, str(packet["base_sha"])))
            digest, size = self._bundle(repository, str(packet["base_sha"]), job_id, directory / "inputs" / "bundle", chosen)
            inputs.append({"name": "bundle", "sha256": digest, "bytes": size, "prerequisites": chosen})
            documents = (packet.get("request_context") or {}).get("documents") or []
            delivered = False
            if documents and self.receives_documents(machine_id):
                files = []
                reader = self._documents()
                for item in documents:
                    data = reader.read_stored(str(item["digest"]), int(item["size_bytes"]), str(item.get("name") or item["path"]))
                    files.append({"path": item["path"], "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "data": base64.b64encode(data).decode("ascii")})
                encoded = json.dumps({"files": files}, sort_keys=True).encode("utf-8")
                if len(encoded) > MAX_DOCUMENT_BYTES:
                    raise ConductorError("the request's documents are too large to send to a machine")
                digest, size = write_private(directory / "inputs" / "documents", encoded)
                inputs.append({"name": "documents", "sha256": digest, "bytes": size})
                delivered = True
            skills_input = self._stage_skills(machine_id, job_id, packet.get("capabilities"), directory / "inputs" / "skills")
            if skills_input is not None:
                inputs.append(skills_input)
            folders_input = self._stage_folders(machine_id, job_id, packet, directory / "inputs" / "folders")
            if folders_input is not None:
                inputs.append(folders_input)
            endpoint = _capability_evidence(capability).get("machine_endpoint")
            staged = {"job_id": job_id, "inputs": inputs, "documents_delivered": delivered, "skills_delivered": skills_input is not None, "endpoint_name": endpoint}
            if folders_input is not None:
                staged["folders_delivered"] = True
            write_private(manifest_path, json.dumps(staged, sort_keys=True).encode("utf-8"))
            return staged
        except BaseException:
            from . import folder_snapshot          # (late, as in _stage_folders)
            shutil.rmtree(directory, ignore_errors=True)
            folder_snapshot.drop_staged(self.runtime_dir, job_id)      # RC-F1b: the staged copy of the folders lives outside the job directory, so it goes here too
            raise

    # ---- the MachineAdapter protocol
    def readiness(self, machine_id: str) -> tuple[ReadinessObservation, ...]:
        row = self._identity(machine_id)
        stamp = self._stamp()
        contact = row["last_contact_at"]
        fresh = contact is not None and contact >= self._stamp(-CONTACT_FRESH_SECONDS)
        silent = self.db.query("SELECT job_id FROM worker_jobs WHERE machine_id=? AND state='SILENT' LIMIT 1", (machine_id,))
        if silent:
            fresh = False    # (a step this machine went silent on is still unaccounted for: no new work until the machine has handed it over or an administrator abandons it)
        try:
            tests = json.loads(row["self_test_json"] or "{}")
        except ValueError:
            tests = {}
        sandbox_ok = all(isinstance(tests.get(name), dict) and tests[name].get("ok") is True for name in ("sandbox", "network", "read_only_root"))
        runtime_ok = sandbox_ok and isinstance(tests.get("model_runtime"), dict) and tests["model_runtime"].get("ok") is True and row["state"] == "APPROVED"
        return (
            ReadinessObservation("REACHABILITY", "READY" if fresh else "NOT_READY", {"last_contact_at": contact, "checked_at": stamp, **({"silent_job": silent[0]["job_id"]} if silent else {})}),
            ReadinessObservation("RUNTIME_ADAPTER", "READY" if runtime_ok else "NOT_READY", {"sandbox": sandbox_ok, "state": row["state"]}),
            ReadinessObservation("REPOSITORY_ACCESS", "READY" if row["state"] == "APPROVED" else "NOT_READY", {"delivery": "bundle"}),
            ReadinessObservation("CREDENTIAL", "READY", {"workers_hold": "no repository login and no keys"}),
        )

    def create_job(self, connection: sqlite3.Connection, *, job_id: str, kind: str, machine_id: str, dispatch_id: str, runner_id: str, endpoint_name: str, base_sha: str,
                   packet_sha256: str, inputs: list[Mapping[str, Any]], documents_delivered: bool, task_id: str | None = None, attempt_id: str | None = None,
                   lease_id: str | None = None) -> bool:
        """Record an offered job and its inputs (idempotent on the job id).  Returns True when it was newly recorded."""
        if connection.execute("SELECT 1 FROM worker_jobs WHERE job_id=?", (job_id,)).fetchone() is not None:
            return False
        connection.execute(
            "INSERT INTO worker_jobs(job_id,kind,machine_id,task_id,attempt_id,dispatch_id,runner_id,lease_id,state,endpoint_name,base_sha,packet_sha256,documents_delivered,offered_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (job_id, kind, machine_id, task_id, attempt_id, dispatch_id, runner_id, lease_id, "OFFERED", endpoint_name, base_sha, packet_sha256, int(documents_delivered), self._stamp()))
        for item in inputs:
            connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes,prerequisites_json) VALUES(?,?,?,?,?)",
                               (job_id, item["name"], item["sha256"], int(item["bytes"]), json.dumps(list(item.get("prerequisites") or []))))
        return True

    def launch(self, machine_id: str, *, dispatch_id: str, runner_id: str, packet_digest: str) -> LaunchReceipt:
        rows = self.db.query("SELECT job_id FROM worker_jobs WHERE job_id=?", (dispatch_id,))
        if rows:
            return LaunchReceipt(runner_id, f"pull-{dispatch_id}", True, None)
        identity = self._identity(machine_id)
        if identity["state"] != "APPROVED":
            raise MachineContactError(f"machine {machine_id!r} is {str(identity['state']).lower()}")
        directory = job_directory(self.runtime_dir, dispatch_id)
        manifest_path = directory / "inputs.json"
        if not manifest_path.is_file():
            raise ConductorError("the inputs for this job were not staged; nothing was offered to the machine")
        staged = json.loads(manifest_path.read_text(encoding="utf-8"))
        with self.db.transaction() as connection:
            attempt = connection.execute(
                "SELECT a.attempt_id,a.task_id,a.base_sha,l.lease_id FROM attempts a JOIN leases l ON l.attempt_id=a.attempt_id WHERE a.dispatch_id=?", (dispatch_id,)).fetchone()
            if attempt is None:
                raise ConductorError("no attempt owns this dispatch; nothing was offered to the machine")
            packet = next(item for item in staged["inputs"] if item["name"] == "packet")
            if not staged.get("endpoint_name"):
                raise ConductorError("the capability does not name which model endpoint of the machine to use; nothing was offered")
            self.create_job(
                connection, job_id=dispatch_id, kind="STEP", machine_id=machine_id, dispatch_id=dispatch_id, runner_id=runner_id, endpoint_name=str(staged["endpoint_name"]),
                base_sha=str(attempt["base_sha"]), packet_sha256=str(packet["sha256"]), inputs=staged["inputs"], documents_delivered=bool(staged["documents_delivered"]),
                task_id=str(attempt["task_id"]), attempt_id=str(attempt["attempt_id"]), lease_id=str(attempt["lease_id"]))
        return LaunchReceipt(runner_id, f"pull-{dispatch_id}", False, None)

    def _job(self, machine_id: str, runner_id: str, dispatch_id: str) -> sqlite3.Row | None:
        rows = self.db.query("SELECT * FROM worker_jobs WHERE job_id=? AND machine_id=? AND runner_id=?", (dispatch_id, machine_id, runner_id))
        return rows[0] if rows else None

    def inspect(self, machine_id: str, *, runner_id: str, dispatch_id: str, _again: bool = True) -> InspectResult:
        job = self._job(machine_id, runner_id, dispatch_id)
        if job is None:
            return InspectResult(InspectState.UNKNOWN)
        now = self._stamp()
        state = job["state"]
        if state == "FINISHED" and job["manifest_digest"]:
            return InspectResult(InspectState.EXITED, job["manifest_digest"])
        if state in ("STOPPED", "WITHDRAWN") and job["stop_proof"]:
            return InspectResult(InspectState.ABSENT, None, job["stop_proof"])
        if state == "OFFERED":
            if job["offered_at"] >= self._stamp(-ACCEPT_WINDOW_SECONDS):
                return InspectResult(InspectState.RUNNING)   # offered and waiting for the machine to ask: not started, not lost
            with self.db.transaction() as connection:        # nobody took it in time, so provably it never ran - but only if it is still unclaimed at this very moment
                moved = connection.execute("UPDATE worker_jobs SET state='WITHDRAWN',stopped_at=?,stop_proof=?,stop_kind='never-accepted' WHERE job_id=? AND state='OFFERED' AND offered_at<?",
                                           (now, "no machine took the job in time, so it never ran", dispatch_id, self._stamp(-ACCEPT_WINDOW_SECONDS)))
            if moved.rowcount == 1:
                return InspectResult(InspectState.ABSENT, None, "no machine took the job in time, so it never ran")
            # the machine took it between the read and the withdrawal: it is no longer "never ran"; answer from what the record says now
            return self.inspect(machine_id, runner_id=runner_id, dispatch_id=dispatch_id, _again=False) if _again else InspectResult(InspectState.UNKNOWN)
        if state in ("GRANTED", "ACCEPTED") and job["lease_expires_at"] and job["lease_expires_at"] > now:
            return InspectResult(InspectState.RUNNING)
        return InspectResult(InspectState.UNKNOWN)

    def request_stop(self, machine_id: str, *, runner_id: str, dispatch_id: str, kind: str = "cancel") -> bool:
        if kind not in ("cancel", "interrupt"):
            raise ConductorError("a stop is a cancel or an interrupt")
        with self.db.transaction() as connection:
            job = connection.execute("SELECT * FROM worker_jobs WHERE job_id=? AND machine_id=? AND runner_id=?", (dispatch_id, machine_id, runner_id)).fetchone()
            if job is None:
                return False
            if job["state"] in ("FINISHED", "STOPPED", "WITHDRAWN"):
                return True
            if job["state"] == "OFFERED":
                connection.execute("UPDATE worker_jobs SET state='WITHDRAWN',stopped_at=?,stop_proof=?,stop_kind='never-accepted' WHERE job_id=? AND state='OFFERED'",
                                   (self._stamp(), "the job was withdrawn before the machine took it", dispatch_id))
                return True
            connection.execute("INSERT OR IGNORE INTO worker_job_commands(job_id,command,issued_at,issued_by,reason) VALUES(?,?,?,?,?)",
                               (dispatch_id, kind, self._stamp(), "controller", f"a person asked to {kind} this step"))
        return True

    def pending_command(self, dispatch_id: str, command: str) -> bool:
        return bool(self.db.query("SELECT 1 FROM worker_job_commands WHERE job_id=? AND command=?", (dispatch_id, command)))

    def describe_result(self, machine_id: str, *, runner_id: str, dispatch_id: str) -> ResultManifest | None:
        job = self._job(machine_id, runner_id, dispatch_id)
        if job is None or job["state"] != "FINISHED" or not job["manifest_json"]:
            return None
        return load_manifest(job["manifest_json"])

    def fetch_result_artifact(self, machine_id: str, *, runner_id: str, dispatch_id: str, artifact: str, sink: BinaryIO, max_bytes: int) -> int:
        if artifact not in ARTIFACT_NAMES or self._job(machine_id, runner_id, dispatch_id) is None:
            raise MachineContactError("the artifact is not known")
        rows = self.db.query("SELECT sha256,bytes FROM worker_job_artifacts WHERE job_id=? AND name=?", (dispatch_id, artifact))
        if not rows:
            raise MachineContactError(f"the machine has not delivered the {artifact}")
        path = job_directory(self.runtime_dir, dispatch_id) / "artifacts" / artifact
        written = 0
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as exc:
            raise MachineContactError(f"the delivered {artifact} is not on disk") from exc
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_size != int(rows[0]["bytes"]):
                raise MachineContactError(f"the delivered {artifact} is not the file that was recorded")
            with os.fdopen(descriptor, "rb", closefd=False) as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    sink.write(chunk)
                    written += len(chunk)
        finally:
            os.close(descriptor)
        return written
