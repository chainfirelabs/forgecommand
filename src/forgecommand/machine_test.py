"""The test job that completes a machine's approval (Stage 18a, D-044).

Approving a quarantined machine records who chose what, but the machine gets real work only after **one controller-checked test job has run through it**: a small, fixed task from
the built-in qualification suite (append one exact line to one file of a generated throwaway repository).  The controller builds the repository, the task packet and the base
bundle itself, offers the job to the machine, and judges what comes back with its own checks - the bundle is quarantined and verified like any worker result, the change must be
exactly the one file and the one line, and the result packet must belong to this job.  What the worker says about itself is never the verdict.

The outcome is recorded as the machine's qualification evidence.  A full qualification run per machine is later work.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import __version__, qualification_suite as suite
from .enrollment import reported_agent_tool
from .errors import ConductorError, PacketValidationError
from .packets import REPORTED_AGENT_TOOL_FIELD, TASK_PACKET_LEGACY_VERSION, build_result_template, validate_result_packet
from .pull_adapter import file_sha256, job_directory, load_manifest, write_private
from .result_transfer import QuarantineImporter, TransferRejected, normalize_result_manifest, parse_bundle_header, ResultManifest, safe_quarantine_ref
from .runtime.acp import ACP_RESULT_PATH

TEST_ROLE = "implementation"
TEST_DIRECTORY = "machine-tests"
OFFER_PATIENCE_SECONDS = 1800    # the machine asks for work at least every half minute; it has half an hour to take its test job
RUN_PATIENCE_SECONDS = 600       # a started test job that stops answering for ten minutes has failed


class MachineTestError(ConductorError):
    """The test job could not be made; nothing was offered."""


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


class MachineTest:
    """Builds, offers and judges one machine's test job.  ``controller`` supplies the database, settings, git helper and the pull adapter."""

    def __init__(self, controller: Any) -> None:
        self.controller = controller
        self.db = controller.db

    # ---- building
    @property
    def case(self) -> suite.RoleCase:
        found = suite.case_for_role(TEST_ROLE)
        if found is None:  # pragma: no cover - the suite always has it
            raise MachineTestError("the built-in qualification suite has no implementation case")
        return found

    def _directory(self, machine_id: str, job_id: str) -> Path:
        base = Path(self.controller.settings.runtime_dir) / TEST_DIRECTORY / machine_id / job_id
        return base

    def _repository(self, directory: Path, case: suite.RoleCase) -> str:
        repo = directory / "repo"
        repo.mkdir(parents=True, mode=0o700)
        subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True, capture_output=True, env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"})
        git = self.controller.git
        for relative, text in sorted(case.seed.items()):
            target = repo / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        git._run_hardened(repo, "add", "--", *sorted(case.seed))
        git._run_hardened(repo, "commit", "--no-verify", "-q", "-m", "the throwaway repository of a machine test")
        return git._git(repo, "rev-parse", "--verify", "HEAD^{commit}")

    def _packet(self, machine_id: str, job_id: str, base_sha: str, endpoint: Any, worker_endpoint: str, agent_tool: dict[str, str]) -> dict[str, Any]:
        case = self.case
        started = _iso(datetime.now(UTC))
        attempt_id = f"attempt-{job_id}"
        packet: dict[str, Any] = {
            "schema_version": TASK_PACKET_LEGACY_VERSION, "task_id": f"task-{job_id}", "attempt_id": attempt_id, "dispatch_id": job_id,
            "repository_id": f"machine-test/{machine_id}", "base_sha": base_sha, "dependencies": [], "objective": case.objective,
            "allowed_write_scope": list(case.write_scope), "read_scope": list(case.read_scope),
            "prohibited_actions": ["git push", "git pull", "git fetch --all", "git force-push", "merge unrelated branches", "access controller credentials", "modify controller state"],
            "acceptance_criteria": list(case.acceptance), "required_checks": [suite.CHECK], "risk_class": suite.RISK, "documentation_policy": "none",
            "documentation_scope": [], "runtime_limit": 600, "attempt_limit": 1, "turn_limit": 20, "context_limit_or_equivalent": min(65536, int(endpoint.context_capacity)),
            "result_path": "", "result_agent_path": ACP_RESULT_PATH, "controller_version": __version__, "policy_version": self.controller.policy.version, "task_template_version": "1.0",
            "network_policy": "none", "tool_policy": "worker-local", "started_at": started,
        }
        packet["result_template"] = build_result_template(
            packet, started_at=started, worker_identity=f"worker-{attempt_id}", model_identity=endpoint.model_identity,
            worker_configuration={"runtime_kind": "worker", "inference_endpoint_id": endpoint.endpoint_id, "worker_endpoint": worker_endpoint, "tool_policy": "worker-local", "network_policy": "none",
                                  "agent_tool": dict(agent_tool)})
        return packet

    def qualified_endpoints(self, machine_id: str) -> list[dict[str, Any]]:
        """For each model endpoint the machine reported: the controller's endpoint with the same model identity, and whether that endpoint has a current qualification.

        A reported endpoint counts as qualified on that machine ONLY when its model identity equals an endpoint with a current qualification (D-044)."""
        from .build_identity import controller_build
        from .qualification_gate import qualified_capability
        from .runtime.acp import RUNTIME_ADAPTER_ID
        rows = self.db.query("SELECT endpoints_json FROM machine_identities WHERE machine_id=?", (machine_id,))
        reported = json.loads(rows[0]["endpoints_json"]) if rows else []
        found: list[dict[str, Any]] = []
        for item in reported:
            match = next((endpoint for endpoint in self.controller.settings.inference_endpoints if endpoint.model_identity == item.get("model_identity")), None)
            entry = {"name": item.get("name"), "model_identity": item.get("model_identity"), "healthy": bool(item.get("healthy")), "controller_endpoint_id": None, "qualified": False, "agent_tool": None,
                     "reason": "this controller has no endpoint serving that model"}
            if match is not None:
                entry["controller_endpoint_id"] = match.endpoint_id
                with self.db.transaction(immediate=False) as connection:
                    verdict = qualified_capability(connection, self.controller.settings, endpoint_id=match.endpoint_id, capability_id=f"{RUNTIME_ADAPTER_ID}:{match.endpoint_id}@{machine_id}",
                                                   role=TEST_ROLE, now=datetime.now(UTC), controller_build=controller_build())
                entry["qualified"] = bool(verdict.qualified)
                entry["agent_tool"] = dict(verdict.agent_tool) if verdict.qualified and verdict.agent_tool else None
                entry["reason"] = "qualified" if verdict.qualified else f"this controller has no current qualification for that model ({verdict.reason_code})"
            found.append(entry)
        return found

    def begin(self, machine_id: str, endpoint: str | None = None) -> str:
        """Make and offer the test job for a machine whose approval was just recorded (or, with ``endpoint``, an approved machine's test of that one model endpoint: an SSH machine whose
        configuration changed, or a model service that was restarted).  Raises a plain error (and records nothing) when it cannot be made."""
        adapter = self.controller.machine_adapter
        if adapter is None:
            # A command run from a terminal has no running service in its own process; the test job is only rows and files, which the service's listener hands to the machine.
            from .kube_adapter import build_machine_adapter
            controller = self.controller
            adapter = build_machine_adapter(controller)
            controller.machine_adapter = adapter
        if not hasattr(adapter, "create_job"):
            raise MachineTestError("this controller uses a machine adapter that cannot offer the test job. Use the built-in pull adapter (serve --worker-listen), then approve again.")
        usable = [item for item in self.qualified_endpoints(machine_id) if item["qualified"] and item["healthy"] and (endpoint is None or item["name"] == endpoint)]
        if not usable:
            raise MachineTestError(
                f"None of the model endpoints {machine_id} reported is one this controller has qualified (or it is not healthy), so no work could run there and the test job was not made. "
                "Qualify the model on this controller first (forgecommand qualification run), or have the machine serve a qualified model."
                if endpoint is None else f"The model endpoint {endpoint} of {machine_id} is not healthy, or is not a model this controller has qualified, so its test job was not made.")
        chosen = usable[0]
        # The rule: a cluster has no worker service to report a tool, so its test binds the tool its chosen endpoint's qualification names; every other machine binds the tool it reported itself.
        if getattr(adapter, "is_cluster", lambda _machine: False)(machine_id):
            agent_tool = chosen["agent_tool"]
            if agent_tool is None:
                raise MachineTestError(
                    f"The qualification of the model endpoint {chosen['name']} names no agent tool for the cluster {machine_id}, so its test job was not made: the test must run a tool the controller has qualified. "
                    "Qualify the agent tool on this controller first (forgecommand qualification run), then approve or test the cluster again.")
        else:
            rows = self.db.query("SELECT facts_json FROM machine_identities WHERE machine_id=?", (machine_id,))
            agent_tool = reported_agent_tool(rows[0]["facts_json"]) if rows else None
            if agent_tool is None:
                raise MachineTestError(
                    f"{machine_id} has not reported which agent tool it runs, so its test job was not made: the test must run the tool the machine itself has, and the controller cannot name it. "
                    "Update the worker service on that machine so it reports its agent tool, then approve or test it again.")
        endpoint = next(item for item in self.controller.settings.inference_endpoints if item.endpoint_id == chosen["controller_endpoint_id"])
        job_id = f"mt-{uuid.uuid4().hex[:24]}"
        directory = self._directory(machine_id, job_id)
        directory.mkdir(parents=True, mode=0o700)
        try:
            base_sha = self._repository(directory, self.case)
            packet = self._packet(machine_id, job_id, base_sha, endpoint, str(chosen["name"]), agent_tool)
            staging = job_directory(self.controller.settings.runtime_dir, job_id)
            (staging / "inputs").mkdir(parents=True, mode=0o700)
            (staging / "artifacts").mkdir(mode=0o700)
            body = json.dumps(packet, sort_keys=True).encode("utf-8")
            digest, size = write_private(staging / "inputs" / "packet", body)
            bundle_ref = "refs/forgecommand/ship/" + job_id
            repo = directory / "repo"
            self.controller.git._run_hardened(repo, "update-ref", bundle_ref, base_sha)
            self.controller.git._run_hardened(repo, "bundle", "create", str(staging / "inputs" / "bundle"), bundle_ref)
            self.controller.git._run_hardened(repo, "update-ref", "-d", bundle_ref)
            os.chmod(staging / "inputs" / "bundle", 0o600)
            bundle_digest, bundle_size = file_sha256(staging / "inputs" / "bundle")
            inputs = [{"name": "packet", "sha256": digest, "bytes": size}, {"name": "bundle", "sha256": bundle_digest, "bytes": bundle_size}]
            with self.db.transaction() as connection:
                adapter.create_job(connection, job_id=job_id, kind="MACHINE_TEST", machine_id=machine_id, dispatch_id=job_id, runner_id=f"runner-{job_id}", endpoint_name=str(chosen["name"]),
                                   base_sha=base_sha, packet_sha256=digest, inputs=inputs, documents_delivered=False)
            launch = getattr(adapter, "launch_offered_tests", None)       # a cluster's test job gets its pod now, after the same checks as a step's (the network policy, the cluster's own admission, room for it);
            if callable(launch) and getattr(adapter, "is_cluster", lambda _machine: False)(machine_id):       # if any fails the next maintenance pass tries again (or the test fails in plain words)
                try:
                    launch()
                except ConductorError:
                    pass
        except BaseException:
            shutil.rmtree(directory, ignore_errors=True)
            shutil.rmtree(job_directory(self.controller.settings.runtime_dir, job_id), ignore_errors=True)
            raise
        return job_id

    # ---- the test of an already approved machine (Stage 18c): an SSH machine after a change, a model service after a restart
    def retest_verdict(self, job: Any) -> dict[str, Any] | None:
        """The verdict on a test job offered to an APPROVED machine, or ``None`` while it is still running within its patience.  A job that ended without a result, or that the machine never took or
        stopped answering for, is a failed verdict in plain words."""
        now = datetime.now(UTC)

        def old(stamp: str | None, seconds: int) -> bool:
            return stamp is not None and datetime.fromisoformat(stamp) < now - timedelta(seconds=seconds)

        def failed(detail: str) -> dict[str, Any]:
            return {"job_id": job["job_id"], "passed": False, "candidate_sha": None, "checks": [{"name": "test job finished", "ok": False, "detail": detail}]}

        with self.db.transaction() as connection:
            if job["state"] == "OFFERED" and old(job["offered_at"], OFFER_PATIENCE_SECONDS):
                connection.execute("UPDATE worker_jobs SET state='WITHDRAWN',stopped_at=?,stop_proof=?,stop_kind='never-accepted' WHERE job_id=? AND state='OFFERED'",
                                   (_iso(now), "the test job was withdrawn because the machine never took it", job["job_id"]))
                return failed("the machine did not ask for its test job in time")
            if job["state"] in ("GRANTED", "ACCEPTED") and old(job["lease_expires_at"], RUN_PATIENCE_SECONDS):
                connection.execute("UPDATE worker_jobs SET state='SILENT',silent_at=? WHERE job_id=? AND state IN ('GRANTED','ACCEPTED')", (_iso(now), job["job_id"]))
                return failed("the machine stopped answering while it ran its test job")
        if job["state"] in ("STOPPED", "SILENT", "WITHDRAWN"):
            return failed(job["stop_proof"] or "the test job ended without a result")
        if job["state"] == "FINISHED":
            return self.judge(job)
        return None

    # ---- judging
    def judge(self, job: Any) -> dict[str, Any]:
        """The controller's own verdict on a finished test job: {passed, checks[], candidate_sha}.  Never raises for a worker's fault; a fault is a failed check."""
        checks: list[dict[str, Any]] = []

        def record(name: str, ok: bool, detail: str) -> bool:
            checks.append({"name": name, "ok": bool(ok), "detail": detail[:300]})
            return ok

        outcome: dict[str, Any] = {"job_id": job["job_id"], "checks": checks, "passed": False, "candidate_sha": None}
        manifest = normalize_result_manifest(load_manifest(job["manifest_json"])) if job["manifest_json"] else None
        if not record("result described", manifest is not None and manifest.has_bundle, "the machine described a result with a change" if manifest is not None and manifest.has_bundle else "the machine did not describe a changed result"):
            return outcome
        assert manifest is not None
        staging = job_directory(self.controller.settings.runtime_dir, str(job["job_id"]))
        packet_path, bundle_path = staging / "artifacts" / "packet", staging / "artifacts" / "bundle"
        # the ResultPacket must be this job's, and say what the job asked
        try:
            result = json.loads(packet_path.read_text(encoding="utf-8"))
            validate_result_packet(result)
            task = json.loads((staging / "inputs" / "packet").read_text(encoding="utf-8"))
            bound = all(result.get(key) == task.get(key) for key in ("task_id", "attempt_id", "dispatch_id", "base_sha")) and \
                result.get("worker_identity") == task["result_template"]["worker_identity"] and result.get("model_identity") == task["result_template"]["model_identity"]
            ok = record("result packet", bound and result.get("status") == "SUCCESS" and sorted(result.get("changed_files") or []) == sorted(self.case.changed),
                        "the result belongs to this job and reports the one expected change" if bound else "the result does not belong to this job")
        except (OSError, ValueError, PacketValidationError, KeyError) as exc:
            record("result packet", False, f"the result packet could not be read ({type(exc).__name__})")
            return outcome
        if not ok:
            return outcome
        # the worker service reports the agent tool it launched; the controller compares it with the tool the job named (evidence only: a match never overrides another failed check)
        named = ((task.get("result_template") or {}).get("worker_configuration") or {}).get("agent_tool")
        reported = result.get(REPORTED_AGENT_TOOL_FIELD)
        keys = ("adapter_id", "version", "sha256")
        well_formed = isinstance(reported, dict) and set(reported) == set(keys) and all(isinstance(reported[key], str) for key in keys)
        same = well_formed and isinstance(named, dict) and all(reported[key] == named.get(key) for key in keys)
        named_prefix = str(named.get("sha256"))[:12] if isinstance(named, dict) else "none"
        reported_prefix = str(reported["sha256"])[:12] if well_formed else "none"
        if not record("agent tool", same, "the machine ran the agent tool the test job named" if same else
                      f"the machine did not report the agent tool the test job named (named {named_prefix}, reported {reported_prefix}); the test ran the wrong tool or did not say which"):
            return outcome
        # the bundle: one commit on the base, exactly the expected file, verified in the controller's own throwaway repository
        repo = self._directory(str(job["machine_id"]), str(job["job_id"])) / "repo"
        importer = QuarantineImporter(self.controller.git)
        try:
            header = parse_bundle_header(bundle_path)
            if header.prerequisites != (manifest.base_sha,) or len(header.refs) != 1 or header.refs[0][0] != manifest.candidate_sha:
                raise TransferRejected("BUNDLE_HEADER", "the bundle is not one commit on the base commit")
            importer.verify_bundle(repo, bundle_path)
            reference = safe_quarantine_ref(str(job["job_id"]))
            importer.import_to_quarantine(repo, bundle_path, source_ref=header.refs[0][1], quarantine_ref=reference, candidate_sha=str(manifest.candidate_sha))
            importer.check_candidate(repo, base_sha=manifest.base_sha, candidate_sha=str(manifest.candidate_sha), tree_sha=str(manifest.tree_sha),
                                     packet_files=list(self.case.changed), allowed_scope=list(self.case.write_scope), quarantine_ref=reference)
            record("change checked", True, "one commit on the base commit that changes exactly the expected file")
            outcome["candidate_sha"] = manifest.candidate_sha
        except (TransferRejected, subprocess.SubprocessError, OSError) as exc:
            record("change checked", False, str(exc))
            return outcome
        completed = self.controller.git._run_hardened(repo, "show", f"{manifest.candidate_sha}:{self.case.changed[0]}", check=False)
        content = completed.stdout.decode("utf-8", "replace") if completed.returncode == 0 else None
        failures = [item.failure(content) for item in self.case.assertions]
        failure = next((item for item in failures if item), None)
        record("the line is there", failure is None, failure or "the file ends with the exact line the job asked for")
        outcome["passed"] = failure is None
        return outcome
