"""Deterministic in-process stand-in for a remote machine adapter (tests only).

No network, no subprocess, no SSH: it models only what the MachineAdapter
protocol exposes, so reconciliation logic can be exercised without a real host.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from forgecommand.machines import (
    InspectResult, InspectState, LaunchReceipt, MachineContactError, ReadinessObservation,
)
from forgecommand.result_transfer import ResultManifest


@dataclass
class FakeRunner:
    dispatch_id: str
    session_id: str
    pid: int
    state: str = "RUNNING"  # RUNNING | EXITED | ABSENT
    evidence_digest: str | None = None
    proof: str | None = None


@dataclass
class FakeRemoteMachineAdapter:
    connected: dict[str, bool] = field(default_factory=dict)
    runners: dict[tuple[str, str], FakeRunner] = field(default_factory=dict)
    launches: list[tuple[str, str]] = field(default_factory=list)
    stops: list[tuple[str, str]] = field(default_factory=list)
    inspect_override: dict[tuple[str, str], InspectResult] = field(default_factory=dict)
    readiness_outcomes: dict[str, str] = field(default_factory=dict)
    fixed_pid: int | None = None
    fixed_session: str | None = None
    results: dict[tuple[str, str], "RemoteResult"] = field(default_factory=dict)
    fetches: list[tuple[str, str, str]] = field(default_factory=list)

    def _check(self, machine_id: str) -> None:
        if not self.connected.get(machine_id, True):
            raise MachineContactError(f"machine {machine_id} is not reachable")

    def disconnect(self, machine_id: str) -> None:
        self.connected[machine_id] = False

    def reconnect(self, machine_id: str) -> None:
        self.connected[machine_id] = True

    def readiness(self, machine_id: str) -> tuple[ReadinessObservation, ...]:
        self._check(machine_id)
        outcome = self.readiness_outcomes.get(machine_id, "READY")
        return tuple(ReadinessObservation(category, outcome, {"fake": True}) for category in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL"))

    def launch(self, machine_id: str, *, dispatch_id: str, runner_id: str, packet_digest: str) -> LaunchReceipt:
        self._check(machine_id)
        key = (machine_id, runner_id)
        existing = self.runners.get(key)
        if existing is not None:
            return LaunchReceipt(runner_id, existing.session_id, True, existing.pid)
        self.launches.append((machine_id, dispatch_id))
        pid = self.fixed_pid if self.fixed_pid is not None else 1000 + len(self.launches)
        session = self.fixed_session or f"session-{len(self.launches)}"
        self.runners[key] = FakeRunner(dispatch_id, session, pid)
        return LaunchReceipt(runner_id, session, False, pid)

    def inspect(self, machine_id: str, *, runner_id: str, dispatch_id: str) -> InspectResult:
        self._check(machine_id)
        override = self.inspect_override.get((machine_id, runner_id))
        if override is not None:
            return override
        runner = self.runners.get((machine_id, runner_id))
        if runner is None:
            return InspectResult(InspectState.UNKNOWN)
        if runner.state == "EXITED":
            result = self.results.get((machine_id, runner_id))
            # The EXITED evidence digest is sha256 of the canonical ResultManifest.
            default = result.manifest.digest if result is not None else hashlib.sha256(runner_id.encode()).hexdigest()
            return InspectResult(InspectState.EXITED, runner.evidence_digest or default)
        if runner.state == "ABSENT":
            return InspectResult(InspectState.ABSENT, None, runner.proof or "fake machine attests the runner is gone")
        return InspectResult(InspectState.RUNNING)

    def request_stop(self, machine_id: str, *, runner_id: str, dispatch_id: str) -> bool:
        self._check(machine_id)
        self.stops.append((machine_id, runner_id))
        runner = self.runners.get((machine_id, runner_id))
        if runner is not None and runner.state == "RUNNING":
            runner.state = "ABSENT"
            runner.proof = "stopped on request"
        return True


    # --- result transfer (describe + stream only; no push, ref, or cleanup method exists) ---
    def describe_result(self, machine_id: str, *, runner_id: str, dispatch_id: str):
        self._check(machine_id)
        result = self.results.get((machine_id, runner_id))
        if result is None:
            return None
        if result.manifest_after_fetches is not None and len([f for f in self.fetches if f[:2] == (machine_id, runner_id)]) > 0:
            return result.manifest_after_fetches
        return result.manifest

    def fetch_result_artifact(self, machine_id: str, *, runner_id: str, dispatch_id: str, artifact: str, sink, max_bytes: int) -> int:
        self._check(machine_id)
        result = self.results[(machine_id, runner_id)]
        self.fetches.append((machine_id, runner_id, artifact))
        data = result.packet_bytes if artifact == "packet" else result.bundle_bytes
        fault = result.fault if artifact == result.fault_artifact else None
        if fault == "corrupt":
            data = bytes([data[0] ^ 0xFF]) + data[1:]
        elif fault == "truncated":
            data = data[: max(1, len(data) // 2)]
        elif fault == "oversize":
            data = data + b"x" * 64
        elif fault == "oversize_unbounded":
            data = data + b"x" * (max_bytes + 4096)
        written = 0
        for start in range(0, len(data), 4096):
            chunk = data[start:start + 4096]
            sink.write(chunk)
            written += len(chunk)
            if fault == "drop" and written >= len(data) // 2:
                raise MachineContactError("connection dropped mid-transfer")
        if fault == "raise_after":
            raise MachineContactError("connection dropped after the last byte")
        return written


@dataclass
class RemoteResult:
    """What one fake remote runner holds: manifest, bundle bytes, packet bytes, and an optional fault."""
    manifest: ResultManifest
    bundle_bytes: bytes = b""
    packet_bytes: bytes = b""
    fault: str | None = None
    fault_artifact: str = "bundle"
    manifest_after_fetches: ResultManifest | None = None


_GIT_ENV = {
    "GIT_AUTHOR_NAME": "Remote", "GIT_AUTHOR_EMAIL": "remote@example.invalid",
    "GIT_COMMITTER_NAME": "Remote", "GIT_COMMITTER_EMAIL": "remote@example.invalid",
    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
}


class FakeRemoteRepository:
    """A real Git repository standing in for the remote machine's worktree (a clone of the controller checkout)."""

    def __init__(self, source: Path, directory: Path) -> None:
        self.path = directory
        subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(source), str(directory)], check=True, env={**os.environ, **_GIT_ENV})
        self.base = self.git("rev-parse", "HEAD")

    def git(self, *args: str, data: bytes | None = None) -> str:
        done = subprocess.run(["git", "-C", str(self.path), *args], check=True, capture_output=True, input=data, env={**os.environ, **_GIT_ENV})
        return done.stdout.decode().strip()

    def reset(self) -> None:
        self.git("checkout", "-q", "--detach", self.base)

    def commit(self, files: dict[str, str | None], message: str = "remote change") -> str:
        for name, body in files.items():
            target = self.path / name
            if body is None:
                self.git("rm", "-q", "-f", "--", name)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body)
            self.git("add", "--", name)
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def bundle_bytes(self, tip: str, *, prerequisite: str | None = None, extra_refs: tuple[str, ...] = ()) -> bytes:
        prerequisite = prerequisite or self.base
        self.git("branch", "-f", "result", tip)
        out = self.path.parent / f"{tip[:12]}-{len(extra_refs)}.bundle"
        out.unlink(missing_ok=True)
        refs = ["result"]
        for index, extra in enumerate(extra_refs):
            self.git("branch", "-f", f"extra{index}", extra)
            refs.append(f"extra{index}")
        self.git("bundle", "create", "-q", str(out), *refs, f"^{prerequisite}")
        return out.read_bytes()

    def result(self, tip: str | None, *, template: dict, changed: list[str], bundle: bytes | None = None,
               status: str = "SUCCESS", worktree_id: str = "remote-worktree-1", runner_id: str, dispatch_id: str,
               claim_commit: bool = False, packet_overrides: dict | None = None, **manifest_overrides) -> RemoteResult:
        """Assemble the packet, bundle, and normalized manifest for one finished runner."""
        packet = {**template, "status": status, "summary": "remote worker finished", "changed_files": changed,
                  "result_commit_sha": tip if (claim_commit and tip) else "", "completed_at": "2026-10-04T12:00:00+00:00",
                  **(packet_overrides or {})}
        packet_bytes = json.dumps(packet, sort_keys=True).encode()
        fields = dict(
            dispatch_id=dispatch_id, source_runner_id=runner_id, source_worktree_id=worktree_id,
            packet_sha256=hashlib.sha256(packet_bytes).hexdigest(), packet_bytes=len(packet_bytes), base_sha=self.base,
        )
        data = b""
        if tip is not None:
            data = bundle if bundle is not None else self.bundle_bytes(tip)
            fields.update(
                bundle_sha256=hashlib.sha256(data).hexdigest(), bundle_bytes=len(data), candidate_sha=tip,
                tree_sha=self.git("rev-parse", f"{tip}^{{tree}}"),
            )
        fields.update(manifest_overrides)
        return RemoteResult(ResultManifest(**fields), data, packet_bytes)


def manifest_object(machine_id: str = "remote-one", **overrides: object) -> dict[str, object]:
    """A valid canonical MachineManifest envelope with optional payload overrides."""
    from forgecommand.environment_contracts import payload_sha256

    payload: dict[str, object] = {
        "kind": "MachineManifest", "machine_id": machine_id, "display_name": "Remote One",
        "runtime_profile": {"transport": "remote-adapter", "endpoint_ref": None}, "enabled": True,
        "os": "linux", "arch": "x86_64", "trust_zone": "managed", "network_zone": "vpn-overlay",
        "egress_policy": "allowlist", "runtime_adapter_ids": ["omp-acp"],
        "repository_ids": ["example/forgecommand"], "toolchains": [{"name": "python", "version": "3.12"}],
        "cpu_cores": 8, "memory_mib": 16384, "gpu_count": 0, "configured_concurrency": 2,
        "credential_profiles": [], "capability_tags": ["general"],
    }
    payload.update(overrides)
    return {"schema_version": "1.0", "object_id": machine_id, "payload": payload, "payload_sha256": payload_sha256(payload)}
