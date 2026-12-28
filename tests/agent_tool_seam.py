"""FC-48c: how tests that start an ACP step stand in for "the qualified agent tool" without weakening the gate.

Dispatch runs ForgeCommand's own stored copy of the tool the qualification verdict names.  A test that does not exercise qualification stores the configured
program once (the real store: copied, hashed, read-only) and replaces the one controller seam that resolves the tool, so the launch still uses a stored copy and the
store's lookup still rehashes it.  The check itself (verdict -> tool -> store) is covered by ``tests.test_fc48c_dispatch_agent_tool``.
"""
from __future__ import annotations

from pathlib import Path

from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.runtime.agent_tool_store import AgentToolStore, StoredTool

STAND_IN_VERSION = "example-agent/0.0.0"


def store_agent_tool(controller, source: Path | None = None, *, version: str = STAND_IN_VERSION) -> StoredTool:
    """Copy ``source`` (default: the configured program) into the controller's own store and return the stored tool."""
    return AgentToolStore(controller.settings.root).store(Path(source or controller.settings.omp_executable), adapter_id=RUNTIME_ADAPTER_ID, version=version)


def stand_in_agent_tool(controller, source: Path | None = None, *, version: str = STAND_IN_VERSION) -> StoredTool:
    """Make ``controller`` resolve every verdict to the stored copy of ``source`` (looked up, and so rehashed, each time)."""
    stored = store_agent_tool(controller, source, version=version)
    controller._acp_agent_tool = lambda _verdict: AgentToolStore(controller.settings.root).lookup(stored.sha256)
    return stored


def stand_in_remote_agent_tool(controller, source: Path | None = None, *, sha256: str | None = None, version: str = STAND_IN_VERSION) -> None:
    """FC-48d1a: make ``controller`` name one agent tool for every remote ACP step: ``source``'s hash (read when each step is sent), else the fixed ``sha256`` given.

    Only the one seam that resolves the verdict's tool is replaced; the packet still carries the triple and the worker still checks its own copy against it."""
    import hashlib

    def named(_task_id, _packet):
        digest = hashlib.sha256(Path(source).read_bytes()).hexdigest() if source is not None else (sha256 or hashlib.sha256(b"example agent tool").hexdigest())
        return {"adapter_id": RUNTIME_ADAPTER_ID, "version": version, "sha256": digest}

    controller._remote_agent_tool = named


def accepts_any_record(_connection, _record, _manifest, _now) -> None:
    """FC-48f1: a test-only ``FleetLifecycle(dispatch_grade=...)`` seam for tests of the lifecycle itself (not of qualification semantics): every record is treated as dispatch-grade."""
    return None


def make_dispatch_grade(root: Path, payload: dict) -> dict:
    """FC-48f1: make a qualification payload one the controller at ``root`` accepts at activation (the default ACP transport): bound to the running build and naming a stand-in
    agent program whose stored copy is in the root's own store.  Returns ``payload`` (changed in place); the caller recomputes ``payload_sha256``."""
    from forgecommand.build_identity import controller_build
    program = Path(root).parent / "stand-in-agent-program"
    program.parent.mkdir(parents=True, exist_ok=True)
    program.write_bytes(b"#!/bin/sh\nexit 0\n")
    program.chmod(0o755)
    stored = AgentToolStore(Path(root)).store(program, adapter_id=RUNTIME_ADAPTER_ID, version=STAND_IN_VERSION)
    payload["controller_build"] = controller_build()
    payload["agent_tool"] = {"adapter_id": RUNTIME_ADAPTER_ID, "version": STAND_IN_VERSION, "sha256": stored.sha256}
    return payload
