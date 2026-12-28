from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any

from ..errors import RuntimeUnavailable


@dataclass(frozen=True)
class HerdrSnapshot:
    version: str
    protocol: int
    workspaces: tuple[dict[str, Any], ...]
    panes: tuple[dict[str, Any], ...]
    agents: tuple[dict[str, Any], ...]


class HerdrRuntime:
    MIN_PROTOCOL = 22

    def __init__(self, session: str, executable: str = "herdr"):
        self.session = session
        self.executable = executable

    def _run(self, *args: str, timeout: int = 10) -> str:
        if shutil.which(self.executable) is None:
            raise RuntimeUnavailable("Herdr executable not found")
        completed = subprocess.run(
            [self.executable, "--session", self.session, *args],
            text=True, capture_output=True, timeout=timeout,
        )
        if completed.returncode != 0:
            message = completed.stderr.strip() or completed.stdout.strip() or "unknown Herdr error"
            raise RuntimeUnavailable(message)
        return completed.stdout.strip()

    def health(self) -> dict[str, Any]:
        try:
            output = self._run("status", "server")
        except RuntimeUnavailable as exc:
            return {"healthy": False, "session": self.session, "reason": str(exc)}
        normalized = output.lower()
        if "not running" in normalized or "stopped" in normalized:
            return {
                "healthy": False,
                "session": self.session,
                "reason": output or "Herdr server is not running",
            }
        if "running" not in normalized:
            return {
                "healthy": False,
                "session": self.session,
                "reason": f"unrecognized Herdr status: {output}",
            }
        return {"healthy": True, "session": self.session, "status": output}

    def snapshot(self) -> HerdrSnapshot:
        raw = self._run("api", "snapshot")
        try:
            body = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeUnavailable("Herdr snapshot was not JSON") from exc
        result = body.get("result", body)
        snapshot = result.get("snapshot", result)
        protocol = int(snapshot.get("protocol", 0))
        if protocol < self.MIN_PROTOCOL:
            raise RuntimeUnavailable(f"Herdr protocol {protocol} is older than required {self.MIN_PROTOCOL}")
        return HerdrSnapshot(
            version=str(snapshot.get("version", "unknown")),
            protocol=protocol,
            workspaces=tuple(snapshot.get("workspaces", [])),
            panes=tuple(snapshot.get("panes", [])),
            agents=tuple(snapshot.get("agents", [])),
        )

    def list_agents(self) -> list[dict[str, Any]]:
        raw = self._run("agent", "list")
        body = json.loads(raw)
        result = body.get("result", body)
        return list(result.get("agents", []))

    def create_workspace(
        self, *, cwd: str, label: str, environment: dict[str, str] | None = None
    ) -> dict[str, Any]:
        arguments = ["workspace", "create", "--cwd", cwd, "--label", label, "--no-focus"]
        for key, value in sorted((environment or {}).items()):
            arguments.extend(("--env", f"{key}={value}"))
        raw = self._run(*arguments)
        return json.loads(raw)

    def start_omp(
        self, pane_id: str, *, name: str, arguments: list[str], timeout_ms: int = 30000
    ) -> dict[str, Any]:
        raw = self._run(
            "agent", "start", name, "--kind", "omp", "--pane", pane_id,
            "--timeout", str(timeout_ms), "--", *arguments,
            timeout=max(10, timeout_ms // 1000 + 5),
        )
        return json.loads(raw)

    def prompt_agent(self, pane_id: str, text: str) -> dict[str, Any]:
        raw = self._run("agent", "prompt", pane_id, text, timeout=15)
        return json.loads(raw)

    def close_workspace(self, workspace_id: str) -> dict[str, Any]:
        raw = self._run("workspace", "close", workspace_id, timeout=30)
        return json.loads(raw)
