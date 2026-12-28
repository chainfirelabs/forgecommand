"""Shared helpers for the deterministic final integrated validation (tests/test_final_validation.py).

Everything here composes existing fixtures and public interfaces: the machine
fixture with its fake remote adapter and a real Git repository standing in for
each remote worktree.  Nothing here patches Controller logic; the only doubles
are the ones the existing suites already use (the terminal pane layer, endpoint
health, the legacy reviewer router, and the fake machine adapter).
"""
from __future__ import annotations

import contextlib
import io
import json
import socket
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

from forgecommand import cli
from forgecommand.capabilities import CapabilityRequirement, select_capability
from forgecommand.database import utc_now
from forgecommand.intents import IntentService, local_principal
from forgecommand.structured_agents import StructuredReview
from tests import policy_helpers
from tests.fake_machine_adapter import FakeRemoteRepository
from tests.test_machine_dispatch import MachineFixture, REPOSITORY
from tests.job_world import LegacyReviewRouter
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID

# Arbitrary names on purpose: nothing in ForgeCommand may depend on them.
MOCK_REVIEW_PROVIDER = "ORBIT-GATEWAY"
MOCK_REVIEW_MODEL = "orbit-reviewer-9"

TABLE_COUNT_QUERIES = {
    "tasks": "SELECT COUNT(*) FROM tasks",
    "attempts": "SELECT COUNT(*) FROM attempts",
    "active_claims": "SELECT COUNT(*) FROM capability_claims WHERE state='ACTIVE'",
}


def run_cli(root: Path, *arguments: str) -> tuple[int, Any, str]:
    """Run the CLI in-process; return (exit code, parsed stdout JSON or raw text, stderr text)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(["--root", str(root), *arguments])
    text = out.getvalue()
    try:
        return code, json.loads(text), err.getvalue()
    except ValueError:
        return code, text, err.getvalue()


class NetworkGuard:
    """Fails (and records) any inet connect or name resolution while active; AF_UNIX stays allowed."""

    def __init__(self) -> None:
        self.attempts: list[str] = []
        self._patches: list[Any] = []

    def _refuse(self, label: str):
        def refuse(*args: Any, **kwargs: Any):
            self.attempts.append(f"{label}{args[:2]!r}")
            raise AssertionError(f"offline guard: controller code attempted {label}")
        return refuse

    def __enter__(self) -> "NetworkGuard":
        real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex
        guard = self

        def connect(sock: socket.socket, address: Any) -> Any:
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                guard.attempts.append(f"socket.connect{address!r}")
                raise AssertionError("offline guard: controller code attempted an inet connect")
            return real_connect(sock, address)

        def connect_ex(sock: socket.socket, address: Any) -> Any:
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                guard.attempts.append(f"socket.connect_ex{address!r}")
                raise AssertionError("offline guard: controller code attempted an inet connect")
            return real_connect_ex(sock, address)

        for target, replacement in (
            ("socket.create_connection", self._refuse("create_connection")),
            ("socket.getaddrinfo", self._refuse("getaddrinfo")),
            ("socket.gethostbyname", self._refuse("gethostbyname")),
            ("socket.socket.connect", connect), ("socket.socket.connect_ex", connect_ex),
        ):
            active = patch(target, replacement)
            active.start()
            self._patches.append(active)
        return self

    def __exit__(self, *exc: Any) -> None:
        for active in reversed(self._patches):
            active.stop()


class FinalWorld(MachineFixture):
    """A controller with the local machine plus remote-a and remote-b, each with its own fake remote worktree."""

    MACHINES = ("remote-a", "remote-b")

    def setUp(self) -> None:
        super().setUp()
        self.remote_repos: dict[str, FakeRemoteRepository] = {}

    # ------------------------------------------------------------------ topology
    def build_topology(self, *, concurrency: int = 4) -> None:
        self.onboard("remote-a", network_zone="vpn-overlay", configured_concurrency=concurrency)
        self.onboard("remote-b", network_zone="private-lan", configured_concurrency=concurrency)
        self.controller.refresh_capabilities()  # the local capabilities appear next to the two remote ones

    def prefer(self, machine_id: str) -> None:
        """Rank one machine's capabilities first (ordinary routing data; selection logic is untouched)."""
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET cost_rank=90")
            if machine_id == "local":
                connection.execute("UPDATE worker_capabilities SET cost_rank=0 WHERE capability_id=?", (PANE_ADAPTER_ID + ":local-small",))
            else:
                connection.execute("UPDATE worker_capabilities SET cost_rank=0 WHERE machine_id=?", (machine_id,))

    def dispatch_on(self, machine_id: str, name: str) -> tuple[str, dict]:
        self.prefer(machine_id)
        task_id = self.plan_task(name)
        self.prefer(machine_id)
        return task_id, self.controller.dispatch_task(task_id)

    def claims(self, state: str = "ACTIVE") -> list:
        return self.controller.db.query("SELECT * FROM capability_claims WHERE state=? ORDER BY claim_id", (state,))

    def claim_machines(self) -> list[str]:
        return sorted(row["machine_id"] for row in self.claims())

    def set_capacity_policy(self, *pools: dict, policy_id: str = "final-validation") -> None:
        body = {"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": policy_id, "pools": list(pools)}
        policy_helpers.write_and_import(self.controller, body)

    def eligibility(self, task_id: str) -> dict[str, tuple[str, ...]]:
        """Every capability's exclusion reasons for one planned task, as selection computes them."""
        body = json.loads(self.one("SELECT capability_requirement_json FROM plan_nodes WHERE task_id=?", (task_id,))["capability_requirement_json"])
        capabilities = self.controller._capabilities()
        selection = select_capability(capabilities, CapabilityRequirement.from_body(body), now=utc_now(), machines=self.controller._machine_snapshots(capabilities))
        return dict(selection.exclusions)

    def constrain(self, task_id: str, **machine: object) -> None:
        row = self.one("SELECT capability_requirement_json FROM plan_nodes WHERE task_id=?", (task_id,))
        body = json.loads(row["capability_requirement_json"])
        body["machine"] = machine
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE plan_nodes SET capability_requirement_json=? WHERE task_id=?", (json.dumps(body), task_id))

    def expire_machine(self, machine_id: str) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00' WHERE machine_id=?", (machine_id,))

    # ------------------------------------------------------------- remote results
    def remote_repo(self, machine_id: str) -> FakeRemoteRepository:
        if machine_id not in self.remote_repos:
            self.remote_repos[machine_id] = FakeRemoteRepository(self.repo, Path(self.temp.name) / f"remote-{machine_id}")
        return self.remote_repos[machine_id]

    def finish_remote(self, machine_id: str, receipt: dict, files: dict[str, str]) -> Any:
        """The remote worker commits in its own repository and exits; the controller learns only through the adapter."""
        repo = self.remote_repo(machine_id)
        repo.reset()
        attempt = self.one("SELECT task_packet_json,base_sha FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))
        template = json.loads(attempt["task_packet_json"])["result_template"]
        tip = repo.commit(files)
        result = repo.result(tip, template=template, changed=sorted(files), runner_id=receipt["runner_id"], dispatch_id=receipt["dispatch_id"])
        self.adapter.results[(machine_id, receipt["runner_id"])] = result
        self.adapter.runners[(machine_id, receipt["runner_id"])].state = "EXITED"
        return result

    def policy_mode(self, mode: str, *, policy_id: str = "final-validation-review") -> None:
        """Select a review policy mode by writing policy data (the same route the review-policy suite uses)."""
        rule = {"rule_id": "all-low-medium", "match": {"risk": ["LOW", "MEDIUM"]}, "mode": mode,
                "reviewer": {"role": "review", "min_tier": None, "independence": "SESSION" if mode == "SAME_MODEL_INDEPENDENT" else "MODEL"}
                if mode in {"SAME_MODEL_INDEPENDENT", "CROSS_MODEL"} else None, "on_unavailable": "ESCALATE_HUMAN"}
        body = self.controller.policy_body
        body.setdefault("review_policies", {})[policy_id] = {"schema_version": "1.0", "policy_id": policy_id, "version": "1", "rules": [rule]}
        body["profiles"][self.controller._repository_policy_profile(REPOSITORY)]["review_policy"] = policy_id

    def mock_reviewer(self, decision: str = "PASS") -> Mock:
        router = LegacyReviewRouter()
        router.legacy.return_value = (StructuredReview(decision, "bounded review of the controller-owned candidate", (), ()), MOCK_REVIEW_PROVIDER, MOCK_REVIEW_MODEL)
        self.controller.review_router = router
        return router

    def intent_service(self) -> tuple[IntentService, Any]:
        state_dir = Path(self.controller.settings.database).parent
        service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller)
        return service, local_principal(state_dir)

    def git_out(self, *args: str, cwd: Path | None = None) -> str:
        return subprocess.run(["git", "-C", str(cwd or self.repo), *args], check=True, capture_output=True, text=True).stdout.strip()

    def integrate_remote(self, machine_id: str, name: str, *, mode: str = "SAME_MODEL_INDEPENDENT") -> dict[str, Any]:
        """One remote task from dispatch to a human-gated simulated integration, through every ordinary gate."""
        controller = self.controller
        task_id, receipt = self.dispatch_on(machine_id, name)
        result = self.finish_remote(machine_id, receipt, {"feature.txt": f"{name} change\n"})
        self.assertEqual(1, len(controller.reconcile_remote_machines()["result_pending"]))
        transferred = controller.transfer_result(receipt["attempt_id"], actor="operator", reason=f"final validation transfer of {name}")
        self.assertEqual("VERIFIED", transferred["outcome"], transferred)
        self.policy_mode(mode)
        self.mock_reviewer()
        self.assertEqual("AUTOMATED_REVIEW", controller.verify_attempt(receipt["attempt_id"])["outcome"])
        self.assertEqual("PASS", controller.run_automated_review(receipt["attempt_id"])["outcome"])
        integrated = controller.integrate_task(task_id)
        self.assertEqual("SIMULATED", integrated["outcome"], integrated)
        return {"task_id": task_id, "receipt": receipt, "result": result, "integrated": integrated}
