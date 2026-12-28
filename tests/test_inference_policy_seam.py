"""H-05 h05d2c: every controller-side place that rebuilds an ``InferenceNetworkPolicy`` passes the trust root and the machine-grant seam.

A rebuilt policy that is not bound to the controller's state folder and given the grant check refuses machine (and pinned) TLS, so a place that rebuilds one
and then connects would refuse an endpoint the controller itself can reach.  One scan keeps a later rebuild site from forgetting; behaviour tests cover the two
sites this slice fixed (the supervisor's forwarder and the endpoint-setup observation).  No network, no live controller.
"""
from __future__ import annotations

import ast
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import model_change as mc
from forgecommand.config import Settings
from forgecommand.runtime.acp import ACPProtocolError
from forgecommand.inference_policy import InferenceNetworkPolicy
from forgecommand.runtime.acp import OMPACPLaunch
from forgecommand.runtime.acp_supervisor import forwarder_policy, _load_config
from tests.test_inference_network_policy import policy_body
from tests.test_setup_endpoint import World

SOURCE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
SERVER = "10.42.0.9"
PORT = 8443
MACHINE = "model-host"
POLICY_BODY = {"private_targets": ["10.42.0.0/16"], "tls": [{"address": SERVER, "port": PORT, "mode": "machine", "machine_id": MACHINE}]}

# (file relative to src/forgecommand, enclosing function) -> why a rebuild there needs no seam.
ALLOWED = {
    ("setup_endpoint.py", "_declared_tls_entry"): "looks up a tls entry in the policy as written; nothing connects",
    ("setup_endpoint.py", "_policy_after"): "validates the policy a draft would produce; nothing connects",
    ("setup_endpoint_network.py", "apply.check"): "compares the policy body the plan described with the one the controller loaded (to_body on both); nothing connects",
    ("setup_endpoint_tls.py", "apply.check"): "compares the policy body the plan described with the one the controller loaded (to_body on both); nothing connects",
    ("kube_config.py", "parse_config"): "validates the policy a cluster file would produce; nothing connects",
    ("worker/config.py", "WorkerConfig.policy"): "worker host: the one place the worker builds its policy; it binds its own folder (pinned trust files) but has no controller certificate authority or grant store, so machine TLS is refused by design",
    ("worker/pod.py", "_probe_policy"): "a pod: it binds its own folder (pinned trust files) as the worker does, but holds no controller certificate authority or grant store, and a cluster configuration allows no machine-mode entry",
    ("worker/selftest.py", "endpoint_reports"): "worker host: it has no controller certificate authority or grant store, so TLS is refused by design",
}


def _is_from_body(node: ast.AST) -> bool:
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "from_body"):
        return False
    target = node.func.value
    return (isinstance(target, ast.Name) and target.id == "InferenceNetworkPolicy") or (isinstance(target, ast.Attribute) and target.attr == "InferenceNetworkPolicy")


def _sites(tree: ast.AST) -> list[tuple[int, str, ast.AST | None]]:
    """(line, dotted enclosing function, the innermost enclosing function node) for every ``InferenceNetworkPolicy.from_body(`` call."""
    found: list[tuple[int, str, ast.AST | None]] = []

    def walk(node: ast.AST, names: list[str], function: ast.AST | None) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                walk(child, [*names, child.name], child)
            elif isinstance(child, ast.ClassDef):
                walk(child, [*names, child.name], function)
            else:
                if _is_from_body(child):
                    found.append((child.lineno, ".".join(names), function))  # type: ignore[attr-defined]
                walk(child, names, function)

    walk(tree, [], None)
    return found


def _calls(function: ast.AST | None, name: str) -> bool:
    return function is not None and any(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == name for node in ast.walk(function))


class EverySiteIsAccountedFor(unittest.TestCase):
    def test_each_rebuild_is_allowlisted_or_binds_the_trust_root_and_the_grant_check(self) -> None:
        problems: list[str] = []
        listed: set[tuple[str, str]] = set()
        scanned = 0
        for path in sorted(SOURCE.rglob("*.py")):
            relative = path.relative_to(SOURCE).as_posix()
            for line, function, node in _sites(ast.parse(path.read_text(encoding="utf-8"))):
                scanned += 1
                if (relative, function) in ALLOWED:
                    listed.add((relative, function))
                elif not (_calls(node, "bound_to") and _calls(node, "with_grant_check")):
                    problems.append(f"{relative}:{line} (in {function or 'module level'}) rebuilds an InferenceNetworkPolicy without .bound_to(state folder) and "
                                    ".with_grant_check(active_grant_check(...)) in the same function, so machine and pinned TLS would be refused there. Add both "
                                    "(see config.py), or, if nothing there connects or it runs on a worker host, add the place to ALLOWED in this test with the reason.")
        self.assertEqual([], problems)
        self.assertGreaterEqual(scanned, 9, "the scan found fewer sites than expected; it may be matching the wrong thing")
        self.assertEqual(set(ALLOWED), listed, "an ALLOWED entry no longer matches a rebuild site; remove it")


class SupervisorForwarderPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.socket = self.root / "inf.sock"

    def bridge(self, *, bound: bool, urls: dict[str, str] | None = None) -> dict:
        policy = InferenceNetworkPolicy.from_body(policy_body(tls=POLICY_BODY["tls"]))
        return OMPACPLaunch.inference_bridge("http://models.example.svc:8000", self.socket, policy.bound_to(self.state) if bound else policy, urls)

    def test_a_bridge_with_a_state_root_rebuilds_the_bound_policy_and_the_grant_seam(self) -> None:
        forward = self.bridge(bound=True, urls={"front": f"https://{SERVER}:{PORT}/v1"})
        self.assertEqual(str(self.state), forward["state_root"])
        policy = forwarder_policy(json.loads(json.dumps(forward)))
        self.assertEqual(self.state, policy.state_root)
        self.assertIsNotNone(policy.grant_check)
        self.assertIsNotNone(policy.tls_entry(SERVER, PORT))

    def test_the_rebuilt_seam_reads_the_controller_database_and_the_forwarded_endpoint(self) -> None:
        database = self.state / "controller.sqlite3"
        connection = sqlite3.connect(database)
        connection.execute("CREATE TABLE machine_telemetry_grants (grant_id TEXT PRIMARY KEY, machine_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, "
                           "granted_at TEXT NOT NULL, expires_at TEXT NOT NULL, ended_at TEXT)")
        connection.execute("INSERT INTO machine_telemetry_grants VALUES('grant-1',?,'front','2020-01-01T00:00:00+00:00','2999-01-01T00:00:00+00:00',NULL)", (MACHINE,))
        connection.commit()
        connection.close()
        known = forwarder_policy(self.bridge(bound=True, urls={"front": f"https://{SERVER}:{PORT}/v1"}))
        self.assertEqual("grant-1", known.grant_check(MACHINE, SERVER, PORT))           # type: ignore[misc]
        unknown = forwarder_policy(self.bridge(bound=True, urls={}))
        self.assertIsNone(unknown.grant_check(MACHINE, SERVER, PORT))                    # type: ignore[misc]  # no endpoint map, so no grant: fail closed

    def test_a_bridge_without_a_state_root_stays_unbound_with_no_seam(self) -> None:
        forward = self.bridge(bound=False)
        self.assertNotIn("state_root", forward)
        self.assertNotIn("endpoint_urls", forward)
        policy = forwarder_policy(forward)
        self.assertIsNone(policy.state_root)
        self.assertIsNone(policy.grant_check)

    def test_the_supervisor_refuses_a_malformed_trust_root(self) -> None:
        base = {"socket_path": str(self.socket), "upstream_host": SERVER, "upstream_port": 8000, "network_policy": policy_body(tls=POLICY_BODY["tls"])}

        def write(forward: object) -> Path:
            path = self.root / "supervisor.json"
            body = {key: "x" for key in ("runner_id", "database", "token_path", "control_socket_path", "prompt", "worktree", "worker_identity",
                                         "model_identity", "omp_executable", "omp_version", "agent_tool_sha256")}
            body.update({"launch_arguments": ["a"], "launch_environment": {}, "task_packet": {}, "inference_forward": forward})
            path.unlink(missing_ok=True)
            path.write_text(json.dumps(body))
            os.chmod(path, 0o600)
            return path

        good = {**base, "state_root": str(self.state), "endpoint_urls": {"front": "https://10.42.0.9:8443/v1"}}
        self.assertEqual(good, _load_config(write(good))["inference_forward"])
        for label, bad in (("relative root", {**good, "state_root": "state"}), ("non-string root", {**good, "state_root": 5}), ("no map", {key: value for key, value in good.items() if key != "endpoint_urls"}),
                           ("map not a dict", {**good, "endpoint_urls": ["front"]}), ("non-string url", {**good, "endpoint_urls": {"front": 1}}),
                           ("root without a policy", {key: value for key, value in good.items() if key != "network_policy"})):
            with self.subTest(label), self.assertRaises(ACPProtocolError):
                _load_config(write(bad))


class SetupEndpointObservation(World):
    def observed_policy(self, *words: str) -> InferenceNetworkPolicy:
        seen: list[InferenceNetworkPolicy | None] = []
        real = mc.observe

        def spy(endpoint, sources, seams, **kwargs):  # type: ignore[no-untyped-def]
            seen.append(kwargs.get("policy"))
            return real(endpoint, sources, seams, **kwargs)

        with patch.object(mc, "observe", spy):
            status, plan = self.add(*words, "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual(1, len(seen))
        policy = seen[0]
        assert policy is not None
        return policy

    def test_the_observation_policy_is_bound_to_the_state_folder_and_carries_the_grant_seam(self) -> None:
        policy = self.observed_policy("lan-model", "http://192.168.50.10:8000/v1", "--private-target", "192.168.50.10",
                                      "--plain-http-statement", "I accept unencrypted traffic to this server on my own network")
        self.assertEqual(Path(Settings.from_root(self.root).database).parent, policy.state_root)
        self.assertIsNotNone(policy.grant_check)

    def test_the_seam_knows_the_draft_and_the_existing_endpoints(self) -> None:
        body = self.body()
        body["inference_network_policy"] = POLICY_BODY
        self.write(body)
        state = Path(Settings.from_root(self.root).database).parent
        state.mkdir(parents=True)
        connection = sqlite3.connect(state / "controller.sqlite3")
        connection.execute("CREATE TABLE machine_telemetry_grants (grant_id TEXT PRIMARY KEY, machine_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, "
                           "granted_at TEXT NOT NULL, expires_at TEXT NOT NULL, ended_at TEXT)")
        connection.execute("INSERT INTO machine_telemetry_grants VALUES('grant-1',?,'front','2020-01-01T00:00:00+00:00','2999-01-01T00:00:00+00:00',NULL)", (MACHINE,))
        connection.commit()
        connection.close()
        policy = self.observed_policy("front", f"https://{SERVER}:{PORT}/v1")
        self.assertEqual(state, policy.state_root)
        self.assertEqual("grant-1", policy.grant_check(MACHINE, SERVER, PORT))          # type: ignore[misc]


if __name__ == "__main__":
    unittest.main()
