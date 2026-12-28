"""FC-42: the default-suite checks around the opt-in Authentik proof (``tests/test_authentik_sign_in.py``).

These run everywhere and start nothing: they prove that the proof is skipped, with its one plain reason, when ``FORGECOMMAND_AUTHENTIK_TESTS`` is not set and when Docker is missing or its daemon
does not answer; that the pinned fixtures keep their rules (images by digest, loopback-only ports, no secret in the blueprint); and that the scratch controller can never be put on the live
controller's port.
"""
from __future__ import annotations

import importlib.util
import io
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests import authentik_world as world

EXACT_REASON = "set FORGECOMMAND_AUTHENTIK_TESTS=1 to start a throwaway Authentik in Docker (needs docker and, the first time, network to pull the pinned images)"
PROOF = Path(__file__).resolve().parent / "test_authentik_sign_in.py"


def answers(returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], returncode, "", "")


class SkipReasonTests(unittest.TestCase):
    def test_the_reason_is_the_one_the_contract_names(self) -> None:
        self.assertEqual(EXACT_REASON, world.SKIP_REASON)

    def test_without_the_variable_nothing_is_run_and_the_proof_is_skipped(self) -> None:
        calls: list[object] = []

        def which(name: str) -> str:
            calls.append(name)
            return "/usr/bin/docker"

        def run(*arguments: object, **_k: object) -> subprocess.CompletedProcess[str]:
            calls.append(arguments)
            return answers()

        for environ in ({}, {world.ENABLE_VARIABLE: ""}, {world.ENABLE_VARIABLE: "0"}, {world.ENABLE_VARIABLE: "yes"}):
            with self.subTest(environ=environ):
                self.assertEqual(EXACT_REASON, world.unavailable_reason(environ, which=which, run=run))
        self.assertEqual([], calls, "Docker is not even looked for when the variable is not set")

    def test_with_the_variable_but_no_docker_command_the_proof_is_skipped(self) -> None:
        self.assertEqual(EXACT_REASON, world.unavailable_reason({world.ENABLE_VARIABLE: "1"}, which=lambda _name: None, run=lambda *a, **k: answers()))

    def test_with_the_variable_but_a_daemon_that_does_not_answer_the_proof_is_skipped(self) -> None:
        def broken(*_a: object, **_k: object) -> subprocess.CompletedProcess[str]:
            return answers(1)

        def missing(*_a: object, **_k: object) -> subprocess.CompletedProcess[str]:
            raise FileNotFoundError("docker")

        def slow(*_a: object, **_k: object) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired("docker info", 30)

        for name, runner in (("exit 1", broken), ("not executable", missing), ("timeout", slow)):
            with self.subTest(name):
                self.assertEqual(EXACT_REASON, world.unavailable_reason({world.ENABLE_VARIABLE: "1"}, which=lambda _name: "/usr/bin/docker", run=runner))

    def test_with_the_variable_and_a_daemon_but_no_compose_plugin_the_proof_is_skipped(self) -> None:
        def run(command: list[str], **_k: object) -> subprocess.CompletedProcess[str]:
            return answers(1 if command[:2] == ["docker", "compose"] else 0)

        self.assertEqual(EXACT_REASON, world.unavailable_reason({world.ENABLE_VARIABLE: "1"}, which=lambda _name: "/usr/bin/docker", run=run))

    def test_with_the_variable_and_a_working_docker_the_proof_is_allowed(self) -> None:
        asked: list[list[str]] = []

        def run(command: list[str], **_k: object) -> subprocess.CompletedProcess[str]:
            asked.append(command)
            return answers()

        self.assertIsNone(world.unavailable_reason({world.ENABLE_VARIABLE: "1"}, which=lambda _name: "/usr/bin/docker", run=run))
        self.assertEqual([["docker", "info", "--format", "{{.ServerVersion}}"], ["docker", "compose", "version"]], asked)


class EveryTestIsSkippedTests(unittest.TestCase):
    """The proof module itself, loaded as a private copy under a controlled environment and run: every test is skipped, none errors, each with the exact reason."""

    def run_copy(self, environ: dict[str, str]) -> unittest.TestResult:
        spec = importlib.util.spec_from_file_location("fc42_proof_copy", PROOF)
        assert spec is not None and spec.loader is not None
        with patch.dict(os.environ, environ, clear=False):
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            suite = unittest.defaultTestLoader.loadTestsFromModule(module)
            self.assertGreaterEqual(suite.countTestCases(), 8)
            return unittest.TextTestRunner(stream=io.StringIO()).run(suite)

    def assert_all_skipped(self, result: unittest.TestResult) -> None:
        self.assertEqual(([], []), (result.errors, result.failures))
        self.assertEqual(result.testsRun, len(result.skipped))
        self.assertEqual({EXACT_REASON}, {reason for _test, reason in result.skipped})

    def test_without_the_variable(self) -> None:
        with patch.dict(os.environ):
            os.environ.pop(world.ENABLE_VARIABLE, None)
            self.assert_all_skipped(self.run_copy({}))

    def test_with_the_variable_and_no_docker_on_the_path(self) -> None:
        with tempfile.TemporaryDirectory() as empty:
            self.assert_all_skipped(self.run_copy({world.ENABLE_VARIABLE: "1", "PATH": empty}))


class BridgeModeTests(unittest.TestCase):
    """FC-G13-BRIDGE: a bridge-network controller container can reach the scratch issuer; the default (loopback) path is unchanged.  Nothing here starts Docker."""

    def stack(self, address: str | None) -> world.AuthentikStack:
        return world.AuthentikStack(Path(tempfile.mkdtemp(prefix="fc-bridge-test-")), "http://127.0.0.1:18766", port=18943, bridge_address=address)

    def test_the_default_stays_on_loopback_with_the_old_names(self) -> None:
        stack = self.stack(None)
        self.assertEqual("https://localhost:18943", stack.base)
        self.assertIsNone(stack.container_issuer)
        with patch.object(world.AuthentikStack, "compose", return_value=answers()) as compose, patch.object(world.AuthentikStack, "wait_until_ready"):
            stack.start()
        self.assertIsNotNone(compose)

    def test_bridge_mode_binds_the_gateway_only_and_names_host_docker_internal(self) -> None:
        stack = self.stack("172.17.0.1")
        self.assertEqual("https://172.17.0.1:18943", stack.base)
        self.assertEqual(f"https://host.docker.internal:18943/application/o/{world.SLUG}/", stack.container_issuer)
        seen: dict[str, str] = {}
        def fake(*_a: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
            seen.update(kwargs["env"])        # type: ignore[arg-type]
            return answers()
        with patch.object(subprocess, "run", fake):
            stack.compose("config")
        self.assertEqual("172.17.0.1", seen["FC42_AUTHENTIK_BIND"])
        self.assertNotEqual("0.0.0.0", seen["FC42_AUTHENTIK_BIND"])
        with patch.object(subprocess, "run", fake):
            self.stack(None).compose("config")
        self.assertEqual("127.0.0.1", seen["FC42_AUTHENTIK_BIND"])

    def test_the_certificate_names_the_gateway_and_host_docker_internal_only_in_bridge_mode(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is not installed")
        def names(address: str | None) -> str:
            stack = self.stack(address)
            stack.prepare()
            done = subprocess.run(["openssl", "x509", "-in", str(stack.mount / "certs" / "server.pem"), "-noout", "-ext", "subjectAltName"], capture_output=True, text=True, timeout=30)
            return done.stdout
        plain, bridge = names(None), names("172.17.0.1")
        self.assertNotIn("host.docker.internal", plain)
        for wanted in ("DNS:localhost", "IP Address:127.0.0.1"):
            self.assertIn(wanted, plain)
            self.assertIn(wanted, bridge)
        self.assertIn("DNS:host.docker.internal", bridge)
        self.assertIn("IP Address:172.17.0.1", bridge)

    def test_the_state_file_keeps_the_bridge_address_and_still_no_secret(self) -> None:
        stack = self.stack("172.17.0.1")
        path = stack.scratch / "stack.json"
        stack.save_state(path)
        again = world.AuthentikStack.load_state(path)
        self.assertEqual("172.17.0.1", again.bridge_address)
        self.assertNotIn(stack.client_secret, path.read_text(encoding="utf-8"))

    def test_the_gateway_is_read_from_docker_and_a_missing_answer_is_plain(self) -> None:
        self.assertEqual("172.17.0.1", world.bridge_gateway(lambda *_a, **_k: subprocess.CompletedProcess([], 0, "172.17.0.1 \n", "")))
        with self.assertRaises(RuntimeError):
            world.bridge_gateway(lambda *_a, **_k: subprocess.CompletedProcess([], 1, "", "no such network"))


class FixtureRuleTests(unittest.TestCase):
    compose = (world.FIXTURES / "compose.yaml").read_text(encoding="utf-8")
    blueprint = (world.FIXTURES / "blueprint.yaml").read_text(encoding="utf-8")

    def test_every_image_is_pinned_by_name_tag_and_digest(self) -> None:
        images = re.findall(r"^\s+image:\s*(\S+)\s*$", self.compose, re.MULTILINE)
        self.assertEqual(2, len(images), images)
        for image in images:
            with self.subTest(image):
                self.assertRegex(image, r"^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")
                self.assertNotIn("latest", image)
        self.assertIn(f"ghcr.io/goauthentik/server:{world.AUTHENTIK_VERSION}@sha256:", self.compose)

    def test_the_version_pinned_needs_no_redis_and_publishes_only_on_loopback(self) -> None:
        self.assertNotIn("redis", self.compose.lower())
        ports = re.findall(r"^\s+-\s*\"([^\"]*:\d+)\"\s*$", self.compose, re.MULTILINE)
        self.assertEqual(["${FC42_AUTHENTIK_BIND:-127.0.0.1}:${FC42_AUTHENTIK_PORT}:9443"], ports, "the only published port is Authentik's HTTPS, on 127.0.0.1 unless a bridge address is asked for")
        self.assertNotIn("0.0.0.0", self.compose)
        self.assertEqual(2, self.compose.count("forgecommand.test: fc42"), "the database and the shared Authentik block (server and worker) are labelled")

    def test_the_blueprint_holds_no_secret_and_creates_what_the_guide_asks_for(self) -> None:
        for variable in ("FC42_ALICE_PASSWORD", "FC42_BOB_PASSWORD", "FC42_CAROL_PASSWORD", "FC42_CLIENT_SECRET", "FC42_REDIRECT_URI"):
            self.assertRegex(self.blueprint, rf"!Env {variable}\b")
        self.assertNotRegex(self.blueprint, r"(?m)^\s*(client_secret|password):\s*(?!!Env)\S")
        for wanted in ("name: forge-admins", "name: forge-operators", "username: alice", "username: bob", "username: carol", "client_type: confidential", "grant_types: [authorization_code]",
                       "matching_mode: strict", "signing_key:", "default-provider-authorization-implicit-consent"):
            self.assertIn(wanted, self.blueprint)

    def test_the_scratch_controller_is_never_put_on_a_port_that_belongs_to_something_else(self) -> None:
        for port in ("8765", "8000"):
            with patch.dict(os.environ, {world.PORT_VARIABLE: port}), self.assertRaisesRegex(RuntimeError, "not one of"):
                world.controller_port()
        with patch.dict(os.environ, {world.PORT_VARIABLE: "8794"}):
            self.assertEqual(8794, world.controller_port())
        with patch.dict(os.environ, {world.PORT_VARIABLE: "not-a-port"}), self.assertRaises(RuntimeError):
            world.controller_port()
        for _ in range(20):
            self.assertNotIn(world.free_port(), world.NEVER_PORTS)


if __name__ == "__main__":
    unittest.main()
