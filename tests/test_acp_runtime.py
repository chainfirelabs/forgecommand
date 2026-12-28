import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from forgecommand.database import Database
from forgecommand.errors import PacketValidationError, PolicyBlocked, ValidationFailure, WriteScopeViolation
from forgecommand.runtime.acp import (
    ACPCallbackRejected,
    ACPMessageValidator,
    ACPStreamDriver,
    ACPProcessRunner,
    ACPCallbackDispatcher,
    ACPSessionMediator,
    ACPProtocolError,
    BubblewrapCommand,
    CommandPolicy,
    OMPACPLaunch,
    normalize_omp_terminal_command,
    WorkspaceFiles,
    RuntimeRunStore,
    BubblewrapTerminalExecutor,
    process_identity,
    publish_omp_acp_model_catalog,
    publish_result_packet,
    sha256,
    write_omp_acp_configuration,
)
from forgecommand.runtime.acp_supervisor import _agent_prompt
from forgecommand.runtime.workspace_view import WorkspaceView, remove_view
from forgecommand.runtime.workspace_view import WorkspaceView, remove_view


from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.assume_qualified_dispatch()  # D-013: these tests are not about qualification


class ACPRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.worktree = self.root / "worktree"
        (self.worktree / "src").mkdir(parents=True)
        self.policy = CommandPolicy(
            worktree=self.worktree,
            required_checks=("python3 -m unittest discover -s tests -q",),
            write_scope=("src/**",),
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_command_policy_is_direct_allowlist(self):
        check = self.policy.validate("/usr/bin/python3", ("-m", "unittest", "discover", "-s", "tests", "-q"), self.worktree)
        self.assertEqual(check.kind, "required-check")
        executable, arguments = normalize_omp_terminal_command(
            "git status --porcelain", None, arguments_present=False,
        )
        status = self.policy.validate(executable, arguments, self.worktree)
        self.assertEqual(status.kind, "git-inspect")
        self.assertEqual(status.arguments, ("status", "--porcelain"))
        for altered_status in (
            ("status", "--porcelain=v2"),
            ("status", "--porcelain", "--branch"),
            ("status", "--short", "--branch"),
        ):
            with self.assertRaisesRegex(PolicyBlocked, "unsupported read-only Git status form"):
                self.policy.validate("/usr/bin/git", altered_status, self.worktree)
        with self.assertRaises(PolicyBlocked):
            self.policy.validate("/usr/bin/git", ("add", "--", "src/a.py"), self.worktree)
        with self.assertRaises(PolicyBlocked):
            self.policy.validate("/usr/bin/git", ("commit", "--no-verify", "-m", "bounded change"), self.worktree)
        with self.assertRaises(PolicyBlocked):
            self.policy.validate("/usr/bin/git", ("add", "--", "README.md"), self.worktree)
        with self.assertRaises(PolicyBlocked):
            self.policy.validate("/bin/sh", ("-c", "git status"), self.worktree)
        with self.assertRaises(PolicyBlocked):
            self.policy.validate("/usr/bin/git", ("push",), self.worktree)
        with self.assertRaises(PolicyBlocked):
            self.policy.validate("/usr/bin/python3", ("-c", "print(1)"), self.worktree)

    def test_direct_unittest_targets_are_exactly_bound_and_fail_closed(self):
        check = "python3 -m unittest tests/test_tiny.py"
        policy = CommandPolicy(worktree=self.worktree, required_checks=(check,), write_scope=("src/**",))
        direct = policy.validate("/usr/bin/python3", ("-m", "unittest", "tests/test_tiny.py"), self.worktree)
        self.assertEqual(direct.executable, "/usr/bin/python3")
        self.assertEqual(direct.arguments, ("-m", "unittest", "tests/test_tiny.py"))
        # Dotted module targets stay constrained to conventional test-module
        # names, but still require their own immutable required-check string.
        dotted = "python3 -m unittest tests.unit.test_tiny"
        dotted_policy = CommandPolicy(worktree=self.worktree, required_checks=(dotted,), write_scope=("src/**",))
        self.assertEqual(
            dotted_policy.validate("python3", ("-m", "unittest", "tests.unit.test_tiny"), self.worktree).kind,
            "required-check",
        )
        executable, arguments = normalize_omp_terminal_command(
            "/usr/bin/bash", ["-l", "-c", check], arguments_present=True,
        )
        self.assertEqual(policy.validate(executable, arguments, self.worktree).arguments, ("-m", "unittest", "tests/test_tiny.py"))
        wrapper = "env PYTHONPATH=src python3 -m unittest tests/test_tiny.py"
        wrapper_policy = CommandPolicy(worktree=self.worktree, required_checks=(wrapper,), write_scope=("src/**",))
        executable, arguments = normalize_omp_terminal_command(wrapper, None, arguments_present=False)
        self.assertEqual(wrapper_policy.validate(executable, arguments, self.worktree).executable, "/usr/bin/env")
        for target in (
            "", "-q", "/tmp/test_tiny.py", "../tests/test_tiny.py", "tests/../test_tiny.py",
            "tests//test_tiny.py", "src/test_tiny.py", "script.py", "os", "tests.test_tiny.TestCase",
            "tests/test_tiny.py;date", "tests\\test_tiny.py",
        ):
            with self.subTest(target=target), self.assertRaises(PolicyBlocked):
                policy.validate("python3", ("-m", "unittest", target), self.worktree)
        for arguments in (
            ("-m", "unittest", "discover"),
            ("-m", "unittest", "tests/test_tiny.py", "--failfast"),
            ("-m", "unittest", "tests/test_tiny.py", "-q"),
            ("-m", "unittest", "tests/test_tiny.py", "src/test_other.py"),
        ):
            with self.subTest(arguments=arguments), self.assertRaises(PolicyBlocked):
                policy.validate("python3", arguments, self.worktree)
        with self.assertRaises(PolicyBlocked):
            self.policy.validate("python3", ("-m", "unittest", "tests/test_tiny.py"), self.worktree)

    def test_env_pythonpath_required_check_imports_the_worktree_package(self):
        """The exact no-change check can import src-layout code without a shell."""
        package = self.worktree / "src" / "forgecommand"
        package.mkdir()
        (package / "__init__.py").write_text("VALUE = 'bounded'\n", encoding="utf-8")
        tests = self.worktree / "tests"
        tests.mkdir()
        (tests / "test_import.py").write_text(
            "import unittest\nfrom forgecommand import VALUE\n"
            "class ImportTest(unittest.TestCase):\n"
            "    def test_value(self): self.assertEqual(VALUE, 'bounded')\n",
            encoding="utf-8",
        )
        check = "env PYTHONPATH=src python3 -m unittest discover -s tests -q"
        policy = CommandPolicy(
            worktree=self.worktree, required_checks=(check,), write_scope=("src/**",),
        )
        executable, arguments = normalize_omp_terminal_command(check, None, arguments_present=False)
        spec = policy.validate(executable, arguments, self.worktree)
        self.assertEqual(spec.executable, "/usr/bin/env")
        self.assertEqual(spec.arguments[0], "PYTHONPATH=src")
        self.assertEqual(spec.arguments[1], "/usr/bin/python3")
        command = BubblewrapCommand.for_command(spec=spec, worktree=self.worktree)
        self.assertIn("--unshare-net", command.arguments)
        self.assertNotIn("/bin/sh", command.arguments)
        completed = subprocess.run(
            [spec.executable, *spec.arguments], cwd=self.worktree, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
            env={"PATH": "/usr/bin:/bin", "HOME": str(self.root)},
        )
        self.assertEqual(completed.returncode, 0, completed.stdout)
        with self.assertRaises(PolicyBlocked):
            policy.validate("env", ("PYTHONPATH=src", "python", "-m", "unittest", "discover", "-s", "tests", "-q"), self.worktree)

    def test_omp_terminal_string_is_split_once_then_checked_as_direct_argv(self):
        executable, arguments = normalize_omp_terminal_command(
            "python3 -m unittest discover -s tests -q", None, arguments_present=False,
        )
        spec = self.policy.validate(executable, arguments, self.worktree)
        self.assertEqual(spec.executable, "/usr/bin/python3")
        self.assertEqual(spec.arguments, ("-m", "unittest", "discover", "-s", "tests", "-q"))
        executable, arguments = normalize_omp_terminal_command(
            "python3 -m unittest discover -s tests -q 2>&1; echo EXIT:$?", None, arguments_present=False,
        )
        with self.assertRaises(PolicyBlocked):
            self.policy.validate(executable, arguments, self.worktree)

    def test_omp_exact_bash_wrapper_is_unwrapped_before_direct_argv_validation(self):
        executable, arguments = normalize_omp_terminal_command(
            "/usr/bin/bash", ["-l", "-c", "python3 -m unittest discover -s tests -q"],
            arguments_present=True,
        )
        spec = self.policy.validate(executable, arguments, self.worktree)
        self.assertEqual(spec.executable, "/usr/bin/python3")
        self.assertEqual(spec.arguments, ("-m", "unittest", "discover", "-s", "tests", "-q"))
        for command, wrapper_arguments in (
            ("bash", ["-l", "-c", "python3 -m unittest discover -s tests -q"]),
            ("/usr/bin/bash", ["-c", "python3 -m unittest discover -s tests -q"]),
            ("/usr/bin/bash", ["-l", "-c", "python3 -m unittest discover -s tests -q; date -u"]),
            ("/usr/bin/bash", ["-l", "-c", "date -u"]),
        ):
            with self.assertRaises((ACPProtocolError, PolicyBlocked)):
                executable, parsed = normalize_omp_terminal_command(
                    command, wrapper_arguments, arguments_present=True,
                )
                self.policy.validate(executable, parsed, self.worktree)

    def test_acp_fixture_manifest_covers_essential_beta_cases(self):
        fixture = json.loads((Path(__file__).parent / "fixtures" / "beta_2" / "acp-scenarios.json").read_text(encoding="utf-8"))
        self.assertEqual(fixture["schema_version"], "1.0")
        scenarios = {item["id"]: item for item in fixture["scenarios"]}
        self.assertTrue({
            "normal-no-change", "bounded-edit", "out-of-scope-write", "arbitrary-command",
            "timeout", "cancellation", "malformed-permission", "malformed-result",
            "missing-result", "orphaned-runner-after-restart",
        } <= scenarios.keys())
        self.assertEqual(scenarios["out-of-scope-write"]["expected"], "cancelled")
        self.assertEqual(scenarios["orphaned-runner-after-restart"]["expected"], "protect_or_reconcile")

    def test_bubblewrap_always_unshares_network_and_never_uses_shell(self):
        spec = self.policy.validate(
            "/usr/bin/python3", ("-m", "unittest", "discover", "-s", "tests", "-q"), self.worktree,
        )
        command = BubblewrapCommand.for_command(spec=spec, worktree=self.worktree)
        self.assertIn("--unshare-net", command.arguments)
        self.assertIn("--new-session", command.arguments)
        self.assertNotIn("/bin/sh", command.arguments)
        self.assertIn("--ro-bind", command.arguments)

    def test_terminal_python_check_has_only_read_only_loader_aliases(self):
        """The approved Python check can resolve its ELF loader without a shell or host home."""
        spec = self.policy.validate(
            "/usr/bin/python3", ("-m", "unittest", "discover", "-s", "tests", "-q"), self.worktree,
        )
        command = BubblewrapCommand.for_command(spec=spec, worktree=self.worktree)
        triples = set(zip(command.arguments, command.arguments[1:], command.arguments[2:]))
        self.assertIn(("--symlink", "usr/lib", "/lib"), triples)
        self.assertIn(("--symlink", "usr/lib64", "/lib64"), triples)
        self.assertIn("--unshare-net", command.arguments)
        self.assertNotIn("/bin/sh", command.arguments)
        with self.assertRaises(PolicyBlocked):
            self.policy.validate("which", ("python3",), self.worktree)

    def test_compileall_redirects_bytecode_to_private_sandbox_cache(self):
        """A read-only required-check worktree never receives ``__pycache__``."""
        source = self.worktree / "checked.py"
        source.write_text("VALUE = 'checked'\n", encoding="utf-8")
        check = "python3 -m compileall -q checked.py"
        policy = CommandPolicy(
            worktree=self.worktree, required_checks=(check,), write_scope=(),
        )
        executable, arguments = normalize_omp_terminal_command(
            check, None, arguments_present=False,
        )
        command = BubblewrapCommand.for_command(
            spec=policy.validate(executable, arguments, self.worktree), worktree=self.worktree,
        )
        cache_index = command.arguments.index("PYTHONPYCACHEPREFIX")
        self.assertEqual(command.arguments[cache_index - 1:cache_index + 2], ("--setenv", "PYTHONPYCACHEPREFIX", "/tmp/pycache"))

        cache = self.root / "private-cache"
        completed = subprocess.run(
            ["/usr/bin/python3", "-m", "compileall", "-q", "checked.py"], cwd=self.worktree,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
            env={
                "PATH": "/usr/bin:/bin", "HOME": str(self.root), "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8", "PYTHONPYCACHEPREFIX": str(cache),
            },
        )
        self.assertEqual(completed.returncode, 0, completed.stdout)
        self.assertFalse((self.worktree / "__pycache__").exists())
        self.assertTrue(cache.exists())

    def test_omp_acp_launch_isolated_and_never_enables_broad_approval(self):
        (self.worktree / "src" / "visible.py").write_text("visible\n", encoding="utf-8")
        (self.worktree / "private.txt").write_text("private\n", encoding="utf-8")
        omp = self.root / "omp"
        omp.write_text("binary", encoding="utf-8")
        launch = OMPACPLaunch.build(
            omp_executable=omp, worktree=self.worktree, configuration_root=self.root,
            state_dir=self.root / "state", model_identity="example-provider/example-model-a", runtime_limit=60,
            read_scope=("src/**",), inference_url="http://127.0.0.1:8001/v1", forwarder_socket=self.root / "inference.sock",
            workspace_view=self.root / "views" / "view-launch",
        )
        self.assertIn("acp", launch.arguments)
        self.assertIn("--approval-mode", launch.arguments)
        self.assertNotIn("yolo", launch.arguments)
        self.assertNotIn("--auto-approve", launch.arguments)
        self.assertIn("--no-extensions", launch.arguments)
        self.assertIn("--no-skills", launch.arguments)
        triples = set(zip(launch.arguments, launch.arguments[1:], launch.arguments[2:]))
        view = self.root / "views" / "view-launch"
        # F-076: /workspace is ONE read-only mount of a controller-owned directory (never the worktree, never per-file mounts).
        self.assertIn(("--ro-bind", str(view.resolve()), "/workspace"), triples)
        self.assertNotIn(("--bind", str(view.resolve()), "/workspace"), triples)
        self.assertEqual(str(view.resolve()), launch.workspace_view)
        self.assertEqual("visible\n", (view / "src" / "visible.py").read_text(encoding="utf-8"))
        self.assertFalse((view / "private.txt").exists())
        # OMP is dynamically linked.  These aliases expose only the loader
        # paths already contained in the read-only /usr mount; they are not
        # broader filesystem mounts.
        lib = launch.arguments.index("/lib")
        self.assertEqual(launch.arguments[lib - 2:lib + 1], ("--symlink", "usr/lib", "/lib"))
        lib64 = launch.arguments.index("/lib64")
        self.assertEqual(launch.arguments[lib64 - 2:lib64 + 1], ("--symlink", "usr/lib64", "/lib64"))
        self.assertNotIn(str(self.worktree), launch.arguments)
        self.assertNotIn(str(self.worktree / "src" / "visible.py"), launch.arguments)
        self.assertNotIn(str(self.worktree / "private.txt"), launch.arguments)

    def test_per_run_configuration_contains_only_loopback_local_provider(self):
        config = write_omp_acp_configuration(
            root=self.root / "generated-config", model_identity="example-provider/example-model",
            inference_url="http://127.0.0.1:8001/v1",
            supports_developer_role=True, supports_multiple_system_messages=True,
            context_capacity=262144, max_output_tokens=16384,
            required_checks=("python3 -m unittest discover -s tests -q",), agent_version="omp/18.0.6",
        )
        body = (config / "models.yml").read_text(encoding="utf-8") + (config / "base.yml").read_text(encoding="utf-8")
        self.assertIn("example-provider", body)
        self.assertIn("supportsDeveloperRole: true", body)
        self.assertIn("supportsMultipleSystemMessages: true", body)
        self.assertIn("contextWindow: 262144", body)
        self.assertIn("maxTokens: 16384", body)
        self.assertIn("baseUrl: http://127.0.0.1:8001/v1", body)
        self.assertIn("models:", body)
        self.assertIn("- id: example-model", body)
        self.assertNotIn("modelOverrides", body)
        self.assertNotIn("discovery:", body)
        self.assertIn('match: "python3 -m unittest discover -s tests -q"', body)
        # OMP 18 routes a matching check through the ACP client only when the
        # generated per-run catalog carries this exact, narrow rule.  It is a
        # tool-policy bridge, not a shell grant: the controller still answers
        # `session/request_permission` and mediates `terminal/create`.
        self.assertIn("bash:\n  patterns:\n    - match: \"python3 -m unittest discover -s tests -q\"\n      approval: allow", body)
        self.assertIn("    bash: prompt", body)
        # R18: from release 18.11.0 the agent program honours that rule before
        # it asks the client, so a newer release gets no pre-allowed command.
        newer = write_omp_acp_configuration(
            root=self.root / "generated-config-newer", model_identity="example-provider/example-model",
            inference_url="http://127.0.0.1:8001/v1",
            supports_developer_role=True, supports_multiple_system_messages=True,
            context_capacity=262144, max_output_tokens=16384,
            required_checks=("python3 -m unittest discover -s tests -q",), agent_version="omp/19.4.0",
        )
        newer_base = (newer / "base.yml").read_text(encoding="utf-8")
        self.assertNotIn("match: \"python3 -m unittest discover -s tests -q\"", newer_base)
        self.assertNotIn("bash:\n  patterns:", newer_base)
        self.assertIn("    bash: prompt", newer_base)
        # OMP 18 reaches its advertised ACP fs/write_text_file bridge only
        # after this narrow tool-level allow. It is not a workspace grant: the
        # controller mints and consumes one exact approval in that callback.
        self.assertIn("    edit: allow", body)
        self.assertIn("    write: allow", body)
        self.assertIn("  approvalMode: always-ask", body)
        self.assertNotIn("    write: prompt", body)
        self.assertNotIn("match: \"date -u\"", body)
        self.assertNotIn("example-provider-other", body)
        self.assertNotIn("auto-approve", body)
        self.assertEqual((config / "base.yml").stat().st_mode & 0o777, 0o600)
        state = self.root / "generated-state"
        state.mkdir(mode=0o700)
        published = publish_omp_acp_model_catalog(configuration_root=config, state_dir=state)
        self.assertEqual(published, sha256((config / "models.yml").read_bytes()))
        self.assertEqual((state / "models.yml").read_bytes(), (config / "models.yml").read_bytes())
        self.assertEqual((state / "models.yml").stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            publish_omp_acp_model_catalog(configuration_root=config, state_dir=state)
        origin_config = write_omp_acp_configuration(
            root=self.root / "generated-origin-config", model_identity="example-provider/example-model",
            inference_url="http://127.0.0.1:8001", supports_developer_role=True,
            supports_multiple_system_messages=True, context_capacity=262144, max_output_tokens=16384,
            required_checks=(),
        )
        self.assertIn(
            "baseUrl: http://127.0.0.1:8001/v1",
            (origin_config / "models.yml").read_text(encoding="utf-8"),
        )
        with self.assertRaises(PolicyBlocked):
            write_omp_acp_configuration(
                root=self.root / "bad-config", model_identity="example-provider/example-model-a",
                inference_url="https://not-loopback.invalid/v1", supports_developer_role=True,
                supports_multiple_system_messages=True, context_capacity=262144, max_output_tokens=16384,
                required_checks=(),
            )
        with self.assertRaises(PolicyBlocked):
            write_omp_acp_configuration(
                root=self.root / "bad-path-config", model_identity="example-provider/example-model-a",
                inference_url="http://127.0.0.1:8001/not-openai", supports_developer_role=True,
                supports_multiple_system_messages=True, context_capacity=262144, max_output_tokens=16384,
                required_checks=(),
            )
        with self.assertRaises(PolicyBlocked):
            write_omp_acp_configuration(
                root=self.root / "bad-check-config", model_identity="example-provider/example-model-a",
                inference_url="http://127.0.0.1:8001", supports_developer_role=True,
                supports_multiple_system_messages=True, context_capacity=262144, max_output_tokens=16384,
                required_checks=("date -u",),
            )

    def test_omp_configuration_keeps_the_exact_pythonpath_check_mediated(self):
        check = "env PYTHONPATH=src python3 -m unittest discover -s tests -q"
        config = write_omp_acp_configuration(
            root=self.root / "pythonpath-config", model_identity="example-provider/example-model-a",
            inference_url="http://127.0.0.1:8001", supports_developer_role=True,
            supports_multiple_system_messages=True, context_capacity=262144, max_output_tokens=16384,
            required_checks=(check,), agent_version="omp/18.0.6",
        )
        base = (config / "base.yml").read_text(encoding="utf-8")
        self.assertIn(f'match: "{check}"', base)
        self.assertIn("approvalMode: always-ask", base)
        self.assertNotIn("auto-approve", base)

    def test_omp_configuration_keeps_exact_direct_unittest_target_mediated(self):
        check = "python3 -m unittest tests/test_tiny.py"
        config = write_omp_acp_configuration(
            root=self.root / "target-config", model_identity="example-provider/example-model-a",
            inference_url="http://127.0.0.1:8001", supports_developer_role=True,
            supports_multiple_system_messages=True, context_capacity=262144, max_output_tokens=16384,
            required_checks=(check,), agent_version="omp/18.0.6",
        )
        base = (config / "base.yml").read_text(encoding="utf-8")
        self.assertIn(f'match: "{check}"', base)
        self.assertNotIn("match: \"python3 -m unittest\"", base)

    def test_per_run_configuration_preserves_qwen35_catalog_compatibility(self):
        config = write_omp_acp_configuration(
            root=self.root / "qwen35-config", model_identity="example-provider/example-small",
            inference_url="http://127.0.0.1:8002", supports_developer_role=False,
            supports_multiple_system_messages=False, context_capacity=32768, max_output_tokens=4096,
        )
        body = (config / "models.yml").read_text(encoding="utf-8")
        self.assertIn("example-provider:", body)
        self.assertIn("- id: example-small", body)
        self.assertIn("supportsDeveloperRole: false", body)
        self.assertIn("supportsMultipleSystemMessages: false", body)
        self.assertIn("contextWindow: 32768", body)
        self.assertIn("maxTokens: 4096", body)
        self.assertNotIn("example-provider-other", body)

    def test_per_run_configuration_rejects_unknown_or_invalid_catalog_metadata(self):
        with self.assertRaisesRegex(PolicyBlocked, "compatibility metadata"):
            write_omp_acp_configuration(
                root=self.root / "unknown-catalog", model_identity="example-provider/example-small",
                inference_url="http://127.0.0.1:8002", supports_developer_role=None,
                supports_multiple_system_messages=False, context_capacity=32768, max_output_tokens=4096,
            )
        with self.assertRaisesRegex(PolicyBlocked, "token metadata"):
            write_omp_acp_configuration(
                root=self.root / "invalid-catalog", model_identity="example-provider/example-small",
                inference_url="http://127.0.0.1:8002", supports_developer_role=False,
                supports_multiple_system_messages=False, context_capacity=32768, max_output_tokens=32769,
            )

    def test_selected_omp_permission_response_is_followed_by_mediated_terminal_create(self):
        """Lock the failed live sequence to the ACP wire boundary.

        A selected one-time outcome must not be converted into an OMP-side
        cancellation before the next, independently mediated terminal request.
        This fake agent intentionally models only the exact required-check
        path; a different command has no configured OMP pattern and remains
        outside this regression's authority.
        """
        responses = iter((
            json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 1}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"sessionId": "session"}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": "permission-1", "method": "session/request_permission", "params": {
                "sessionId": "session",
                "toolCall": {"toolCallId": "call-required-check", "kind": "bash", "rawInput": {
                    "command": "env PYTHONPATH=src python3 -m unittest discover -s tests -q", "cwd": "/workspace",
                }},
                "options": [{"optionId": "allow_once", "name": "Allow once", "kind": "allow_once"}],
            }}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": "terminal-1", "method": "terminal/create", "params": {
                "sessionId": "session", "command": "/usr/bin/bash",
                "args": ["-l", "-c", "env PYTHONPATH=src python3 -m unittest discover -s tests -q"],
                "outputByteLimit": 51200,
            }}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 3, "result": {"stopReason": "end_turn"}}).encode(),
        ))
        written: list[bytes] = []

        class Dispatcher:
            def __init__(self):
                self.terminal_requests: list[dict] = []

            def dispatch(self, message):
                if message["method"] == "session/request_permission":
                    return {"outcome": {"outcome": "selected", "optionId": "allow_once"}}
                self.terminal_requests.append(message)
                return {"terminalId": "terminal-required-check"}

        driver = ACPStreamDriver(read=lambda: next(responses), write=written.append)
        self.assertEqual(driver.initialize()["protocolVersion"], 1)
        self.assertEqual(driver.new_session(), "session")
        dispatcher = Dispatcher()
        self.assertEqual(driver.prompt("session", "bounded task", callback_dispatcher=dispatcher), {"stopReason": "end_turn"})
        wire = [json.loads(item) for item in written]
        permission_response = next(item for item in wire if item.get("id") == "permission-1")
        self.assertEqual(permission_response["result"], {"outcome": {"outcome": "selected", "optionId": "allow_once"}})
        self.assertEqual(len(dispatcher.terminal_requests), 1)
        self.assertEqual(
            dispatcher.terminal_requests[0]["params"]["args"][-1],
            "env PYTHONPATH=src python3 -m unittest discover -s tests -q",
        )

    def test_files_reject_escape_dot_git_and_symlinks(self):
        files = WorkspaceFiles(self.worktree, read_scope=("**",), write_scope=("src/**",))
        files.write_text(str(self.worktree / "src" / "safe.py"), "x = 1\n")
        self.assertEqual(files.read_text(str(self.worktree / "src" / "safe.py")), "x = 1\n")
        with self.assertRaises(WriteScopeViolation):
            files.write_text(str(self.worktree / ".git" / "config"), "bad")
        outside = self.root / "outside"
        outside.mkdir()
        (self.worktree / "src" / "link").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(OSError):
            files.write_text(str(self.worktree / "src" / "link" / "bad.py"), "bad")

    def test_acp_messages_are_bounded_session_bound_and_no_replay(self):
        validator = ACPMessageValidator(session_id="session-1")
        good = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "fs/read_text_file", "params": {"sessionId": "session-1"}}).encode()
        self.assertEqual(validator.parse(good)["method"], "fs/read_text_file")
        with self.assertRaises(ACPProtocolError):
            validator.parse(good)
        with self.assertRaises(ACPProtocolError):
            ACPMessageValidator(session_id="session-1").parse(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "unknown", "params": {"sessionId": "session-1"}}).encode())
        with self.assertRaises(ACPProtocolError):
            ACPMessageValidator(session_id="session-1").parse(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "terminal/create", "params": {"sessionId": "other"}}).encode())

    def test_result_publication_binds_immutable_identity(self):
        task = {
            "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40,
            "controller_version": "v", "policy_version": "p", "task_template_version": "1.0",
        }
        result = {
            "schema_version": "1.0", "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch",
            "status": "NO_CHANGE", "summary": "none", "base_sha": "a" * 40, "result_commit_sha": "",
            "changed_files": [], "diffstat": "", "tests_run": [], "checks_run": [], "test_results": {}, "check_results": {},
            "blockers": [], "assumptions": [], "warnings": [], "resource_usage": {}, "worker_identity": "worker",
            "model_identity": "model", "worker_configuration": {}, "task_template_version": "1.0", "controller_version": "v",
            "policy_version": "p", "started_at": "now", "completed_at": "",
        }
        path = self.root / "result.json"
        published_digest = publish_result_packet(
            json.dumps(result), result_path=path, task_packet=task,
            worker_identity="worker", model_identity="model",
        )
        self.assertTrue(path.exists())
        published = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(published_digest, sha256(path.read_bytes()))
        self.assertEqual(published["controller_publication"]["timestamp_source"], "controller_publication")
        self.assertEqual(
            published["controller_publication"]["worker_submission_sha256"], sha256(result),
        )
        self.assertEqual(datetime.fromisoformat(published["completed_at"]).utcoffset().total_seconds(), 0)
        self.assertEqual(
            publish_result_packet(
                json.dumps(result), result_path=path, task_packet=task,
                worker_identity="worker", model_identity="model",
            ),
            published_digest,
        )
        changed = dict(result)
        changed["summary"] = "different result"
        with self.assertRaisesRegex(ValidationFailure, "conflicting ResultPacket"):
            publish_result_packet(
                json.dumps(changed), result_path=path, task_packet=task,
                worker_identity="worker", model_identity="model",
            )
        result["attempt_id"] = "wrong"
        with self.assertRaises(ValidationFailure):
            publish_result_packet(json.dumps(result), result_path=path, task_packet=task, worker_identity="worker", model_identity="model")

    def test_changed_result_publication_requires_success_enum(self):
        """A completed scoped edit is SUCCESS; descriptive status aliases stay fail-closed."""
        task = {
            "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40,
            "controller_version": "v", "policy_version": "p", "task_template_version": "1.0",
        }
        result = {
            "schema_version": "1.0", "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch",
            "status": "SUCCESS", "summary": "one scoped documentation file created", "base_sha": "a" * 40,
            "result_commit_sha": "", "changed_files": ["docs/qualification.md"], "diffstat": "1 file changed",
            "tests_run": [], "checks_run": ["python3 -m unittest"], "test_results": {}, "check_results": {"python3 -m unittest": "passed"},
            "blockers": [], "assumptions": [], "warnings": [], "resource_usage": {}, "worker_identity": "worker",
            "model_identity": "model", "worker_configuration": {}, "task_template_version": "1.0", "controller_version": "v",
            "policy_version": "p", "started_at": "now", "completed_at": "",
        }
        path = self.root / "changed-result.json"
        publish_result_packet(json.dumps(result), result_path=path, task_packet=task, worker_identity="worker", model_identity="model")
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["status"], "SUCCESS")
        invalid = dict(result, status="DOCUMENTATION")
        with self.assertRaisesRegex(PacketValidationError, "result.status must be SUCCESS"):
            publish_result_packet(
                json.dumps(invalid), result_path=self.root / "invalid-changed-result.json", task_packet=task,
                worker_identity="worker", model_identity="model",
            )

    def test_result_publication_ignores_worker_timestamp_and_rejects_controller_provenance(self):
        task = {
            "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40,
            "controller_version": "v", "policy_version": "p", "task_template_version": "1.0",
        }
        result = {
            "schema_version": "1.0", "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch",
            "status": "NO_CHANGE", "summary": "none", "base_sha": "a" * 40, "result_commit_sha": "",
            "changed_files": [], "diffstat": "", "tests_run": [], "checks_run": [], "test_results": {}, "check_results": {},
            "blockers": [], "assumptions": [], "warnings": [], "resource_usage": {}, "worker_identity": "worker",
            "model_identity": "model", "worker_configuration": {}, "task_template_version": "1.0", "controller_version": "v",
            "policy_version": "p", "started_at": "now", "completed_at": "",
        }
        path = self.root / "result-reserved.json"
        # F-048: a model-supplied completed_at is ignored (never kept) and the fact is recorded.
        timestamped = dict(result, completed_at="2026-09-22T00:00:00+00:00")
        publish_result_packet(json.dumps(timestamped), result_path=path, task_packet=task, worker_identity="worker", model_identity="model")
        stamped = json.loads(path.read_text(encoding="utf-8"))
        self.assertNotEqual(stamped["completed_at"], "2026-09-22T00:00:00+00:00")
        self.assertIn("model-supplied completed_at was ignored", stamped["controller_publication"]["notes"])
        path.unlink()
        supplied_provenance = dict(result, controller_publication={"worker_submission_sha256": "x"})
        with self.assertRaisesRegex(ValidationFailure, "controller publication provenance"):
            publish_result_packet(json.dumps(supplied_provenance), result_path=path, task_packet=task, worker_identity="worker", model_identity="model")

    def test_result_endpoint_direct_acp_write_creates_one_time_approval_before_publication(self):
        """OMP's direct write bridge is controller-mediated evidence, never a scope grant."""
        database = Database(self.root / "result-bridge.sqlite3")
        database.migrate()
        result_path = self.root / "controller-results" / "attempt.json"
        with database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute(
                """INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,
                   local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,
                   publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"),
            )
            connection.execute(
                "INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("task", "repo", "RUNNING", "x", "LOW", "none", '["src/**"]', '["python3 -m unittest tests/test_tiny.py"]', "now", "now"),
            )
            connection.execute(
                """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                ("attempt", "task", 1, "dispatch", "a" * 40, str(result_path), "{}", "v", "p1", "1.0", "RUNNING"),
            )
        store = RuntimeRunStore(database)
        store.prepare(runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        self.assertTrue(store.transition("runner", "PREPARED", "STARTING"))
        self.assertTrue(store.transition("runner", "STARTING", "READY", session_id="session"))
        packet = {
            "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40,
            "allowed_write_scope": ["src/**"], "read_scope": ["README.md", "src/**"],
            "required_checks": ["python3 -m unittest tests/test_tiny.py"],
            "result_path": str(result_path), "result_agent_path": "/workspace/.herdr-result.json",
            "controller_version": "v", "policy_version": "p1", "task_template_version": "1.0",
        }
        result = {
            "schema_version": "1.0", "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch",
            "status": "NO_CHANGE", "summary": "verified", "base_sha": "a" * 40, "result_commit_sha": "",
            "changed_files": [], "diffstat": "", "tests_run": [], "checks_run": [], "test_results": {}, "check_results": {},
            "blockers": [], "assumptions": [], "warnings": [], "resource_usage": {}, "worker_identity": "worker",
            "model_identity": "model", "worker_configuration": {}, "task_template_version": "1.0", "controller_version": "v",
            "policy_version": "p1", "started_at": "now", "completed_at": "",
        }
        content = json.dumps(result)
        mediator = ACPSessionMediator(
            database=database, task_packet=packet, worktree=self.worktree, runner_id="runner", session_id="session",
            worker_identity="worker", model_identity="model",
        )
        dispatcher = ACPCallbackDispatcher(
            mediator=mediator,
            executor=BubblewrapTerminalExecutor(store=store, artifact_dir=self.root / "result-artifacts"),
            runner_id="runner",
        )
        allowed_check = {
            "sessionId": "session",
            "toolCall": {"toolCallId": "allowed-check", "kind": "bash", "rawInput": {
                "command": "python3 -m unittest tests/test_tiny.py", "cwd": "/workspace",
            }},
            "options": [{"optionId": "allow-check", "kind": "allow_once"}],
        }
        forbidden_date = {
            "sessionId": "session",
            "toolCall": {"toolCallId": "forbidden-date", "kind": "bash", "rawInput": {
                "command": "date -u +%Y-%m-%dT%H:%M:%SZ", "cwd": "/workspace",
            }},
            "options": [{"optionId": "deny-date", "kind": "allow_once"}],
        }
        responses = iter((
            json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 1}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"sessionId": "session"}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": "allowed-check-permission", "method": "session/request_permission", "params": allowed_check}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": "forbidden-date-permission", "method": "session/request_permission", "params": forbidden_date}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": "result-write-callback", "method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": "/workspace/.herdr-result.json", "content": content,
            }}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 3, "result": {"stopReason": "end_turn"}}).encode(),
        ))
        writes: list[bytes] = []
        driver = ACPStreamDriver(read=lambda: next(responses), write=writes.append)
        self.assertEqual(driver.initialize()["protocolVersion"], 1)
        self.assertEqual(driver.new_session(), "session")
        prompt_id = driver.begin_prompt("session", "publish result")
        self.assertEqual(
            driver.wait_for_response(
                prompt_id, callback_dispatcher=dispatcher, callback_session_id="session",
                stop_after_callback=lambda: dispatcher.result_published,
            ),
            {"stopReason": "controller_result_published"},
        )
        self.assertTrue(dispatcher.result_published)
        wire = [json.loads(item) for item in writes]
        self.assertEqual(
            next(item for item in wire if item.get("id") == "result-write-callback")["result"],
            {"result_digest": unittest.mock.ANY},
        )
        self.assertEqual(
            next(item for item in wire if item.get("id") == "allowed-check-permission")["result"],
            {"outcome": {"outcome": "selected", "optionId": "allow-check"}},
        )
        self.assertEqual(
            next(item for item in wire if item.get("id") == "forbidden-date-permission")["result"],
            {"outcome": {"outcome": "cancelled"}},
        )
        published = json.loads(result_path.read_text(encoding="utf-8"))
        self.assertEqual(published["controller_publication"]["timestamp_source"], "controller_publication")
        approval = database.query(
            "SELECT decision,consumed_at,operation_class FROM operation_approvals "
            "WHERE tool_call_id LIKE 'acp-fs-write-%'"
        )[0]
        self.assertEqual(approval["decision"], "ALLOW_ONCE")
        self.assertTrue(approval["consumed_at"])
        self.assertEqual(approval["operation_class"], "write")
        denied = database.query(
            "SELECT approval_id,decision,reason FROM operation_approvals WHERE tool_call_id='forbidden-date'"
        )[0]
        self.assertEqual(denied["decision"], "DENY")
        self.assertIn("denied by controller policy", denied["reason"])
        self.assertEqual(database.query(
            "SELECT COUNT(*) AS count FROM terminal_operations WHERE tool_call_id='forbidden-date'"
        )[0]["count"], 0)
        replay = mediator.request_permission(forbidden_date)
        self.assertEqual(replay.decision, "DENY")
        self.assertEqual(replay.approval_id, denied["approval_id"])
        changed_date = json.loads(json.dumps(forbidden_date))
        changed_date["toolCall"]["rawInput"]["command"] = "date -u +%s"
        with self.assertRaisesRegex(ACPProtocolError, "conflicts with an existing immutable operation"):
            mediator.request_permission(changed_date)
        self.assertEqual(database.query("SELECT state FROM tasks WHERE task_id='task'")[0]["state"], "RUNNING")
        with self.assertRaisesRegex(ACPProtocolError, "missing, stale, or already consumed"):
            dispatcher.dispatch({"id": "result-write-callback", "method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": "/workspace/.herdr-result.json", "content": content,
            }})
        with self.assertRaisesRegex(ACPProtocolError, "conflicts with its immutable identity"):
            dispatcher.dispatch({"id": "result-write-callback", "method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": "/workspace/.herdr-result.json", "content": content + "\n",
            }})
        with self.assertRaisesRegex(ACPProtocolError, "missing its JSON-RPC id"):
            dispatcher.dispatch({"method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": "/workspace/.herdr-result.json", "content": content,
            }})
        with self.assertRaisesRegex(ACPProtocolError, "session does not match"):
            dispatcher.dispatch({"id": "wrong-session", "method": "fs/write_text_file", "params": {
                "sessionId": "other", "path": "/workspace/.herdr-result.json", "content": content,
            }})
        wrong_identity = dict(result, attempt_id="other-attempt")
        with self.assertRaises(ValidationFailure):
            dispatcher.dispatch({"id": "wrong-result-identity", "method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": "/workspace/.herdr-result.json",
                "content": json.dumps(wrong_identity),
            }})

    def test_acp_prompt_requires_immediate_publication_after_final_check(self):
        prompt = _agent_prompt({
            "objective": "verify no change", "allowed_write_scope": ["docs/**"],
            "read_scope": ["README.md"], "required_checks": ["python3 -m unittest"], "prohibited_actions": [],
            "acceptance_criteria": ["the immutable criterion"],
            "result_agent_path": "/workspace/.herdr-result.json",
            "result_template": {"completed_at": ""},
        })
        self.assertIn("Run each required check at most once", prompt)
        self.assertIn("treat its returned output as final", prompt)
        self.assertIn("do not re-run, transform, truncate, or otherwise reformat a command", prompt)
        self.assertIn("After the final required check succeeds, immediately write the ResultPacket", prompt)
        self.assertIn("do not make further file reads, searches or scans, terminal requests, or scope inspections", prompt)
        self.assertIn("record a warning or blocker in the ResultPacket instead of making another request", prompt)
        self.assertIn("leave completed_at as the empty template string", prompt)
        self.assertIn("controller stamps publication time", prompt)
        self.assertIn("Do not request a clock command", prompt)
        self.assertIn("status to exactly SUCCESS", prompt)
        self.assertIn("status to exactly NO_CHANGE", prompt)
        self.assertIn("never leave status blank", prompt)
        self.assertIn("CHANGED or DOCUMENTATION", prompt)
        self.assertEqual(["the immutable criterion"], json.loads(prompt.rsplit("\n", 1)[1])["acceptance_criteria"])
        oversize = {
            "objective": "x", "acceptance_criteria": ["x" * (128 * 1024)],
            "allowed_write_scope": [], "read_scope": [], "required_checks": [],
            "prohibited_actions": [], "result_template": {},
        }
        with self.assertRaisesRegex(ACPProtocolError, "bounded prompt limit"):
            _agent_prompt(oversize)

    def test_session_mediator_requires_one_time_file_and_terminal_approval(self):
        database = Database(self.root / "state.sqlite3")
        database.migrate()
        with database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute(
                """INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,
                   local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,
                   publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"),
            )
            connection.execute(
                "INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("task", "repo", "RUNNING", "x", "LOW", "none", '["src/**"]', '["python3 -m unittest discover -s tests -q", "python3 -m unittest tests/test_tiny.py"]', "now", "now"),
            )
            connection.execute(
                """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                ("attempt", "task", 1, "dispatch", "a" * 40, str(self.root / "result.json"), "{}", "v", "p1", "1.0", "RUNNING"),
            )
        store = RuntimeRunStore(database)
        store.prepare(runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        self.assertTrue(store.transition("runner", "PREPARED", "STARTING"))
        self.assertTrue(store.transition("runner", "STARTING", "READY", session_id="session"))
        packet = {
            "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40,
            "allowed_write_scope": ["src/**"], "read_scope": ["README.md", "src/**"],
            "required_checks": ["python3 -m unittest discover -s tests -q", "python3 -m unittest tests/test_tiny.py"],
            "result_path": str(self.root / "result.json"), "controller_version": "v", "policy_version": "p1", "task_template_version": "1.0",
        }
        view = WorkspaceView.create(self.root / "views" / "view-mediator", worktree=self.worktree, read_scope=packet["read_scope"], write_scope=packet["allowed_write_scope"])
        mediator = ACPSessionMediator(database=database, task_packet=packet, worktree=self.worktree, runner_id="runner", session_id="session", worker_identity="worker", model_identity="model",
                                      workspace_view=view.root)
        dispatcher = ACPCallbackDispatcher(
            mediator=mediator,
            executor=BubblewrapTerminalExecutor(store=store, artifact_dir=self.root / "artifacts"),
            runner_id="runner",
        )
        # Installed OMP sends ordinary workspace writes as direct ACP
        # filesystem callbacks, with no preceding session/request_permission.
        self.assertFalse((self.worktree / "src" / "x.py").exists())
        self.assertEqual(dispatcher.dispatch({"id": "direct-write", "method": "fs/write_text_file", "params": {
            "sessionId": "session", "path": "/workspace/src/x.py", "content": "x = 1\n",
        }}), {"written": True})
        direct_write = database.query(
            "SELECT decision,consumed_at,operation_class FROM operation_approvals "
            "WHERE tool_call_id LIKE 'acp-fs-write-%'"
        )[0]
        self.assertEqual(direct_write["decision"], "ALLOW_ONCE")
        self.assertTrue(direct_write["consumed_at"])
        self.assertEqual(direct_write["operation_class"], "write")
        with self.assertRaisesRegex(ACPProtocolError, "missing, stale, or already consumed"):
            dispatcher.dispatch({"id": "direct-write", "method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": "/workspace/src/x.py", "content": "x = 1\n",
            }})
        with self.assertRaisesRegex(ACPProtocolError, "conflicts with its immutable identity"):
            dispatcher.dispatch({"id": "direct-write", "method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": "/workspace/src/x.py", "content": "x = 2\n",
            }})
        with self.assertRaisesRegex(ACPProtocolError, "outside immutable scope"):
            dispatcher.dispatch({"id": "write-git", "method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": "/workspace/.git/config", "content": "bad\n",
            }})
        with self.assertRaisesRegex(ACPProtocolError, "outside immutable scope"):
            dispatcher.dispatch({"id": "write-traversal", "method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": "/workspace/src/../README.md", "content": "bad\n",
            }})
        outside = self.root / "outside"
        outside.mkdir()
        (self.worktree / "src" / "link").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(WriteScopeViolation, "crosses a link"):
            dispatcher.dispatch({"id": "write-symlink", "method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": "/workspace/src/link/escape.py", "content": "bad\n",
            }})
        (self.worktree / "README.md").write_text("readable\n", encoding="utf-8")
        # OMP protocol-22 emits ordinary filesystem reads directly, rather
        # than first issuing session/request_permission.  The controller must
        # still create and consume one identity-bound, scope-checked approval.
        self.assertEqual(dispatcher.dispatch({"id": "read-1", "method": "fs/read_text_file", "params": {
            "sessionId": "session", "path": "/workspace/README.md",
        }}), {"content": "readable\n"})
        approval = database.query(
            "SELECT decision,tool_call_id,consumed_at FROM operation_approvals "
            "WHERE tool_call_id LIKE 'acp-fs-read-%'"
        )[0]
        self.assertEqual(approval["decision"], "ALLOW_ONCE")
        self.assertTrue(approval["consumed_at"])
        with self.assertRaisesRegex(ACPProtocolError, "missing, stale, or already consumed"):
            dispatcher.dispatch({"id": "read-1", "method": "fs/read_text_file", "params": {
                "sessionId": "session", "path": "/workspace/README.md",
            }})
        with self.assertRaisesRegex(ACPProtocolError, "outside immutable scope"):
            dispatcher.dispatch({"id": "read-outside", "method": "fs/read_text_file", "params": {
                "sessionId": "session", "path": "/workspace/.git/config",
            }})
        with self.assertRaisesRegex(ACPProtocolError, "missing its JSON-RPC id"):
            dispatcher.dispatch({"method": "fs/read_text_file", "params": {
                "sessionId": "session", "path": "/workspace/README.md",
            }})
        denied_terminal = {"sessionId": "session", "toolCall": {"toolCallId": "terminal-denied", "kind": "bash", "rawInput": {"command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace"}}, "options": []}
        self.assertEqual(mediator.request_permission(denied_terminal).decision, "DENY")
        self.assertEqual(database.query("SELECT COUNT(*) AS count FROM terminal_operations")[0]["count"], 0)
        self.assertEqual(database.query(
            "SELECT decision FROM operation_approvals WHERE tool_call_id='terminal-denied'"
        )[0]["decision"], "DENY")
        changed_denied_id = {
            "sessionId": "session",
            "toolCall": {"toolCallId": "terminal-denied", "kind": "bash", "rawInput": {
                "command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace",
            }},
            "options": [{"optionId": "once", "kind": "allow_once"}],
        }
        with self.assertRaisesRegex(ACPProtocolError, "conflicts with an existing immutable operation"):
            mediator.request_permission(changed_denied_id)
        terminal = {"sessionId": "session", "toolCall": {"toolCallId": "terminal", "kind": "bash", "rawInput": {"command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace"}}, "options": [{"optionId": "once", "kind": "allow_once"}, {"optionId": "reject", "kind": "reject_once"}]}
        first_terminal_approval = mediator.request_permission(terminal)
        replay_terminal_approval = mediator.request_permission(terminal)
        self.assertEqual(first_terminal_approval.decision, "ALLOW_ONCE")
        self.assertEqual(replay_terminal_approval.approval_id, first_terminal_approval.approval_id)
        self.assertEqual(database.query("SELECT COUNT(*) AS count FROM terminal_operations")[0]["count"], 1)
        changed_same_id = {
            "sessionId": "session",
            "toolCall": {"toolCallId": "terminal", "kind": "bash", "rawInput": {
                "command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace",
            }},
            "options": [{"optionId": "once", "kind": "allow_once"}], "_meta": {"changed": True},
        }
        with self.assertRaisesRegex(ACPProtocolError, "conflicts with an existing immutable operation"):
            mediator.request_permission(changed_same_id)
        malformed_same_id = {
            "sessionId": "session",
            "toolCall": {"toolCallId": "terminal", "kind": "bash", "rawInput": {
                "command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace",
            }},
            "options": [],
        }
        same_id_denial = mediator.request_permission(malformed_same_id)
        self.assertEqual(same_id_denial.decision, "DENY")
        self.assertIn("pending terminal approval", same_id_denial.reason)
        self.assertEqual(database.query("SELECT COUNT(*) AS count FROM terminal_operations")[0]["count"], 1)
        malformed_overlap = {
            "sessionId": "session",
            "toolCall": {"toolCallId": "terminal-malformed-overlap", "kind": "bash", "rawInput": {
                "command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace",
            }},
            "options": [],
        }
        self.assertEqual(mediator.request_permission(malformed_overlap).decision, "DENY")
        self.assertEqual(database.query("SELECT COUNT(*) AS count FROM terminal_operations")[0]["count"], 1)
        overlapping_terminal = {
            "sessionId": "session",
            "toolCall": {"toolCallId": "terminal-overlap", "kind": "bash", "rawInput": {
                "command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace",
            }},
            "options": [{"optionId": "once-overlap", "kind": "allow_once"}],
        }
        overlap_decision = mediator.request_permission(overlapping_terminal)
        self.assertEqual(overlap_decision.decision, "DENY")
        self.assertIn("already has a pending", overlap_decision.reason)
        self.assertEqual(database.query("SELECT COUNT(*) AS count FROM terminal_operations")[0]["count"], 1)
        self.assertEqual(database.query(
            "SELECT decision FROM operation_approvals WHERE tool_call_id='terminal-overlap'"
        )[0]["decision"], "DENY")
        _terminal_id, command = mediator.terminal_command(
            executable="python3", arguments=["-m", "unittest", "discover", "-s", "tests", "-q"], cwd="/workspace",
        )
        self.assertIn("--unshare-net", command.arguments)
        replayed_overlap = mediator.request_permission(overlapping_terminal)
        self.assertEqual(replayed_overlap.decision, "DENY")
        self.assertEqual(replayed_overlap.approval_id, overlap_decision.approval_id)
        self.assertEqual(database.query("SELECT COUNT(*) AS count FROM terminal_operations")[0]["count"], 1)
        second_terminal = {
            "sessionId": "session",
            "toolCall": {"toolCallId": "terminal-second", "kind": "bash", "rawInput": {
                "command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace",
            }},
            "options": [{"optionId": "once-second", "kind": "allow_once"}, {"optionId": "always", "kind": "allow_always"}],
        }
        second_terminal_approval = mediator.request_permission(second_terminal)
        self.assertEqual(second_terminal_approval.decision, "ALLOW_ONCE")
        self.assertEqual(second_terminal_approval.option_id, "once-second")
        self.assertEqual(database.query("SELECT COUNT(*) AS count FROM terminal_operations")[0]["count"], 2)
        terminal_rows = database.query(
            "SELECT tool_call_id,approval_id FROM terminal_operations ORDER BY tool_call_id"
        )
        self.assertEqual([row["tool_call_id"] for row in terminal_rows], ["terminal", "terminal-second"])
        self.assertTrue(all(row["approval_id"] for row in terminal_rows))
        direct_terminal = {
            "sessionId": "session",
            "toolCall": {"toolCallId": "terminal-direct-target", "kind": "bash", "rawInput": {
                "command": "python3 -m unittest tests/test_tiny.py", "cwd": "/workspace",
            }},
            "options": [{"optionId": "once-direct-target", "kind": "allow_once"}],
        }
        self.assertEqual(mediator.request_permission(direct_terminal).decision, "ALLOW_ONCE")
        direct_terminal_id, direct_command = mediator.terminal_command(
            executable="python3", arguments=["-m", "unittest", "tests/test_tiny.py"], cwd="/workspace",
        )
        self.assertTrue(direct_terminal_id.startswith("terminal-"))
        self.assertIn("--unshare-net", direct_command.arguments)
        with self.assertRaisesRegex(ACPProtocolError, "no exact pending allow-once approval"):
            mediator.terminal_command(
                executable="python3", arguments=["-m", "unittest", "tests/test_tiny.py"], cwd="/workspace",
            )
        mediator.terminal_command(
            executable="python3", arguments=["-m", "unittest", "discover", "-s", "tests", "-q"], cwd="/workspace",
        )

        class RecordingExecutor:
            def __init__(self):
                self.started: list[tuple[str, BubblewrapCommand, int, int]] = []

            def start(self, *, terminal_id, command, timeout_seconds, output_limit):
                self.started.append((terminal_id, command, timeout_seconds, output_limit))

        omitted_cwd = {
            "sessionId": "session",
            "toolCall": {"toolCallId": "terminal-omitted-cwd", "kind": "bash", "rawInput": {
                "command": "python3 -m unittest discover -s tests -q", "outputByteLimit": 51200,
            }},
            "options": [{"optionId": "once-omitted-cwd", "kind": "allow_once"}],
        }
        self.assertEqual(mediator.request_permission(omitted_cwd).decision, "ALLOW_ONCE")
        recording_executor = RecordingExecutor()
        omitted_cwd_dispatcher = ACPCallbackDispatcher(
            mediator=mediator, executor=recording_executor, runner_id="runner",
        )
        response = omitted_cwd_dispatcher.dispatch({"method": "terminal/create", "params": {
            "sessionId": "session", "command": "/usr/bin/bash",
            "args": ["-l", "-c", "python3 -m unittest discover -s tests -q"],
            "outputByteLimit": 51200,
        }})
        self.assertTrue(response["terminalId"].startswith("terminal-"))
        self.assertEqual(len(recording_executor.started), 1)
        self.assertEqual(recording_executor.started[0][2], 60)
        self.assertEqual(recording_executor.started[0][3], 51200)
        explicit_null_cwd = {
            "sessionId": "session",
            "toolCall": {"toolCallId": "terminal-null-cwd", "kind": "bash", "rawInput": {
                "command": "python3 -m unittest discover -s tests -q", "cwd": None,
            }},
            "options": [{"optionId": "once-null-cwd", "kind": "allow_once"}],
        }
        with self.assertRaisesRegex(ACPProtocolError, "lacks a working directory"):
            mediator.request_permission(explicit_null_cwd)
        self.assertTrue(store.transition("runner", "READY", "CANCEL_REQUESTED"))
        late = {"sessionId": "session", "toolCall": {"toolCallId": "late", "kind": "write", "rawInput": {"path": "/workspace/src/late.py", "content": "late\n"}}, "options": [{"optionId": "once", "kind": "allow_once"}]}
        self.assertEqual(mediator.request_permission(late).decision, "ALLOW_ONCE")
        with self.assertRaises(ACPProtocolError):
            mediator.write_text(path="/workspace/src/late.py", content="late\n", callback_id="late-write")

    def test_runner_cannot_become_running_before_ready_with_bound_process_identity(self):
        database = Database(self.root / "runner.sqlite3")
        database.migrate()
        with database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute("""INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"))
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)", ("task", "repo", "LEASED", "x", "LOW", "none", "[]", "[]", "now", "now"))
            connection.execute("""INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)""", ("attempt", "task", 1, "dispatch", "a" * 40, str(self.root / "result.json"), "{}", "v", "p1", "1", "LEASED"))
        store = RuntimeRunStore(database)
        store.prepare(runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        omp = self.root / "omp"
        omp.write_text("binary", encoding="utf-8")
        launch = OMPACPLaunch.build(omp_executable=omp, worktree=self.worktree, configuration_root=self.root, state_dir=self.root / "state", model_identity="model", runtime_limit=10, read_scope=("src/**",), workspace_view=self.root / "views" / "view-a", network="host")
        class FakeProcess:
            pid = os.getpid()
            def terminate(self):
                raise AssertionError("fake process should not be terminated")
        runner = ACPProcessRunner(launch=launch, store=store, runner_id="runner", token=b"s" * 32)
        runner.start(factory=lambda *_args, **_kwargs: FakeProcess())
        with self.assertRaises(ACPProtocolError):
            runner.running()
        runner.ready("session")
        runner.running()
        self.assertEqual(database.query("SELECT state FROM runtime_runs WHERE runner_id='runner'")[0]["state"], "RUNNING")

    def test_startup_identity_binding_requires_launch_intent_and_exact_process(self):
        database = Database(self.root / "startup-identity.sqlite3")
        database.migrate()
        with database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute(
                """INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"),
            )
            connection.execute(
                """INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                ("task", "repo", "LEASED", "x", "LOW", "none", "[]", "[]", "now", "now"),
            )
            connection.execute(
                """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                ("attempt", "task", 1, "dispatch", "a" * 40, str(self.root / "result.json"), "{}", "v", "p1", "1", "LEASED"),
            )
        store = RuntimeRunStore(database)
        store.prepare(
            runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch",
            configuration_digest="c" * 64, token_digest="t" * 64,
        )
        identity = process_identity(os.getpid())
        self.assertIsNotNone(identity)
        self.assertFalse(store.bind_starting_process("runner", identity))
        self.assertTrue(store.transition("runner", "PREPARED", "STARTING", evidence={"launch_intent": True}))
        self.assertTrue(store.bind_starting_process("runner", identity))
        self.assertFalse(store.bind_starting_process(
            "runner", type(identity)(identity.pid, identity.boot_id, "different-start-ticks"),
        ))
        row = database.query(
            "SELECT state,pid,boot_id,process_start_ticks FROM runtime_runs WHERE runner_id='runner'"
        )[0]
        self.assertEqual((row["state"], row["pid"], row["boot_id"], row["process_start_ticks"]), (
            "STARTING", identity.pid, identity.boot_id, identity.start_ticks,
        ))

    def test_control_socket_requires_token_and_process_identity_before_cancel(self):
        database = Database(self.root / "control.sqlite3")
        database.migrate()
        with database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute("""INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"))
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)", ("task", "repo", "LEASED", "x", "LOW", "none", "[]", "[]", "now", "now"))
            connection.execute("""INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)""", ("attempt", "task", 1, "dispatch", "a" * 40, str(self.root / "result.json"), "{}", "v", "p1", "1", "LEASED"))
        store = RuntimeRunStore(database)
        token = b"t" * 32
        store.prepare(runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch", configuration_digest="c" * 64, token_digest="d" * 64)
        omp = self.root / "omp-control"
        omp.write_text("binary", encoding="utf-8")
        launch = OMPACPLaunch.build(omp_executable=omp, worktree=self.worktree, configuration_root=self.root, state_dir=self.root / "state-control", model_identity="model", runtime_limit=10, read_scope=("src/**",), workspace_view=self.root / "views" / "view-b", network="host")
        class Driver:
            def __init__(self):
                self.requests = []
            def send_notification(self, method, params):
                self.requests.append((method, params))
        runner = ACPProcessRunner(launch=launch, store=store, runner_id="runner", token=token)
        control_dir = self.root / "runner-control"
        control_dir.mkdir(mode=0o700)
        control_path = control_dir / "control.sock"
        process = None
        try:
            runner.start(factory=lambda *_args, **_kwargs: subprocess.Popen(["/bin/sleep", "60"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True))
            self.assertIsNotNone(runner.identity)
            driver = Driver()
            runner.open_control_socket(path=control_path, driver=driver, session_id="session")
            runner.set_terminal_canceller(lambda: 0)
            runner.ready("session")
            status = ACPProcessRunner.request_control(path=control_path, token=token, runner_id="runner", expected=runner.identity, operation="status")
            self.assertEqual(status["state"], "live")
            with self.assertRaises(ACPProtocolError):
                ACPProcessRunner.request_control(path=control_path, token=b"wrong" * 8, runner_id="runner", expected=runner.identity, operation="status")
            self.assertTrue(store.transition("runner", "READY", "CANCEL_REQUESTED"))
            cancelled = ACPProcessRunner.request_control(path=control_path, token=token, runner_id="runner", expected=runner.identity, operation="cancel")
            self.assertEqual(cancelled["state"], "cancelled")
            self.assertEqual(driver.requests, [("session/cancel", {"sessionId": "session"})])
            evidence = json.loads(database.query("SELECT cancellation_evidence_json FROM runtime_runs WHERE runner_id='runner'")[0]["cancellation_evidence_json"])
            self.assertEqual(evidence["cancellation"], "authenticated_omp_child_terminated")
            store.heartbeat("runner", evidence={"event": "late-update"})
            retained = json.loads(database.query("SELECT cancellation_evidence_json FROM runtime_runs WHERE runner_id='runner'")[0]["cancellation_evidence_json"])
            self.assertEqual(retained, evidence)
        finally:
            runner.close()

    def test_stream_driver_negotiates_only_protocol_one_and_uses_no_mcp_servers(self):
        responses = iter([
            json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 1}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"sessionId": "session"}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 3, "result": {}}).encode(),
        ])
        written = []
        driver = ACPStreamDriver(read=lambda: next(responses), write=written.append)
        driver.initialize()
        self.assertEqual(driver.new_session(), "session")
        self.assertEqual(driver.prompt("session", "bounded task"), {})
        messages = [json.loads(item) for item in written]
        self.assertEqual(messages[1]["params"]["mcpServers"], [])
        self.assertEqual(messages[2]["method"], "session/prompt")
        bad = ACPStreamDriver(read=lambda: json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 2}}).encode(), write=lambda _value: None)
        with self.assertRaises(ACPProtocolError):
            bad.initialize()

    def test_prompt_waits_through_a_bound_callback_before_running(self):
        responses = iter([
            json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 1}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"sessionId": "session"}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": "progress", "method": "session/update", "params": {"sessionId": "session", "update": {}}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 3, "result": {}}).encode(),
        ])
        written: list[bytes] = []

        class Dispatcher:
            calls = 0
            def dispatch(self, message):
                self.calls += 1
                self.last = message
                return {}

        driver = ACPStreamDriver(read=lambda: next(responses), write=written.append)
        driver.initialize()
        self.assertEqual(driver.new_session(), "session")
        dispatcher = Dispatcher()
        self.assertEqual(driver.prompt("session", "bounded task", callback_dispatcher=dispatcher), {})
        self.assertEqual(dispatcher.calls, 1)
        self.assertEqual(json.loads(written[-1])["id"], "progress")

    def test_prompt_stops_after_result_callback_before_post_result_terminal_request(self):
        """A published ResultPacket ends the bounded turn without broadening terminal policy."""
        responses = iter([
            json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 1}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"sessionId": "session"}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": "result", "method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": "/workspace/.herdr-result.json", "content": "{}",
            }}).encode(),
            # This represents an unapproved model follow-up after a valid
            # ResultPacket. The driver must not read or normalize it.
            json.dumps({"jsonrpc": "2.0", "id": "post-result", "method": "terminal/create", "params": {
                "sessionId": "session", "command": "unknown-command", "args": [],
            }}).encode(),
        ])
        written: list[bytes] = []

        class Dispatcher:
            result_published = False
            calls: list[str]

            def __init__(self):
                self.calls = []

            def dispatch(self, message):
                self.calls.append(message["method"])
                if message["method"] != "fs/write_text_file":
                    raise AssertionError("post-result terminal callback must not be dispatched")
                self.result_published = True
                return {"result_digest": "a" * 64}

        driver = ACPStreamDriver(read=lambda: next(responses), write=written.append)
        self.assertEqual(driver.initialize()["protocolVersion"], 1)
        self.assertEqual(driver.new_session(), "session")
        dispatcher = Dispatcher()
        prompt_id = driver.begin_prompt("session", "bounded task")
        self.assertEqual(
            driver.wait_for_response(
                prompt_id, callback_dispatcher=dispatcher, callback_session_id="session",
                stop_after_callback=lambda: dispatcher.result_published,
            ),
            {"stopReason": "controller_result_published"},
        )
        self.assertEqual(dispatcher.calls, ["fs/write_text_file"])
        self.assertEqual(json.loads(written[-1])["id"], "result")

    def test_prompt_reports_matching_agent_error_without_calling_it_a_mismatched_response(self):
        responses = iter([
            json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 1}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"sessionId": "session"}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 3, "error": {"code": -32602, "message": "invalid prompt"}}).encode(),
        ])
        driver = ACPStreamDriver(read=lambda: next(responses), write=lambda _value: None)
        driver.initialize()
        self.assertEqual(driver.new_session(), "session")
        with self.assertRaisesRegex(ACPProtocolError, r"ACP request failed \(-32602\): invalid prompt"):
            driver.prompt("session", "bounded task")

    def test_prompt_rejects_foreign_response_id(self):
        responses = iter([
            json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 1}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"sessionId": "session"}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 99, "result": {"stopReason": "end_turn"}}).encode(),
        ])
        driver = ACPStreamDriver(read=lambda: next(responses), write=lambda _value: None)
        driver.initialize()
        self.assertEqual(driver.new_session(), "session")
        with self.assertRaisesRegex(ACPProtocolError, "response id does not match"):
            driver.prompt("session", "bounded task")

    def test_prompt_delivery_precedes_full_turn_completion_and_allows_many_callbacks(self):
        responses = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 1}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"sessionId": "session"}}).encode(),
        ]
        responses.extend(
            json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "session", "update": {"sequence": number},
            }}).encode() for number in range(40)
        )
        responses.append(json.dumps({"jsonrpc": "2.0", "id": 3, "result": {"stopReason": "end_turn"}}).encode())
        written: list[bytes] = []

        class Dispatcher:
            calls = 0
            def dispatch(self, _message):
                self.calls += 1
                return {}

        driver = ACPStreamDriver(read=iter(responses).__next__, write=written.append)
        driver.initialize()
        self.assertEqual(driver.new_session(), "session")
        prompt_id = driver.begin_prompt("session", "bounded task")
        self.assertEqual(prompt_id, 3)
        self.assertEqual(json.loads(written[-1])["method"], "session/prompt")
        dispatcher = Dispatcher()
        self.assertEqual(
            driver.wait_for_response(prompt_id, callback_dispatcher=dispatcher, callback_session_id="session"),
            {"stopReason": "end_turn"},
        )
        self.assertEqual(dispatcher.calls, 40)

    def test_agent_workspace_paths_are_mapped_without_host_path_access(self):
        (self.worktree / "src" / "safe.py").write_text("safe\n", encoding="utf-8")
        files = WorkspaceFiles(
            self.worktree, read_scope=("src/**",), write_scope=("src/**",),
            agent_workspace_root="/workspace",
        )
        self.assertEqual(files.read_text("/workspace/src/safe.py"), "safe\n")
        files.write_text("/workspace/src/edit.py", "edit\n")
        self.assertTrue((self.worktree / "src" / "edit.py").exists())
        for path in (str(self.worktree / "src" / "safe.py"), "/workspace/../outside", "/workspace/.git/config"):
            with self.assertRaises(WriteScopeViolation):
                files.read_text(path)

    def test_terminal_wire_contract_accepts_bounded_omp_output_limit_and_never_invents_exit(self):
        class Mediator:
            received = None
            def terminal_command(self, **_kwargs):
                self.received = _kwargs
                return "terminal", object()
        class Executor:
            started = None
            def start(self, **_kwargs):
                self.started = _kwargs
                return None
            def result(self, _terminal_id, *, wait=False, timeout_seconds=60):
                if wait:
                    return {"exit_code": 0, "termination_reason": None, "output": "ok", "output_truncated": False}
                return {"exit_code": 0, "termination_reason": None, "output": "ok", "output_truncated": False}
            def kill(self, *_args, **_kwargs):
                return False
        dispatcher = ACPCallbackDispatcher(mediator=Mediator(), executor=Executor(), runner_id="runner")
        created = dispatcher.dispatch({"method": "terminal/create", "params": {
            "command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace", "outputByteLimit": 51200,
        }})
        self.assertEqual(created, {"terminalId": "terminal"})
        self.assertEqual(dispatcher.mediator.received["executable"], "python3")
        self.assertEqual(dispatcher.mediator.received["arguments"], ("-m", "unittest", "discover", "-s", "tests", "-q"))
        self.assertEqual(dispatcher.executor.started["output_limit"], 51200)
        output = dispatcher.dispatch({"method": "terminal/output", "params": {"terminalId": "terminal"}})
        self.assertEqual(output["exitStatus"], {"exitCode": 0, "signal": None})
        waited = dispatcher.dispatch({"method": "terminal/wait_for_exit", "params": {"terminalId": "terminal"}})
        self.assertEqual(waited, {"exitCode": 0, "signal": None})
        with self.assertRaises(ACPProtocolError):
            dispatcher.dispatch({"method": "terminal/create", "params": {
                "command": "python3", "args": [], "cwd": "/workspace", "env": {"SECRET": "x"},     # (R17: a malformed env, not a list of name and value pairs)
            }})
        for invalid in (0, True, 2 * 1024 * 1024 + 1, "51200"):
            with self.assertRaises(ACPProtocolError):
                dispatcher.dispatch({"method": "terminal/create", "params": {
                    "command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace",
                    "outputByteLimit": invalid,
                }})

    def test_terminal_executor_retains_only_requested_output_limit(self):
        class Store:
            finished = None
            def terminal_finished(self, terminal_id, **kwargs):
                self.finished = (terminal_id, kwargs)
                return True

        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"x" * 60000)
        os.close(write_fd)

        class Process:
            stdout = os.fdopen(read_fd, "rb", closefd=True)
            def poll(self):
                return None
            def wait(self, timeout=None):
                return 0

        store = Store()
        executor = BubblewrapTerminalExecutor(
            store=store, artifact_dir=self.root / "output-artifacts", bwrap="/bin/true",
        )
        command = BubblewrapCommand(arguments=("/bin/true",), writable_worktree=False, kind="required-check")
        with patch("forgecommand.runtime.acp.subprocess.Popen", return_value=Process()), patch.object(
            BubblewrapTerminalExecutor, "_terminate", staticmethod(lambda _process: None),
        ):
            result = executor.execute(
                terminal_id="terminal-output-cap", command=command, timeout_seconds=1, output_limit=51200,
            )
        self.assertTrue(result["output_truncated"])
        self.assertEqual(result["termination_reason"], "output-limit")
        self.assertEqual(len((self.root / "output-artifacts" / "terminal-output-cap.log").read_bytes()), 51200)
        self.assertEqual(store.finished[1]["exit_code"], None)
        self.assertTrue(store.finished[1]["output_truncated"])


BWRAP = "/usr/bin/bwrap"


def _bwrap_probe_failure():
    if not Path(BWRAP).is_file():
        return f"{BWRAP} is not installed"
    completed = subprocess.run(
        [BWRAP, "--unshare-user", "--unshare-pid", "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
         "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "/usr/bin/true"],
        capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"},
    )
    if completed.returncode != 0:
        return "bubblewrap cannot create its namespace sandbox on this host: " + completed.stderr.strip()[:200]
    return None


_BWRAP_PROBE_FAILURE = _bwrap_probe_failure()


class WorkspaceViewTests(unittest.TestCase):
    """F-076: the worker's read-only view of its work area is one directory on disk that follows mediated writes."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.worktree = self.root / "worktree"
        (self.worktree / "src" / "pkg").mkdir(parents=True)
        (self.worktree / "docs").mkdir()
        (self.worktree / ".git").mkdir()
        (self.worktree / ".git" / "config").write_text("secret\n")
        (self.worktree / "src" / "existing.py").write_text("v1\n")
        (self.worktree / "src" / "pkg" / "deep.py").write_text("deep\n")
        (self.worktree / "docs" / "notes.md").write_text("notes\n")
        (self.worktree / "private.txt").write_text("private\n")
        (self.worktree / "src" / "linked.py").symlink_to(self.worktree / "private.txt")
        (self.worktree / "src" / "linkdir").symlink_to(self.worktree / "docs", target_is_directory=True)
        self.views = self.root / "views"

    def tearDown(self):
        self.temp.cleanup()

    def create(self, read=("src/**",), write=("src/**",), name="v"):
        return WorkspaceView.create(self.views / name, worktree=self.worktree, read_scope=read, write_scope=write)

    def listing(self, view):
        return sorted(p.relative_to(view.root).as_posix() for p in view.root.rglob("*") if p.is_file())

    def test_selection_matches_the_scope_and_excludes_git_links_and_other_files(self):
        view = self.create()
        self.assertEqual(["src/existing.py", "src/pkg/deep.py"], self.listing(view))
        self.assertEqual(0o700, view.root.stat().st_mode & 0o777)
        self.assertEqual("v1\n", (view.root / "src" / "existing.py").read_text())
        narrow = self.create(read=("src/*",), write=(), name="narrow")
        self.assertEqual(["src/existing.py"], self.listing(narrow))
        everything = self.create(read=("**",), write=(), name="all")
        self.assertEqual(["docs/notes.md", "private.txt", "src/existing.py", "src/pkg/deep.py"], self.listing(everything))
        self.assertFalse((everything.root / ".git").exists())

    def test_write_scope_files_are_readable_even_when_the_read_scope_is_narrow(self):
        view = self.create(read=("src/existing.py",), write=("docs/**",))
        self.assertEqual(["docs/notes.md", "src/existing.py"], self.listing(view))

    def test_view_is_a_copy_not_a_link_to_the_worktree(self):
        view = self.create()
        self.assertNotEqual((self.worktree / "src" / "existing.py").stat().st_ino, (view.root / "src" / "existing.py").stat().st_ino)
        (self.worktree / "src" / "existing.py").write_text("changed in the worktree\n")
        self.assertEqual("v1\n", (view.root / "src" / "existing.py").read_text())

    def test_launch_refuses_a_view_that_already_exists_and_cleans_up_a_failed_copy(self):
        self.create()
        with self.assertRaises(FileExistsError):
            self.create()
        with patch.object(WorkspaceView, "_copy_from", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.create(name="failed")
        self.assertFalse((self.views / "failed").exists())

    def test_too_many_files_is_refused_in_plain_words(self):
        with patch("forgecommand.runtime.workspace_view.MAX_VIEW_FILES", 1):
            with self.assertRaisesRegex(PolicyBlocked, "too many files"):
                self.create()

    def test_mirrored_write_creates_new_files_and_parents_and_replaces_existing_ones_atomically(self):
        view = self.create()
        before = (view.root / "src" / "existing.py").stat().st_ino
        view.write_bytes("src/existing.py", b"v2\n")
        view.write_bytes("src/new/dir/created.py", b"created\n")
        self.assertEqual("v2\n", (view.root / "src" / "existing.py").read_text())
        self.assertNotEqual(before, (view.root / "src" / "existing.py").stat().st_ino)
        self.assertEqual("created\n", (view.root / "src" / "new" / "dir" / "created.py").read_text())
        self.assertEqual([], list(view.root.rglob("*.tmp")))
        view.discard("src/new/dir/created.py")
        self.assertFalse((view.root / "src" / "new" / "dir" / "created.py").exists())
        for bad in ("../escape.py", "/abs.py", ".git/config", "a/../b.py", ""):
            with self.subTest(path=bad), self.assertRaises(PolicyBlocked):
                view.write_bytes(bad, b"x")

    def test_mirror_never_follows_a_link_planted_in_the_view(self):
        view = self.create()
        outside = self.root / "outside"
        outside.mkdir()
        (view.root / "src" / "trap").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(OSError):
            view.write_bytes("src/trap/escape.py", b"x")
        self.assertEqual([], list(outside.iterdir()))

    def test_attach_requires_a_private_directory_and_remove_touches_only_a_view(self):
        view = self.create()
        WorkspaceView.attach(view.root)
        os.chmod(view.root, 0o755)
        with self.assertRaisesRegex(PolicyBlocked, "0700"):
            WorkspaceView.attach(view.root)
        os.chmod(view.root, 0o700)
        self.assertFalse(remove_view(self.worktree))
        self.assertTrue((self.worktree / "src" / "existing.py").exists())
        (self.views / "link").symlink_to(self.worktree, target_is_directory=True)
        self.assertFalse(remove_view(self.views / "link"))
        self.assertTrue((self.worktree / "src" / "existing.py").exists())
        self.assertTrue(view.remove())
        self.assertFalse(view.root.exists())
        self.assertFalse(view.remove())
        self.assertEqual("v1\n", (self.worktree / "src" / "existing.py").read_text())

    def test_files_mirror_after_a_successful_write_and_not_after_a_refused_one(self):
        view = self.create()
        files = WorkspaceFiles(self.worktree, read_scope=("src/**",), write_scope=("src/**",), agent_workspace_root="/workspace", view=view)
        files.write_text("/workspace/src/fresh.py", "fresh\n")
        files.write_text("/workspace/src/existing.py", "v2\n")
        self.assertEqual("fresh\n", (view.root / "src" / "fresh.py").read_text())
        self.assertEqual("v2\n", (view.root / "src" / "existing.py").read_text())
        self.assertEqual("v2\n", (self.worktree / "src" / "existing.py").read_text())
        with self.assertRaises(WriteScopeViolation):
            files.write_text("/workspace/docs/notes.md", "outside scope\n")
        self.assertFalse((view.root / "docs").exists())
        self.assertEqual("notes\n", (self.worktree / "docs" / "notes.md").read_text())

    def test_a_write_into_a_new_folder_of_the_write_scope_creates_the_folder(self):
        """F-081: a new file in a new folder (tests/test_x.py in a fresh project) is written, and the worker sees it; it used to crash the runner."""
        view = self.create()
        files = WorkspaceFiles(self.worktree, read_scope=("src/**",), write_scope=("src/**",), agent_workspace_root="/workspace", view=view)
        files.write_text("/workspace/src/brand/new/module.py", "x = 1\n")
        self.assertEqual("x = 1\n", (self.worktree / "src" / "brand" / "new" / "module.py").read_text())
        self.assertEqual("x = 1\n", (view.root / "src" / "brand" / "new" / "module.py").read_text())
        self.assertEqual("x = 1\n", files.read_text("/workspace/src/brand/new/module.py"))

    def test_a_link_on_the_way_to_a_new_file_is_still_refused(self):
        outside = Path(tempfile.mkdtemp(dir=self.root))
        (self.worktree / "src" / "linked").symlink_to(outside, target_is_directory=True)
        files = WorkspaceFiles(self.worktree, read_scope=("src/**",), write_scope=("src/**",), agent_workspace_root="/workspace")
        with self.assertRaises(OSError):
            files.write_text("/workspace/src/linked/escape.py", "no\n")
        self.assertEqual([], list(outside.iterdir()))

    def test_a_file_error_is_answered_to_the_agent_and_the_runner_carries_on(self):
        """F-081: an OSError in a file callback becomes a plain JSON-RPC error instead of ending the runner."""
        class Mediator:
            session_id = "session-1"
            def write_text(self, **_kw):
                raise FileNotFoundError(2, "No such file or directory", "tests")
            def read_text(self, **_kw):
                raise PermissionError(13, "Permission denied", "secret")
        dispatcher = ACPCallbackDispatcher(mediator=Mediator(), executor=None, runner_id="runner-1")
        with self.assertRaises(ACPCallbackRejected) as caught:
            dispatcher.dispatch({"id": 7, "method": "fs/write_text_file", "params": {"sessionId": "session-1", "path": "/workspace/tests/t.py", "content": "x"}})
        self.assertEqual("The file could not be written: No such file or directory.", caught.exception.message)
        with self.assertRaises(ACPCallbackRejected) as caught:
            dispatcher.dispatch({"id": 8, "method": "fs/read_text_file", "params": {"sessionId": "session-1", "path": "/workspace/x"}})
        self.assertNotIn("secret", caught.exception.message)
        Mediator.write_text = lambda self, **_kw: (_ for _ in ()).throw(NotADirectoryError(20, "Not a directory", "link"))
        with self.assertRaises(WriteScopeViolation):   # a link on the way stays a scope violation
            dispatcher.dispatch({"id": 9, "method": "fs/write_text_file", "params": {"sessionId": "session-1", "path": "/workspace/link/x.py", "content": "x"}})

    def test_a_stale_view_copy_is_removed_when_it_cannot_be_refreshed_and_the_write_stands(self):
        view = self.create()
        files = WorkspaceFiles(self.worktree, read_scope=("src/**",), write_scope=("src/**",), agent_workspace_root="/workspace", view=view)
        with patch.object(WorkspaceView, "write_bytes", side_effect=OSError("view disk full")):
            files.write_text("/workspace/src/existing.py", "v2\n")
        self.assertFalse((view.root / "src" / "existing.py").exists())
        self.assertEqual("v2\n", (self.worktree / "src" / "existing.py").read_text())
        with patch.object(WorkspaceView, "write_bytes", side_effect=OSError("view disk full")), \
                patch.object(WorkspaceView, "discard", side_effect=OSError("still broken")):
            with self.assertRaisesRegex(PolicyBlocked, "could not be refreshed"):
                files.write_text("/workspace/src/pkg/deep.py", "v3\n")
        self.assertEqual("v3\n", (self.worktree / "src" / "pkg" / "deep.py").read_text())

    def test_the_session_mediator_mirrors_an_approved_direct_write_into_the_view(self):
        database = Database(self.root / "state.sqlite3")
        database.migrate()
        with database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute(
                """INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,
                   local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,
                   publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"),
            )
            connection.execute(
                "INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("task", "repo", "RUNNING", "x", "LOW", "none", '["src/**"]', '["python3 -m unittest discover -s tests -q"]', "now", "now"),
            )
            connection.execute(
                """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                ("attempt", "task", 1, "dispatch", "a" * 40, str(self.root / "result.json"), "{}", "v", "p1", "1.0", "RUNNING"),
            )
        store = RuntimeRunStore(database)
        store.prepare(runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        self.assertTrue(store.transition("runner", "PREPARED", "STARTING"))
        self.assertTrue(store.transition("runner", "STARTING", "READY", session_id="session"))
        packet = {
            "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40,
            "allowed_write_scope": ["src/**"], "read_scope": ["src/**"],
            "required_checks": ["python3 -m unittest discover -s tests -q"],
            "result_path": str(self.root / "result.json"), "controller_version": "v", "policy_version": "p1", "task_template_version": "1.0",
        }
        view = self.create()
        mediator = ACPSessionMediator(database=database, task_packet=packet, worktree=self.worktree, runner_id="runner", session_id="session",
                                      worker_identity="worker", model_identity="model", workspace_view=view.root)
        dispatcher = ACPCallbackDispatcher(mediator=mediator, executor=BubblewrapTerminalExecutor(store=store, artifact_dir=self.root / "artifacts"), runner_id="runner")
        self.assertEqual({"written": True}, dispatcher.dispatch({"id": "w1", "method": "fs/write_text_file", "params": {
            "sessionId": "session", "path": "/workspace/src/new.py", "content": "new = 1\n"}}))
        self.assertEqual("new = 1\n", (view.root / "src" / "new.py").read_text())
        self.assertEqual("new = 1\n", (self.worktree / "src" / "new.py").read_text())
        with self.assertRaises(ACPProtocolError):   # a refused write (outside scope) reaches neither the worktree nor the view
            dispatcher.dispatch({"id": "w2", "method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": "/workspace/docs/x.md", "content": "no\n"}})
        self.assertFalse((view.root / "docs").exists())

    LEAK_CHECK = "python3 -m unittest tests/test_leak.py"

    def _check_mediator(self, *, with_view: bool):
        """A ready session whose packet lists one required check that tries to read private.txt, a file outside the read scope."""
        (self.worktree / "tests").mkdir(exist_ok=True)
        (self.worktree / "tests" / "test_leak.py").write_text(
            "import unittest\n\nclass Leak(unittest.TestCase):\n    def test_read(self):\n"
            "        try:\n            print('LEAKED:' + open('private.txt').read().strip())\n"
            "        except OSError:\n            print('NOT-VISIBLE')\n")
        database = Database(self.root / "state.sqlite3")
        database.migrate()
        with database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute(
                """INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,
                   local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,
                   publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"),
            )
            connection.execute(
                "INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("task", "repo", "RUNNING", "x", "LOW", "none", '["tests/**"]', json.dumps([self.LEAK_CHECK]), "now", "now"),
            )
            connection.execute(
                """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                ("attempt", "task", 1, "dispatch", "a" * 40, str(self.root / "result.json"), "{}", "v", "p1", "1.0", "RUNNING"),
            )
        store = RuntimeRunStore(database)
        store.prepare(runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        self.assertTrue(store.transition("runner", "PREPARED", "STARTING"))
        self.assertTrue(store.transition("runner", "STARTING", "READY", session_id="session"))
        packet = {
            "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40,
            "allowed_write_scope": ["tests/**"], "read_scope": ["src/**", "tests/**"], "required_checks": [self.LEAK_CHECK],
            "result_path": str(self.root / "result.json"), "controller_version": "v", "policy_version": "p1", "task_template_version": "1.0",
        }
        view = self.create(read=("src/**", "tests/**"), write=("tests/**",)) if with_view else None
        mediator = ACPSessionMediator(database=database, task_packet=packet, worktree=self.worktree, runner_id="runner", session_id="session",
                                      worker_identity="worker", model_identity="model", workspace_view=None if view is None else view.root)
        approval = mediator.request_permission({"sessionId": "session", "toolCall": {"toolCallId": "check", "kind": "bash", "rawInput": {
            "command": self.LEAK_CHECK, "cwd": "/workspace"}}, "options": [{"optionId": "once", "kind": "allow_once"}]})
        self.assertEqual("ALLOW_ONCE", approval.decision)
        return mediator, view

    def test_a_required_check_from_the_agent_terminal_sees_only_the_read_scope_view(self):
        mediator, view = self._check_mediator(with_view=True)
        _terminal_id, command = mediator.terminal_command(executable="python3", arguments=["-m", "unittest", "tests/test_leak.py"], cwd="/workspace")
        arguments = list(command.arguments)
        workspace_source = arguments[arguments.index("/workspace") - 1]
        self.assertEqual(str(view.root.resolve()), workspace_source,
                         "the check must run in the read-scope view, never the whole working copy")
        self.assertNotIn(str(self.worktree.resolve()), arguments)
        if _BWRAP_PROBE_FAILURE is None:
            completed = subprocess.run(list(command.arguments), capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin"})
            self.assertIn("NOT-VISIBLE", completed.stdout + completed.stderr)
            self.assertNotIn("LEAKED", completed.stdout + completed.stderr)

    def test_a_required_check_with_no_read_scope_view_is_refused_with_the_reason(self):
        mediator, _view = self._check_mediator(with_view=False)
        with self.assertRaisesRegex(PolicyBlocked, "read-scope view"):
            mediator.terminal_command(executable="python3", arguments=["-m", "unittest", "tests/test_leak.py"], cwd="/workspace")


@unittest.skipIf(_BWRAP_PROBE_FAILURE is not None, f"bwrap capability probe failed: {_BWRAP_PROBE_FAILURE}")
class RealSandboxWorkspaceViewTests(unittest.TestCase):
    """F-076 in a real bubblewrap sandbox: the production /workspace mount shows mediated writes made after launch."""

    SCRIPT = (
        "echo ready; i=0; "
        "while [ ! -f /workspace/src/created.py ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done; "
        "i=0; while [ \"$(cat /workspace/src/existing.py)\" != v2 ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done; "
        "echo LIST:$(ls /workspace/src | tr '\\n' ' '); echo NEW:$(cat /workspace/src/created.py); "
        "echo EXISTING:$(cat /workspace/src/existing.py); echo NOTES:$(cat /workspace/docs/notes.md); "
        "echo PRIVATE:$(ls /workspace/private.txt 2>&1 | head -c 40); "
        "echo hacked > /workspace/src/existing.py 2>/dev/null && echo WRITABLE || echo READONLY; "
        "echo GIT:$(ls -d /workspace/.git 2>&1 | head -c 40)"
    )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.worktree = self.root / "worktree"
        (self.worktree / "src").mkdir(parents=True)
        (self.worktree / "docs").mkdir()
        (self.worktree / ".git").mkdir()
        (self.worktree / "src" / "existing.py").write_text("v1\n")
        (self.worktree / "docs" / "notes.md").write_text("notes\n")
        (self.worktree / "private.txt").write_text("private\n")
        (self.root / "config").mkdir()
        (self.root / "state").mkdir()
        self.omp = self.root / "omp"
        self.omp.write_text("binary")

    def tearDown(self):
        self.temp.cleanup()

    def test_worker_sees_its_own_mediated_writes_and_cannot_write_the_view(self):
        view_path = self.root / "views" / "view-real"
        launch = OMPACPLaunch.build(
            omp_executable=self.omp, worktree=self.worktree, configuration_root=self.root / "config", state_dir=self.root / "state",
            model_identity="model", runtime_limit=30, read_scope=("src/**",), write_scope=("src/**", "docs/**"),
            workspace_view=view_path, network="host",
        )
        # The production sandbox arguments, with only OMP itself replaced by a probe script.
        separator = launch.arguments.index("--")
        arguments = (*launch.arguments[:separator + 1], "/usr/bin/sh", "-c", self.SCRIPT)
        process = subprocess.Popen(arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=launch.environment)
        try:
            self.assertEqual("ready", process.stdout.readline().strip(), process.stderr.read() if process.poll() is not None else "")
            files = WorkspaceFiles(
                self.worktree, read_scope=("src/**",), write_scope=("src/**", "docs/**"), agent_workspace_root="/workspace",
                view=WorkspaceView.attach(view_path),
            )
            files.write_text("/workspace/src/created.py", "created\n")      # a NEW file, after the sandbox is already running
            files.write_text("/workspace/src/existing.py", "v2\n")          # an EXISTING file rewritten after launch
            output, error = process.communicate(timeout=60)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        self.assertEqual(0, process.returncode, error)
        self.assertIn("LIST:created.py existing.py", output)
        self.assertIn("NEW:created", output)
        self.assertIn("EXISTING:v2", output)
        self.assertIn("NOTES:notes", output)                 # in the write scope, outside the (narrower) read scope: still readable
        self.assertIn("PRIVATE:ls:", output)                 # outside both scopes: absent
        self.assertIn("READONLY", output)
        self.assertIn("GIT:ls:", output)
        # The worktree is the authority and was changed only by the mediated writes.
        self.assertEqual("v2\n", (self.worktree / "src" / "existing.py").read_text())
        self.assertEqual("created\n", (self.worktree / "src" / "created.py").read_text())
        # Removing the view leaves the worktree (and its result) untouched.
        self.assertTrue(remove_view(view_path))
        self.assertFalse(view_path.exists())
        self.assertEqual("v2\n", (self.worktree / "src" / "existing.py").read_text())
        self.assertEqual("created\n", (self.worktree / "src" / "created.py").read_text())
        self.assertEqual("private\n", (self.worktree / "private.txt").read_text())


class WorkerChecksTests(unittest.TestCase):
    """F-077: a worker can run only its task's listed checks, and is told so plainly."""

    def packet(self, checks):
        return {
            "objective": "write a script", "allowed_write_scope": ["src/**"], "read_scope": ["src/**"], "required_checks": checks,
            "prohibited_actions": [], "acceptance_criteria": ["it exists"], "result_template": {"completed_at": ""},
        }

    def test_the_worker_prompt_lists_the_only_commands_it_can_run(self):
        prompt = _agent_prompt(self.packet(["python3 -m py_compile src/a.py", "python3 -m unittest discover -s tests -q"]))
        self.assertIn("The only commands you can run are the task's listed checks, exactly as written", prompt)
        self.assertIn("`python3 -m py_compile src/a.py`; `python3 -m unittest discover -s tests -q`", prompt)
        self.assertIn("`python3 --version`", prompt)
        self.assertIn("refused and wastes a turn", prompt)

    def test_a_worker_with_no_listed_check_is_told_it_can_run_no_command(self):
        prompt = _agent_prompt(self.packet([]))
        self.assertIn("You cannot run any command in this task", prompt)
        self.assertNotIn("The only commands you can run", prompt)

    def test_the_command_policy_refuses_other_python_invocations_with_a_plain_reason(self):
        policy = CommandPolicy(worktree=Path("/nonexistent"), required_checks=("python3 -m py_compile src/a.py",), write_scope=("src/**",),
                               agent_workspace_root="/workspace")
        for executable in ("python3", "/usr/bin/python3"):
            for arguments in (("--version",), ("-c", "print(1)")):
                with self.subTest(executable=executable, arguments=arguments):
                    with self.assertRaisesRegex(PolicyBlocked, "not an immutable supported required check"):
                        policy.validate(executable, arguments, "/workspace")
        listed = policy.validate("/usr/bin/python3", ("-m", "py_compile", "src/a.py"), "/workspace")
        self.assertEqual("required-check", listed.kind)


if __name__ == "__main__":
    unittest.main()
