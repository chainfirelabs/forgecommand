import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import verification
from forgecommand.errors import PolicyBlocked
from forgecommand.runtime.acp import BubblewrapCommand
from forgecommand.verification import CheckResult, build_check_argv, run_checks
from tests.private_home import user_home

BWRAP = "/usr/bin/bwrap"
EXPECTED_ENVIRONMENT = {
    "HOME": "/tmp", "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
    "PYTHONPYCACHEPREFIX": "/tmp/pycache", "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
}


class SandboxFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name).resolve()
        self.repo = base / "repo"
        self.worktree = base / "worktrees" / "candidate"
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        for key, value in (("user.name", "T"), ("user.email", "t@example.invalid")):
            subprocess.run(["git", "-C", self.repo, "config", key, value], check=True)
        (self.repo / "a.txt").write_text("a\n")
        subprocess.run(["git", "-C", self.repo, "add", "a.txt"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "base"], check=True)
        self.worktree.parent.mkdir()
        subprocess.run(["git", "-C", self.repo, "worktree", "add", "-q", "-b", "cand", self.worktree], check=True)
        self.base = base

    def argv(self, command="true"):
        return list(BubblewrapCommand.for_controller_check(command=command, worktree=self.worktree, bwrap=BWRAP).arguments)


class ControllerCheckArgvTests(SandboxFixture):
    def test_argv_is_a_direct_non_login_shell_inside_a_fully_unshared_sandbox(self):
        argv = self.argv("python3 -m unittest")
        self.assertEqual(argv[0], BWRAP)
        for flag in ("--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc",
                     "--unshare-uts", "--unshare-cgroup", "--unshare-net", "--clearenv"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--cap-drop") + 1], "ALL")
        self.assertEqual(argv[argv.index("--") + 1:], ["/usr/bin/bash", "--noprofile", "--norc", "-c", "python3 -m unittest"])
        self.assertNotIn("-l", argv)
        self.assertNotIn("-lc", argv)
        self.assertLess(argv.index("--clearenv"), argv.index("--setenv"))
        self.assertEqual(argv[argv.index("--chdir") + 1], "/workspace")

    def test_environment_is_the_exact_allowlist_and_nothing_inherited(self):
        argv = self.argv()
        environment = {argv[i + 1]: argv[i + 2] for i, item in enumerate(argv) if item == "--setenv"}
        self.assertEqual(environment, EXPECTED_ENVIRONMENT)

    def test_worktree_and_git_administration_are_read_only_and_nothing_else_is_mounted(self):
        argv = self.argv()
        self.assertNotIn("--bind", argv)
        self.assertNotIn("--bind-try", argv)
        self.assertNotIn("--dev-bind", argv)
        read_only = [(argv[i + 1], argv[i + 2]) for i, item in enumerate(argv) if item == "--ro-bind"]
        self.assertIn((str(self.worktree), "/workspace"), read_only)
        git_dir = next((self.repo / ".git" / "worktrees").iterdir())
        self.assertIn((str(git_dir), str(git_dir)), read_only)
        self.assertIn((str(self.repo / ".git"), str(self.repo / ".git")), read_only)
        self.assertEqual(sorted(source for source, _ in read_only), sorted(
            ["/usr", str(self.worktree), str(git_dir), str(self.repo / ".git")]))
        home = user_home()
        self.assertFalse([item for item in argv if item.startswith(home) and home != "/"])
        self.assertFalse([item for item in argv if ".runtime" in item or "SSH_AUTH_SOCK" in item])
        self.assertEqual(argv[argv.index("--tmpfs") + 1], "/tmp")

    def test_worktree_without_git_administration_cannot_be_sandboxed(self):
        plain = self.base / "plain"
        plain.mkdir()
        with self.assertRaises(PolicyBlocked):
            BubblewrapCommand.for_controller_check(command="true", worktree=plain, bwrap=BWRAP)

    def test_standalone_repository_git_directory_needs_no_extra_mounts(self):
        argv = list(BubblewrapCommand.for_controller_check(command="true", worktree=self.repo, bwrap=BWRAP).arguments)
        read_only = [(argv[i + 1], argv[i + 2]) for i, item in enumerate(argv) if item == "--ro-bind"]
        self.assertEqual(read_only, [("/usr", "/usr"), (str(self.repo), "/workspace")])
        self.assertNotIn("--dir", argv[:argv.index("--setenv")][argv.index("--chdir"):])

    def test_git_symlink_or_missing_git_still_fails_closed(self):
        linked = self.base / "linked"
        linked.mkdir()
        (linked / ".git").symlink_to(self.repo / ".git")
        with self.assertRaises(PolicyBlocked):
            BubblewrapCommand.for_controller_check(command="true", worktree=linked, bwrap=BWRAP)

    def test_relative_bwrap_and_empty_command_are_refused(self):
        with self.assertRaises(PolicyBlocked):
            BubblewrapCommand.for_controller_check(command="true", worktree=self.worktree, bwrap="bwrap")
        with self.assertRaises(PolicyBlocked):
            BubblewrapCommand.for_controller_check(command="  ", worktree=self.worktree, bwrap=BWRAP)


class ResourceLimitAndTimeoutTests(SandboxFixture):
    def test_missing_prlimit_fails_closed_without_running_anything(self):
        with patch.object(verification, "BWRAP_EXECUTABLE", BWRAP), \
             patch.object(verification, "PRLIMIT_EXECUTABLE", str(self.base / "no-prlimit")), \
             patch.object(verification.subprocess, "run", side_effect=AssertionError("must not execute")):
            if not Path(BWRAP).is_file():
                self.skipTest("bubblewrap is not installed")
            results = run_checks(self.worktree, ["echo hi"])
        self.assertEqual([(False, 126)], [(r.passed, r.returncode) for r in results])
        self.assertIn("never executed without resource limits", results[0].output)

    def test_a_timed_out_check_is_a_timeout_not_a_controller_malfunction(self):
        with patch.object(verification.subprocess, "run", side_effect=subprocess.TimeoutExpired(["x"], 3)):
            results = run_checks(self.worktree, ["sleep 100", "echo never"], timeout=3, argv_factory=lambda command, worktree: ["/usr/bin/true"])
        self.assertEqual(1, len(results), "nothing after a timed-out check runs")
        self.assertEqual((False, 124, True), (results[0].passed, results[0].returncode, results[0].timed_out))
        self.assertIn("3 second limit", results[0].output)

    def test_the_controller_classifies_a_check_timeout_as_timeout(self):
        from forgecommand.controller import failure_class_for_exception
        from forgecommand.errors import CheckTimedOut, DeterministicCheckFailure
        from forgecommand.failures import FailureClass
        self.assertEqual(FailureClass.TIMEOUT, failure_class_for_exception(CheckTimedOut("slow")))
        self.assertEqual(FailureClass.FAILED_DETERMINISTIC_CHECK, failure_class_for_exception(DeterministicCheckFailure("failed")))
        self.assertTrue(issubclass(CheckTimedOut, DeterministicCheckFailure))

    def test_the_default_argv_applies_the_documented_ceilings(self):
        if not Path(BWRAP).is_file() or not Path(verification.PRLIMIT_EXECUTABLE).is_file():
            self.skipTest("bubblewrap and prlimit are required")
        with patch.object(verification, "BWRAP_EXECUTABLE", BWRAP):
            argv = build_check_argv("true", self.worktree)
        self.assertEqual(verification.PRLIMIT_EXECUTABLE, argv[0])
        limits = argv[1:argv.index("--")]
        self.assertEqual(list(verification.CHECK_RESOURCE_LIMITS), limits)
        self.assertEqual({"--data", "--fsize", "--core", "--nofile"}, {item.split("=")[0] for item in limits})


class RunChecksIsolationTests(SandboxFixture):
    def test_run_checks_passes_the_sandbox_argv_and_a_minimal_process_environment(self):
        calls = []

        def fake_run(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, stdout="ok", stderr="")

        with patch.dict(os.environ, {"CANARY_SECRET": "leak", "SSH_AUTH_SOCK": "/tmp/agent", "HOME": "/home/canary"}), \
             patch.object(verification, "BWRAP_EXECUTABLE", BWRAP), \
             patch.object(verification.subprocess, "run", fake_run):
            if not Path(BWRAP).is_file() or not Path(verification.PRLIMIT_EXECUTABLE).is_file():
                self.skipTest("bubblewrap and prlimit are required")
            results = run_checks(self.worktree, ["echo one", "echo two"])
        self.assertEqual([r.passed for r in results], [True, True])
        self.assertEqual(len(calls), 2)
        for (argv, kwargs), command in zip(calls, ("echo one", "echo two")):
            # FR-36: every check is wrapped in resource ceilings; the sandbox argv itself is unchanged inside the wrapper.
            self.assertEqual(argv, [verification.PRLIMIT_EXECUTABLE, *verification.CHECK_RESOURCE_LIMITS, "--", *self.argv(command)])
            self.assertEqual(kwargs["env"], {"PATH": "/usr/bin:/bin"})
            self.assertNotIn("cwd", kwargs)
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)

    def test_missing_bubblewrap_fails_closed_without_running_anything(self):
        with patch.object(verification, "BWRAP_EXECUTABLE", str(self.base / "no-bwrap")), \
             patch.object(verification.subprocess, "run", side_effect=AssertionError("must not execute")):
            results = run_checks(self.worktree, ["echo hi", "echo later"])
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].passed)
        self.assertEqual(results[0].returncode, 126)
        self.assertIn("never executed outside a sandbox", results[0].output)

    def test_unisolatable_worktree_fails_closed_without_running_anything(self):
        plain = self.base / "plain"
        plain.mkdir()
        if not Path(BWRAP).is_file():
            self.skipTest("bubblewrap is not installed")
        with patch.object(verification, "BWRAP_EXECUTABLE", BWRAP), \
             patch.object(verification.subprocess, "run", side_effect=AssertionError("must not execute")):
            results = run_checks(plain, ["echo hi"])
        self.assertEqual([r.passed for r in results], [False])
        self.assertIn("sandbox unavailable", results[0].output)

    def test_sandbox_setup_failure_is_a_non_passing_check_with_plain_language_hint(self):
        def fake_run(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="bwrap: setting up uid map: Permission denied\n")

        with patch.object(verification, "BWRAP_EXECUTABLE", BWRAP), patch.object(verification.subprocess, "run", fake_run):
            if not Path(BWRAP).is_file():
                self.skipTest("bubblewrap is not installed")
            results = run_checks(self.worktree, ["true"])
        self.assertFalse(results[0].passed)
        self.assertIn("treated as failed", results[0].output)

    def test_injected_factory_is_used_and_default_factory_is_the_sandbox(self):
        self.assertIs(verification.check_argv_factory, build_check_argv)
        seen = []

        def factory(command, worktree):
            seen.append((command, worktree))
            return ["/usr/bin/true"]

        results = run_checks(self.worktree, ["whatever"], argv_factory=factory)
        self.assertEqual(seen, [("whatever", self.worktree)])
        self.assertEqual(results, [CheckResult("whatever", True, 0, "")])


def _bwrap_probe_failure() -> str | None:
    if not Path(BWRAP).is_file():
        return f"{BWRAP} is not installed"
    completed = subprocess.run(
        [BWRAP, "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup",
         "--unshare-net", "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
         "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
         "/usr/bin/true"],
        capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"},
    )
    if completed.returncode != 0:
        return "bubblewrap cannot create its namespace sandbox on this host: " + completed.stderr.strip()[:200]
    return None


_PROBE_FAILURE = _bwrap_probe_failure()


@unittest.skipIf(_PROBE_FAILURE is not None, f"bwrap capability probe failed: {_PROBE_FAILURE}")
class RealSandboxExecutionTests(SandboxFixture):
    def test_canary_check_sees_no_secrets_network_or_writable_controller_state(self):
        canary_file = self.base / "canary-credential.txt"
        canary_file.write_text("top secret\n")
        database = self.base / ".runtime" / "state" / "controller.sqlite3"
        database.parent.mkdir(parents=True)
        database.write_bytes(b"controller database bytes")
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        script = "\n".join([
            'test -z "${CANARY_SECRET-}" || { echo env-leaked; exit 11; }',
            'test -z "${SSH_AUTH_SOCK-}" || { echo agent-leaked; exit 12; }',
            f'test ! -e "{canary_file}" || {{ echo file-leaked; exit 13; }}',
            f'test ! -e "{database}" || {{ echo db-visible; exit 14; }}',
            f'/usr/bin/python3 -c "import socket; socket.create_connection((\'127.0.0.1\', {port}), 2)" 2>/dev/null '
            '&& { echo network-open; exit 15; }',
            'touch /workspace/written 2>/dev/null && { echo worktree-writable; exit 16; }',
            f'echo x >> "{database}" 2>/dev/null && {{ echo db-writable; exit 17; }}',
            'test "$HOME" = /tmp || exit 18',
            'git -C /workspace diff --check || exit 19',
            'git -C /workspace status --porcelain >/dev/null || exit 20',
            'echo SANDBOX-OK',
        ])
        with patch.dict(os.environ, {"CANARY_SECRET": "leak", "SSH_AUTH_SOCK": str(self.base / "agent.sock")}):
            results = run_checks(self.worktree, [script])
        self.assertEqual((results[0].passed, results[0].returncode), (True, 0), results[0].output)
        self.assertIn("SANDBOX-OK", results[0].output)
        self.assertFalse((self.worktree / "written").exists())
        self.assertEqual(database.read_bytes(), b"controller database bytes")


    def test_a_real_check_runs_under_the_resource_ceilings_and_a_hung_one_is_stopped(self):
        if not Path(verification.PRLIMIT_EXECUTABLE).is_file():
            self.skipTest("prlimit is not installed")
        results = run_checks(self.worktree, ['echo "data=$(ulimit -d) file=$(ulimit -f) core=$(ulimit -c) files=$(ulimit -n)"'])
        self.assertTrue(results[0].passed, results[0].output)
        self.assertIn("data=8388608 file=1048576 core=0 files=4096", results[0].output)
        stopped = run_checks(self.worktree, ["sleep 30"], timeout=1)
        self.assertEqual((False, True), (stopped[0].passed, stopped[0].timed_out))


if __name__ == "__main__":
    unittest.main()
