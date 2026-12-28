"""PX-R8 part C (ECO-D-146) worker: C0 (a unit's delegation is asked for scopes too, plain fix words) and S1 (the agent's tree runs in a cgroup namespace rooted at its job group)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import tests as suite
from forgecommand.runtime.acp import OMPACPLaunch
from forgecommand.worker import job_group
from forgecommand.worker.guard_state import SIGNAL_BOUND_REASONS
from forgecommand.worker.job_group import NO_CGROUP_NAMESPACE, NO_JOB_CGROUP, SETUP_AGAIN, JobGroups, agent_confined, namespace_problem
from forgecommand.worker.space_guard import kill_process_tree
from tests.test_px11_r8_worker import R8World

USER = "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service"
SRC = str(Path(job_group.__file__).resolve().parents[2])


def answer(value: str, code: int = 0, asked: list[list[str]] | None = None):
    def run(argv: list[str]) -> tuple[int, str]:
        if asked is not None:
            asked.append(argv)
        return code, value
    return run


class ScopeDelegationTests(unittest.TestCase):
    """C0 (a): a scope is asked like a service; only a path with no systemd unit or slice keeps the old answer."""

    def test_a_scope_without_delegation_is_a_reason_and_with_it_is_not(self) -> None:
        asked: list[list[str]] = []
        scope = Path(f"{USER}/app.slice/run-p1234.scope")
        reason = job_group.unit_undelegated(scope, answer("no\n", asked=asked)) or ""
        self.assertEqual(["systemctl", "--user", "show", "run-p1234.scope", "--property=Delegate", "--value"], asked[-1])
        self.assertIn("run-p1234.scope is not delegated (Delegate=no)", reason)
        self.assertIsNone(job_group.unit_undelegated(scope, answer("yes\n")))
        self.assertIn("no answer from the service manager", job_group.unit_undelegated(scope, answer("", 1)) or "")
        asked.clear()
        self.assertIsNotNone(job_group.unit_undelegated(Path("/sys/fs/cgroup/system.slice/docker-abc.scope"), answer("no", asked=asked)))
        self.assertEqual(["systemctl", "show", "docker-abc.scope", "--property=Delegate", "--value"], asked[-1], "a system scope is asked of the system manager")

    def test_a_folder_below_a_unit_asks_that_unit_and_a_folder_in_a_slice_is_a_reason(self) -> None:
        asked: list[list[str]] = []
        self.assertIsNone(job_group.unit_undelegated(Path(f"{USER}/app.slice/w.service/inner"), answer("yes", asked=asked)))
        self.assertEqual("w.service", asked[-1][3], "the nearest unit is asked")
        asked.clear()
        reason = job_group.unit_undelegated(Path(f"{USER}/app.slice/hand-made"), answer("yes", asked=asked)) or ""
        self.assertEqual([], asked, "a slice is never delegated: nothing to ask")
        self.assertIn("sits directly in app.slice", reason)

    def test_a_container_or_pod_cgroup_is_not_judged(self) -> None:
        asked: list[list[str]] = []
        for path in ("/sys/fs/cgroup", "/sys/fs/cgroup/kubepods/burstable/pod-1/0123abcd"):
            self.assertIsNone(job_group.unit_undelegated(Path(path), answer("no", asked=asked)), path)
        self.assertEqual([], asked)

    def test_the_real_manager_says_the_suites_own_scope_is_not_delegated_and_the_worker_falls_back(self) -> None:
        own = job_group.own_cgroup()
        if own is None or not own.name.endswith(".scope") or not (own / "cgroup.procs").exists():
            self.skipTest(f"the suite does not run in a systemd scope ({own})")
        code, said = suite.real_manager_answer(["systemctl", "--user", "show", own.name, "--property=Delegate", "--value"])
        if code != 0 or said.strip() == "yes":
            self.skipTest(f"the user manager did not say this scope is undelegated (exit {code}, {said.strip()!r})")
        root = Path(tempfile.mkdtemp(prefix="fc-r8c-"))
        self.addCleanup(shutil.rmtree, root, True)
        with mock.patch.object(job_group, "manager_answer", suite.real_manager_answer):      # (the real systemctl, not the suite's answer)
            groups = JobGroups(root)
        self.assertEqual("fallback", groups.mechanism)
        self.assertIn(f"{own.name} is not delegated (Delegate={said.strip()})", groups.reason or "")
        self.assertEqual(NO_JOB_CGROUP, groups.bound_reason)
        self.assertTrue(job_group.unqualified(root), "the unqualified marker is written")


class PlainFixWordsTests(R8World):
    """C0 (b): the reason tells the person what to run, never to edit a unit."""

    def test_every_delegation_reason_names_the_setup_command(self) -> None:
        self.assertEqual("run `forgecommand-worker setup` again on this machine, which installs the worker's unit with delegation", SETUP_AGAIN)
        for reason in (job_group.unit_undelegated(Path(f"{USER}/app.slice/forgecommand-worker-m.service"), answer("no")),
                       job_group.unit_undelegated(Path(f"{USER}/app.slice/run-1.scope"), answer("", 1)),
                       job_group.unit_undelegated(Path(f"{USER}/app.slice/odd"), answer("yes"))):
            self.assertTrue((reason or "").endswith(SETUP_AGAIN), reason)
            self.assertNotIn("Delegate=yes", reason or "")
        source = Path(job_group.__file__).read_text(encoding="utf-8")
        self.assertNotIn("give the worker's unit Delegate=yes", source)

    def test_the_machine_page_words_carry_the_setup_command(self) -> None:
        reason = job_group.unit_undelegated(Path(f"{USER}/app.slice/forgecommand-worker-m.service"), answer("no"))
        groups = SimpleNamespace(mechanism="fallback", reason=reason, bound_reason=NO_JOB_CGROUP, root=self.root, folder=lambda _job: None, parents=lambda: [])
        (self.root / job_group.UNQUALIFIED_NAME).write_text("unqualified\n")
        _ledger, guard = self.guard_with(groups=groups)
        report = guard.report() or {}
        self.assertEqual("no_job_cgroup", report["signal_bound"]["reason"])
        self.assertIn("has no cgroup of its own for jobs, so a stop cannot be confirmed", report["words"])
        self.assertIn("run `forgecommand-worker setup` again on this machine", report["words"])
        self.assertNotIn("Delegate=yes", report["words"])
        self.assertIn(f"so a stop cannot be confirmed; {SETUP_AGAIN} (No per-job cgroup: the worker's unit forgecommand-worker-m.service",
                      report["words"], "the fix comes first, the cause after it (a cut at 400 characters shortens only the cause)")
        self.assertLessEqual(len(report["words"]), 400)


ADVERSARY = r'''#!/usr/bin/python3 -I
import errno, os, time
out = "/out"
target = open(out + "/target").read().strip()
def attempt(who):
    try:
        with open(target, "w") as handle:
            handle.write("0")
        result = "MOVED"
    except OSError as exc:
        result = errno.errorcode.get(exc.errno, str(exc.errno))
    seen = open("/proc/self/cgroup").read().strip()
    with open(out + "/" + who + ".tmp", "w") as handle:
        handle.write(result + " " + seen + "\n")
    os.rename(out + "/" + who + ".tmp", out + "/" + who)
child = os.fork()
if child == 0:
    os.setsid()
    attempt("child")
    while True:
        time.sleep(1)
attempt("agent")
while True:
    time.sleep(1)
'''


class AgentNamespaceTests(unittest.TestCase):
    """S1: a real bubblewrap sandbox, started inside a real job group, cannot move the agent or its child into the parent cgroup; the stop leaves both dead."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="fc-r8c-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        if not Path(job_group.BWRAP).is_file():
            self.skipTest("bubblewrap is not installed")
        self.groups = JobGroups(self.root)
        if self.groups.mechanism != "cgroup":
            self.skipTest(f"no per-job cgroup for this test process ({self.groups.reason})")

    def launch_arguments(self, token: str) -> tuple[str, ...]:
        """The production launch (OMPACPLaunch.build) with the adversary as the agent program."""
        worktree = self.root / "worktree"
        (worktree / "src").mkdir(parents=True)
        (worktree / "src" / "a.txt").write_text("a\n")
        program = self.root / "adversary"
        program.write_text(ADVERSARY)
        program.chmod(0o755)
        for name in ("config", "state", "out"):
            (self.root / name).mkdir()
        launch = OMPACPLaunch.build(omp_executable=program, worktree=worktree, configuration_root=self.root / "config", state_dir=self.root / "state", model_identity=token,
                                    runtime_limit=60, read_scope=("src/**",), workspace_view=self.root / "views" / "view", network="host")
        return tuple(launch.arguments)

    def run_adversary(self, arguments: tuple[str, ...], token: str) -> tuple[subprocess.Popen, Path, dict[str, str]]:
        folder = self.groups.create("job-escape")
        assert folder is not None and self.groups.parent is not None
        (self.root / "out" / "target").write_text(str(self.groups.parent / "cgroup.procs") + "\n")
        index = arguments.index("--")
        # (the adversary's best handle: the HOST cgroup tree, mounted writable inside the sandbox, so it can name its parent's cgroup.procs; production mounts no /sys at all)
        armed = (*arguments[:index], "--bind", "/sys/fs/cgroup", "/sys/fs/cgroup", "--bind", str(self.root / "out"), "/out", *arguments[index:])
        process = subprocess.Popen(self.groups.trampoline(folder, list(armed)), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                   start_new_session=True, env={"PATH": "/usr/bin:/bin", "PYTHONPATH": SRC, "PYTHONDONTWRITEBYTECODE": "1"})
        self.addCleanup(self.cleanup, process, folder, token)
        deadline = time.monotonic() + 20
        out = self.root / "out"
        while time.monotonic() < deadline and not ((out / "agent").exists() and (out / "child").exists()):
            if process.poll() is not None:
                self.fail(f"the sandbox ended early: {process.stderr.read().decode(errors='replace') if process.stderr else ''}")
            time.sleep(0.05)
        said = {who: (out / who).read_text().strip() for who in ("agent", "child") if (out / who).exists()}
        self.assertEqual({"agent", "child"}, set(said), "the agent and its child both tried")
        return process, folder, said

    @staticmethod
    def with_token(token: str) -> list[int]:
        found = []
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                raw = Path(f"/proc/{entry}/cmdline").read_bytes()
                state = Path(f"/proc/{entry}/stat").read_text().rsplit(")", 1)[1].split()[0]
            except OSError:
                continue
            if token.encode() in raw.split(b"\0") and state not in ("Z", "X"):
                found.append(int(entry))
        return found

    def cleanup(self, process: subprocess.Popen, folder: Path, token: str) -> None:
        JobGroups.kill(folder)
        for pid in self.with_token(token):
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            pass
        for _ in range(50):
            if JobGroups.remove(folder):
                break
            time.sleep(0.05)

    def test_the_production_launch_carries_the_namespace_flags_before_its_command(self) -> None:
        arguments = self.launch_arguments("model-" + uuid.uuid4().hex)
        self.assertTrue(agent_confined(arguments))
        self.assertFalse(agent_confined(tuple(item for item in arguments if item != "--unshare-cgroup")))
        self.assertFalse(agent_confined(("/usr/bin/bwrap", "--unshare-user", "--", "/bin/x", "--unshare-cgroup")), "a flag after -- is the command's, not the sandbox's")
        self.assertFalse(agent_confined(("/opt/omp", "--unshare-user", "--unshare-cgroup")))

    def test_the_agent_and_its_child_cannot_join_the_parent_cgroup_and_the_stop_leaves_both_dead(self) -> None:
        token = "model-" + uuid.uuid4().hex
        process, folder, said = self.run_adversary(self.launch_arguments(token), token)
        for who in ("agent", "child"):
            self.assertEqual("ENOENT 0::/", said[who], f"{who}: the kernel refused the move and its namespace is rooted at the job group")
        tree = self.with_token(token)
        members = job_group.members_of(folder)
        self.assertGreaterEqual(len(tree), 4, "outer bwrap, the namespace's init, the agent, its child")
        self.assertEqual(set(), set(tree) - set(members), "every process of the agent is still in its job group")
        self.assertTrue(kill_process_tree([process.pid], cgroup=folder), "the production stop confirms the job gone")
        process.wait(5)
        self.assertEqual([], self.with_token(token), "the agent and its child are dead")
        self.assertFalse(folder.exists() and job_group.members_of(folder), "the job group is empty")
        print(f"EVIDENCE finding=R8C-S1 agent={said['agent']!r} child={said['child']!r} tree={len(tree)} stop=confirmed")

    def test_control_without_the_cgroup_namespace_the_same_agent_leaves_its_group(self) -> None:
        token = "model-" + uuid.uuid4().hex
        arguments = tuple(item for item in self.launch_arguments(token) if item != "--unshare-cgroup")
        process, folder, said = self.run_adversary(arguments, token)
        self.assertTrue(said["agent"].startswith("MOVED "), said)
        moved = set(self.with_token(token)) - set(job_group.members_of(folder))
        self.assertTrue(moved, "without the namespace the agent is outside its job group: the namespace is what holds it")
        kill_process_tree([process.pid], cgroup=folder)
        process.wait(5)
        print(f"EVIDENCE finding=R8C-S1-control agent={said['agent'].split()[0]} child={said['child'].split()[0]} outside_group={len(moved)} "
              f"alive_after_stop={len(self.with_token(token))}")


class NamespaceQualificationTests(R8World):
    """S1: a machine whose sandbox cannot take a cgroup namespace (or a pod-only agent) is the fallback, reported ``no_cgroup_namespace``."""

    def groups_or_skip(self, **kwargs) -> JobGroups:
        groups = JobGroups(self.root / "probe-root", **kwargs)
        if groups.parent is None or not (groups.parent / "cgroup.procs").exists():
            self.skipTest("no cgroup v2 for this test process")
        return groups

    def test_this_machine_takes_a_cgroup_namespace_rooted_at_a_job_group(self) -> None:
        groups = self.groups_or_skip()
        if groups.mechanism != "cgroup":
            self.skipTest(f"no per-job cgroup for this test process ({groups.reason})")
        self.assertEqual(NO_JOB_CGROUP, groups.bound_reason)
        folder = groups.create("job-ns")
        assert folder is not None
        self.addCleanup(JobGroups.remove, folder)
        self.assertIsNone(namespace_problem(folder))
        broken = self.root / "bwrap-broken"
        broken.write_text("#!/bin/sh\necho 'bwrap: No permissions to create a new namespace' >&2\nexit 1\n")
        broken.chmod(0o755)
        self.assertIn("cannot take a cgroup namespace on this machine (bwrap: No permissions", namespace_problem(folder, bwrap=str(broken)) or "")

    def assert_namespace_fallback(self, groups: JobGroups, words: str) -> None:
        self.assertEqual("fallback", groups.mechanism)
        self.assertEqual(NO_CGROUP_NAMESPACE, groups.bound_reason)
        self.assertIn(words, groups.reason or "")
        self.assertTrue(job_group.unqualified(groups.root), "the unqualified marker: admission stays closed after a guard stop, the reset uses the legacy scan")
        _ledger, guard = self.guard_with(groups=groups)
        report = guard.report() or {}
        self.assertEqual({"qualified": False, "reason": "no_cgroup_namespace"}, {key: report["signal_bound"][key] for key in ("qualified", "reason")})
        self.assertIn("This machine cannot keep an agent inside its job's cgroup, so a stop cannot be confirmed (No cgroup namespace:", report["words"])
        self.assertNotIn("forgecommand-worker setup", report["words"], "running the setup again would not help")
        self.assertIn("no_cgroup_namespace", SIGNAL_BOUND_REASONS)

    def test_a_machine_whose_sandbox_cannot_take_a_cgroup_namespace_is_unqualified(self) -> None:
        with mock.patch.object(job_group, "namespace_problem", lambda _group: "the agent's sandbox cannot take a cgroup namespace on this machine (bwrap: denied)"):
            groups = self.groups_or_skip()
        if groups.reason and "cannot take a cgroup namespace" not in groups.reason:
            self.skipTest(f"no per-job cgroup for this test process ({groups.reason})")
        self.assert_namespace_fallback(groups, "cannot take a cgroup namespace on this machine (bwrap: denied), so an agent could leave its job's cgroup")

    def test_a_pod_only_agent_has_no_cgroup_namespace_and_is_unqualified(self) -> None:
        groups = self.groups_or_skip(sandboxed_agents=False)
        if groups.reason and "without the worker's sandbox" not in groups.reason:
            self.skipTest(f"no per-job cgroup for this test process ({groups.reason})")
        self.assert_namespace_fallback(groups, "the agent runs without the worker's sandbox in this pod")


if __name__ == "__main__":
    unittest.main()
