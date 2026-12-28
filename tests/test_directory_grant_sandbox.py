"""FC-32.2: how a granted directory reaches (and does not reach) a sandbox.

* **Packet and dispatch**: the live grants of the step's project are frozen into its packet; every one is checked again before anything is claimed (ledger, roots, filesystem); a revoked one means the step is
  prepared again; a runtime that cannot bind (another machine, the pane transport, a worker service, an environment preview, a sandbox program without descriptor binds) refuses the step with nothing claimed.
* **The argument vector** mounts a grant only by ``--ro-bind-fd`` at ``/grants/<n>``; no path of a grant is ever in it; the controller's own check sandbox never gets one.
* **The supervisor** opens each directory itself by the no-follow walk and compares the device and inode the dispatcher saw; a link or a replacement swapped in between stops the start.
* **Inside the sandbox** (the real supervisor, a stand-in agent program, bubblewrap in a throwaway tree): the agent and its terminal commands read under ``/grants/<n>`` and cannot write there.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from forgecommand import directory_grants as grants
from forgecommand.approval_gate import ApprovalContext, OperationApprovalGate
from forgecommand.database import Database
from forgecommand.directory_grants import DirectoryGrantError, DirectoryGrantUnavailable, GrantMount, OpenedGrants
from forgecommand.errors import ConductorError, PlanDefect, PolicyBlocked
from forgecommand.runtime import acp_supervisor
from forgecommand.runtime.acp import ACPProcessRunner, BubblewrapCommand, BubblewrapTerminalExecutor, CommandSpec, OMPACPLaunch
from forgecommand.states import TaskState, legal_operator_actions
from forgecommand.worker.executor import JobExecution, JobFailed
from tests import fast_fixtures
from tests.test_acp_supervisor_process import SANDBOX_PROBLEM, RealSupervisorProcessTests
from tests.test_directory_grants import Tree
from tests.test_document_dispatch import DispatchWorld
from tests.agent_tool_seam import stand_in_agent_tool

REQUEST = "rq-0123456789abcdef"
WP = "pj-0123456789abcdef"
NOW = "2026-10-28T00:00:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _read_scope_view(root, worktree, packet, *, name="view"):
    """The read-scope view a production mediator always has: an agent-started command runs there, never in the whole working copy."""
    from forgecommand.runtime.workspace_view import WorkspaceView
    views = Path(root) / "views"
    number = len(list(views.iterdir())) if views.is_dir() else 0
    return WorkspaceView.create(views / f"{name}-{number}", worktree=worktree, read_scope=packet["read_scope"], write_scope=packet["allowed_write_scope"]).root


class Mounted(Tree):
    """The tree of ``Tree`` with two granted directories (``data`` and ``other``) and the mounts the dispatcher would have built for them."""

    def setUp(self) -> None:
        super().setUp()
        (self.root / "other" / "o.txt").write_text("other\n", encoding="utf-8")
        self.mounts = self.mount(self.data, str(self.root / "other"))

    @staticmethod
    def mount(*paths: str) -> list[GrantMount]:
        found = []
        for number, path in enumerate(paths, start=1):
            dev, ino = grants.inspect_directory(path)
            found.append(GrantMount(f"dg-{number:016x}", path, f"/grants/{number}", dev, ino))
        return found


# ============================================================================================ the argument vectors
class ArgvTests(Mounted):
    def launch(self, mounts: list[GrantMount]) -> OMPACPLaunch:
        omp = self.base / "omp"
        omp.write_text("binary", encoding="utf-8")
        worktree = self.base / "work"
        (worktree / "src").mkdir(parents=True, exist_ok=True)
        (worktree / "src" / "visible.py").write_text("visible\n", encoding="utf-8")
        return OMPACPLaunch.build(omp_executable=omp, worktree=worktree, configuration_root=self.base / "config", state_dir=self.base / "state", model_identity="example-model", runtime_limit=60,
                                  read_scope=("src/**",), workspace_view=self.base / "views" / f"v{len(mounts)}", network="host", grants=mounts)

    def test_a_launch_without_grants_has_no_mount_for_them_at_all(self) -> None:
        arguments = self.launch([]).arguments
        self.assertNotIn(grants.FD_FLAG, arguments)
        self.assertFalse([item for item in arguments if "/grants" in item or item.startswith(grants.FD_PLACEHOLDER)])

    def test_the_launch_mounts_each_grant_by_descriptor_at_its_fixed_mount_and_never_by_path(self) -> None:
        arguments = self.launch(self.mounts).arguments
        triples = [arguments[index:index + 3] for index, item in enumerate(arguments) if item == "--ro-bind-fd"]
        self.assertEqual([("--ro-bind-fd", "@grant-fd:1", "/grants/1"), ("--ro-bind-fd", "@grant-fd:2", "/grants/2")], [tuple(item) for item in triples])
        for grant in self.mounts:
            self.assertFalse([item for item in arguments if grant.path in item], "no path of a grant is in the argument vector")
        destinations = [arguments[index + 2] for index, item in enumerate(arguments) if item in {"--bind", "--ro-bind", "--ro-bind-fd", "--bind-fd", "--bind-try", "--ro-bind-try", "--dev-bind", "--tmpfs", "--symlink"}
                        and arguments[index + 2].startswith("/grants")]
        self.assertEqual(["/grants/1", "/grants/2"], destinations, "the only destinations under /grants are the fixed mounts")
        self.assertTrue(grants.argv_is_safe(arguments, self.mounts))
        writable = [arguments[index + 2] for index, item in enumerate(arguments) if item in {"--bind", "--bind-fd", "--dev-bind"}]
        self.assertEqual(["/state"], writable, "no grant is mounted writable")

    def test_the_safety_check_refuses_every_other_shape(self) -> None:
        good = list(self.launch(self.mounts).arguments)
        self.assertTrue(grants.argv_is_safe(good, self.mounts))
        dash = good.index("--")

        def before_program(*extra: str) -> list[str]:
            return [*good[:dash], *extra, *good[dash:]]

        path_bind = before_program("--ro-bind", self.data, "/grants/1")
        writable_fd = [("--bind-fd" if item == "--ro-bind-fd" else item) for item in good]
        elsewhere = [("/mnt/x" if item == "/grants/2" else item) for item in good]
        smuggled = before_program("--ro-bind", "/etc", "/grants/3")
        host_path = before_program("--setenv", "SHARED", self.data)
        for label, vector in (("path bind", path_bind), ("writable descriptor bind", writable_fd), ("destination elsewhere", elsewhere), ("extra mount under /grants", smuggled),
                              ("grant path named", host_path), ("a grant missing", [item for item in good if item not in {"@grant-fd:2", "/grants/2", "--ro-bind-fd"}])):
            with self.subTest(label=label):
                self.assertFalse(grants.argv_is_safe(vector, self.mounts))
        self.assertFalse(grants.argv_is_safe(good, self.mounts[:1]), "a vector that mounts more than the grants it was built for is unsafe")
        self.assertFalse(grants.argv_is_safe(good, []))
        self.assertTrue(grants.argv_is_safe([*good, "--ro-bind", self.data, "/grants/1"], self.mounts), "what follows the program's own -- is the program's argument, never a sandbox option")

    def test_a_terminal_command_gets_the_same_descriptor_mounts_and_a_read_only_workspace(self) -> None:
        repository = fast_fixtures.make_repository(self.base / "repository")
        worktree = self.base / "linked"
        subprocess.run(["git", "-C", str(repository), "worktree", "add", "-q", str(worktree), "-b", "grant-test"], check=True, capture_output=True)
        for kind, program in (("required-check", "/usr/bin/python3"), ("git-inspect", "/usr/bin/git")):
            with self.subTest(kind=kind):
                command = BubblewrapCommand.for_command(spec=CommandSpec(program, ("--version",), kind, False), worktree=worktree, grants=self.mounts)
                arguments = command.arguments
                self.assertEqual(tuple(self.mounts), command.grants)
                triples = [tuple(arguments[index:index + 3]) for index, item in enumerate(arguments) if item == "--ro-bind-fd"]
                self.assertEqual([("--ro-bind-fd", "@grant-fd:1", "/grants/1"), ("--ro-bind-fd", "@grant-fd:2", "/grants/2")], triples)
                self.assertTrue(grants.argv_is_safe(arguments, self.mounts))
                self.assertFalse([item for item in arguments if self.data in item], "no path of a grant")
                self.assertEqual("--ro-bind", arguments[arguments.index(str(worktree.resolve())) - 1], "the workspace itself stays read-only")
                self.assertNotIn("--bind", arguments)

    def test_a_terminal_command_without_grants_is_exactly_what_it_was(self) -> None:
        worktree = self.base / "work"
        worktree.mkdir(exist_ok=True)
        spec = CommandSpec("/usr/bin/python3", ("--version",), "required-check", False)
        plain = BubblewrapCommand.for_command(spec=spec, worktree=worktree)
        self.assertEqual((), plain.grants)
        self.assertFalse([item for item in plain.arguments if "/grants" in item or item == "--ro-bind-fd"])

    def test_the_controller_check_sandbox_never_gets_a_grant(self) -> None:
        worktree = self.base / "work"
        (worktree / ".git").mkdir(parents=True, exist_ok=True)
        import inspect
        self.assertNotIn("grants", inspect.signature(BubblewrapCommand.for_controller_check).parameters)
        command = BubblewrapCommand.for_controller_check(command="python3 -m unittest", worktree=worktree)
        self.assertEqual((), command.grants)
        self.assertFalse([item for item in command.arguments if "/grants" in item or item == "--ro-bind-fd" or item.startswith(grants.FD_PLACEHOLDER)])
        from forgecommand import verification
        self.assertNotIn("grants", Path(verification.__file__).read_text(encoding="utf-8").lower().replace("# grants", ""), "verification knows nothing of grants")

    def test_a_vector_that_is_not_the_one_allowed_form_is_not_built(self) -> None:
        worktree = self.base / "work"
        worktree.mkdir(exist_ok=True)
        bad = [GrantMount("dg-" + "1" * 16, self.data, "/etc", 1, 1)]
        with self.assertRaises(DirectoryGrantError):
            BubblewrapCommand.for_command(spec=CommandSpec("/usr/bin/python3", ("--version",), "required-check", False), worktree=worktree, grants=bad)


class OptionParsingTests(Mounted):
    """The vector is read the way the sandbox program reads it: each option takes its own values, so a "--" that is a value hides nothing."""

    def setUp(self) -> None:
        super().setUp()
        self.good = ["bwrap", "--ro-bind", "/usr", "/usr", *grants.bind_arguments(self.mounts), "--chdir", "/workspace", "--", "/usr/bin/true", "--", "x"]

    def before(self, *extra: str) -> list[str]:
        dash = self.good.index("--", 8)
        return [*self.good[:dash], *extra, *self.good[dash:]]

    def test_the_good_vector_and_a_program_with_its_own_double_dash_are_accepted(self) -> None:
        self.assertTrue(grants.argv_is_safe(self.good, self.mounts))

    def test_a_double_dash_that_is_an_options_value_does_not_end_the_options(self) -> None:
        for extra in (("--setenv", "X", "--", "--ro-bind", self.data, "/mnt/x"), ("--chdir", "--", "--bind", str(self.root), "/mnt/y"), ("--dir", "--", "--ro-bind", "/etc", "/grants/3")):
            with self.subTest(extra=extra):
                self.assertFalse(grants.argv_is_safe(self.before(*extra), self.mounts))
        self.assertTrue(grants.argv_is_safe(self.before("--setenv", "X", "--"), self.mounts), "a value '--' alone is harmless")

    def test_an_unknown_option_a_missing_value_a_stray_word_and_no_separator_are_unsafe(self) -> None:
        for label, vector in (("unknown option", self.before("--dev-bind", "/dev", "/dev")), ("unknown flag", self.before("--share-net")), ("missing value", self.before("--chdir")),
                              ("stray word", self.before("surprise")), ("no separator", [item for item in self.good[:self.good.index("--", 8)]]),
                              ("nothing after the separator", self.good[:self.good.index("--", 8) + 1]), ("only the program", ["bwrap"])):
            with self.subTest(label=label):
                self.assertFalse(grants.argv_is_safe(vector, self.mounts))

    def test_a_bind_whose_source_is_a_grant_its_ancestor_or_inside_it_is_refused_whatever_the_form(self) -> None:
        (self.root / "shared" / "data" / "deep").mkdir(exist_ok=True)
        link = self.base / "route"
        link.symlink_to(self.data)
        for source in (self.data, str(self.root), str(self.root / "shared"), str(self.root / "shared" / "data" / "deep"), "/", str(link), self.data + "/", f"{self.root}/shared/../shared/data"):
            for option in ("--ro-bind", "--bind"):
                with self.subTest(source=source, option=option):
                    self.assertFalse(grants.argv_is_safe(self.before(option, source, "/mnt/z"), self.mounts))
        self.assertTrue(grants.argv_is_safe(self.before("--ro-bind", str(self.outside), "/mnt/z"), self.mounts), "a bind of something that is unrelated to a grant is not touched")
        self.assertTrue(grants.argv_is_safe(self.before("--ro-bind", str(self.root / "elsewhere"), "/mnt/z"), self.mounts), "a sibling with the same start is not an ancestor")


class FifoAndDeviceTests(Mounted):
    def test_a_pipe_a_socket_and_a_device_are_refused_without_being_opened(self) -> None:
        import socket as socket_module
        os.mkfifo(Path(self.data) / "pipe")
        listener = socket_module.socket(socket_module.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(str(Path(self.data) / "sock"))
        reader = grants.GrantReader(self.mounts[:1])
        opened: list = []
        real = os.open
        with patch("forgecommand.directory_grants.os.open", lambda *a, **k: opened.append(a[0]) or real(*a, **k)):
            for name in ("pipe", "sock"):
                with self.subTest(name=name), self.assertRaisesRegex(DirectoryGrantError, "not a regular file"):
                    reader.read_text(f"/grants/1/{name}")
        self.assertNotIn("pipe", opened)
        self.assertNotIn("sock", opened, "the entry was looked at before it was opened")
        self.assertEqual("alpha\n", reader.read_text("/grants/1/a.txt"))


class ConfigPathTests(Mounted):
    def entry(self, path: str) -> dict:
        dev, ino = grants.inspect_directory(path)
        return {"grant_id": "dg-" + "a" * 16, "path": path, "mount": "/grants/1", "dev": dev, "ino": ino}

    def test_the_loader_refuses_the_filesystem_root_and_every_system_directory(self) -> None:
        for path in ("/", "/etc", "/usr", "/usr/share", "/var", "/proc", "/dev"):
            with self.subTest(path=path), self.assertRaises(DirectoryGrantError):
                grants.mounts_from_config([self.entry(path)])
        self.assertEqual(self.data, grants.mounts_from_config([self.entry(self.data)])[0].path)

    def test_the_supervisor_refuses_a_grant_outside_the_roots_it_was_given(self) -> None:
        mounts = self.mounts[:1]
        packet = {"directory_grants": grants.mounts_for([{"grant_id": mounts[0].grant_id, "path": mounts[0].path}])}
        vector = ["bwrap", *grants.bind_arguments(mounts), "--", "program"]
        base = {"runner_id": "r", "database": "d", "token_path": "t", "control_socket_path": "c", "prompt": "p", "worktree": "w", "worker_identity": "w", "model_identity": "m", "omp_executable": "o",
                "omp_version": "v", "agent_tool_sha256": "a" * 64, "launch_arguments": vector, "launch_environment": {}, "task_packet": packet, "directory_grants": [item.to_config() for item in mounts]}
        path = self.base / "supervisor.json"
        for roots, accepted in (([str(self.root)], True), ([str(self.outside)], False), ([str(self.root / "other")], False), (None, True)):
            with self.subTest(roots=roots):
                path.unlink(missing_ok=True)
                fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
                os.write(fd, json.dumps({**base, **({} if roots is None else {"directory_grant_roots": roots})}).encode())
                os.close(fd)
                if accepted:
                    acp_supervisor._load_config(path)
                else:
                    with self.assertRaisesRegex(Exception, "not inside a folder the host allows"):
                        acp_supervisor._load_config(path)


MOUNTINFO = (
    "22 28 0:21 / /sys rw,nosuid shared:7 - sysfs sysfs rw\n"
    "36 35 98:0 /mnt1 {root} rw,noatime master:1 - ext3 /dev/root rw\n"
    "37 36 98:1 / {data}/with\\040space rw - ext4 /dev/sdb1 rw\n"
    "38 36 98:2 / {data}-sibling rw - ext4 /dev/sdb2 rw\n"
)


class SubmountTests(Mounted):
    """A directory with another filesystem mounted anywhere below it is not shared: the mount table is read by an injected function."""

    def table(self, extra: str = "") -> "callable":
        text = MOUNTINFO.format(root=self.root, data=self.data) + extra
        return lambda: text

    def test_mount_points_are_read_with_their_escapes_and_compared_by_folder_names(self) -> None:
        points = grants.mount_points(MOUNTINFO.format(root=self.root, data=self.data))
        self.assertIn(f"{self.data}/with space", points)
        self.assertEqual([f"{self.data}/with space"], grants.submounts(self.data, self.table()))
        self.assertEqual([], grants.submounts(str(self.root / "other"), self.table()), "a mount elsewhere, or beside it with the same start, is not below it")
        self.assertEqual([], grants.submounts(self.data, lambda: f"1 2 0:1 / {self.data} rw - tmpfs x rw\n"), "the directory being a mount point itself is not a mount below it")

    def test_a_directory_with_a_mount_inside_is_refused_in_plain_words_naming_it(self) -> None:
        with self.assertRaises(DirectoryGrantError) as caught:
            grants.refuse_submounts(self.data, self.table())
        message = str(caught.exception)
        self.assertIn(self.data, message)
        self.assertIn("another filesystem mounted inside it", message)
        self.assertIn("step was not started", message)
        grants.refuse_submounts(str(self.root / "other"), self.table())

    def test_an_unreadable_mount_table_is_refused(self) -> None:
        def broken() -> str:
            raise OSError("no /proc")
        with self.assertRaisesRegex(DirectoryGrantError, "could not be read"):
            grants.refuse_submounts(self.data, broken)

    def test_opening_the_grants_checks_the_table_first_and_leaves_nothing_open(self) -> None:
        before = len(os.listdir("/proc/self/fd"))
        with self.assertRaisesRegex(DirectoryGrantError, "another filesystem mounted inside it"):
            OpenedGrants.open(self.mounts, self.table())
        self.assertEqual(before, len(os.listdir("/proc/self/fd")))
        OpenedGrants.open(self.mounts, lambda: "1 2 0:1 / /somewhere rw - tmpfs x rw\n").close()

    def test_the_supervisor_start_refuses_it_and_no_sandbox_is_started(self) -> None:
        # (the supervisor opens its grants through OpenedGrants.open, which reads the default table: replaced here for the in-process run)
        source = Path(acp_supervisor.__file__).read_text(encoding="utf-8")
        self.assertIn("grants_module.OpenedGrants.open(shared)", source)
        with patch.object(grants, "read_mountinfo", self.table()), self.assertRaisesRegex(DirectoryGrantError, "another filesystem mounted inside it"):
            OpenedGrants.open(self.mounts)

    def test_the_executor_checks_each_command_too(self) -> None:
        worktree = self.base / "work"
        worktree.mkdir(exist_ok=True)
        command = BubblewrapCommand.for_command(spec=CommandSpec("/usr/bin/cat", ("/grants/1/a.txt",), "required-check", False), worktree=worktree, grants=self.mounts)
        with patch.object(grants, "read_mountinfo", self.table()), patch("forgecommand.runtime.acp.subprocess.Popen", lambda *a, **k: self.fail("started")), \
                self.assertRaisesRegex(DirectoryGrantError, "another filesystem mounted inside it"):
            BubblewrapTerminalExecutor(store=RecordingStore(), artifact_dir=self.base / "artifacts", worktree=worktree).execute(terminal_id="t-mount", command=command, timeout_seconds=5)


# ============================================================================================ the descriptors
class DescriptorTests(Mounted):
    def test_open_substitute_and_close(self) -> None:
        opened = OpenedGrants.open(self.mounts)
        try:
            arguments = ("x", *grants.bind_arguments(self.mounts), "y")
            substituted = opened.substitute(arguments)
            self.assertEqual(["--ro-bind-fd", str(opened.descriptors[0]), "/grants/1", "--ro-bind-fd", str(opened.descriptors[1]), "/grants/2"], list(substituted[1:-1]))
            for descriptor in opened.descriptors:
                os.fstat(descriptor)
                self.assertTrue(stat.S_ISDIR(os.fstat(descriptor).st_mode))
        finally:
            opened.close()
        self.assertEqual((), opened.descriptors, "a closed set keeps no descriptor")

    def test_a_placeholder_without_a_grant_and_a_grant_without_a_placeholder_are_refused(self) -> None:
        opened = OpenedGrants.open(self.mounts[:1])
        self.addCleanup(opened.close)
        with self.assertRaisesRegex(DirectoryGrantError, "not opened"):
            opened.substitute(grants.bind_arguments(self.mounts))
        with self.assertRaisesRegex(DirectoryGrantError, "does not mount"):
            opened.substitute(("a", "b"))

    def test_a_link_swapped_in_for_the_directory_stops_the_open_and_leaves_nothing_open(self) -> None:
        before = len(os.listdir("/proc/self/fd"))
        moved = self.root / "shared" / "moved"
        os.rename(self.data, moved)
        os.symlink(moved, self.data)      # (the swap: the same path now leads, by a link, to the same files)
        with self.assertRaisesRegex(DirectoryGrantError, "symbolic link"):
            OpenedGrants.open(self.mounts)
        self.assertEqual(before, len(os.listdir("/proc/self/fd")), "no descriptor was left open")

    def test_a_link_swapped_in_for_a_component_above_the_directory_stops_the_open(self) -> None:
        os.rename(self.root / "shared", self.root / "shared-real")
        os.symlink(self.root / "shared-real", self.root / "shared")
        with self.assertRaisesRegex(DirectoryGrantError, "symbolic link"):
            OpenedGrants.open(self.mounts)

    def test_a_different_directory_at_the_same_path_stops_the_open(self) -> None:
        os.rename(self.data, self.root / "shared" / "kept")      # (the old directory stays, so the new one cannot reuse its inode)
        os.mkdir(self.data)
        (Path(self.data) / "a.txt").write_text("a different directory\n", encoding="utf-8")
        with self.assertRaisesRegex(DirectoryGrantError, "replaced"):
            OpenedGrants.open(self.mounts)

    def test_a_directory_that_is_gone_or_became_a_file_stops_the_open(self) -> None:
        shutil.rmtree(self.data)
        with self.assertRaisesRegex(DirectoryGrantError, "does not exist"):
            OpenedGrants.open(self.mounts)
        Path(self.data).write_text("now a file\n", encoding="utf-8")
        with self.assertRaisesRegex(DirectoryGrantError, "not a directory"):
            OpenedGrants.open(self.mounts)


# ============================================================================================ the executor (terminal commands)
class RecordingStore:
    def terminal_finished(self, *args, **kwargs) -> None:
        pass


class ExecutorTests(Mounted):
    def command(self) -> BubblewrapCommand:
        worktree = self.base / "work"
        worktree.mkdir(exist_ok=True)
        return BubblewrapCommand.for_command(spec=CommandSpec("/usr/bin/cat", ("/grants/1/a.txt",), "required-check", False), worktree=worktree, grants=self.mounts)

    def executor(self) -> BubblewrapTerminalExecutor:
        return BubblewrapTerminalExecutor(store=RecordingStore(), artifact_dir=self.base / "artifacts", worktree=self.base / "work")

    def test_the_executor_opens_the_directories_itself_and_passes_only_their_descriptors(self) -> None:
        seen: dict = {}

        class Process:
            pid = os.getpid()
            stdout = None

            def poll(self):
                return 0

        def fake_popen(arguments, **kwargs):
            seen["arguments"], seen["kwargs"] = list(arguments), kwargs
            raise RuntimeError("stop here: the process is not needed")

        with patch("forgecommand.runtime.acp.subprocess.Popen", fake_popen), self.assertRaises(RuntimeError):
            self.executor().execute(terminal_id="terminal-1", command=self.command(), timeout_seconds=5)
        arguments = seen["arguments"]
        triples = [arguments[index:index + 3] for index, item in enumerate(arguments) if item == "--ro-bind-fd"]
        self.assertEqual(["/grants/1", "/grants/2"], [item[2] for item in triples])
        numbers = [int(item[1]) for item in triples]
        self.assertEqual(sorted(numbers), sorted(seen["kwargs"]["pass_fds"]), "exactly those descriptors are inherited")
        self.assertFalse([item for item in arguments if self.data in item], "no path of a grant")
        for number in numbers:
            with self.assertRaises(OSError):
                os.fstat(number)      # (and they were closed again when the start failed)

    def test_a_swapped_directory_stops_the_command_before_anything_runs(self) -> None:
        shutil.rmtree(self.data)
        os.symlink(self.outside, self.data)
        started = []
        with patch("forgecommand.runtime.acp.subprocess.Popen", lambda *a, **k: started.append(a)), self.assertRaisesRegex(DirectoryGrantError, "symbolic link"):
            self.executor().execute(terminal_id="terminal-2", command=self.command(), timeout_seconds=5)
        self.assertEqual([], started)

    def test_an_argument_vector_that_was_altered_is_refused_by_the_executor(self) -> None:
        command = self.command()
        dash = command.arguments.index("--")
        altered = replace(command, arguments=(*command.arguments[:dash], "--ro-bind", self.data, "/grants/9", *command.arguments[dash:]))
        with patch("forgecommand.runtime.acp.subprocess.Popen", lambda *a, **k: self.fail("started")), self.assertRaises(PolicyBlocked):
            self.executor().execute(terminal_id="terminal-3", command=altered, timeout_seconds=5)


@unittest.skipIf(SANDBOX_PROBLEM is not None, f"the real sandbox is not usable here: {SANDBOX_PROBLEM}")
class RealSandboxTests(Mounted):
    """The production argument vector with a real sandbox program, in this throwaway tree only: a command reads under /grants and cannot write there."""

    def test_a_terminal_command_reads_a_grant_and_cannot_write_it(self) -> None:
        worktree = self.base / "work"
        worktree.mkdir(exist_ok=True)
        store = RecordingStore()
        executor = BubblewrapTerminalExecutor(store=store, artifact_dir=self.base / "artifacts", worktree=worktree)
        read = executor.execute(terminal_id="t-read", timeout_seconds=30, command=BubblewrapCommand.for_command(
            spec=CommandSpec("/usr/bin/cat", ("/grants/1/a.txt", "/grants/1/deep/b.txt", "/grants/2/o.txt"), "required-check", False), worktree=worktree, grants=self.mounts))
        self.assertEqual((0, "alpha\nbeta\nother\n"), (read["exit_code"], read["output"]), "everything under a granted directory is readable, however deep")
        write = executor.execute(terminal_id="t-write", timeout_seconds=30, command=BubblewrapCommand.for_command(
            spec=CommandSpec("/usr/bin/touch", ("/grants/1/new.txt",), "required-check", False), worktree=worktree, grants=self.mounts))
        self.assertNotEqual(0, write["exit_code"])
        self.assertIn("Read-only file system", write["output"])
        self.assertFalse((Path(self.data) / "new.txt").exists())
        none = executor.execute(terminal_id="t-none", timeout_seconds=30, command=BubblewrapCommand.for_command(
            spec=CommandSpec("/usr/bin/ls", ("/grants",), "required-check", False), worktree=worktree))
        self.assertNotEqual(0, none["exit_code"], "a command given no grant sees no /grants at all")

    def test_the_controller_check_sandbox_has_no_grants_directory(self) -> None:
        worktree = self.base / "work"
        (worktree / ".git").mkdir(parents=True, exist_ok=True)
        command = BubblewrapCommand.for_controller_check(command="ls /grants; echo rc=$?", worktree=worktree)
        done = subprocess.run(command.arguments, capture_output=True, text=True, timeout=30)
        self.assertIn("No such file or directory", done.stdout + done.stderr)


# ============================================================================================ the approval gate
class GateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.worktree = Path(self.temp.name) / "worktree"
        self.worktree.mkdir()
        self.database = Database(Path(self.temp.name) / "c.sqlite3")
        self.database.migrate()
        with self.database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,network_requirement,"
                               "credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"))
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                               ("task", "repo", "QUEUED", "x", "LOW", "none", '["src/**"]', "[]", "now", "now"))
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?,?)", ("attempt", "task", 1, "dispatch", "a" * 40, str(Path(self.temp.name) / "result.json"), "{}", "v", "p1", "1", "RUNNING"))

    def gate(self, mounts: tuple[str, ...]) -> OperationApprovalGate:
        context = ApprovalContext("task", "attempt", "dispatch", self.worktree, ("src/**",), ("README.md", "src/**"), None, None, Path(self.temp.name) / "result.json", "/workspace",
                                  "/workspace/.result.json", mounts)
        return OperationApprovalGate(self.database, context, policy_version="p1")

    @staticmethod
    def request(kind: str, path: str, number: int = 1) -> dict:
        return {"sessionId": "session", "toolCall": {"toolCallId": f"tool-{kind}-{number}-{abs(hash(path))}", "kind": kind, "rawInput": {"path": path}}, "options": [{"optionId": "once", "kind": "allow_once"}]}

    def test_a_read_under_a_granted_mount_is_allowed_and_everything_else_under_grants_is_denied(self) -> None:
        gate = self.gate(("/grants/1",))
        self.assertEqual("ALLOW_ONCE", gate.decide(self.request("read", "/grants/1/a.txt")).decision)
        self.assertEqual("ALLOW_ONCE", gate.decide(self.request("read", "/grants/1/deep/b.txt")).decision)
        for path in ("/grants/2/a.txt", "/grants/1", "/grants", "/grants/1/../2/a.txt", "/grants/1/./a.txt", "/grants/1//a.txt", "/grants/1/", "/grants/9/x"):
            with self.subTest(path=path):
                self.assertEqual("DENY", gate.decide(self.request("read", path)).decision)

    def test_a_write_under_a_grant_is_denied_whether_or_not_it_is_granted(self) -> None:
        gate = self.gate(("/grants/1",))
        for kind in ("write", "edit"):
            for path in ("/grants/1/new.txt", "/grants/1/a.txt", "/grants/2/new.txt"):
                with self.subTest(kind=kind, path=path):
                    decision = gate.decide(self.request(kind, path))
                    self.assertEqual("DENY", decision.decision)
                    self.assertIn("read-only", decision.reason)

    def test_with_no_grants_nothing_under_grants_is_readable_and_the_digest_is_what_it_was(self) -> None:
        self.assertEqual("DENY", self.gate(()).decide(self.request("read", "/grants/1/a.txt")).decision)
        with_none = ApprovalContext("task", "attempt", "dispatch", Path("/w"), ("src/**",))
        with_empty = ApprovalContext("task", "attempt", "dispatch", Path("/w"), ("src/**",), grant_mounts=())
        self.assertEqual(with_none.policy_digest(), with_empty.policy_digest())
        self.assertNotEqual(with_none.policy_digest(), ApprovalContext("task", "attempt", "dispatch", Path("/w"), ("src/**",), grant_mounts=("/grants/1",)).policy_digest())


# ============================================================================================ the controller's callbacks (the file read, the file write, the terminal command)
class MediatorWorld(Mounted):
    """A mediator for one running attempt that was given the two granted directories, over a real controller database."""

    CHECK = "python3 -m unittest discover -s tests -q"

    def setUp(self) -> None:
        super().setUp()
        from forgecommand.runtime.acp import ACPCallbackDispatcher, ACPSessionMediator, RuntimeRunStore
        self.worktree = self.base / "work"
        (self.worktree / "src").mkdir(parents=True)
        (self.worktree / "README.md").write_text("readable\n", encoding="utf-8")
        self.database = Database(self.base / "state.sqlite3")
        self.database.migrate()
        with self.database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,network_requirement,"
                               "credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"))
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                               ("task", "repo", "RUNNING", "x", "LOW", "none", '["src/**"]', json.dumps([self.CHECK]), "now", "now"))
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?,?)", ("attempt", "task", 1, "dispatch", "a" * 40, str(self.base / "result.json"), "{}", "v", "p1", "1.0", "RUNNING"))
        self.store = RuntimeRunStore(self.database)
        self.store.prepare(runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        self.store.transition("runner", "PREPARED", "STARTING")
        self.store.transition("runner", "STARTING", "READY", session_id="session")
        self.store.transition("runner", "READY", "RUNNING")
        self.packet = {"task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40, "allowed_write_scope": ["src/**"], "read_scope": ["README.md", "src/**"],
                       "required_checks": [self.CHECK], "result_path": str(self.base / "result.json"), "controller_version": "v", "policy_version": "p1", "task_template_version": "1.0",
                       "directory_grants": grants.mounts_for([{"grant_id": item.grant_id, "path": item.path} for item in self.mounts])}
        self.mediator = ACPSessionMediator(database=self.database, task_packet=self.packet, worktree=self.worktree, runner_id="runner", session_id="session", worker_identity="worker",
                                           model_identity="model", grants=self.mounts, workspace_view=_read_scope_view(self.base, self.worktree, self.packet))
        self.dispatcher = ACPCallbackDispatcher(mediator=self.mediator, executor=BubblewrapTerminalExecutor(store=self.store, artifact_dir=self.base / "artifacts"), runner_id="runner")

    def read(self, path: str, number: int = 1) -> dict:
        return self.dispatcher.dispatch({"id": f"read-{number}-{abs(hash(path))}", "method": "fs/read_text_file", "params": {"sessionId": "session", "path": path}})

    def write(self, path: str, content: str = "x\n", number: int = 1) -> dict:
        return self.dispatcher.dispatch({"id": f"write-{number}-{abs(hash(path))}", "method": "fs/write_text_file", "params": {"sessionId": "session", "path": path, "content": content}})


class MediatorTests(MediatorWorld):
    def test_a_read_under_a_granted_mount_is_served_through_one_consumed_approval(self) -> None:
        self.assertEqual({"content": "alpha\n"}, self.read("/grants/1/a.txt"))
        self.assertEqual({"content": "beta\n"}, self.read("/grants/1/deep/b.txt"))
        self.assertEqual({"content": "other\n"}, self.read("/grants/2/o.txt"))
        rows = self.database.query("SELECT decision,consumed_at,operation_class FROM operation_approvals WHERE tool_call_id LIKE 'acp-fs-read-%'")
        self.assertEqual(3, len(rows))
        self.assertTrue(all((row["decision"], row["operation_class"]) == ("ALLOW_ONCE", "read") and row["consumed_at"] for row in rows))
        self.assertEqual({"content": "readable\n"}, self.read("/workspace/README.md"), "the working copy reads as before")

    def test_a_link_inside_a_grant_or_a_grant_that_was_not_given_is_refused(self) -> None:
        from forgecommand.runtime.acp import ACPCallbackRejected, ACPProtocolError
        (Path(self.data) / "leak.txt").symlink_to(self.outside / "secret.txt")
        (Path(self.data) / "out").symlink_to(self.outside)
        for path in ("/grants/1/leak.txt", "/grants/1/out/secret.txt"):
            with self.subTest(path=path), self.assertRaises(ACPCallbackRejected):
                self.read(path)
        for path in ("/grants/3/a.txt", "/grants/1/../2/o.txt", "/grants/1", "/grants/1/./a.txt", "/grants/0/a.txt", "/grants//1/a.txt"):
            with self.subTest(path=path), self.assertRaises(ACPProtocolError):
                self.read(path)

    def test_a_directory_replaced_since_dispatch_is_not_read(self) -> None:
        from forgecommand.runtime.acp import ACPCallbackRejected
        os.rename(self.data, self.root / "shared" / "kept")
        os.mkdir(self.data)
        (Path(self.data) / "a.txt").write_text("not the directory that was checked\n", encoding="utf-8")
        with self.assertRaisesRegex(ACPCallbackRejected, "replaced"):
            self.read("/grants/1/a.txt")

    def test_every_write_under_grants_is_refused_before_anything_is_approved_or_touched(self) -> None:
        from forgecommand.runtime.acp import ACPCallbackRejected
        for path in ("/grants/1/new.txt", "/grants/1/a.txt", "/grants/2/o.txt", "/grants/3/x.txt", "/grants/1/deep/c.txt", "/grants"):
            with self.subTest(path=path), self.assertRaisesRegex(ACPCallbackRejected, "read-only"):
                self.write(path)
        self.assertEqual("alpha\n", (Path(self.data) / "a.txt").read_text(), "nothing was changed")
        self.assertFalse((Path(self.data) / "new.txt").exists())
        self.assertEqual([], self.database.query("SELECT 1 FROM operation_approvals WHERE operation_class='write'"), "refused before an approval was even recorded")

    def test_a_permission_request_for_a_write_under_a_grant_is_denied(self) -> None:
        for kind in ("write", "edit"):
            request = {"sessionId": "session", "toolCall": {"toolCallId": f"grant-{kind}", "kind": kind, "rawInput": {"path": "/grants/1/a.txt", "content": "x"}}, "options": [{"optionId": "once", "kind": "allow_once"}]}
            self.assertEqual("DENY", self.mediator.request_permission(request).decision)

    def test_a_terminal_command_is_built_with_the_descriptor_mounts_of_the_same_grants(self) -> None:
        request = {"sessionId": "session", "toolCall": {"toolCallId": "terminal", "kind": "bash", "rawInput": {"command": self.CHECK, "cwd": "/workspace"}}, "options": [{"optionId": "once", "kind": "allow_once"}]}
        self.assertEqual("ALLOW_ONCE", self.mediator.request_permission(request).decision)
        _terminal_id, command = self.mediator.terminal_command(executable="python3", arguments=["-m", "unittest", "discover", "-s", "tests", "-q"], cwd="/workspace")
        self.assertEqual(tuple(self.mounts), command.grants)
        self.assertTrue(grants.argv_is_safe(command.arguments, self.mounts))
        self.assertFalse([item for item in command.arguments if self.data in item or str(self.root / "other") in item], "no host path of a grant")
        self.assertIn("--unshare-net", command.arguments)

    def test_without_grants_a_terminal_command_is_exactly_what_it_was(self) -> None:
        from forgecommand.runtime.acp import ACPSessionMediator
        plain = ACPSessionMediator(database=self.database, task_packet={**self.packet, "directory_grants": []}, worktree=self.worktree, runner_id="runner", session_id="session", worker_identity="w", model_identity="m",
                                    workspace_view=_read_scope_view(self.base, self.worktree, self.packet, name="view-plain"))
        self.assertEqual((), plain.grants)
        request = {"sessionId": "session", "toolCall": {"toolCallId": "terminal-plain", "kind": "bash", "rawInput": {"command": self.CHECK, "cwd": "/workspace"}}, "options": [{"optionId": "once", "kind": "allow_once"}]}
        plain.request_permission(request)
        _terminal_id, command = plain.terminal_command(executable="python3", arguments=["-m", "unittest", "discover", "-s", "tests", "-q"], cwd="/workspace")
        self.assertFalse([item for item in command.arguments if "/grants" in item or item == "--ro-bind-fd"])

    def test_a_question_that_asks_for_a_directory_is_refused_where_it_is_not_offered(self) -> None:
        from forgecommand.runtime.acp import ACPCallbackRejected
        from forgecommand.runtime_questions import QUESTION_PATH
        with self.assertRaisesRegex(ACPCallbackRejected, "not available here"):
            self.mediator.write_text(path=QUESTION_PATH, content=json.dumps({"question": "May I?", "directory": self.data, "why": "examples"}), callback_id="q1")
        for bad in ({"question": "x", "directory": self.data}, {"question": "x", "why": "y"}, {"question": "x", "directory": self.data, "why": "y", "mode": "rw"}, {"question": "x", "directory": 5, "why": "y"}):
            with self.subTest(bad=bad), self.assertRaises(ACPCallbackRejected):
                self.mediator.write_text(path=QUESTION_PATH, content=json.dumps(bad), callback_id="q2")
        self.assertEqual([], self.database.query("SELECT 1 FROM runtime_questions"))


# ============================================================================================ the real supervisor, a stand-in agent, the real sandbox
def short_root(case: unittest.TestCase) -> Path:
    root = Path(tempfile.mkdtemp(prefix="fc-grant-", dir="/tmp"))
    case.addCleanup(shutil.rmtree, root, ignore_errors=True)
    return root


class SupervisorGrantTests(RealSupervisorProcessTests):
    """The real supervisor process and the real sandbox, with a stand-in agent program (``tests/fake_acp_agent.py``) that probes ``/grants``.  The inherited tests are not run again here: only the fixtures are used."""

    def setUp(self) -> None:
        super().setUp()
        self.shared = self.root / "shared"
        (self.shared / "data" / "deep").mkdir(parents=True)
        (self.shared / "data" / "a.txt").write_text("alpha\n", encoding="utf-8")
        (self.shared / "outside").mkdir()
        (self.shared / "outside" / "secret.txt").write_text("secret\n", encoding="utf-8")
        (self.shared / "data" / "leak.txt").symlink_to(self.shared / "outside" / "secret.txt")
        (self.shared / "data" / "out").symlink_to(self.shared / "outside")
        self.data = str(self.shared / "data")

    def mounts(self) -> list[GrantMount]:
        dev, ino = grants.inspect_directory(self.data)
        return [GrantMount("dg-" + "1" * 16, self.data, "/grants/1", dev, ino)]

    def prepare_grants(self, objective: str, mounts: list[GrantMount], *, tamper=None) -> dict:
        """What ``prepare`` does, with the grants frozen into the packet, mounted by the launch and named (with the identity the dispatcher saw) in the supervisor's configuration."""
        packet = self.prepare(objective)       # (the rows, the files and a configuration without grants)
        packet["directory_grants"] = grants.mounts_for([{"grant_id": item.grant_id, "path": item.path} for item in mounts])
        launch = OMPACPLaunch.build(omp_executable=self.agent, worktree=self.worktree, configuration_root=self.root / "config", state_dir=self.root / "state", model_identity="example-model",
                                    runtime_limit=60, read_scope=packet["read_scope"], write_scope=packet["allowed_write_scope"], workspace_view=self.root / "view2", network="host", grants=mounts)
        body = json.loads(self.config_path.read_text())
        body.update(task_packet=packet, launch_arguments=list(launch.arguments), launch_environment=launch.environment, workspace_view=launch.workspace_view,
                    directory_grants=[item.to_config() for item in mounts])
        if tamper is not None:
            tamper(body)
        self.config_path.write_text(json.dumps(body))
        self.config_path.chmod(0o600)
        return packet

    def finish(self, supervisor: subprocess.Popen, timeout: int = 90) -> int:
        return supervisor.wait(timeout=timeout)

    def log(self) -> str:
        return (self.runner_dir / "supervisor.log").read_text(errors="replace")

    def test_the_agent_reads_a_grant_cannot_write_it_and_is_refused_links_and_writes_through_the_controller(self) -> None:
        self.prepare_grants("GRANTS probe the shared directory", self.mounts())
        supervisor = self.start_supervisor()
        self.assertEqual(0, self.finish(supervisor), self.log())
        row = self.run_row()
        self.assertEqual("EXITED", row["state"], row)
        summary = json.loads(self.result_path.read_text())["summary"]
        self.assertEqual(["direct read alpha", "direct write refused Read-only file system", "mediated read alpha", "mediated linked refused", "mediated out refused", "mediated write refused"],
                         summary.split(" | "), summary)
        self.assertFalse((self.shared / "data" / "new.txt").exists(), "nothing was written into the shared directory")
        self.assertEqual("written through the supervisor\n", (self.worktree / "src" / "created.txt").read_text(), "the agent's own working copy works as before")
        approvals = [item["decision"] for item in self.database.query("SELECT decision FROM operation_approvals WHERE operation_class='read'")]
        self.assertTrue(approvals and set(approvals) <= {"ALLOW_ONCE", "DENY"})

    def test_a_link_swapped_in_after_dispatch_stops_the_start_and_no_agent_runs(self) -> None:
        self.prepare_grants("GRANTS probe the shared directory", self.mounts())
        os.rename(self.data, self.shared / "moved")
        os.symlink(self.shared / "moved", self.data)       # (between dispatch and the supervisor's start)
        supervisor = self.start_supervisor()
        self.assertEqual(1, self.finish(supervisor), self.log())
        row = self.run_row()
        self.assertEqual("FAILED", row["state"], row)
        evidence = json.loads(row["evidence_json"])
        self.assertIn("symbolic link", evidence["reason"])
        self.assertTrue(evidence["runner_shutdown_proven"])
        self.assertFalse((self.worktree / "src" / "created.txt").exists(), "the agent never started")
        self.assertFalse(self.result_path.exists())

    def test_a_different_directory_at_the_path_after_dispatch_stops_the_start(self) -> None:
        self.prepare_grants("GRANTS probe the shared directory", self.mounts())
        os.rename(self.data, self.shared / "kept")      # (the old directory stays, so the new one cannot reuse its inode)
        os.mkdir(self.data)
        supervisor = self.start_supervisor()
        self.assertEqual(1, self.finish(supervisor), self.log())
        row = self.run_row()
        self.assertEqual("FAILED", row["state"])
        self.assertIn("replaced", json.loads(row["evidence_json"])["reason"])
        self.assertFalse((self.worktree / "src" / "created.txt").exists())

    def test_a_configuration_whose_vector_is_not_the_allowed_form_never_starts(self) -> None:
        def path_bind(body: dict) -> None:
            dash = body["launch_arguments"].index("--")
            body["launch_arguments"] = [*body["launch_arguments"][:dash], "--ro-bind", self.data, "/grants/1", *body["launch_arguments"][dash:]]

        def other_destination(body: dict) -> None:
            body["launch_arguments"] = ["/mnt/elsewhere" if item == "/grants/1" else item for item in body["launch_arguments"]]

        def packet_differs(body: dict) -> None:
            body["task_packet"]["directory_grants"] = []

        def unnamed(body: dict) -> None:
            body["directory_grants"] = []

        for label, tamper in (("a path bind", path_bind), ("another destination", other_destination), ("a packet that does not freeze them", packet_differs), ("grants the configuration omits", unnamed)):
            with self.subTest(label=label):
                self.setUp()      # (a fresh run directory for each)
                self.prepare_grants("GRANTS probe the shared directory", self.mounts(), tamper=tamper)
                supervisor = self.start_supervisor()
                self.assertEqual(2, self.finish(supervisor), self.log())
                self.assertIn("refused to start", self.log())
                self.assertFalse((self.worktree / "src" / "created.txt").exists())

    def test_a_filesystem_mounted_inside_a_grant_stops_the_supervisor_before_any_sandbox_starts(self) -> None:
        self.prepare_grants("GRANTS probe the shared directory", self.mounts())
        table = f"1 0 0:1 / {self.data}/inner rw - tmpfs inner rw\n"
        started = []
        with patch.object(grants, "read_mountinfo", lambda: table), patch.object(ACPProcessRunner, "start", lambda *a, **k: started.append(a)):
            self.assertEqual(1, acp_supervisor.run(self.config_path))
        self.assertEqual([], started, "no sandbox was started")
        row = self.run_row()
        self.assertEqual("FAILED", row["state"], row)
        reason = json.loads(row["evidence_json"])["reason"]
        self.assertIn(f"{self.data} has another filesystem mounted inside it", reason)
        self.assertFalse((self.worktree / "src" / "created.txt").exists())

    def test_a_pod_only_or_worker_ledger_configuration_with_grants_never_starts(self) -> None:
        for key, value in (("isolation", "pod-only"), ("ledger", "worker")):
            with self.subTest(key=key):
                self.setUp()
                self.prepare_grants("GRANTS probe the shared directory", self.mounts(), tamper=lambda body, key=key, value=value: body.update({key: value, "pod_only_nonce_sha256": "a" * 64}))
                supervisor = self.start_supervisor()
                self.assertEqual(2, self.finish(supervisor), self.log())
                self.assertRegex(self.log(), "cannot bind it|unknown")
                self.assertFalse((self.worktree / "src" / "created.txt").exists())


for _name in [name for name in dir(RealSupervisorProcessTests) if name.startswith("test_")]:
    setattr(SupervisorGrantTests, _name, None)      # (the fixtures are inherited; the inherited tests are not repeated)
SupervisorGrantTests = unittest.skipIf(SANDBOX_PROBLEM is not None, f"the real supervisor test needs a working sandbox: {SANDBOX_PROBLEM}")(SupervisorGrantTests)


# ============================================================================================ the controller: freeze, dispatch, refusals
class GrantDispatchWorld(DispatchWorld):
    """A planned step whose request belongs to a work project that has a live grant.  The packet is made under the pane transport (as the other dispatch tests do) and dispatched under the one named."""

    def setUp(self) -> None:
        super().setUp()
        self.share = Path(self.temp.name) / "share"
        (self.share / "data").mkdir(parents=True)
        (self.share / "data" / "a.txt").write_text("alpha\n", encoding="utf-8")
        self.data = str(self.share / "data")
        self.controller.settings = replace(self.controller.settings, directory_grant_roots=(str(self.share),))
        self.plan_id, self.task_id = self.plan()
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,'ACTIVE',?,?)", (WP, "Docs", "alice", NOW, NOW))
            connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,'alice','owner','alice',?)", (WP, NOW))
            connection.execute("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,'submit')", (REQUEST, WP, NOW))
            connection.execute("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES(?,?,?)", (self.plan_id, REQUEST, NOW))

    def allow(self, path: str | None = None, suffix: str = "a") -> str:
        """A live grant, with the decision that allowed it (written as the answer would have)."""
        decision, grant = f"dc-{suffix * 16}", f"dg-{suffix * 16}"
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES(?,?,'directory_access',?,'[]','p',0,?)",
                               (decision, WP, f"{WP}:{suffix}", NOW))
            for state in ("PENDING", "ANSWERED", "APPLIED"):
                connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES(?,?,?,?,?)", (decision, state, "recommended" if state != "PENDING" else None, "alice", NOW))
            connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at) VALUES(?,?,?,?,?,'alice',?)",
                               (grant, WP, path or self.data, str(self.share), decision, f"2026-10-28T00:00:0{ord(suffix) % 10}+00:00"))
        return grant

    def revoke(self, grant: str) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE project_path_grants SET revoked_at=?,revoked_by='alice',revoke_reason='' WHERE grant_id=?", (NOW, grant))

    def packet(self) -> dict:
        return json.loads(self.controller.db.query("SELECT task_packet_json FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (self.task_id,))[0]["task_packet_json"])

    def claimed_nothing(self) -> None:
        for table in ("workers", "worktrees", "leases", "runtime_runs", "capability_claims", "branches"):
            self.assertEqual([], self.controller.db.query(f"SELECT 1 FROM {table}"), table)

    def acp(self, *, sandbox: bool = True) -> list:
        """Dispatch under the ACP transport with the agent program and the sandbox probe replaced; returns the list the replaced start fills."""
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
        self.controller._acp_version_inspector = lambda _path: "omp/18.0.6"
        stand_in_agent_tool(self.controller)
        self.controller._sandbox_binds_descriptors = lambda: sandbox
        started: list = []

        def fake_start(**kwargs):
            started.append(kwargs)
            raise ConductorError("stand-in start: no agent is run in this test")

        self.controller._start_acp_runtime = fake_start
        return started


class AttemptBudgetTests(GrantDispatchWorld):
    """FC-P6-03: an attempt that never started is not spent, and a step truly at its limit is decided once, not refused every cycle."""

    def limit(self, value: int) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET attempt_limit=? WHERE task_id=?", (value, self.task_id))

    def state(self) -> str:
        return self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (self.task_id,))[0]["state"]

    def ready_again(self) -> None:
        self.controller.refresh_ready()
        self.controller.refresh_capabilities()
        self.assertEqual("READY", self.state())

    def number(self) -> int:
        return int(self.controller.db.query("SELECT MAX(attempt_number) FROM attempts WHERE task_id=?", (self.task_id,))[0][0])

    def decisions(self) -> list:
        return self.controller.db.query("SELECT action,status,reason FROM retry_decisions WHERE task_id=?", (self.task_id,))

    def test_a_withdrawn_never_started_attempt_does_not_use_the_only_attempt(self) -> None:
        self.limit(1)
        grant = self.allow()
        self.controller.create_attempt(self.task_id)
        self.revoke(grant)
        self.acp()
        with self.assertRaises(DirectoryGrantUnavailable):
            self.controller.dispatch_task(self.task_id)
        self.ready_again()
        self.controller.create_attempt(self.task_id)
        self.assertEqual(2, self.number())
        self.assertEqual([], self.decisions())

    def test_a_line_check_cancel_does_not_use_the_attempt(self) -> None:
        self.limit(1)
        packet = self.controller.create_attempt(self.task_id)
        with patch.object(self.controller, "_line_problem", lambda *_a: (None, "the project line moved")), self.assertRaises(PlanDefect):
            self.controller._claim_attempt_for_dispatch(packet["attempt_id"])
        self.assertEqual("CANCELED", self.controller.db.query("SELECT status FROM attempts WHERE attempt_id=?", (packet["attempt_id"],))[0]["status"])
        with self.controller.db.transaction() as connection:
            self.assertEqual(0, self.controller._attempts_used(connection, self.task_id))
            connection.execute("UPDATE tasks SET state='READY' WHERE task_id=?", (self.task_id,))
        self.controller.create_attempt(self.task_id)
        self.assertEqual(2, self.number())

    def test_a_step_truly_at_its_limit_is_decided_once_and_leaves_ready(self) -> None:
        self.limit(1)
        packet = self.controller.create_attempt(self.task_id)
        with self.controller.db.transaction() as connection:      # a real started attempt that ended without being accepted
            connection.execute("UPDATE attempts SET status='FAILED',started_at=?,completed_at=? WHERE attempt_id=?", (NOW, NOW, packet["attempt_id"]))
            connection.execute("UPDATE tasks SET state='READY' WHERE task_id=?", (self.task_id,))
            self.assertEqual(1, self.controller._attempts_used(connection, self.task_id))      # (d) a started attempt still counts
        self.acp()
        self.controller.refresh_capabilities()
        with self.assertRaisesRegex(ConductorError, "attempt limit reached: this step has already used all 1"):
            self.controller.dispatch_task(self.task_id)
        self.assertEqual("REWORK", self.state())
        rows = self.decisions()
        self.assertEqual([("FAIL", "FINAL")], [(r["action"], r["status"]) for r in rows])
        self.assertIn("task attempt limit reached", rows[0]["reason"])
        self.assertEqual([], self.controller.apply_due_retries(now="2999-01-01T00:00:00+00:00"))
        with self.assertRaises(ConductorError):      # a second pass: the step is not READY, nothing more is recorded
            self.controller.dispatch_task(self.task_id)
        self.assertEqual(1, len(self.decisions()))
        self.assertNotIn("wait", [a["action"] for a in legal_operator_actions(self.state(), "SHADOW")])
        self.claimed_nothing()


class FreezeTests(GrantDispatchWorld):
    def test_a_packet_carries_the_live_grants_in_grant_order_and_none_when_there_are_none(self) -> None:
        self.assertNotIn("directory_grants", self.controller.create_attempt(self.task_id), "no grant: no key, the packet is what it was")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE attempts SET status='CANCELED'")
            connection.execute("UPDATE tasks SET state='READY' WHERE task_id=?", (self.task_id,))
        (self.share / "second").mkdir()
        first, second = self.allow(suffix="a"), self.allow(str(self.share / "second"), suffix="b")
        packet = self.controller.create_attempt(self.task_id)
        local = {"name": None, "remote_ok": False, "require_memory": False}      # (schema 95: these grants were written without a name or remote use)
        self.assertEqual([{"grant_id": first, "path": self.data, "mount": "/grants/1", **local}, {"grant_id": second, "path": str(self.share / "second"), "mount": "/grants/2", **local}],
                         packet["directory_grants"])

    def test_a_revoked_grant_is_not_frozen_into_a_new_packet(self) -> None:
        first = self.allow(suffix="a")
        (self.share / "second").mkdir()
        second = self.allow(str(self.share / "second"), suffix="b")
        self.revoke(first)
        packet = self.controller.create_attempt(self.task_id)
        self.assertEqual([{"grant_id": second, "path": str(self.share / "second"), "mount": "/grants/1", "name": None, "remote_ok": False, "require_memory": False}], packet["directory_grants"],
                         "the numbering follows the live grants")

    def test_an_archived_or_deleted_project_freezes_none(self) -> None:
        self.allow()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE work_projects SET state='ARCHIVED'")
        with self.controller.db.transaction(immediate=False) as connection:
            self.assertEqual([], grants.freeze(connection, self.task_id))

    def test_a_step_outside_every_work_project_freezes_none(self) -> None:
        self.allow()
        with self.controller.db.transaction(immediate=False) as connection:
            self.assertEqual([], grants.freeze(connection, "no-such-task"))

    def test_the_per_step_capability_view_lists_the_frozen_grants(self) -> None:
        from forgecommand import capability_views
        shown = capability_views.task_capabilities(self.controller.db, self.task_id)
        self.assertEqual([], shown["directory_grants"])
        grant = self.allow()
        self.controller.create_attempt(self.task_id)
        shown = capability_views.task_capabilities(self.controller.db, self.task_id)
        self.assertEqual([{"grant_id": grant, "path": self.data, "mount": "/grants/1"}], shown["directory_grants"])
        self.assertEqual("given", shown["status"])


class DispatchRecheckTests(GrantDispatchWorld):
    def test_a_frozen_grant_that_is_still_good_is_handed_to_the_start_with_the_identity_seen_now(self) -> None:
        grant = self.allow()
        self.controller.create_attempt(self.task_id)
        started = self.acp()
        with self.assertRaisesRegex(ConductorError, "stand-in start"):
            self.controller.dispatch_task(self.task_id)
        mounts = started[0]["directory_grants"]
        dev, ino = grants.inspect_directory(self.data)
        self.assertEqual([GrantMount(grant, self.data, "/grants/1", dev, ino)], list(mounts))
        self.assertTrue(grants.argv_is_safe(started[0]["launch"].arguments, mounts), "the argument vector the supervisor will replay mounts them only by descriptor")

    def test_a_filesystem_mounted_inside_a_grant_blocks_the_step_with_plain_words_and_claims_nothing(self) -> None:
        self.allow()
        self.controller.create_attempt(self.task_id)
        started = self.acp()
        table = f"1 0 0:1 / {self.data}/inner rw - tmpfs inner rw\n"
        with patch.object(grants, "read_mountinfo", lambda: table), self.assertRaises(DirectoryGrantUnavailable) as caught:
            self.controller.dispatch_task(self.task_id)
        self.assertIn("another filesystem mounted inside it", str(caught.exception))
        self.assertIn(self.data, str(caught.exception))
        self.assertEqual([], started)
        self.claimed_nothing()
        self.assertEqual(TaskState.BLOCKED, self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (self.task_id,))[0]["state"])

    def test_a_grant_revoked_after_the_packet_was_made_refuses_the_step_and_it_is_prepared_again(self) -> None:
        grant = self.allow()
        self.controller.create_attempt(self.task_id)
        self.revoke(grant)
        started = self.acp()
        with self.assertRaisesRegex(DirectoryGrantUnavailable, "was revoked after this step was prepared"):
            self.controller.dispatch_task(self.task_id)
        self.assertEqual([], started, "nothing was started")
        self.claimed_nothing()
        self.assertEqual(TaskState.QUEUED, self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (self.task_id,))[0]["state"], "it waits and is prepared again")
        self.assertEqual("CANCELED", self.controller.db.query("SELECT status FROM attempts WHERE task_id=?", (self.task_id,))[0]["status"])
        self.controller.refresh_ready()
        self.controller.refresh_capabilities()
        self.assertEqual("READY", self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (self.task_id,))[0]["state"])
        self.assertNotIn("directory_grants", self.controller.create_attempt(self.task_id), "the new packet has no revoked grant")

    def test_each_other_failure_blocks_the_step_with_plain_words_and_claims_nothing(self) -> None:
        cases = {}
        self.allow()
        packet = self.controller.create_attempt(self.task_id)
        with self.controller.db.transaction() as connection:
            baseline = connection.execute("SELECT task_packet_json FROM attempts WHERE task_id=?", (self.task_id,)).fetchone()[0]

        def restore() -> None:
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE attempts SET status='CREATED',task_packet_json=? WHERE task_id=?", (baseline, self.task_id))
                connection.execute("UPDATE tasks SET state='READY' WHERE task_id=?", (self.task_id,))
            shutil.rmtree(self.data, ignore_errors=True)
            Path(self.data).unlink(missing_ok=True)
            os.makedirs(self.data)
            (Path(self.data) / "a.txt").write_text("alpha\n", encoding="utf-8")

        def link() -> None:
            shutil.rmtree(self.data)
            os.symlink(self.share, self.data)

        def gone() -> None:
            shutil.rmtree(self.data)

        def no_root() -> None:
            self.controller.settings = replace(self.controller.settings, directory_grant_roots=())

        def other_root() -> None:
            self.controller.settings = replace(self.controller.settings, directory_grant_roots=(str(self.share / "elsewhere"),))

        for label, change, words in (("a link", link, "symbolic link"), ("gone", gone, "does not exist"), ("no root", no_root, "no longer inside a folder"), ("another root", other_root, "no longer inside a folder")):
            with self.subTest(label=label):
                restore()
                self.controller.settings = replace(self.controller.settings, directory_grant_roots=(str(self.share),))
                self.acp()
                change()
                with self.assertRaises(DirectoryGrantUnavailable) as caught:
                    self.controller.dispatch_task(self.task_id)
                self.assertIn(words, str(caught.exception))
                self.claimed_nothing()
                self.assertEqual(TaskState.BLOCKED, self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (self.task_id,))[0]["state"])

    def test_a_packet_naming_another_projects_grant_or_a_changed_path_is_refused(self) -> None:
        grant = self.allow()
        packet = self.controller.create_attempt(self.task_id)
        mutated = dict(packet, directory_grants=[{**packet["directory_grants"][0], "path": str(self.share / "other")}])
        with self.assertRaisesRegex(DirectoryGrantUnavailable, "not one of this project's allowed directories"):
            grants.DirectoryGrants(self.controller.db, lambda: (str(self.share),), None).recheck(self.task_id, mutated)
        unknown = dict(packet, directory_grants=[{**packet["directory_grants"][0], "grant_id": "dg-" + "9" * 16}])
        with self.assertRaisesRegex(DirectoryGrantUnavailable, "not one of this project's allowed directories"):
            grants.DirectoryGrants(self.controller.db, lambda: (str(self.share),), None).recheck(self.task_id, unknown)
        self.assertEqual(grant, packet["directory_grants"][0]["grant_id"])

    def test_a_malformed_list_in_a_packet_is_refused_never_read_loosely(self) -> None:
        for bad in ("x", [], [{"grant_id": "dg-" + "1" * 16}], [{"grant_id": "dg-" + "1" * 16, "path": "/a", "mount": "/grants/2"}], [{"grant_id": "bad", "path": "/a", "mount": "/grants/1"}],
                    [{"grant_id": "dg-" + "1" * 16, "path": "/a", "mount": "/grants/1", "extra": 1}], [{"grant_id": "dg-" + "1" * 16, "path": 7, "mount": "/grants/1"}]):
            with self.subTest(bad=bad), self.assertRaises(DirectoryGrantUnavailable):
                grants.frozen_mounts({"directory_grants": bad})


class RuntimeRefusalTests(GrantDispatchWorld):
    """Nothing is claimed on a runtime that cannot bind a shared directory."""

    def packet_with_grant(self) -> dict:
        self.allow()
        return self.controller.create_attempt(self.task_id)

    def test_the_pane_transport_refuses(self) -> None:
        self.packet_with_grant()
        with self.assertRaisesRegex(DirectoryGrantUnavailable, "pane-based runtime"):
            self.controller.dispatch_task(self.task_id)
        self.claimed_nothing()
        self.assertEqual([], self.started)

    def test_a_sandbox_program_without_descriptor_binds_refuses(self) -> None:
        self.packet_with_grant()
        started = self.acp(sandbox=False)
        with self.assertRaisesRegex(DirectoryGrantUnavailable, r"--ro-bind-fd"):
            self.controller.dispatch_task(self.task_id)
        self.assertEqual([], started)
        self.claimed_nothing()

    def test_the_sandbox_probe_reads_the_programs_own_help(self) -> None:
        fake = Path(self.temp.name) / "old-sandbox"
        fake.write_text("#!/bin/sh\necho 'usage: old-sandbox [OPTION...] COMMAND'\necho '  --bind SRC DEST'\n")
        fake.chmod(0o755)
        newer = Path(self.temp.name) / "new-sandbox"
        newer.write_text("#!/bin/sh\necho '  --ro-bind-fd FD DEST'\n")
        newer.chmod(0o755)
        self.assertFalse(grants.bwrap_supports_descriptor_binds(str(fake)))
        self.assertTrue(grants.bwrap_supports_descriptor_binds(str(newer)))
        self.assertFalse(grants.bwrap_supports_descriptor_binds(str(Path(self.temp.name) / "missing")))

    def test_another_machine_refuses_before_anything_is_claimed(self) -> None:
        packet = self.packet_with_grant()
        self.acp()
        original = self.controller.db.query

        def query(sql, *args, **kwargs):
            if "FROM worker_capabilities WHERE capability_id=?" in sql:
                return [{"machine_id": "remote-1"}]
            return original(sql, *args, **kwargs)

        packet = dict(packet, assigned_capability_id="remote-capability")
        attempt = {"attempt_number": 1, "status": "DISPATCHING"}
        with patch.object(self.controller.db, "query", query), self.assertRaises(DirectoryGrantUnavailable) as caught:
            self.controller._dispatch_claimed_attempt(self.task_id, packet, attempt, local_runtime_checked=True, lease_seconds=300)
        grant_id = packet["directory_grants"][0]["grant_id"]
        words = (f"The step would run on remote-1, and the shared folder {grant_id} cannot be copied there (it is not approved for remote use, or that machine takes no folders), so the step was not started without it. "      # (no manifest to name the machine: its id stands in)
                 "Run the step on this machine, or remove the folder from the step.")
        self.assertEqual(f"assigned directory unavailable: {grant_id}. {words}", str(caught.exception))
        self.assertLess(len(words), 300)
        self.assertNotIn("/", words)
        self.claimed_nothing()
        with self.assertRaisesRegex(DirectoryGrantUnavailable, "on another machine"):
            self.controller._dispatch_remote(self.task_id, packet, {"machine_id": "remote-1"}, lease_seconds=300)      # (and the remote path refuses on its own too)
        self.claimed_nothing()

    def test_a_worker_service_refuses_before_it_prepares_anything(self) -> None:
        packet = self.packet_with_grant()
        with self.assertRaisesRegex(JobFailed, "worker service cannot mount them"):
            JobExecution._refuse_shared_directories(packet)
        JobExecution._refuse_shared_directories({k: v for k, v in packet.items() if k != "directory_grants"})      # (no grants: unchanged)
        source = Path(__import__("forgecommand.worker.executor", fromlist=["x"]).__file__).read_text(encoding="utf-8")
        self.assertIn("self._refuse_shared_directories(self.packet)", source)
        self.assertIn("self._refuse_shared_directories(packet)", source, "and again where the agent is built")

    def test_a_pod_only_or_worker_ledger_supervisor_configuration_with_grants_is_refused_by_the_loader(self) -> None:
        mounts = Mounted.mount(self.data)
        packet = {"directory_grants": grants.mounts_for([{"grant_id": mounts[0].grant_id, "path": mounts[0].path}])}
        vector = ["bwrap", *grants.bind_arguments(mounts), "--", "program"]
        base = {"runner_id": "r", "database": "d", "token_path": "t", "control_socket_path": "c", "prompt": "p", "worktree": "w", "worker_identity": "w", "model_identity": "m", "omp_executable": "o",
                "omp_version": "v", "agent_tool_sha256": "a" * 64, "launch_arguments": vector, "launch_environment": {}, "task_packet": packet, "directory_grants": [item.to_config() for item in mounts]}
        for extra in ({"isolation": "pod-only", "ledger": "worker", "pod_only_nonce_sha256": "a" * 64}, {"ledger": "worker"}):
            with self.subTest(extra=extra):
                path = Path(self.temp.name) / "supervisor.json"
                path.unlink(missing_ok=True)
                fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
                os.write(fd, json.dumps({**base, **extra}).encode())
                os.close(fd)
                with self.assertRaisesRegex(Exception, "cannot bind it|unknown"):
                    acp_supervisor._load_config(path)
        path.unlink()
        fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.write(fd, json.dumps(base).encode())
        os.close(fd)
        self.assertEqual(vector, acp_supervisor._load_config(path)["launch_arguments"], "and the same configuration without either is accepted")

    def test_an_environment_preview_never_gets_a_grant(self) -> None:
        packet = self.packet_with_grant()
        with self.assertRaisesRegex(DirectoryGrantUnavailable, "environment preview"):
            grants.refuse_environment_packet(packet)
        grants.refuse_environment_packet({k: v for k, v in packet.items() if k != "directory_grants"})
        from forgecommand import environment_saga
        source = Path(environment_saga.__file__).read_text(encoding="utf-8")
        self.assertIn("directory_grants.refuse_environment_packet(packet)", source)
        self.assertNotIn("grants=", source[source.index("OMPACPLaunch.build("):source.index("OMPACPLaunch.build(") + 900], "the preview's launch is built with no grants")

    def setUp(self) -> None:
        super().setUp()
        self.started: list = []


class AgentRequestTests(GrantDispatchWorld):
    """An agent that asks to read a directory in the question it already writes: the path is checked first, an invalid one creates nothing, and a valid one only creates a question and a pending decision."""

    def setUp(self) -> None:
        super().setUp()
        from forgecommand.decisions import Decisions
        from forgecommand.runtime.acp import ACPSessionMediator, RuntimeRunStore
        packet = self.controller.create_attempt(self.task_id)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='RUNNING',current_attempt=1 WHERE task_id=?", (self.task_id,))
            connection.execute("UPDATE attempts SET status='RUNNING' WHERE attempt_id=?", (packet["attempt_id"],))
        store = RuntimeRunStore(self.controller.db)
        store.prepare(runner_id="runner", task_id=self.task_id, attempt_id=packet["attempt_id"], dispatch_id=packet["dispatch_id"], configuration_digest="c" * 64, token_digest="t" * 64)
        store.transition("runner", "PREPARED", "STARTING")
        store.transition("runner", "STARTING", "READY", session_id="session")
        store.transition("runner", "READY", "RUNNING")
        self.mediator = ACPSessionMediator(database=self.controller.db, task_packet=packet, worktree=Path(self.temp.name) / "wc", runner_id="runner", session_id="session", worker_identity="w", model_identity="m")
        self.ledger = grants.DirectoryGrants(self.controller.db, lambda: (str(self.share),), Decisions(self.controller.db))
        self.mediator.directory_request = lambda path, why: self.ledger.prepare_agent_request(self.task_id, path, why)
        (Path(self.temp.name) / "wc").mkdir(exist_ok=True)

    def ask(self, **fields: object) -> dict:
        from forgecommand.runtime_questions import QUESTION_PATH
        return self.mediator.write_text(path=QUESTION_PATH, content=json.dumps({"question": "May I read the examples?", **fields}), callback_id=f"q-{len(self.controller.db.query('SELECT 1 FROM runtime_questions'))}")

    def decisions(self) -> list:
        return self.controller.db.query("SELECT * FROM decisions WHERE source='directory_access'")

    def test_a_valid_request_creates_the_question_and_a_pending_decision_and_grants_nothing(self) -> None:
        self.assertEqual({}, self.ask(directory=self.data, why="the examples are there"))
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM runtime_questions")))
        decision, = self.decisions()
        self.assertEqual(WP, decision["work_project_id"])
        self.assertTrue(decision["prompt"].startswith(f"An agent asks to read {self.data} and everything under it, read-only. Agents of this project will be able to read these files."))
        self.assertIn("Reason given: the examples are there", decision["prompt"])
        self.assertEqual("agent", json.loads(decision["recommended_json"])["origin"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM project_path_grants"), "asking grants nothing")
        message = self.controller.db.query("SELECT model_text FROM project_messages WHERE source_event=?", (f"decision:{decision['decision_id']}:pending",))[0]
        self.assertEqual(1, message["model_text"], "an agent's words are labelled as model text")

    def test_an_invalid_path_creates_neither_the_question_nor_the_decision(self) -> None:
        from forgecommand.runtime.acp import ACPCallbackRejected
        (self.share / "link").symlink_to(self.data)
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        for path, words in ((str(self.share / "link"), "symbolic link"), (str(outside), "not inside"), (f"{self.share}/data/../data", ".."), ("relative", "absolute"), (str(self.share / "data" / "a.txt"), "not a directory"),
                            (str(self.share / "missing"), "does not exist")):
            with self.subTest(path=path), self.assertRaisesRegex(ACPCallbackRejected, words):
                self.ask(directory=path, why="x")
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM runtime_questions"))
        self.assertEqual([], self.decisions())

    def test_a_directory_already_waiting_or_allowed_is_refused(self) -> None:
        from forgecommand.runtime.acp import ACPCallbackRejected
        self.ask(directory=self.data, why="x")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE runtime_questions SET state='ABANDONED'")
        with self.assertRaisesRegex(ACPCallbackRejected, "already waiting"):
            self.ask(directory=self.data, why="again")
        self.assertEqual(1, len(self.decisions()))

    def test_a_step_that_is_not_in_a_work_project_cannot_ask(self) -> None:
        from forgecommand.runtime.acp import ACPCallbackRejected
        self.mediator.directory_request = lambda path, why: self.ledger.prepare_agent_request("a-step-in-no-plan", path, why)
        with self.assertRaisesRegex(ACPCallbackRejected, "not part of a work project"):
            self.ask(directory=self.data, why="x")
        self.assertEqual([], self.decisions())

    def test_the_reason_is_bounded(self) -> None:
        from forgecommand.runtime.acp import ACPCallbackRejected
        with self.assertRaisesRegex(ACPCallbackRejected, "at most 500"):
            self.ask(directory=self.data, why="x" * 501)
        self.assertEqual([], self.decisions())
