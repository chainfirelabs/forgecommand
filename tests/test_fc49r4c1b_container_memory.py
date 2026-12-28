"""FC-49r4c r4c1b: a service entry that names a container reports that container's own cgroup memory, resolved safely, or exactly one ``memory_problem``.

* D2: ``docker inspect --type container -- NAME`` gives ``Id`` (64 lowercase hex), ``State.Pid`` (> 0) and ``State.Running`` (true); ``/proc/<Pid>/cgroup`` must be one cgroup v2 line ``0::/PATH``.
* R5: the engine must be local (``DOCKER_HOST`` unset or ``unix://``; ``DOCKER_CONTEXT`` unset or a ``unix://`` endpoint), else ``engine_not_local``.
* R6: the last path component must fully match ``docker-<Id>.scope`` or ``libpod-<Id>.scope``, otherwise the path must end ``/docker/<Id>`` or ``/libpod-<Id>``, else ``cgroup_not_bound``;
  a second inspect after the counters must give the same Id and Pid and still running, else ``container_changed``.
* R2: ``memory_generation`` is sha256 of ``container:<Id>`` (first 16 hex); the Id, Pid, path and name never reach the wire.

The fake docker answers the inspect calls in order: the first is the restart-evidence call (``_container_state``), the second resolves the container, the third is the re-check.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from forgecommand.worker.services import ServiceEntry, read_unit_state
from forgecommand.worker_protocol import _schema

ID = "ab" * 32
OTHER = "cd" * 32
PID = 4242
NAME = "model-server-1-ctr"
SCOPE = f"/system.slice/docker-{ID}.scope"
ENTRY = ServiceEntry(name="model-server-1", unit="model-server-1.service", scope="system", endpoint="local-model", container=NAME)
EVENTS = "low 0\nhigh 0\nmax 0\noom 2\noom_kill 3\noom_group_kill 0\n"
PROBLEMS = {"cgroup_v1", "cgroup_unreadable", "container_not_found", "container_not_running", "container_changed", "docker_refused", "docker_missing", "cgroup_not_bound", "engine_not_local", "no_swap_counter"}
NUMBERS = {"unit_swap_out_bytes", "unit_oom_kills", "unit_swap_bytes", "memory_full_stall_us"}
SHOW = "ActiveState=active\nMainPID=1\nActiveEnterTimestamp=Thu 2026-10-01 00:00:00 UTC\nNRestarts=0\nControlGroup=/system.slice/model-server-1.service\n"


def doc(*, id: str = ID, pid: int = PID, running: bool = True) -> str:
    return json.dumps([{"Id": id, "RestartCount": 0, "State": {"Pid": pid, "Running": running, "OOMKilled": False}}])


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "cgroup"
        self.proc = Path(self.temp.name) / "proc"
        self.root.mkdir()
        self.proc.mkdir()
        (self.root / "cgroup.controllers").write_text("cpu memory io\n")
        self.calls: list[list[str]] = []
        self.inspects: list[Any] = [doc()]          # one answer per inspect call; the last one repeats; an Exception is raised, a tuple (code, stdout, stderr) is returned as is
        self.context: Any = None                    # the answer to `docker context inspect`
        self.cgroup_of(SCOPE)

    def cgroup_of(self, path: str, *, pid: int = PID, make: bool = True, pswpout: int = 2304) -> None:
        (self.proc / str(pid)).mkdir(exist_ok=True)
        (self.proc / str(pid) / "cgroup").write_text(f"0::{path}\n")
        if make:
            self.folder(path, pswpout)

    def folder(self, path: str, pswpout: int = 2304) -> Path:
        folder = self.root / path.lstrip("/")
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "memory.stat").write_text(f"anon 1\npswpout {pswpout}\npswpin 0\n")
        (folder / "memory.events").write_text(EVENTS)
        (folder / "memory.swap.current").write_text("0\n")
        (folder / "memory.pressure").write_text("some total=1\nfull avg10=0.00 total=777\n")
        return folder

    def fake_run(self, argv, **kwargs):
        self.calls.append(list(argv))
        if argv[0].endswith("systemctl"):
            return subprocess.CompletedProcess(argv, 0, SHOW, "")
        if argv[1:3] == ["context", "inspect"]:
            return self.answer(self.context)
        n = len([c for c in self.calls if c[1:2] == ["inspect"]])
        return self.answer(self.inspects[min(n, len(self.inspects)) - 1])

    @staticmethod
    def answer(item: Any):
        if isinstance(item, BaseException):
            raise item
        if isinstance(item, tuple):
            return subprocess.CompletedProcess([], item[0], item[1], item[2])
        return subprocess.CompletedProcess([], 0, item, "")

    def state(self, environ: dict | None = None, entry: ServiceEntry = ENTRY, docker: str | None = "/usr/bin/docker") -> dict:
        return read_unit_state(entry, systemctl="/bin/systemctl", run=self.fake_run, docker=docker, cgroup_root=self.root, proc_root=self.proc, environ={} if environ is None else environ, page_size=4096)

    def inspect_calls(self) -> list[list[str]]:
        return [c for c in self.calls if c[1:2] == ["inspect"]]

    def assert_problem(self, code: str, state: dict) -> None:
        self.assertEqual(code, state.get("memory_problem"))
        self.assertEqual("container", state["memory_source"])
        self.assertFalse(NUMBERS & set(state), state)          # a problem never carries a number


class HappyPath(World):
    def test_the_containers_own_numbers_are_reported(self) -> None:
        state = self.state()
        self.assertEqual("container", state["memory_source"])
        self.assertEqual(2304 * 4096, state["unit_swap_out_bytes"])
        self.assertEqual(3, state["unit_oom_kills"])
        self.assertEqual(777, state["memory_full_stall_us"])
        self.assertEqual(0, state["unit_swap_bytes"])
        self.assertEqual(hashlib.sha256(f"container:{ID}".encode()).hexdigest()[:16], state["memory_generation"])
        self.assertNotIn("memory_problem", state)

    def test_the_default_page_size_is_the_machines(self) -> None:
        state = read_unit_state(ENTRY, systemctl="/bin/systemctl", run=self.fake_run, docker="/usr/bin/docker", cgroup_root=self.root, proc_root=self.proc, environ={})
        self.assertEqual(2304 * os.sysconf("SC_PAGE_SIZE"), state["unit_swap_out_bytes"])

    def test_the_unit_cgroup_is_not_consulted_for_a_container_entry(self) -> None:
        self.folder("/system.slice/model-server-1.service", pswpout=1)       # the unit's own folder reads healthy; it must not be the source
        self.assertEqual(2304 * 4096, self.state()["unit_swap_out_bytes"])

    def test_the_restart_evidence_is_still_reported(self) -> None:
        self.assertEqual({"name": NAME, "restart_count": 0, "oom_killed": False}, self.state()["container"])

    def test_the_container_is_inspected_by_argv_with_the_name_after_the_separator_and_again_after_the_counters(self) -> None:
        self.state()
        self.assertEqual(3, len(self.inspect_calls()))              # evidence, resolution, re-check
        self.assertEqual(["/usr/bin/docker", "inspect", "--type", "container", "--", NAME], self.inspect_calls()[1])
        self.assertEqual(self.inspect_calls()[1], self.inspect_calls()[2])

    def test_the_generation_is_per_container_not_per_name_or_pid(self) -> None:
        first = self.state()["memory_generation"]
        self.assertEqual(first, self.state()["memory_generation"])
        self.inspects = [doc(id=OTHER, pid=PID + 1)]
        self.cgroup_of(f"/system.slice/docker-{OTHER}.scope", pid=PID + 1)
        self.assertNotEqual(first, self.state()["memory_generation"])

    def test_the_wire_carries_no_id_pid_path_or_name(self) -> None:
        for state in (self.state(), self.state({"DOCKER_HOST": "tcp://engine.example.test:2376"})):
            wire = json.dumps({k: v for k, v in state.items() if k != "container"})
            for secret in (ID, str(PID), "system.slice", "docker-", "scope", NAME, "/"):
                self.assertNotIn(secret, wire)
        self.assertEqual({"name": NAME, "restart_count": 0, "oom_killed": False}, self.state()["container"])      # the name is the entry's own, reported where it was before

    def test_what_the_worker_sends_validates_against_the_schema(self) -> None:
        validator = Draft202012Validator({"$ref": "#/$defs/serviceState", "$defs": _schema()["$defs"]})
        validator.validate({**ENTRY.public(), **self.state()})
        self.inspects = [(1, "", "")]
        validator.validate({**ENTRY.public(), **self.state()})

    def test_a_reading_never_changes_anything_it_reads(self) -> None:
        before = sorted((str(p), p.read_text()) for p in self.root.rglob("*") if p.is_file())
        self.state()
        self.assertEqual(before, sorted((str(p), p.read_text()) for p in self.root.rglob("*") if p.is_file()))
        self.assertTrue(all(c[1] in ("inspect", "show") or c[0].endswith("systemctl") for c in self.calls))


class RootlessLayouts(World):
    def test_a_rootless_systemd_scope_is_bound(self) -> None:
        for path in (f"/user.slice/user-1000.slice/user@1000.service/user.slice/docker-{ID}.scope",
                     f"/user.slice/user-1000.slice/user@1000.service/app.slice/libpod-{ID}.scope"):
            with self.subTest(path):
                self.cgroup_of(path)
                self.assertEqual(2304 * 4096, self.state()["unit_swap_out_bytes"])

    def test_cgroupfs_layouts_are_bound(self) -> None:
        for path in (f"/docker/{ID}", f"/machine/docker/{ID}", f"/libpod-{ID}", f"/user.slice/libpod-{ID}"):
            with self.subTest(path):
                self.cgroup_of(path)
                self.assertEqual(2304 * 4096, self.state()["unit_swap_out_bytes"])


class Lookalikes(World):
    def assert_not_bound(self, path: str) -> None:
        self.cgroup_of(path)
        self.assert_problem("cgroup_not_bound", self.state())

    def test_a_scope_that_only_contains_or_extends_the_id_is_not_bound(self) -> None:
        for path in (f"/system.slice/docker-{ID}x.scope", f"/system.slice/docker-{ID[:-1]}.scope", f"/system.slice/xdocker-{ID}.scope", f"/system.slice/docker-{ID}.scope.d",
                     f"/system.slice/docker-{ID}.service", f"/system.slice/docker-{OTHER}.scope", f"/system.slice/podman-{ID}.scope", f"/system.slice/docker-{ID.upper()}.scope"):
            with self.subTest(path):
                self.assert_not_bound(path)

    def test_a_cgroupfs_path_for_another_container_or_with_the_id_as_a_prefix_is_not_bound(self) -> None:
        for path in (f"/docker/{OTHER}", f"/docker/{ID}x", f"/docker/{ID[:32]}", f"/docker/x{ID}", f"/dockerx/{ID}", f"/{ID}", f"/docker/{ID}/child", f"/libpod-{ID}x", f"/xlibpod-{ID}", f"/libpod-{OTHER}"):
            with self.subTest(path):
                self.assert_not_bound(path)

    def test_the_id_in_a_parent_folder_is_not_enough(self) -> None:
        self.assert_not_bound(f"/system.slice/docker-{ID}.scope/sub.slice")

    def test_the_host_root_group_and_a_units_own_group_are_not_bound(self) -> None:
        for path in ("/", "/system.slice/model-server-1.service", "/init.scope"):
            with self.subTest(path):
                self.cgroup_of(path, make=path != "/")
                self.assert_problem("cgroup_not_bound", self.state())

    def test_a_lookalike_never_reads_the_counters_it_points_at(self) -> None:
        self.cgroup_of(f"/system.slice/docker-{ID}x.scope")
        self.state()
        self.assertEqual(2, len(self.inspect_calls()))      # evidence and resolution only; no re-check, because nothing was read


class ProcCgroupFile(World):
    def put(self, text: str) -> None:
        (self.proc / str(PID) / "cgroup").write_text(text)

    def test_a_cgroup_v1_listing_is_cgroup_v1(self) -> None:
        for text in (f"12:memory:/docker/{ID}\n11:cpu:/docker/{ID}\n0::/\n", f"12:memory:/docker/{ID}\n", "1:name=systemd:/x\n"):
            with self.subTest(text):
                self.put(text)
                self.assert_problem("cgroup_v1", self.state())

    def test_more_than_one_line_is_never_accepted(self) -> None:
        for text in (f"0::{SCOPE}\n0::{SCOPE}\n", f"0::{SCOPE}\n\n0::/other\n", f"0::{SCOPE}\n0::/x\n"):
            with self.subTest(text):
                self.put(text)
                self.assertIn(self.state().get("memory_problem"), {"cgroup_v1", "cgroup_not_bound", "cgroup_unreadable"})
                self.assertFalse(NUMBERS & set(self.state()))

    def test_a_line_that_is_not_a_single_clean_v2_path_is_refused(self) -> None:
        for text in ("", "\n", "0::\n", "0::relative/path\n", f"0::{SCOPE}/../x\n", f"0::{SCOPE} (deleted)\n", f"0::/system.slice//docker-{ID}.scope\n", "0::/a\x00b\n", "0:" + SCOPE + "\n"):
            with self.subTest(text):
                self.put(text)
                state = self.state()
                self.assertIn(state["memory_problem"], PROBLEMS)
                self.assertFalse(NUMBERS & set(state))

    def test_a_clean_line_without_a_trailing_newline_is_accepted(self) -> None:
        self.put(f"0::{SCOPE}")
        self.assertEqual(2304 * 4096, self.state()["unit_swap_out_bytes"])

    def test_a_missing_or_unreadable_proc_file_is_unreadable(self) -> None:
        (self.proc / str(PID) / "cgroup").unlink()
        self.assert_problem("cgroup_unreadable", self.state())
        (self.proc / str(PID) / "cgroup").symlink_to(self.root / "cgroup.controllers")      # never followed
        self.assert_problem("cgroup_unreadable", self.state())

    def test_junk_bytes_and_an_overlong_file_are_unreadable_or_not_bound(self) -> None:
        for raw in (b"\xff\xfe\n", b"0::/" + b"a" * 8000 + b"\n"):
            with self.subTest(raw[:8]):
                (self.proc / str(PID) / "cgroup").write_bytes(raw)
                self.assertIn(self.state()["memory_problem"], {"cgroup_unreadable", "cgroup_not_bound"})

    def test_the_path_comes_from_the_pid_inspect_gave_and_nothing_else(self) -> None:
        self.cgroup_of(f"/system.slice/docker-{OTHER}.scope", pid=PID + 1)          # another process's group is never consulted
        self.assertEqual(2304 * 4096, self.state()["unit_swap_out_bytes"])
        self.assertEqual(f"0::{SCOPE}\n", (self.proc / str(PID) / "cgroup").read_text())

    def test_a_missing_cgroup_folder_or_counter_is_unreadable_or_no_swap_counter(self) -> None:
        (self.root / SCOPE.lstrip("/") / "memory.stat").write_text("anon 1\n")
        self.assert_problem("no_swap_counter", self.state())
        (self.root / SCOPE.lstrip("/") / "memory.events").unlink()
        self.assert_problem("cgroup_unreadable", self.state())
        self.cgroup_of(f"/system.slice/docker-{ID}.scope", make=False)
        for child in (self.root / SCOPE.lstrip("/")).iterdir():
            child.unlink()
        (self.root / SCOPE.lstrip("/")).rmdir()
        self.assert_problem("cgroup_unreadable", self.state())

    def test_a_cgroup_v1_machine_root_is_cgroup_v1(self) -> None:
        (self.root / "cgroup.controllers").unlink()
        self.assert_problem("cgroup_v1", self.state())

    def test_a_symlinked_folder_out_of_the_root_is_unreadable(self) -> None:
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        for name in ("memory.stat", "memory.events"):
            (outside / name).write_text("pswpout 1\noom_kill 0\n")
        scope = self.root / SCOPE.lstrip("/")
        for child in scope.iterdir():
            child.unlink()
        scope.rmdir()
        scope.symlink_to(outside)
        self.assert_problem("cgroup_unreadable", self.state())


class IdentityChecks(World):
    def test_bad_identities_are_refused(self) -> None:
        for label, body in (
            ("short id", doc(id="ab" * 31)), ("long id", doc(id="ab" * 33)), ("upper id", doc(id="AB" * 32)), ("non-hex id", doc(id="zz" * 32)), ("non-string id", doc(id=5)),  # type: ignore[arg-type]
            ("id with newline", doc(id=ID[:-1] + "\n")),
        ):
            with self.subTest(label):
                self.inspects = [body]
                self.assert_problem("cgroup_not_bound", self.state())
        self.inspects = [json.dumps([{"State": {"Pid": PID, "Running": True}}])]
        self.assert_problem("cgroup_not_bound", self.state())

    def test_a_pid_that_is_not_a_positive_integer_is_refused(self) -> None:
        for pid in (0, -1, True, "42", 4.5, None, 2**63):
            with self.subTest(pid):
                self.inspects = [json.dumps([{"Id": ID, "State": {"Pid": pid, "Running": True}}])]
                self.assertIn(self.state().get("memory_problem"), {"cgroup_not_bound", "container_not_running"})
                self.assertFalse(NUMBERS & set(self.state()))

    def test_a_container_that_is_not_running_is_container_not_running(self) -> None:
        for running in (False, "true", 1, None):
            with self.subTest(running):
                self.inspects = [json.dumps([{"Id": ID, "State": {"Pid": PID, "Running": running}}])]
                self.assert_problem("container_not_running", self.state())
        self.inspects = [doc(pid=0, running=False)]
        self.assert_problem("container_not_running", self.state())

    def test_a_stopped_container_reads_nothing_from_proc(self) -> None:
        self.inspects = [doc(pid=0, running=False)]
        self.state()
        self.assertEqual([], [c for c in self.calls if "/proc" in " ".join(c)])

    def test_a_missing_container_is_container_not_found(self) -> None:
        for stderr in ("Error: No such container: x", "Error response from daemon: No such object: x", "Error: no container with name or ID \"x\" found: no such container"):
            with self.subTest(stderr):
                self.inspects = [(1, "[]", stderr)]
                self.assert_problem("container_not_found", self.state())

    def test_an_empty_answer_is_container_not_found(self) -> None:
        self.inspects = ["[]"]
        self.assert_problem("container_not_found", self.state())

    def test_docker_that_refuses_or_cannot_run_is_docker_refused(self) -> None:
        for item in ((1, "", "permission denied while trying to connect to the Docker daemon socket"), (125, "", ""), OSError("x"), subprocess.TimeoutExpired("docker", 10)):
            with self.subTest(repr(item)):
                self.inspects = [item]
                self.assert_problem("docker_refused", self.state())

    def test_a_docker_answer_that_cannot_be_used_is_docker_refused(self) -> None:
        for text in ("", "nope", "{}", "[1]", "[[]]", json.dumps([{"Id": ID, "State": "x"}]), json.dumps([{"Id": ID}] * 2), json.dumps([{"Id": ID, "State": {"Pid": PID, "Running": True}}] * 2), "null"):
            with self.subTest(text):
                self.inspects = [text]
                self.assertIn(self.state().get("memory_problem"), {"docker_refused", "container_not_found"})
                self.assertFalse(NUMBERS & set(self.state()))

    def test_docker_that_is_missing_is_docker_missing(self) -> None:
        from forgecommand.worker import services
        self.addCleanup(setattr, services, "DOCKER_PATHS", services.DOCKER_PATHS)
        services.DOCKER_PATHS = ("/nonexistent/docker",)
        self.assert_problem("docker_missing", self.state(docker=None))


class Reinspect(World):
    def test_a_replaced_container_between_the_inspects_is_container_changed(self) -> None:
        self.inspects = [doc(), doc(), doc(id=OTHER, pid=PID + 7)]
        self.assert_problem("container_changed", self.state())

    def test_the_same_id_with_a_new_pid_is_container_changed(self) -> None:
        self.inspects = [doc(), doc(), doc(pid=PID + 1)]
        self.assert_problem("container_changed", self.state())

    def test_a_new_id_with_the_same_pid_is_container_changed(self) -> None:
        self.inspects = [doc(), doc(), doc(id=OTHER)]
        self.assert_problem("container_changed", self.state())

    def test_a_container_stopped_between_the_inspects_is_container_changed(self) -> None:
        self.inspects = [doc(), doc(), doc(pid=0, running=False)]
        self.assert_problem("container_changed", self.state())

    def test_a_container_removed_between_the_inspects_is_container_changed(self) -> None:
        self.inspects = [doc(), doc(), (1, "", "Error: No such container: x")]
        self.assert_problem("container_changed", self.state())

    def test_an_unusable_second_answer_is_never_trusted(self) -> None:
        for third in ("nope", "[]", json.dumps([{"State": {}}])):
            with self.subTest(third):
                self.inspects = [doc(), doc(), third]
                state = self.state()
                self.assertIn(state["memory_problem"], {"container_changed", "docker_refused", "container_not_found", "container_not_running"})
                self.assertFalse(NUMBERS & set(state))

    def test_a_second_inspect_that_docker_refuses_is_not_trusted(self) -> None:
        self.inspects = [doc(), doc(), (1, "", "permission denied")]
        self.assert_problem("docker_refused", self.state())

    def test_a_problem_after_a_change_keeps_no_number_even_though_the_counters_were_read(self) -> None:
        self.inspects = [doc(), doc(), doc(id=OTHER)]
        self.assertFalse(NUMBERS & set(self.state()))

    def test_the_generation_of_a_changed_container_is_that_of_the_container_first_resolved(self) -> None:
        self.inspects = [doc(), doc(), doc(id=OTHER)]
        self.assertEqual(hashlib.sha256(f"container:{ID}".encode()).hexdigest()[:16], self.state()["memory_generation"])


class LocalEngineOnly(World):
    def test_a_remote_docker_host_is_engine_not_local(self) -> None:
        for host in ("tcp://engine.example.test:2376", "ssh://user@engine.example.test", "npipe:////./pipe/docker_engine", "fd://", "http://x", "UNIX:///var/run/docker.sock", " unix:///x", "unix:/x", "unix"):
            with self.subTest(host):
                self.calls.clear()
                self.assert_problem("engine_not_local", self.state({"DOCKER_HOST": host}))
                self.assertEqual(1, len(self.inspect_calls()))       # only the restart-evidence call that existed before; the memory path asks the engine nothing

    def test_a_unix_docker_host_or_none_is_local(self) -> None:
        for env in ({}, {"DOCKER_HOST": ""}, {"DOCKER_HOST": "unix:///var/run/docker.sock"}, {"DOCKER_HOST": "unix:///run/user/1000/docker.sock"}):
            with self.subTest(env):
                self.assertEqual(2304 * 4096, self.state(env)["unit_swap_out_bytes"])

    def test_a_context_with_a_remote_endpoint_is_engine_not_local(self) -> None:
        for host in ("tcp://engine.example.test:2376", "ssh://engine.example.test", ""):
            with self.subTest(host):
                self.calls.clear()
                self.context = json.dumps([{"Name": "far", "Endpoints": {"docker": {"Host": host}}}])
                self.assert_problem("engine_not_local", self.state({"DOCKER_CONTEXT": "far"}))
                self.assertEqual(1, len(self.inspect_calls()))

    def test_a_context_that_cannot_be_read_is_never_assumed_local(self) -> None:
        for answer in ("nope", "[]", "{}", json.dumps([{"Endpoints": {}}]), json.dumps([{"Endpoints": {"docker": {"Host": 5}}}]), json.dumps([{"Endpoints": {"docker": {}}}]), json.dumps([{}] * 2)):
            with self.subTest(answer):
                self.context = answer
                self.assert_problem("engine_not_local", self.state({"DOCKER_CONTEXT": "far"}))
        for answer, code in (((1, "", "context not found"), "docker_refused"), (OSError("x"), "docker_refused")):
            self.context = answer
            self.assert_problem(code, self.state({"DOCKER_CONTEXT": "far"}))

    def test_a_context_with_a_unix_endpoint_is_local(self) -> None:
        self.context = json.dumps([{"Name": "mine", "Endpoints": {"docker": {"Host": "unix:///var/run/docker.sock"}}}])
        self.assertEqual(2304 * 4096, self.state({"DOCKER_CONTEXT": "mine"})["unit_swap_out_bytes"])
        self.assertEqual(["/usr/bin/docker", "context", "inspect", "--", "mine"], [c for c in self.calls if c[1:2] == ["context"]][0])

    def test_both_the_host_and_the_context_must_be_local(self) -> None:
        self.context = json.dumps([{"Endpoints": {"docker": {"Host": "tcp://x:1"}}}])
        self.assert_problem("engine_not_local", self.state({"DOCKER_HOST": "unix:///var/run/docker.sock", "DOCKER_CONTEXT": "far"}))
        self.context = json.dumps([{"Endpoints": {"docker": {"Host": "unix:///var/run/docker.sock"}}}])
        self.assert_problem("engine_not_local", self.state({"DOCKER_HOST": "tcp://x:1", "DOCKER_CONTEXT": "mine"}))

    def test_an_option_shaped_context_name_cannot_become_an_option(self) -> None:
        self.context = json.dumps([{"Endpoints": {"docker": {"Host": "unix:///x"}}}])
        self.state({"DOCKER_CONTEXT": "--host=tcp://x:1"})
        [call] = [c for c in self.calls if c[1:2] == ["context"]]
        self.assertEqual(["context", "inspect", "--", "--host=tcp://x:1"], call[1:])


class EveryProblemIsInTheSchema(World):
    def test_every_code_this_slice_can_send_is_in_the_wire_schema_and_the_states_validate(self) -> None:
        enum = set(_schema()["$defs"]["serviceState"]["properties"]["memory_problem"]["enum"])
        self.assertTrue(PROBLEMS <= enum)
        validator = Draft202012Validator({"$ref": "#/$defs/serviceState", "$defs": _schema()["$defs"]})
        seen: set[str] = set()
        cases: list[tuple[list[Any], dict]] = [
            ([(1, "", "No such container")], {}), ([(1, "", "denied")], {}), ([doc(pid=0, running=False)], {}), ([doc(id="x")], {}), ([doc(), doc(), doc(id=OTHER)], {}),
            ([doc()], {"DOCKER_HOST": "tcp://x:1"}),
        ]
        for inspects, env in cases:
            self.calls.clear()
            self.inspects = inspects
            state = self.state(env)
            seen.add(state["memory_problem"])
            validator.validate({**ENTRY.public(), **state})
        self.assertEqual({"container_not_found", "docker_refused", "container_not_running", "cgroup_not_bound", "container_changed", "engine_not_local"}, seen)


if __name__ == "__main__":
    unittest.main()
