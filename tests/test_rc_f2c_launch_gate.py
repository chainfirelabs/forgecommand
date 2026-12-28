"""RC-F2c: the supervisor's check of shared folders for a worker run.

A worker run may mount the folder copies it placed for the step (``directory_snapshots`` in the task packet) when each copy lies below one of the worker's own
snapshot folders (``snapshot_roots`` in the supervisor configuration the worker writes) and the launch arguments mount them read-only at ``/grants/<n>``.
Anything else is refused as before, and a controller run is checked exactly as it was.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from forgecommand import directory_grants as grants
from forgecommand.runtime import acp_supervisor
from forgecommand.runtime.acp import ACPProtocolError, OMPACPLaunch, supervisor_configuration
from tests.test_acp_supervisor_process import SANDBOX_PROBLEM

GRANT = "dg-" + "a" * 16
OTHER_GRANT = "dg-" + "b" * 16
BWRAP = "/usr/bin/bwrap"


def snapshot_entry(grant_id: str, number: int) -> dict:
    return {"grant_id": grant_id, "name": f"folder {number}", "mount": f"/grants/{number}", "manifest_digest": "0" * 64, "files": 1, "bytes": 6, "omitted": 0,
            "partial_ok": False, "require_memory": False}


class World(unittest.TestCase):
    """A scratch tree: a worker snapshot folder holding one placed copy with one file, and a folder outside it."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "snapshots"
        self.copy = self.root / "job-1" / "copy-1"
        self.copy.mkdir(parents=True)
        (self.copy / "a.txt").write_text("alpha\n", encoding="utf-8")
        self.outside = self.base / "elsewhere" / "copy-1"
        self.outside.mkdir(parents=True)
        (self.outside / "a.txt").write_text("alpha\n", encoding="utf-8")
        self.config_path = self.base / "supervisor.json"

    def mount(self, path: Path | str, grant_id: str = GRANT, number: int = 1) -> grants.GrantMount:
        dev, ino = grants.inspect_directory(str(path)) if os.path.isdir(path) and not os.path.islink(path) else (1, 1)
        return grants.GrantMount(grant_id, str(path), f"/grants/{number}", dev, ino)

    def body(self, mounts: list[grants.GrantMount], *, snapshots: list[dict] | None = None, roots: list[str] | None = None, ledger: str | None = "worker",
             packet_extra: dict | None = None, program: list[str] | None = None, prefix: list[str] | None = None) -> dict:
        packet = {"directory_snapshots": [snapshot_entry(item.grant_id, number) for number, item in enumerate(mounts, start=1)] if snapshots is None else snapshots}
        packet.update(packet_extra or {})
        vector = [BWRAP, *(prefix or ["--ro-bind", "/usr", "/usr"]), *grants.bind_arguments(mounts), "--", *(program or ["program"])]
        value = {"runner_id": "r", "database": "d", "token_path": "t", "control_socket_path": "c", "prompt": "p", "worktree": "w", "worker_identity": "w", "model_identity": "m",
                 "omp_executable": "o", "omp_version": "v", "agent_tool_sha256": "a" * 64, "launch_arguments": vector, "launch_environment": {}, "task_packet": packet}
        if mounts:
            value["directory_grants"] = [item.to_config() for item in mounts]
        if ledger is not None:
            value["ledger"] = ledger
        if roots is not None:
            value["snapshot_roots"] = roots
        return value

    def load(self, value: dict) -> dict:
        self.config_path.unlink(missing_ok=True)
        fd = os.open(self.config_path, os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            os.write(fd, json.dumps(value).encode("utf-8"))
        finally:
            os.close(fd)
        return acp_supervisor.load_config(self.config_path)

    def refused(self, value: dict, words: str = "") -> None:
        with self.assertRaisesRegex((ACPProtocolError, grants.DirectoryGrantError), words):
            self.load(value)


class WorkerSnapshotGateTests(World):
    def test_a_copy_listed_in_the_packet_below_a_snapshot_root_is_accepted(self) -> None:
        mounts = [self.mount(self.copy)]
        loaded = self.load(self.body(mounts, roots=[str(self.root)]))
        self.assertEqual([item.to_config() for item in mounts], loaded["directory_grants"])

    def test_two_copies_in_packet_order_are_accepted_and_the_wrong_order_is_refused(self) -> None:
        second = self.root / "job-1" / "copy-2"
        second.mkdir()
        mounts = [self.mount(self.copy), self.mount(second, OTHER_GRANT, 2)]
        self.load(self.body(mounts, roots=[str(self.root)]))
        swapped = [snapshot_entry(OTHER_GRANT, 1), snapshot_entry(GRANT, 2)]
        self.refused(self.body(mounts, roots=[str(self.root)], snapshots=swapped), "not the ones the task packet lists")

    def test_a_pod_without_its_sandbox_is_refused(self) -> None:
        value = self.body([self.mount(self.copy)], roots=[str(self.root)])
        value.update({"isolation": "pod-only", "pod_only_nonce_sha256": "0" * 64})
        self.refused(value, "cannot bind it")

    def test_any_isolation_value_is_refused(self) -> None:
        value = self.body([self.mount(self.copy)], roots=[str(self.root)])
        value["isolation"] = "something"
        self.refused(value)

    def test_a_mount_the_packet_does_not_list_is_refused(self) -> None:
        mounts = [self.mount(self.copy)]
        self.refused(self.body(mounts, roots=[str(self.root)], snapshots=[snapshot_entry(OTHER_GRANT, 1)]), "not the ones the task packet lists")
        self.refused(self.body(mounts, roots=[str(self.root)], snapshots=[]), "not the ones the task packet lists")
        packet_without = self.body(mounts, roots=[str(self.root)])
        del packet_without["task_packet"]["directory_snapshots"]
        self.refused(packet_without, "not the ones the task packet lists")

    def test_a_packet_that_also_carries_controller_grants_is_refused(self) -> None:
        mounts = [self.mount(self.copy)]
        frozen = grants.mounts_for([{"grant_id": GRANT, "path": str(self.copy)}])
        self.refused(self.body(mounts, roots=[str(self.root)], packet_extra={"directory_grants": frozen}))

    def test_a_copy_outside_the_roots_or_equal_to_a_root_is_refused(self) -> None:
        self.refused(self.body([self.mount(self.outside)], roots=[str(self.root)]), "not inside one of this worker's snapshot folders")
        self.refused(self.body([self.mount(self.root)], roots=[str(self.root)]), "not inside one of this worker's snapshot folders")
        self.refused(self.body([self.mount(self.copy)], roots=[str(self.copy)]), "not inside one of this worker's snapshot folders")

    def test_a_copy_reached_through_a_link_is_refused(self) -> None:
        link = self.root / "job-1" / "linked"
        link.symlink_to(self.outside)
        dev, ino = grants.inspect_directory(str(self.outside))
        linked = grants.GrantMount(GRANT, str(link), "/grants/1", dev, ino)
        self.refused(self.body([linked], roots=[str(self.root)]), "symbolic link")
        linked_root = self.base / "linked-root"
        linked_root.symlink_to(self.root)
        through = grants.GrantMount(GRANT, str(linked_root / "job-1" / "copy-1"), "/grants/1", *grants.inspect_directory(str(self.copy)))
        self.refused(self.body([through], roots=[str(linked_root)]), "symbolic link")

    def test_a_copy_replaced_since_placement_is_refused(self) -> None:
        stale = grants.GrantMount(GRANT, str(self.copy), "/grants/1", *grants.inspect_directory(str(self.outside)))
        self.refused(self.body([stale], roots=[str(self.root)]), "not the folder")

    def test_roots_named_only_by_the_packet_are_not_used(self) -> None:
        mounts = [self.mount(self.copy)]
        self.refused(self.body(mounts, packet_extra={"snapshot_roots": [str(self.root)]}), "cannot bind it")

    def test_malformed_snapshot_roots_are_refused(self) -> None:
        mounts = [self.mount(self.copy)]
        for roots in ([], ["relative/path"], [str(self.root) + "/../x"], ["/"], [7], "not a list"):
            with self.subTest(roots=roots):
                self.refused(self.body(mounts, roots=roots), "invalid snapshot roots")

    def test_the_launch_arguments_must_still_mount_each_copy_read_only_at_its_number(self) -> None:
        mounts = [self.mount(self.copy)]
        value = self.body(mounts, roots=[str(self.root)])
        value["launch_arguments"] = [BWRAP, "--bind", str(self.copy), "/data", *grants.bind_arguments(mounts), "--", "program"]
        self.refused(value, "one allowed form")
        value["launch_arguments"] = [BWRAP, "--ro-bind", "/usr", "/usr", "--", "program"]
        self.refused(value, "one allowed form")

    def test_a_worker_with_no_shared_folder_is_unchanged(self) -> None:
        self.load(self.body([], roots=None))
        self.load(self.body([], roots=[str(self.root)]))


class ControllerRunUnchangedTests(World):
    def local(self, mounts: list[grants.GrantMount], **extra: object) -> dict:
        value = self.body(mounts, ledger=None, snapshots=[])
        del value["task_packet"]["directory_snapshots"]
        value["task_packet"]["directory_grants"] = grants.mounts_for([{"grant_id": item.grant_id, "path": item.path} for item in mounts])
        value.update(extra)
        return value

    def test_a_controller_run_with_frozen_grants_is_accepted_as_before(self) -> None:
        self.load(self.local([self.mount(self.outside)]))
        self.load(self.local([self.mount(self.outside)], directory_grant_roots=[str(self.base / "elsewhere")]))

    def test_a_controller_run_cannot_use_the_snapshot_rule(self) -> None:
        value = self.body([self.mount(self.copy)], ledger=None, roots=[str(self.root)])
        self.refused(value, "not the ones frozen into the task packet")


class ConfigurationWriterTests(World):
    def test_the_configuration_writer_carries_the_roots_and_the_copies(self) -> None:
        mounts = [self.mount(self.copy)]
        program = self.base / "agent"
        program.write_text("#!/bin/sh\n", encoding="utf-8")
        launch = OMPACPLaunch(tuple(self.body(mounts)["launch_arguments"]), {}, None)
        common = {"runner_id": "r", "database": "d", "ledger": "worker", "token_path": "t", "control_socket_path": "c", "worktree": "w", "worker_identity": "w",
                  "model_identity": "m", "agent_executable": str(program), "agent_version": "v", "launch": launch,
                  "task_packet": {"directory_snapshots": [snapshot_entry(GRANT, 1)]}, "agent_tool_sha256": "a" * 64}
        body = supervisor_configuration(**common, snapshot_roots=[str(self.root)], directory_grants=mounts)
        self.assertEqual([str(self.root)], body["snapshot_roots"])
        self.assertEqual([item.to_config() for item in mounts], body["directory_grants"])
        self.load(body)
        plain = supervisor_configuration(**common)
        self.assertNotIn("snapshot_roots", plain)
        self.assertNotIn("directory_grants", plain)


@unittest.skipIf(SANDBOX_PROBLEM is not None, f"the real sandbox is not usable here: {SANDBOX_PROBLEM}")
class RealSandboxLaunchTests(World):
    def test_an_agent_stand_in_reads_the_copy_at_grants_1_and_cannot_write_it(self) -> None:
        if not grants.bwrap_supports_descriptor_binds(BWRAP):
            self.skipTest("this bubblewrap cannot mount a descriptor")
        mounts = [self.mount(self.copy)]
        prefix = ["--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin",
                  "--proc", "/proc", "--dev", "/dev", "--unshare-user", "--unshare-pid", "--unshare-net", "--die-with-parent", "--new-session"]
        script = "cat /grants/1/a.txt; if touch /grants/1/new.txt 2>/dev/null; then echo wrote; else echo write-refused; fi"
        config = self.load(self.body(mounts, roots=[str(self.root)], prefix=prefix, program=["/usr/bin/sh", "-c", script]))
        shared = grants.mounts_from_config(config["directory_grants"])
        opened = grants.OpenedGrants.open(shared)
        try:
            arguments = opened.substitute(config["launch_arguments"])
            done = subprocess.run(arguments, capture_output=True, text=True, timeout=30, pass_fds=opened.descriptors)
        finally:
            opened.close()
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual("alpha\nwrite-refused\n", done.stdout)
        self.assertFalse((self.copy / "new.txt").exists())


if __name__ == "__main__":
    unittest.main()
