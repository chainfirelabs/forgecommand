"""RC-F2c: the worker hands the copies it placed to the agent's launch, and says ``folders`` in its report.

A folders step is followed from placement to the agent's read to the drop of the copy.  A job with no folders is checked to be unchanged.  Every test uses a scratch
folder; no agent is started and no port is opened.
"""
from __future__ import annotations

import json
import os
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import directory_grants as grants
from forgecommand.runtime import acp_supervisor
from forgecommand.runtime.acp import OMPACPLaunch, supervisor_configuration
from forgecommand.worker import folders_report, placement, selftest
from forgecommand.worker.executor import JobExecution
from tests import test_rc_f2_folders_worker as folders_tests
from tests import test_rc_f2_placement as placement_tests

BWRAP = "/usr/bin/bwrap"


class PlacedWorld(placement_tests.World):
    """A job that has placed one copy (``docs/a.txt`` and ``readme.txt``) under the disk root."""

    def job(self, snapshots: list[dict] | None, data: bytes | None) -> JobExecution:
        job = object.__new__(JobExecution)
        job.job_id = placement_tests.JOB
        job.directory = self.base / "job"
        (job.directory / "inputs").mkdir(parents=True, exist_ok=True)
        if data is not None:
            (job.directory / "inputs" / "folders").write_bytes(data)
        job.packet = {} if snapshots is None else {"directory_snapshots": snapshots}
        job.runner = SimpleNamespace(snapshot_roots=[self.disk])
        job.config = SimpleNamespace(root=self.base / "root")
        job.snapshot_mounts = ()
        return job

    def placed(self) -> JobExecution:
        raw, contents = placement_tests.build()
        listed = [placement_tests.snapshot(raw, contents)]
        job = self.job(listed, placement_tests.frame(raw, contents))
        job.place_folders()
        return job

    def write_configuration(self, job: JobExecution) -> dict:
        """The supervisor configuration the worker would write for this job, read back through the supervisor's own checks."""
        _launch_options, configuration_options = job.folder_options()
        arguments = [BWRAP, "--ro-bind", "/usr", "/usr", *grants.bind_arguments(job.snapshot_mounts), "--", "program"]
        program = self.base / "agent"
        program.write_text("#!/bin/sh\n", encoding="utf-8")
        body = supervisor_configuration(
            runner_id="r", database="d", ledger="worker", token_path="t", control_socket_path="c", worktree="w", worker_identity="w", model_identity="m",
            agent_executable=str(program), agent_version="v", launch=OMPACPLaunch(tuple(arguments), {}, None), task_packet=job.packet, agent_tool_sha256="a" * 64,
            **configuration_options)
        path = self.base / "supervisor.json"
        descriptor = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            os.write(descriptor, json.dumps(body).encode("utf-8"))
        finally:
            os.close(descriptor)
        return acp_supervisor.load_config(path)


class FoldersStepTests(PlacedWorld):
    def test_a_folders_step_goes_from_placement_to_the_agent_read_to_the_drop(self) -> None:
        job = self.placed()
        tree = self.disk.tree(placement_tests.JOB, 1)
        launch_options, configuration_options = job.folder_options()
        self.assertEqual(job.snapshot_mounts, tuple(launch_options["grants"]), "the launch mounts the copies the worker placed")
        self.assertEqual(job.snapshot_mounts, tuple(configuration_options["directory_grants"]))
        self.assertEqual([str(self.disk.directory)], configuration_options["snapshot_roots"], "the roots are the worker's own, not the packet's")
        loaded = self.write_configuration(job)
        shared = grants.mounts_from_config(loaded["directory_grants"])
        self.assertEqual(["/grants/1"], [item.mount for item in shared])
        reader = grants.GrantReader(shared)
        self.assertEqual("alpha\n", reader.read_text("/grants/1/docs/a.txt"))
        self.assertEqual("read me\n", reader.read_text("/grants/1/readme.txt"))
        self.assertEqual(0o500, stat.S_IMODE(tree.lstat().st_mode), "the agent's view of the copy is read-only")
        self.assertTrue(self.disk.drop_snapshots(placement_tests.JOB, job.packet["directory_snapshots"]))
        self.assertFalse(tree.exists(), "the copy is gone after the drop")
        with self.assertRaises(grants.DirectoryGrantError):
            reader.read_text("/grants/1/readme.txt")

    def test_the_roots_come_from_the_worker_and_not_from_the_packet(self) -> None:
        job = self.placed()
        job.packet["snapshot_roots"] = ["/"]
        job.packet["directory_snapshots"][0]["root"] = "/"
        _launch_options, configuration_options = job.folder_options()
        self.assertEqual([str(self.disk.directory)], configuration_options["snapshot_roots"])


class PodOptionsTests(PlacedWorld):
    def test_a_pod_job_passes_no_mounts_to_the_launch_or_the_configuration(self) -> None:
        job = self.placed()
        self.assertTrue(job.snapshot_mounts)
        job.runner.pod_only = object()
        self.assertEqual(({}, {}), job.folder_options())


class NoFoldersTests(PlacedWorld):
    def test_a_job_without_folders_adds_nothing_to_the_launch_or_the_configuration(self) -> None:
        job = self.job(None, None)
        self.assertEqual((), job.place_folders())
        self.assertEqual(({}, {}), job.folder_options())
        self.assertNotIn(placement_tests.JOB, os.listdir(self.disk.directory) if self.disk.directory.exists() else [])
        program = self.base / "agent"
        program.write_text("#!/bin/sh\n", encoding="utf-8")
        body = supervisor_configuration(
            runner_id="r", database="d", ledger="worker", token_path="t", control_socket_path="c", worktree="w", worker_identity="w", model_identity="m",
            agent_executable=str(program), agent_version="v", launch=OMPACPLaunch((BWRAP, "--", "program"), {}, None), task_packet={}, agent_tool_sha256="a" * 64,
            **job.folder_options()[1])
        self.assertNotIn("snapshot_roots", body)
        self.assertNotIn("directory_grants", body)


class PodReaderTests(PlacedWorld):
    """A pod has no sandbox program, so the reader is the only way the agent sees a copy."""

    def test_a_pod_job_reads_the_copy_through_the_reader_and_cannot_leave_it(self) -> None:
        job = self.placed()
        reader = grants.GrantReader(job.snapshot_mounts)
        tree = self.disk.tree(placement_tests.JOB, 1)
        self.assertEqual("alpha\n", reader.read_text("/grants/1/docs/a.txt"))
        outside = self.base / "outside.txt"
        outside.write_text("secret\n", encoding="utf-8")
        for path in ("/grants/1/../outside.txt", "/grants/1/docs/../../outside.txt", "/grants/2/readme.txt", str(outside), "/grants/1//readme.txt"):
            with self.assertRaises(grants.DirectoryGrantError, msg=path):
                reader.read_text(path)
        os.chmod(tree, 0o700)
        os.symlink(outside, tree / "link.txt")
        os.symlink(self.base, tree / "up")
        os.chmod(tree, 0o500)
        for path in ("/grants/1/link.txt", "/grants/1/up/outside.txt"):
            with self.assertRaises(grants.DirectoryGrantError, msg=path):
                reader.read_text(path)
        with self.assertRaises(grants.DirectoryGrantError):
            reader.read_text("/grants/1/docs")


class ReportTests(folders_tests.GateWorld):
    def test_the_switch_is_on(self) -> None:
        self.assertIs(True, folders_report.LAUNCH_TAKES_COPIES)

    def test_a_worker_whose_checks_pass_reports_folders(self) -> None:
        self.assertEqual(["skills", "folders"], selftest.facts(None, self.config())["features"])
        with patch("forgecommand.worker.placement.filesystem_type", lambda _path: folders_tests.TMPFS):
            self.assertEqual(["skills", "folders"], folders_tests.pod_body(self.config(memory=True))["features"])

    def test_a_failed_check_leaves_folders_out(self) -> None:
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        os.symlink(elsewhere, self.worker_root / "snapshots")
        self.assertEqual(["skills"], selftest.facts(None, self.config())["features"], "a snapshot root that is a link")

    def test_a_pod_without_a_memory_volume_leaves_folders_out(self) -> None:
        self.assertEqual(["skills"], folders_tests.pod_body(self.config())["features"])
        self.assertEqual(["skills"], folders_tests.pod_body(self.config(memory=True))["features"], "a volume that is not a memory filesystem")

    def test_a_snapshot_root_made_with_a_loose_mode_is_tightened_and_still_reports(self) -> None:
        root = self.worker_root / "snapshots"
        root.mkdir(mode=0o755)
        os.chmod(root, 0o755)
        placement_free = patch.object(placement, "filesystem_type", lambda _path: folders_tests.TMPFS)
        with placement_free:
            self.assertEqual(["skills", "folders"], selftest.facts(None, self.config())["features"], "the worker makes the root 0700 itself")
        self.assertEqual(0o700, stat.S_IMODE(os.lstat(root).st_mode))


if __name__ == "__main__":
    unittest.main()
