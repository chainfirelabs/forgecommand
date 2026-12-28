"""RC-S1 (controller half): a managed machine that reports the ``skills`` feature is staged the skill files of a step; every other machine keeps today's stop.

The pull adapter is driven with a stand-in database row (approval and state), a stand-in version-control helper that writes a one byte bundle, and a real skill store in a
scratch folder.  No network, no controller port, no worker code.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from forgecommand import pull_adapter, skill_adapters, skill_lint
from forgecommand.documents import SKILL_PATH
from forgecommand.errors import ConductorError
from forgecommand.pull_adapter import PullAdapter, job_directory
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.skill_loading import CapabilityUnavailable
from forgecommand.skill_store import SkillStore

SKILL_FILES = {"SKILL.md": "# Example skill\n\nUse the helper.\n", "notes/usage.md": "Use it politely.\n"}
MACHINE = "machine-two"
REFUSED_WORDS = "is loaded only into work on this machine, so the step was not started without it"


class _Git:
    def _run_hardened(self, _checkout: Any, *args: Any, **_kw: Any) -> Any:
        if args[0] == "bundle":
            Path(args[2]).write_bytes(b"x")
        return SimpleNamespace(returncode=0, stderr=b"")


def frozen_skill(store: SkillStore, skill_id: str = "example", kind: str = RUNTIME_ADAPTER_ID) -> dict[str, Any]:
    """A skill block as ``skill_loading.freeze`` writes it (the adapter's output for ``kind``, with its listing)."""
    digest = store.add_package(SKILL_FILES)
    prepared = skill_adapters.prepare(store.read_package(digest), kind)
    listing = [{"path": path, "size_bytes": len(data), "digest": hashlib.sha256(data).hexdigest()} for path, data in sorted(prepared.files.items())]
    return {"id": skill_id, "name": "Example", "digest": digest, "reason": "deployment", "path": f"{SKILL_PATH}/{skill_id}",
            "adapter": {"id": prepared.adapter.id, "version": prepared.adapter.version, "kind": kind, "output_digest": prepared.output_digest},
            "files": listing, "declared_tools": [], "declared_executables": []}


class StagingTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.runtime = Path(scratch.name)
        self.store = SkillStore(self.runtime / "store")
        self.skill = frozen_skill(self.store)
        self.zone: str | None = "managed"
        self.features: set[str] = {"skills"}
        self.feature_calls: list[tuple[str, str | None]] = []

    def row(self) -> list[dict[str, Any]]:
        return [{"state": "APPROVED", "approval_json": json.dumps({"trust_zone": self.zone}) if self.zone else None}]

    def features_of(self, machine_id: str, job_id: str | None = None) -> frozenset[str]:
        self.feature_calls.append((machine_id, job_id))
        return frozenset(self.features)

    def adapter(self, *, features: bool = True) -> PullAdapter:
        return PullAdapter(SimpleNamespace(query=lambda *_a, **_k: self.row()), self.runtime, git=_Git(), registry=SimpleNamespace(get=lambda _r: SimpleNamespace(local_checkout=self.runtime)),
                           skills=lambda: self.store, features=self.features_of if features else None)

    def packet(self) -> dict[str, Any]:
        return {"dispatch_id": "d-1", "repository_id": "r-1", "base_sha": "1" * 40, "capabilities": {"version": 1, "skills": [self.skill]}}

    def stage(self, adapter: PullAdapter | None = None) -> dict[str, Any]:
        return (adapter or self.adapter()).prepare_inputs(MACHINE, packet=self.packet(), capability={})

    def assert_nothing_staged(self) -> None:
        self.assertFalse(job_directory(self.runtime, "d-1").exists(), "a job folder was left behind")

    # ---- a managed machine that reports the feature
    def test_a_managed_machine_reporting_skills_is_staged_the_skill_files_with_matching_digests(self) -> None:
        staged = self.stage()
        names = [item["name"] for item in staged["inputs"]]
        self.assertEqual(["packet", "bundle", "skills"], names)
        self.assertTrue(staged["skills_delivered"])
        folder = job_directory(self.runtime, "d-1") / "inputs"
        entry = staged["inputs"][2]
        raw = (folder / "skills").read_bytes()
        self.assertEqual((hashlib.sha256(raw).hexdigest(), len(raw)), (entry["sha256"], entry["bytes"]))
        files = json.loads(raw)["files"]
        expected = {f"{SKILL_PATH}/example/{item['path']}": (item["digest"], item["size_bytes"]) for item in self.skill["files"]}
        got = {}
        for item in files:
            data = base64.b64decode(item["data"])
            self.assertEqual((item["sha256"], item["bytes"]), (hashlib.sha256(data).hexdigest(), len(data)))
            got[item["path"]] = (item["sha256"], item["bytes"])
        self.assertEqual(expected, got)
        sent = json.loads((folder / "packet").read_bytes())
        self.assertEqual([self.skill["id"]], [item["id"] for item in sent["capabilities"]["skills"]])
        self.assertIn((MACHINE, "d-1"), self.feature_calls)

    def test_the_staged_input_cap_is_eight_mebibytes_and_a_larger_input_stops_with_nothing_left(self) -> None:
        self.assertEqual(8 * 1024 * 1024, pull_adapter.MAX_SKILLS_BYTES)
        with mock.patch.object(pull_adapter, "MAX_SKILLS_BYTES", 64), self.assertRaises(ConductorError) as caught:
            self.stage()
        self.assertIn("too large to send to a machine", str(caught.exception))
        self.assert_nothing_staged()

    # ---- every other machine: today's stop, nothing staged
    def assert_refused(self, adapter: PullAdapter | None = None) -> None:
        with mock.patch.object(PullAdapter, "_display_name", return_value="Second machine") as named, self.assertRaises(CapabilityUnavailable) as caught:
            self.stage(adapter)
        named.assert_called_once_with(MACHINE)
        self.assertIn(REFUSED_WORDS, str(caught.exception))
        self.assertIn("would run on Second machine", str(caught.exception))        # (R53: the words name the machine by its display name, never its id)
        self.assert_nothing_staged()

    def test_an_unmanaged_machine_is_refused(self) -> None:
        self.zone = "standard"
        self.assertFalse(self.adapter().receives_skills(MACHINE))
        self.assert_refused()

    def test_a_machine_without_the_feature_is_refused(self) -> None:
        self.features = {"folders"}
        self.assertFalse(self.adapter().receives_skills(MACHINE))
        self.assert_refused()

    def test_a_machine_reporting_the_feature_without_a_managed_approval_is_refused(self) -> None:
        self.zone = None
        self.assertFalse(self.adapter().receives_skills(MACHINE))
        self.assert_refused()

    def test_with_no_feature_report_wired_in_every_machine_is_refused(self) -> None:
        adapter = self.adapter(features=False)
        self.assertFalse(adapter.receives_skills(MACHINE))
        self.assert_refused(adapter)

    def test_a_managed_machine_still_gets_no_skills_when_the_packet_lists_none(self) -> None:
        staged = self.adapter().prepare_inputs(MACHINE, packet={"dispatch_id": "d-1", "repository_id": "r-1", "base_sha": "1" * 40}, capability={})
        self.assertEqual(["packet", "bundle"], [item["name"] for item in staged["inputs"]])
        self.assertFalse(staged["skills_delivered"])

    # ---- a damaged store stops before anything is sent
    def test_a_digest_mismatch_at_staging_stops_before_anything_is_sent_and_leaves_no_job_folder(self) -> None:
        manifest = json.loads((self.runtime / "store" / "skills" / self.skill["digest"]).read_text())
        damaged = self.runtime / "store" / "skills" / manifest["files"]["notes/usage.md"]
        os.chmod(damaged, 0o600)
        damaged.write_text("not what was stored")
        with self.assertRaises(CapabilityUnavailable) as caught:
            self.stage()
        self.assertIn("damaged", str(caught.exception))
        self.assert_nothing_staged()


class RemoteLintIdentityTests(unittest.TestCase):
    def test_the_named_tool_identity_is_the_hash_adapter_identity_builds_for_the_same_program(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            program = Path(scratch) / "agent"
            program.write_bytes(b"#!/bin/sh\necho 1.2.3\n")
            settings = SimpleNamespace(omp_executable=str(program), omp_execution_transport="acp")
            local = skill_lint.adapter_identity(settings, RUNTIME_ADAPTER_ID, version_inspector=lambda _path: "agent 1.2.3")
            named = skill_lint.identity_of_named_tool(RUNTIME_ADAPTER_ID, "agent 1.2.3", hashlib.sha256(program.read_bytes()).hexdigest())
        self.assertIsNotNone(local)
        self.assertEqual(local, named)

    def test_a_named_tool_missing_a_fact_has_no_identity(self) -> None:
        self.assertIsNone(skill_lint.identity_of_named_tool(RUNTIME_ADAPTER_ID, "", "ab" * 32))
        self.assertIsNone(skill_lint.identity_of_named_tool(RUNTIME_ADAPTER_ID, "agent 1.2.3", "not a digest"))
        self.assertIsNone(skill_lint.identity_of_named_tool("unknown-kind", "agent 1.2.3", "ab" * 32))


if __name__ == "__main__":
    unittest.main()
