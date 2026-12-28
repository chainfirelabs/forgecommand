"""RC-S4: a skill step reaches each kind of remote machine the same way, and the packet that goes stays inside the remote packet tables.

An SSH machine, a Kubernetes cluster and a managed pull worker all stage their steps through the pull adapter (the SSH and cluster adapters are routers that check their own
readiness and then hand over), so ``receives_skills`` is decided in one place: the machine is approved as managed and its accepted report lists the ``skills`` feature.  These
tests build the packet the way the dispatcher does (``remote_ordinary_packet``), stage it through each adapter, and read back what was written for the machine.  No network,
no controller port, no worker code.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from forgecommand import remote_packet
from forgecommand.errors import ConductorError
from forgecommand.kube_adapter import KubeAdapter
from forgecommand.pull_adapter import PullAdapter, job_directory
from forgecommand.remote_packet import remote_ordinary_packet
from forgecommand.skill_loading import CapabilityUnavailable
from forgecommand.skill_store import SkillStore
from forgecommand.ssh_adapter import SshAdapter
from tests.test_rc_s1_skills_controller import MACHINE, REFUSED_WORDS, _Git, frozen_skill

READY = {"ready": True, "reasons": []}


def controller_packet(skill: dict[str, Any]) -> dict[str, Any]:
    """A packet as the controller holds it: the skill block still carries the fields that stay here, and the capabilities carry tool connections."""
    held = dict(skill, declared_tools=["lookup"], declared_executables=["helper"], commands=[{"name": "run"}])
    return {"dispatch_id": "d-1", "repository_id": "r-1", "base_sha": "1" * 40, "task_id": "t-1", "attempt_id": "a-1", "objective": "Do the work.",
            "result_path": "/controller/only/result.json", "result_schema_path": "/controller/only/schema.json", "assessments": [{"summary": "kept here"}],
            "capabilities": {"version": 1, "skills": [held], "connections": [{"id": "tools-one"}], "contexts": {"x": 1}, "commands_notice": "kept here"}}


def every_key_is_classified(testcase: unittest.TestCase, level: str, body: dict[str, Any]) -> None:
    """Walk a sent packet and check each key against the tables of its level (a key in the DROP table, or in none, must not be there)."""
    known = remote_packet.SEND[level] | remote_packet.MANAGED_ONLY[level] | frozenset(remote_packet.REWRITE[level])
    testcase.assertLessEqual(set(body), known, f"{level} holds keys outside the tables")
    testcase.assertFalse(set(body) & remote_packet.DROP[level], f"{level} holds a key that stays on the controller")
    for key, inner in remote_packet._NESTED.get(level, {}).items():       # noqa: SLF001 - the tables' own nesting map is the thing under test
        if isinstance(body.get(key), dict):
            every_key_is_classified(testcase, inner, body[key])
    for key, inner in remote_packet._NESTED_LISTS.get(level, {}).items():       # noqa: SLF001
        for item in body.get(key, []):
            every_key_is_classified(testcase, inner, item)


class RemoteSkillWorld(unittest.TestCase):
    """A real skill store and a real pull adapter over a stand-in database row; each test wraps the pull adapter the way its kind of machine is wrapped in a deployment."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.runtime = Path(scratch.name)
        self.store = SkillStore(self.runtime / "store")
        self.skill = frozen_skill(self.store)
        self.zone: str | None = "managed"
        self.features: set[str] = {"skills"}

    def row(self) -> list[dict[str, Any]]:
        return [{"state": "APPROVED", "approval_json": json.dumps({"trust_zone": self.zone}) if self.zone else None}]

    def pull(self) -> PullAdapter:
        db = SimpleNamespace(query=lambda *_a, **_k: self.row())
        return PullAdapter(db, self.runtime, git=_Git(), registry=SimpleNamespace(get=lambda _r: SimpleNamespace(local_checkout=self.runtime)),
                           skills=lambda: self.store, features=lambda _machine, _job=None: frozenset(self.features))

    def routed(self) -> Any:
        """The adapter a step on this kind of machine goes through (set by each test class)."""
        raise NotImplementedError

    def sent_packet(self, *, managed: bool = True) -> dict[str, Any]:
        return remote_ordinary_packet(controller_packet(self.skill), managed=managed)

    def staged(self) -> dict[str, Any]:
        return self.routed().prepare_inputs(MACHINE, packet=self.sent_packet(), capability={})

    def folder(self) -> Path:
        return job_directory(self.runtime, "d-1") / "inputs"

    def assert_skills_staged_inside_the_tables(self) -> None:
        staged = self.staged()
        self.assertEqual(["packet", "bundle", "skills"], [item["name"] for item in staged["inputs"]])
        self.assertTrue(staged["skills_delivered"])
        files = json.loads((self.folder() / "skills").read_bytes())["files"]
        self.assertEqual(sorted(f"{self.skill['path']}/{item['path']}" for item in self.skill["files"]), sorted(item["path"] for item in files))
        sent = json.loads((self.folder() / "packet").read_bytes())
        every_key_is_classified(self, remote_packet.PACKET, sent)
        self.assertEqual(remote_packet.REMOTE_RESULT_PATH, sent["result_path"])
        self.assertEqual([self.skill["id"]], [item["id"] for item in sent["capabilities"]["skills"]])
        self.assertEqual({"version", "skills"}, set(sent["capabilities"]))
        for gone in ("result_schema_path", "assessments"):
            self.assertNotIn(gone, sent)
        for text in ("/controller/only", "kept here", "tools-one", "lookup", "helper", "deployment"):
            self.assertNotIn(text, json.dumps(sent), f"{text!r} left the controller")

    def assert_refused_with_nothing_staged(self) -> None:
        with mock.patch.object(PullAdapter, "_display_name", return_value="Second machine"), self.assertRaises(CapabilityUnavailable) as caught:
            self.staged()
        self.assertIn(REFUSED_WORDS, str(caught.exception))
        self.assertFalse(job_directory(self.runtime, "d-1").exists(), "a job folder was left behind")


class SshMachineTests(RemoteSkillWorld):
    def routed(self) -> SshAdapter:
        stub = SimpleNamespace(is_ssh=lambda _machine: True, standing=lambda _machine: READY)
        adapter = SshAdapter(self.pull(), store=stub)       # type: ignore[arg-type]
        adapter.session_open = lambda _machine: True        # type: ignore[method-assign]
        return adapter

    def test_a_skill_step_on_a_managed_ssh_machine_stages_the_skills_inside_the_tables(self) -> None:
        self.assertTrue(self.routed().receives_skills(MACHINE))      # (the decision is the pull adapter's: managed, and the feature is reported)
        self.assert_skills_staged_inside_the_tables()

    def test_an_unmanaged_ssh_machine_is_refused_with_nothing_staged(self) -> None:
        self.zone = "standard"
        self.assertFalse(self.routed().receives_skills(MACHINE))
        self.assert_refused_with_nothing_staged()

    def test_a_session_that_is_not_open_stops_the_step_before_any_skills_are_staged(self) -> None:
        adapter = self.routed()
        adapter.session_open = lambda _machine: False       # type: ignore[method-assign]
        with self.assertRaises(ConductorError) as caught:
            adapter.prepare_inputs(MACHINE, packet=self.sent_packet(), capability={})
        self.assertIn("no open SSH session", str(caught.exception))
        self.assertFalse(job_directory(self.runtime, "d-1").exists())


class KubernetesPodTests(RemoteSkillWorld):
    def routed(self) -> KubeAdapter:
        ssh = SshAdapter(self.pull(), store=SimpleNamespace(is_ssh=lambda _machine: False))       # type: ignore[arg-type]   (the chain a deployment builds: cluster, then SSH, then pull)
        adapter = KubeAdapter(ssh, store=SimpleNamespace(is_cluster=lambda _machine: True, standing=lambda _machine: READY, current=lambda _machine: None))       # type: ignore[arg-type]
        for name in ("_raise_if_paused", "_verify_policy", "_dry_run"):
            setattr(adapter, name, lambda *_a, **_k: None)
        adapter.capacity_words = lambda *_a, **_k: None         # type: ignore[method-assign]
        return adapter

    def test_a_skill_step_on_a_managed_cluster_stages_the_skills_inside_the_tables(self) -> None:
        self.assertTrue(self.routed().receives_skills(MACHINE))
        self.assert_skills_staged_inside_the_tables()

    def test_a_cluster_whose_report_lacks_the_feature_is_refused_with_nothing_staged(self) -> None:
        self.features = {"folders"}
        self.assertFalse(self.routed().receives_skills(MACHINE))
        self.assert_refused_with_nothing_staged()

    def test_a_cluster_that_is_not_ready_stops_the_step_before_any_skills_are_staged(self) -> None:
        adapter = self.routed()
        adapter.store = SimpleNamespace(is_cluster=lambda _machine: True, standing=lambda _machine: {"ready": False, "reasons": ["no policy"]})
        with self.assertRaises(ConductorError) as caught:
            adapter.prepare_inputs(MACHINE, packet=self.sent_packet(), capability={})
        self.assertIn("is not ready to run steps", str(caught.exception))
        self.assertFalse(job_directory(self.runtime, "d-1").exists())


class ManagedPullWorkerTests(RemoteSkillWorld):
    def routed(self) -> PullAdapter:
        return self.pull()

    def test_a_skill_step_on_a_managed_pull_worker_stages_the_skills_inside_the_tables(self) -> None:
        self.assertTrue(self.routed().receives_skills(MACHINE))
        self.assert_skills_staged_inside_the_tables()

    def test_a_field_in_no_table_stops_the_step_before_anything_is_staged(self) -> None:
        packet = controller_packet(self.skill)
        packet["capabilities"]["skills"][0]["extra_field"] = "new"
        with self.assertRaises(ConductorError) as caught:
            remote_ordinary_packet(packet, managed=True)
        self.assertIn("extra_field", str(caught.exception))
        self.assertFalse(job_directory(self.runtime, "d-1").exists())

    def test_the_dispatcher_decision_and_the_staging_decision_agree_for_every_kind(self) -> None:
        for zone, features, expected in (("managed", {"skills"}, True), ("managed", set(), False), ("standard", {"skills"}, False), (None, {"skills"}, False)):
            with self.subTest(zone=zone, features=sorted(features)):
                self.zone, self.features = zone, set(features)
                self.assertIs(expected, self.pull().receives_skills(MACHINE))


if __name__ == "__main__":
    unittest.main()
