"""RC-S4 proof: a step that reads a skill file runs on a second machine through the real worker, over the pull path and over SSH.

The controller sends the skill files with the step, the worker places them read-only in the working copy, the stand-in agent reads one of them and writes what it read into the changed
file, and the result comes home through the transfer and passes the controller's checks.  Two skills mismatches in a row on the machine then keep the next skill step off it, and nothing
is staged for that step.  The pod path has no real worker in this harness; it is covered by tests/test_rc_s4_skills_dispatch.py.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import skills_flag
from forgecommand.kube_adapter import build_machine_adapter
from forgecommand.service import run_maintenance_cycle
from forgecommand.settings_store import SKILL_ASSIGNMENTS, SKILLS_REGISTRY, SettingsStore
from forgecommand.skill_store import SkillStore
from tests import worker_e2e
from tests.ssh_e2e import NEEDS as NEEDS_SSH_WORLD, SshWorld
from tests.test_skill_loading import OWNER
from tests.worker_e2e import AGENT_SOURCE, E2EWorld, setUpModule  # noqa: F401

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")
SECOND = "machine-b"
SKILL_ID = "tidy"
SKILL_TITLE = "Tidy the change"
SKILL_FILES = {"SKILL.md": f"# {SKILL_TITLE}\n\nKeep each change small.\n", "notes/usage.md": "Use it politely.\n"}
CHANGED = "# changed by the worker\\n"
READS_THE_SKILL = (f'"# skill: " + ask("fs/read_text_file", {{"sessionId": SESSION, "path": "/workspace/.forgecommand/skills/{SKILL_ID}/SKILL.md"}})'
                   '["content"].splitlines()[0].lstrip("# ") + "\\n"')


class SkillStepMixin:
    """A stand-in agent that reads the skill file, one registered and assigned skill, and the steps and checks that follow a step on the second machine."""

    def setUp(self) -> None:      # noqa: N802
        agent_folder = tempfile.TemporaryDirectory()
        self.addCleanup(agent_folder.cleanup)
        source = Path(agent_folder.name) / "skill_agent.py"
        text = AGENT_SOURCE.read_text()
        self.assertIn(f'"content": "{CHANGED}"', text)
        source.write_text(text.replace(f'"content": "{CHANGED}"', f'"content": {READS_THE_SKILL}'))
        patcher = patch.object(worker_e2e, "AGENT_SOURCE", source)
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()
        self.controller.machine_adapter = self.adapter = build_machine_adapter(self.controller)
        store = SkillStore(self.controller.settings.runtime_dir)
        self.settings_store = SettingsStore(self.controller.db, skills=store)
        digest = store.add_package(SKILL_FILES)
        entry = {"id": SKILL_ID, "name": "Tidy", "version": "", "digest": digest, "format": "instruction-package", "adapter_kinds": [], "declared_tools": [], "declared_executables": [],
                 "owner": OWNER, "scope": "deployment", "provenance": {"kind": "imported-file", "ref": "example"}, "status": "enabled"}
        self.change({SKILLS_REGISTRY: [entry]})
        self.change({SKILL_ASSIGNMENTS: [{"subject": f"skill:{SKILL_ID}", "target": "deployment", "effect": "allow"}]})

    def change(self, updates: dict) -> None:
        self.settings_store.change(updates, based_on=self.settings_store.current().version, actor="Alex", reason="a test", may_remove_lock=False)

    def second_row(self) -> dict:
        return dict(self.controller.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (SECOND,))[0])

    def approve_second(self) -> None:
        self.controller.approve_machine(SECOND, actor="operator", admin=True, trust_zone="managed", repositories=[self.repository_id_of()], concurrency=1)

    def repository_id_of(self) -> str:
        from tests.test_machine_dispatch import REPOSITORY
        return REPOSITORY

    def prefer_second(self) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET cost_rank=1 WHERE machine_id=?", (SECOND,))

    # ---- what the controller holds
    def jobs_of(self, task_id: str) -> list:
        return self.controller.db.query("SELECT machine_id,kind,state FROM worker_jobs WHERE task_id=?", (task_id,))

    def candidate_text(self, path: str = "feature.py") -> str:
        transfer = self.controller.db.query("SELECT * FROM result_transfers WHERE state='VERIFIED' ORDER BY rowid DESC")[0]
        shown = subprocess.run(["git", "-C", str(self.repo), "show", f"{transfer['local_candidate_sha']}:{path}"], capture_output=True, text=True, check=True)
        return shown.stdout

    def assert_skill_step_verified(self, task_id: str) -> None:
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the result to come home verified")
        self.pump(lambda: self.task_state(task_id) not in ("RESULT_PENDING", "RUNNING", "LEASED"), message="the step to be verified")
        db = self.controller.db
        self.assertEqual([(SECOND, "STEP", "FINISHED")], [tuple(row) for row in self.jobs_of(task_id)])
        self.assertNotIn(self.task_state(task_id), ("REWORK", "STALLED", "FAILED"))
        attempt = db.query("SELECT * FROM attempts WHERE task_id=?", (task_id,))[0]
        self.assertEqual("VERIFIED", json.loads(attempt["verification_json"])["status"], "the controller's result check passed")
        result = json.loads(attempt["result_packet_json"])
        self.assertEqual(("SUCCESS", ["feature.py"]), (result["status"], result["changed_files"]))
        self.assertEqual(f"# skill: {SKILL_TITLE}", self.candidate_text().strip(), "the agent read the skill file the worker placed")
        sent = db.query("SELECT name FROM worker_job_inputs WHERE job_id IN (SELECT job_id FROM worker_jobs WHERE task_id=?)", (task_id,))
        self.assertIn("skills", {row["name"] for row in sent})
        packet = json.loads(attempt["task_packet_json"])
        self.assertEqual([SKILL_ID], [item["id"] for item in packet["capabilities"]["skills"]])
        self.assertEqual("VERIFIED", db.query("SELECT state FROM result_transfers")[0]["state"])
        self.assertEqual(0, db.query("SELECT COUNT(*) FROM machine_skills_flags WHERE flagged=1")[0][0])


    # ---- the skills mismatch and the flag it sets
    def mismatch(self, name: str) -> str:
        """A step whose skill files reach the worker altered, so the worker stops it before the agent starts.  The controller stages the files in this process, so the patch reaches them."""
        real = __import__("forgecommand.skill_loading", fromlist=["placement"]).placement

        def altered(store, capabilities):
            placed = real(store, capabilities)
            return [(path, data + b"x") for path, data in placed]
        with patch("forgecommand.skill_loading.placement", altered):
            task_id = self.plan_step(name, path=f"{name}.py")
            self.pump(lambda: any(row["state"] in ("STOPPED", "FAILED", "CANCELED") for row in self.jobs_of(task_id)) or bool(self.stops()), seconds=60, message="the worker to refuse the skills")
        return task_id

    def stops(self) -> list:
        return self.controller.db.query("SELECT consecutive_failures,flagged FROM machine_skills_flags WHERE machine_id=?", (SECOND,))

    def assert_two_mismatches_flag_the_machine(self) -> None:
        self.mismatch("one")
        self.pump(lambda: bool(self.stops()), seconds=60, message="the first mismatch to be counted")
        self.assertEqual([(1, 0)], [tuple(row) for row in self.stops()])
        self.assertFalse(skills_flag.is_flagged(self.controller.db, SECOND))
        self.mismatch("two")
        self.pump(lambda: bool(self.stops()) and self.stops()[0]["consecutive_failures"] >= 2, seconds=60, message="the second mismatch to be counted")
        row = self.stops()[0]
        self.assertEqual((2, 1), (row["consecutive_failures"], row["flagged"]))
        self.assertTrue(skills_flag.is_flagged(self.controller.db, SECOND))
        self.assertFalse(self.adapter.receives_skills(SECOND))
        self.assert_next_skill_step_stays_off()

    def assert_next_skill_step_stays_off(self) -> None:
        """The flagged machine is out of the choice for the next skill step: no job, nothing staged, and the step is not assigned to it."""
        db = self.controller.db
        jobs_before = db.query("SELECT COUNT(*) FROM worker_jobs")[0][0]
        inputs_before = db.query("SELECT COUNT(*) FROM worker_job_inputs")[0][0]
        third = self.plan_step("three", path="three.py")
        for _ in range(6):
            run_maintenance_cycle(self.controller)
            time.sleep(0.3)
        self.assertEqual([], self.jobs_of(third), "no job was staged for the third step")
        self.assertEqual(jobs_before, db.query("SELECT COUNT(*) FROM worker_jobs")[0][0])
        self.assertEqual(inputs_before, db.query("SELECT COUNT(*) FROM worker_job_inputs")[0][0], "nothing was staged")
        assigned = db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (third,))[0][0]
        self.assertFalse(str(assigned or "").endswith(f"@{SECOND}"), "the step was not given to the flagged machine")
        self.assertEqual(2, db.query("SELECT consecutive_failures FROM machine_skills_flags WHERE machine_id=?", (SECOND,))[0][0])


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class PullPathProofTests(SkillStepMixin, E2EWorld):
    def bring_up_second(self) -> None:
        """Enrol, approve as managed, run the machine test through the real worker, and wait until the machine is approved."""
        self.enroll_worker(SECOND)
        self.approve_second()
        self.start_worker()
        self.pump(lambda: self.second_row()["state"] == "APPROVED", message="the test job of the second machine")
        self.prefer_second()

    def test_a_step_that_reads_a_skill_file_runs_on_the_second_machine_and_passes_the_result_check(self) -> None:
        self.bring_up_second()
        self.assertEqual("managed", json.loads(self.second_row()["approval_json"])["trust_zone"])
        task_id = self.plan_step("skill-read")
        self.assertTrue(self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0].endswith(f"@{SECOND}"))
        self.assert_skill_step_verified(task_id)
        self.assertTrue((self.worker_root / "jobs").is_dir())

    def test_two_skills_mismatches_in_a_row_keep_the_next_skill_step_off_the_machine(self) -> None:
        # The grant carries the estimate member (the worker's sign that the controller takes the cause) only on a session ready for the project cache, which this harness is not.
        # The grant here carries it, as a cache-ready session's does, so the real worker sends its cause and the controller counts it.
        def grant_with_estimate(service, job, machine, asked=False):
            return {"workspace_estimate_default_bytes": 2147483648}
        patcher = patch("forgecommand.worker_service.WorkerService._ready_fields", grant_with_estimate)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.bring_up_second()
        self.assert_two_mismatches_flag_the_machine()


@unittest.skipUnless(NEEDS and NEEDS_SSH_WORLD, "OpenSSH, OpenSSL, git and bubblewrap are needed")
class SshPathProofTests(SkillStepMixin, SshWorld):
    def bring_up_second(self) -> None:
        """Add the machine, check it, approve it as managed, let its test job run over the session, and wait until it is approved."""
        self.add_machine(SECOND)
        self.assertTrue(self.controller.ssh_check(SECOND, actor="admin")["passed"])
        self.approve_second()
        self.start_sessions()
        self.pump(lambda: self.second_row()["state"] == "APPROVED", seconds=120, message="the test job of the second machine over SSH")
        self.prefer_second()

    def test_a_step_that_reads_a_skill_file_runs_over_ssh_and_passes_the_result_check(self) -> None:
        self.bring_up_second()
        self.assertEqual("managed", json.loads(self.second_row()["approval_json"])["trust_zone"])
        task_id = self.plan_step("skill-read")
        self.assertTrue(self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0].endswith(f"@{SECOND}"))
        self.assert_skill_step_verified(task_id)
        self.assertEqual("CONNECTED", self.session_row(SECOND)["state"])

    def test_two_skills_mismatches_in_a_row_over_ssh_keep_the_next_skill_step_off_the_machine(self) -> None:
        # No grant patch here: a job staged with skills carries skills_cause_ok on every session kind, so the worker over SSH sends its cause as it is.
        self.bring_up_second()
        self.assert_two_mismatches_flag_the_machine()
        self.assertEqual("CONNECTED", self.session_row(SECOND)["state"])


if __name__ == "__main__":
    unittest.main()
