"""RC-E4d proof: the environment parts run on machines reached over SSH, through the real worker.

The E3 proof runs the worker in this process.  Here each machine is a test OpenSSH server whose forced command starts the worker, and the controller reaches it over a session.
A two-part environment runs on one SSH machine and waits for a person.  A part that fails its check is repaired as a new attempt on a second SSH machine with its own worker folder.
The E3 tests and their checks run as they are; only the way a machine comes up is replaced.
"""
from __future__ import annotations

import sys
import unittest

from forgecommand.worker.config import WorkerConfig, WorkerEndpoint
from tests import test_rc_e3_environment_proof as e3
from tests.environment_advance_fixture import MODEL_IDENTITY
from tests.ssh_e2e import NEEDS as NEEDS_SSH_WORLD, SshWorld
from tests.ssh_world import FORCED_COMMAND, TestSshd
from tests.worker_e2e import SERVED_MODEL, setUpModule  # noqa: F401

SECOND_KEY = "ssh-key-two"


@unittest.skipUnless(e3.NEEDS and NEEDS_SSH_WORLD, "OpenSSH, OpenSSL, git and bubblewrap are needed")
class EnvironmentSshProofTests(e3.EnvironmentWorld, SshWorld):
    """The environment world with every machine reached over SSH.  Each machine has its own test server and its own worker folder."""

    def write_worker_config(self) -> None:
        """The worker on the SSH machine serves the one model the environment's Fleet qualified."""
        WorkerConfig(root=self.worker_root, concurrency=1, agent_executable=str(self.agent),
                     endpoints=(WorkerEndpoint(name="local-model", url=self.model.url, model_identity=MODEL_IDENTITY, served_model_id=SERVED_MODEL, context_capacity=65536,
                                               max_output_tokens=8192, supports_developer_role=True, supports_multiple_system_messages=True),)).save()

    def bring_up(self, machine: str) -> None:
        """Add the machine, check it, approve it as managed, let its test job run over the session, and wait until it is approved."""
        options: dict = {}
        if machine != e3.FIRST:
            # (a second server with its own key and its own worker folder, which its forced command names)
            self.worker_root = self.ssh_dir.parent / f"ssh-worker-state-{machine}"
            config = self.test_config.parent / f"forced-command-{machine}.json"
            config.write_text(self.test_config.read_text(encoding="utf-8"), encoding="utf-8")
            forced = f"{sys.executable} {FORCED_COMMAND} --test-config {config} --root {self.worker_root} stdio"
            sshd = TestSshd(self.ssh_dir.parent / f"sshd-{machine}", forced_command=forced).start()
            self.addCleanup(sshd.stop)
            self.store_key(SECOND_KEY, path=sshd.directory / "user_key")
            options = {"port": sshd.port, "host_key": sshd.host_public, "key_name": SECOND_KEY}
        self.add_machine(machine, **options)
        checked = self.controller.ssh_check(machine, actor="admin")
        self.assertTrue(checked["passed"], checked)
        self.controller.approve_machine(machine, actor="operator", admin=True, trust_zone="managed", repositories=[e3.REPOSITORY, e3.SUCCESSOR], concurrency=1)
        if self.manager is None:
            self.start_sessions()
        else:
            self.manager.sync()
        self.wait(lambda: self.controller.db.query("SELECT state FROM machine_identities WHERE machine_id=?", (machine,))[0]["state"] == "APPROVED", seconds=120,
                  message=f"the test job of {machine} over SSH")

    def assert_connected(self, *machines: str) -> None:
        for machine in machines:
            self.assertEqual("CONNECTED", self.session_row(machine)["state"], machine)

    def test_a_two_part_environment_runs_each_part_over_ssh_and_judges_the_stored_transfer(self) -> None:
        e3.EnvironmentProofTests.test_a_two_part_environment_runs_each_part_on_a_second_machine_and_judges_the_stored_transfer(self)
        self.assert_connected(e3.FIRST)

    def test_a_part_that_fails_its_check_over_ssh_is_repaired_on_a_second_ssh_machine(self) -> None:
        e3.EnvironmentProofTests.test_a_part_that_fails_its_check_is_repaired_on_another_machine(self)
        self.assert_connected(e3.FIRST, e3.SECOND)
        self.assertEqual(2, len({row["machine_id"] for row in self.controller.db.query("SELECT machine_id FROM ssh_sessions")}))


EnvironmentSshProofTests.assert_part_done_on = vars(e3.EnvironmentProofTests)["assert_part_done_on"]


if __name__ == "__main__":
    unittest.main()
