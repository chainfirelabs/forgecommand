"""Stage 18b invariants, end to end through a pod: the one-use token cannot be used twice or by the wrong pod, a pod that is not cut off from the network or not isolated as its cluster was
approved for runs nothing, and a pod-only cluster (D-045, a LOWER TRUST level) is approved by an administrator only, is given no documents, runs the agent without the worker's sandbox, and is
marked everywhere."""
from __future__ import annotations

import json
import os
import shutil
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from forgecommand import attention
from forgecommand.kube_adapter import cluster_view_for_attempt
from forgecommand.machines import MachineRequirement, load_machine_snapshot, machine_exclusion_reasons
from forgecommand.pod_tokens import USED_BY_SOMEONE_ELSE
from tests import policy_helpers
from tests.kube_world import CLUSTER, KubeWorld, setUpModule  # noqa: F401
from tests.test_capacity import policy, pool
from tests.test_documents import PLAN

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")


def job_token(world: KubeWorld, job_name: str) -> str:
    """What anyone who can read the pod's specification can read: the token in its environment."""
    manifest = world.kube.jobs[job_name]
    return next(item["value"] for item in manifest["spec"]["template"]["spec"]["containers"][0]["env"] if item["name"] == "FORGECOMMAND_POD_TOKEN")


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class TokenAttackTests(KubeWorld):
    def setUp(self) -> None:
        super().setUp()
        self.make_ready_cluster()

    def attacker_redeems(self, token: str, *, name: str, uid: str):
        from forgecommand.worker.client import ControllerClient
        from forgecommand.worker.identity import WorkerIdentity
        identity = WorkerIdentity(Path(self.temp.name) / "attacker" / "identity")
        identity.store_authority(self.controller.enrollment.authority.certificate_pem(), self.controller.enrollment.authority.fingerprint())
        client = ControllerClient("127.0.0.1", self.listener.port, authority_path=identity.authority_path, server_name="worker.example.test")
        return client.post_json("/worker/v1/pod/redeem", {"token": token, "certificate_request": identity.make_request(), "pod_name": name, "pod_uid": uid})

    def test_a_token_read_from_a_running_pods_specification_cannot_be_used_a_second_time(self) -> None:
        task_id = self.plan_step("kube-reuse", goal="HANG until told to stop")
        self.pump(lambda: self.run_state(task_id) == "RUNNING", seconds=90, message="the agent to be running in the pod")
        token_row = self.token_for(self.job_for(task_id)["job_id"])
        self.assertEqual("REDEEMED", token_row["state"])
        stolen = job_token(self, token_row["job_name"])
        answer = self.attacker_redeems(stolen, name=token_row["pod_name"], uid=token_row["pod_uid"])
        self.assertEqual((409, "token_used"), (answer.status, answer.error()[0]))
        job = self.job_for(task_id)
        self.assertEqual("STOPPED", job["state"])
        self.assertIn(USED_BY_SOMEONE_ELSE, job["stop_proof"])
        self.pump(lambda: token_row["job_name"] not in self.kube.jobs, seconds=60, message="the Job to be removed by the controller")
        self.assertNotIn(self.task_state(task_id), ("RUNNING", "RESULT_PENDING", "HUMAN_APPROVAL_REQUIRED"), "the step did not carry on")
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM result_transfers"))

    def test_a_token_presented_by_a_pod_that_is_not_the_jobs_pod_stops_the_step_before_the_real_pod_can_use_it(self) -> None:
        self.kube.start_delay = 4.0
        task_id = self.plan_step("kube-wrong-pod")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM pod_job_tokens t JOIN worker_jobs j ON j.job_id=t.job_id WHERE j.task_id=?", (task_id,)) != [], message="the step's Job to be made")
        job = self.job_for(task_id)
        name = self.token_for(job["job_id"])["job_name"]
        self.wait_for(lambda: any(pod["metadata"]["name"].startswith(name) for pod in self.kube.pods.values()), 30, "the pod to exist")
        answer = self.attacker_redeems(job_token(self, name), name="fc-job-an-impostor", uid="the-impostors-uid")
        self.assertEqual((409, "wrong_pod"), (answer.status, answer.error()[0]))
        self.assertIn(USED_BY_SOMEONE_ELSE, self.job_for(task_id)["stop_proof"])
        self.pump(lambda: name not in self.kube.jobs, seconds=60, message="the Job to be removed")
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM machine_certificates WHERE job_id=?", (job["job_id"],)), "no certificate was ever issued for that step")

    def test_a_token_that_was_not_redeemed_in_time_is_refused_and_the_pod_ends_with_its_words(self) -> None:
        self.kube.start_delay = 3.0
        task_id = self.plan_step("kube-expired")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM pod_job_tokens t JOIN worker_jobs j ON j.job_id=t.job_id WHERE j.task_id=?", (task_id,)) != [], message="the step's Job to be made")
        real = self.service.pod_tokens._clock
        self.service.pod_tokens._clock = lambda: real() + timedelta(seconds=600)       # the pod redeems after its time
        job = self.job_for(task_id)
        name = self.token_for(job["job_id"])["job_name"]
        self.pump(lambda: self.token_for(job["job_id"])["state"] == "VOID", seconds=60, message="the token to be refused")
        self.assertEqual("OFFERED", self.job_for(task_id)["state"])
        pod = next(pod_name for pod_name in self.pod_results if pod_name.startswith(name))
        self.wait_for(lambda: pod in self.pod_results, 30, "the pod to end")
        self.assertEqual(2, self.pod_results[pod], "refused: the pod ran nothing")
        self.service.pod_tokens._clock = real
        self.offset = 3600.0
        self.pump(lambda: self.job_for(task_id)["state"] == "WITHDRAWN", seconds=60, message="the step to be withdrawn")


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class PodSafetyTests(KubeWorld):
    def setUp(self) -> None:
        super().setUp()
        self.make_ready_cluster()

    def test_a_pod_that_is_not_cut_off_from_the_network_runs_nothing(self) -> None:
        self.reachable_addresses = self.reachable_addresses | {("10.96.0.1", 443)}       # the cluster's API is reachable from the pod: the network policy does not hold
        task_id = self.plan_step("kube-tripwire")
        self.pump(lambda: self.job_for_or_none(task_id) is not None and self.job_for(task_id)["state"] == "STOPPED", seconds=90, message="the step to be stopped")
        proof = self.job_for(task_id)["stop_proof"]
        self.assertIn("could not show that it is cut off from the network", proof)
        self.assertIn("10.96.0.1:443", proof)
        pod = self.token_for(self.job_for(task_id)["job_id"])["pod_name"]
        self.wait_for(lambda: pod in self.pod_results, 30, "the pod to end")
        self.assertEqual(3, self.pod_results[pod])
        self.assertNotIn(pod, self.runners, "no runner was ever made: nothing was fetched and nothing was run")
        self.assertEqual("REVOKED", self.controller.db.query("SELECT state FROM machine_certificates WHERE job_id=?", (self.job_for(task_id)["job_id"],))[0]["state"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM activity_events"))

    def test_a_pod_with_weaker_isolation_than_its_cluster_was_approved_for_refuses_to_run(self) -> None:
        self.measured_user_namespace = False
        task_id = self.plan_step("kube-weak")
        self.pump(lambda: self.job_for_or_none(task_id) is not None and self.job_for(task_id)["state"] == "STOPPED", seconds=90, message="the step to be stopped")
        self.assertIn("weaker isolation (pod-only) than this cluster was approved for (sandbox)", self.job_for(task_id)["stop_proof"])
        pod = self.token_for(self.job_for(task_id)["job_id"])["pod_name"]
        self.wait_for(lambda: pod in self.pod_results, 30, "the pod to end")
        self.assertEqual(3, self.pod_results[pod])
        self.assertNotIn(pod, self.runners)

    def test_the_sandbox_runtime_is_used_on_a_sandbox_cluster(self) -> None:
        task_id = self.plan_step("kube-sandboxed")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], seconds=120, message="the result to come home")
        body = self.supervisor_configs[-1]           # (the last agent a pod started is this step's: the cluster's test job ran before it)
        self.assertTrue(body["launch_arguments"][0].endswith("bwrap"))
        self.assertNotIn("isolation", body)

    def job_for_or_none(self, task_id: str):
        rows = self.controller.db.query("SELECT * FROM worker_jobs WHERE task_id=? ORDER BY offered_at DESC", (task_id,))
        return rows[0] if rows else None


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class PodOnlyClusterTests(KubeWorld):
    isolation = "pod-only"
    measured_user_namespace = False

    def test_the_whole_lower_trust_path(self) -> None:
        self.ready_to_check()
        self.assertTrue(self.check_cluster()["passed"])
        with self.assertRaises(Exception) as caught:
            self.approve_cluster(trust_zone="untrusted", admin=False)
        self.assertIn("Only an administrator", str(caught.exception))
        self.approve_cluster(trust_zone="untrusted", admin=True)
        self.pump(lambda: self.cluster_row()["state"] == "APPROVED", seconds=120, message="the cluster's test job to pass")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET cost_rank=1 WHERE machine_id=?", (CLUSTER,))
        enrolled = self.controller.enrollment.machine(CLUSTER)
        self.assertEqual(("untrusted", "pod-only", True), (enrolled["trust_zone"], enrolled["isolation"], enrolled["lower_trust"]))
        shown = self.controller.cluster_show(CLUSTER)
        self.assertEqual(("lower trust: no user namespace", True), (shown["lower_trust_words"], shown["lower_trust"]))
        # a step runs in a pod with no user namespace, without the worker's sandbox
        task_id = self.plan_step("kube-pod-only")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], seconds=120, message="the result to come home")
        job = self.job_for(task_id)
        self.assertEqual("pod-only", job["isolation"])
        body = self.supervisor_configs[-1]
        self.assertEqual("pod-only", body["isolation"])
        self.assertFalse(any("bwrap" in argument for argument in body["launch_arguments"]), "the agent was started directly")
        self.assertIsNone(body["inference_forward"], "there is no relay: the agent talks to its model server directly")
        self.assertEqual(64, len(body["pod_only_nonce_sha256"]))
        # the step's evidence says so everywhere
        attempt_id = str(self.controller.db.query("SELECT attempt_id FROM attempts WHERE task_id=?", (task_id,))[0][0])
        view = cluster_view_for_attempt(self.controller.db, attempt_id)
        self.assertEqual((True, "lower trust: no user namespace", True), (view["lower_trust"], view["lower_trust_words"], view["untrusted"]))
        self.assertEqual("from the cluster (untrusted)", view["source"])
        self.pump(lambda: self.task_state(task_id) not in ("RESULT_PENDING", "RUNNING", "LEASED"), seconds=60, message="verification")
        with self.controller.db.transaction(immediate=False) as connection:
            summary = attention.approval_summary(connection, self.controller.settings, task_id)
        self.assertTrue(summary["execution"]["lower_trust"])
        self.assertEqual("lower trust: no user namespace", summary["execution"]["words"])
        self.assertTrue(any("lower trust" in note for note in summary["notes"]))
        from forgecommand.render import approval_view_lines
        self.assertTrue(any("LOWER TRUST" in line for line in approval_view_lines(summary)))

    def test_a_pod_only_cluster_can_be_kept_out_by_the_trust_a_step_requires_and_by_capacity_pools(self) -> None:
        self.make_ready_cluster()
        with self.controller.db.transaction(immediate=False) as connection:
            snapshot = load_machine_snapshot(connection, CLUSTER)
        self.assertEqual("untrusted", snapshot.machine.trust_zone)
        now = datetime.now(UTC)
        needs = MachineRequirement(repository_id=REPOSITORY_ID, runtime_adapter_id="omp-acp", minimum_trust="restricted")
        self.assertIn("trust_below_required", machine_exclusion_reasons(snapshot, needs, now))
        policy_helpers.write_and_import(self.controller, policy(pool("no-untrusted", selector={"trust_zone": ["untrusted"]}, limit=0)))
        task_id = self.plan_step("kube-pool")
        from forgecommand.errors import ConductorError
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:no-untrusted"):
            self.controller.dispatch_task(task_id)

    def test_documents_never_reach_a_pod_only_cluster_and_the_step_says_so(self) -> None:
        self.make_ready_cluster()
        self.assertFalse(self.adapter.receives_documents(CLUSTER))
        task_id, text = self.step_with_documents("kube-pod-only-docs")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=?", (task_id,)) != [], message="the step to be offered")
        job = self.job_for(task_id)
        self.assertEqual(0, job["documents_delivered"])
        self.assertEqual({"packet", "bundle"}, {item["name"] for item in self.controller.db.query("SELECT name FROM worker_job_inputs WHERE job_id=?", (job["job_id"],))})
        stored = json.loads(self.controller.db.query("SELECT task_packet_json FROM attempts WHERE task_id=?", (task_id,))[0][0])
        self.assertNotIn("documents", stored["request_context"])
        self.assertIn("not delivered to workers on other machines", stored["request_context"]["documents_note"])
        staged = self.controller.settings.runtime_dir / "worker-staging" / job["job_id"] / "inputs"
        self.assertNotIn(text, b"".join(path.read_bytes() for path in staged.iterdir() if path.name != "bundle").decode("utf-8", "replace"))
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], seconds=120, message="the result to come home")
        pod = self.token_for(job["job_id"])["pod_name"]
        self.assertFalse(any((self.pod_root / pod).rglob(".forgecommand")), "nothing of the request's documents ever reached the pod")

    REQUEST = "rq-0123456789abcdef"

    def step_with_documents(self, name: str) -> tuple[str, str]:
        from forgecommand.documents import Documents
        task_id = self.plan_step(name)
        plan_id = self.controller.db.query("SELECT plan_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0]
        documents = Documents(self.controller.db, lambda: self.controller.settings)
        ids = [documents.upload("alex-phone", "plan.md", None, PLAN)["document_id"]]
        documents.attach("alex-phone", self.REQUEST, ids)
        documents.link_plan(self.REQUEST, plan_id)
        self.controller.refresh_ready()
        return task_id, PLAN.decode()


REPOSITORY_ID = "example/forgecommand"


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class ManagedSandboxClusterDocumentsTests(KubeWorld):
    def test_a_managed_sandbox_cluster_is_given_the_documents_exactly_as_a_managed_worker_is(self) -> None:
        self.make_ready_cluster()
        self.assertTrue(self.adapter.receives_documents(CLUSTER), "approved as managed")
        PodOnlyClusterTests.step_with_documents.__get__(self)    # (the helper is the same code)
        from forgecommand.documents import Documents
        task_id = self.plan_step("kube-managed-docs")
        plan_id = self.controller.db.query("SELECT plan_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0]
        documents = Documents(self.controller.db, lambda: self.controller.settings)
        ids = [documents.upload("alex-phone", "plan.md", None, PLAN)["document_id"]]
        documents.attach("alex-phone", "rq-0123456789abcdef", ids)
        documents.link_plan("rq-0123456789abcdef", plan_id)
        self.controller.refresh_ready()
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], seconds=120, message="the result to come home")
        job = self.job_for(task_id)
        self.assertEqual(1, job["documents_delivered"])
        pod = self.token_for(job["job_id"])["pod_name"]
        placed = next((self.pod_root / pod).rglob("01-plan.md"))
        self.assertEqual(PLAN.decode(), placed.read_text())


class PodOnlyRuntimeGuardTests(unittest.TestCase):
    """The unsandboxed path is reachable only from a pod whose cluster and grant both say pod-only."""

    def test_only_a_single_job_pod_whose_grant_and_cluster_say_pod_only_gets_an_attestation(self) -> None:
        from forgecommand.runtime.pod_only import POD_MODE_ENVIRONMENT, PodOnlyAttestation, PodOnlyRefused
        grant = {"job_id": "job-1", "isolation": "pod-only"}
        good = PodOnlyAttestation.issue(environ={POD_MODE_ENVIRONMENT: "1"}, grant=grant, expected="pod-only")
        self.assertEqual("job-1", good.job_id)
        self.assertEqual(64, len(good.nonce_sha256))
        for environ, grant_, expected in (({}, grant, "pod-only"), ({POD_MODE_ENVIRONMENT: "1"}, {"job_id": "job-1"}, "pod-only"), ({POD_MODE_ENVIRONMENT: "1"}, {"job_id": "job-1", "isolation": "sandbox"}, "pod-only"),
                                          ({POD_MODE_ENVIRONMENT: "1"}, grant, "sandbox"), ({POD_MODE_ENVIRONMENT: "0"}, grant, "pod-only")):
            with self.assertRaises(PodOnlyRefused):
                PodOnlyAttestation.issue(environ=environ, grant=grant_, expected=expected)

    def test_a_regular_worker_refuses_a_grant_that_says_pod_only(self) -> None:
        from forgecommand.worker.executor import JobFailed, validate_grant
        grant = {"job_id": "job-1", "kind": "STEP", "dispatch_id": "job-1", "runner_id": "r", "attempt_id": "a", "lease_id": "l", "packet_sha256": "a" * 64, "base_sha": "b" * 40,
                 "inputs": [{"name": "packet", "sha256": "a" * 64, "bytes": 5}], "heartbeat_seconds": 15, "lease_seconds": 120, "endpoint": "local-model", "isolation": "pod-only"}
        with self.assertRaises(JobFailed) as caught:
            validate_grant(grant)
        self.assertIn("only a single-job pod may run", str(caught.exception))
        validate_grant(grant, pod_only_allowed=True)
        validate_grant({key: value for key, value in grant.items() if key != "isolation"})

    def test_the_supervisor_refuses_an_unsandboxed_agent_without_the_pods_secret(self) -> None:
        from forgecommand.runtime import pod_only
        configuration = {"pod_only_nonce_sha256": "a" * 64}
        self.assertFalse(pod_only.supervisor_may_run_without_sandbox(configuration, {}))
        self.assertFalse(pod_only.supervisor_may_run_without_sandbox(configuration, {pod_only.NONCE_ENVIRONMENT: "guess"}))
        self.assertFalse(pod_only.supervisor_may_run_without_sandbox({}, {pod_only.NONCE_ENVIRONMENT: "guess"}))
        import hashlib
        self.assertTrue(pod_only.supervisor_may_run_without_sandbox({"pod_only_nonce_sha256": hashlib.sha256(b"secret").hexdigest()}, {pod_only.NONCE_ENVIRONMENT: "secret"}))

    def test_the_supervisors_configuration_must_be_complete_to_name_pod_only(self) -> None:
        from forgecommand.runtime.acp import ACPProtocolError
        from forgecommand.runtime import acp_supervisor
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "supervisor.json"
            base = {"runner_id": "r", "database": "d", "token_path": "t", "control_socket_path": "c", "prompt": "p", "worktree": "w", "worker_identity": "w", "model_identity": "m",
                    "omp_executable": "o", "omp_version": "v", "agent_tool_sha256": "a" * 64, "launch_arguments": ["x"], "launch_environment": {}, "task_packet": {}}
            for extra in ({"isolation": "pod-only"}, {"isolation": "pod-only", "ledger": "worker"}, {"isolation": "none", "ledger": "worker", "pod_only_nonce_sha256": "a" * 64}):
                path.write_text(json.dumps({**base, **extra}))
                os.chmod(path, 0o600)
                with self.assertRaises(ACPProtocolError):
                    acp_supervisor._load_config(path)
            path.write_text(json.dumps({**base, "isolation": "pod-only", "ledger": "worker", "pod_only_nonce_sha256": "a" * 64}))
            os.chmod(path, 0o600)
            self.assertEqual("pod-only", acp_supervisor._load_config(path)["isolation"])

    def test_the_direct_executor_runs_only_approved_direct_commands(self) -> None:
        from forgecommand.runtime.pod_only import DirectCommand, DirectTerminalExecutor, PodOnlyRefused
        from forgecommand.runtime.acp import BubblewrapCommand
        import tempfile
        executor = DirectTerminalExecutor.__new__(DirectTerminalExecutor)
        executor._require_permitted(DirectCommand(arguments=("/usr/bin/true",), cwd="/tmp"))
        for command in (BubblewrapCommand(arguments=("/usr/bin/bwrap", "--", "/usr/bin/true"), writable_worktree=False, kind="x"), DirectCommand(arguments=("true",), cwd="/tmp"), DirectCommand(arguments=(), cwd="/tmp")):
            with self.assertRaises(PodOnlyRefused):
                executor._require_permitted(command)

    def test_the_sandboxed_executor_still_requires_bubblewrap(self) -> None:
        from forgecommand.runtime.acp import BubblewrapTerminalExecutor, PolicyBlocked
        from forgecommand.runtime.pod_only import DirectCommand
        executor = BubblewrapTerminalExecutor.__new__(BubblewrapTerminalExecutor)
        executor.bwrap = "/usr/bin/bwrap"
        with self.assertRaises(PolicyBlocked):
            executor._require_permitted(DirectCommand(arguments=("/usr/bin/true",), cwd="/tmp"))


if __name__ == "__main__":
    unittest.main()
