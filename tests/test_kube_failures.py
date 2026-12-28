"""Stage 18b: a step on a cluster goes wrong in every way a cluster can make it, and each is plain words with the step safely stopped:

* an admission refusal or a quota refusal: the step never started, and says why;
* a mismatched or extra network policy: nothing is started;
* a pod that never schedules: reported after the time a pod has to start;
* a cancel waits for the Job and its pods to be confirmed gone;
* a wrong image digest refuses the result;
* a pod the cluster kills (out of memory) is not left running or waited for for ever.
"""
from __future__ import annotations

import json
import os
import shutil
import time
import unittest

from forgecommand.errors import ConductorError
from forgecommand.kube_pod_spec import build_network_policy, policy_name
from tests.kube_world import CLUSTER, KubeWorld, setUpModule  # noqa: F401

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class RefusalTests(KubeWorld):
    def setUp(self) -> None:
        super().setUp()
        self.make_ready_cluster()
        self.jobs_before = set(self.kube.jobs)

    def only_ours(self) -> list[str]:
        return sorted(set(self.kube.jobs) - self.jobs_before)

    def test_an_admission_refusal_comes_back_in_plain_words_and_the_step_never_starts(self) -> None:
        task_id = self.plan_step("kube-admission")
        self.kube.admission = "image registry.example.test/forgecommand-worker is not on the approved list"
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task(task_id)
        message = str(caught.exception)
        self.assertIn("The cluster refused the pod before it started", message)
        self.assertIn("not on the approved list", message)
        self.assertIn("The step has not started", message)
        self.assertEqual("READY", self.task_state(task_id), "the step is still waiting: nothing was claimed or leased")
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=?", (task_id,)))
        self.assertEqual([], self.only_ours(), "no Job was made - the refusal came from a dry run")
        self.assertTrue(any("dryRun=All" in path for method, path in self.kube.requests if method == "POST"))

    def test_the_admission_refusal_is_remembered_for_a_moment_so_the_cluster_is_not_asked_every_second(self) -> None:
        task_id = self.plan_step("kube-admission-pause")
        self.kube.admission = "no"
        with self.assertRaises(ConductorError):
            self.controller.dispatch_task(task_id)
        def creates():
            return [path for method, path in list(self.kube.requests) if method == "POST"]   # (the cluster watcher's own reads may run meanwhile)
        asked = len(creates())
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task(task_id)
        self.assertEqual(asked, len(creates()), "no pod is tried while the pause lasts")
        self.assertIn("asks the cluster again in a minute", str(caught.exception))

    def test_a_pod_description_the_cluster_calls_invalid_is_plain_words(self) -> None:
        task_id = self.plan_step("kube-invalid")
        self.kube.invalid = "spec.template.spec.containers[0].resources: Invalid value"
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task(task_id)
        self.assertIn("The cluster rejected the pod's description", str(caught.exception))
        self.assertEqual("READY", self.task_state(task_id))

    def test_a_quota_refusal_on_the_job_means_the_step_never_started_and_is_stopped_with_plain_words(self) -> None:
        task_id = self.plan_step("kube-quota")
        self.kube.quota = "create"
        self.controller.dispatch_task(task_id)
        job = self.job_for(task_id)
        self.assertEqual("WITHDRAWN", job["state"])
        self.assertIn("The cluster's quota is used up", job["stop_proof"])
        self.assertIn("The step has not started", job["stop_proof"])
        self.assertEqual("VOID", self.token_for(job["job_id"])["state"])
        self.assertEqual([], self.only_ours())
        self.pump(lambda: self.task_state(task_id) not in ("RUNNING", "LEASED"), seconds=30, message="the step to be stopped")
        self.assertNotEqual("RUNNING", self.task_state(task_id))
        attempt = self.controller.db.query("SELECT status FROM attempts WHERE task_id=?", (task_id,))[0]["status"]
        self.assertIn(attempt, ("MISSING_RESULT", "STALLED"))

    def test_a_quota_that_stops_the_cluster_making_the_pod_is_found_from_its_events(self) -> None:
        task_id = self.plan_step("kube-pod-quota")
        self.kube.quota = "pods"
        self.controller.dispatch_task(task_id)
        self.pump(lambda: self.job_for(task_id)["state"] == "WITHDRAWN", seconds=60, message="the step to be withdrawn")
        job = self.job_for(task_id)
        self.assertIn("exceeded quota", job["stop_proof"])
        self.assertIn("The step has not started", job["stop_proof"])
        self.pump(lambda: self.only_ours() == [], seconds=30, message="the Job to be removed and confirmed gone")

    def test_a_mismatched_network_policy_stops_everything_before_a_job_is_made(self) -> None:
        self.adapter._policy_ok.clear()
        config = self.controller.clusters.current(CLUSTER).config
        wider = build_network_policy(config, CLUSTER)
        wider["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]})
        self.kube.policies[policy_name(CLUSTER)] = wider
        task_id = self.plan_step("kube-policy")
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task(task_id)
        self.assertIn("is not the one this cluster's configuration needs", str(caught.exception))
        self.assertIn("Nothing was started", str(caught.exception))
        self.assertEqual("READY", self.task_state(task_id))
        self.assertEqual([], self.only_ours())

    def test_a_missing_policy_and_an_extra_policy_that_allows_egress_stop_everything_too(self) -> None:
        self.adapter._policy_ok.clear()
        del self.kube.policies[policy_name(CLUSTER)]
        task_id = self.plan_step("kube-no-policy")
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task(task_id)
        self.assertIn("has no network policy", str(caught.exception))
        self.apply_policy()
        self.adapter._policy_ok.clear()
        self.adapter._refused.clear()
        self.controller.reconcile_worker_machines()
        self.assertTrue(self.controller.clusters.standing(CLUSTER)["ready"])
        self.adapter._policy_ok.clear()
        self.kube.policies["allow-all"] = {"metadata": {"name": "allow-all"}, "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{}]}}
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task(task_id)
        self.assertIn("allow-all", str(caught.exception))
        self.assertEqual("READY", self.task_state(task_id))

    def test_an_extra_policy_that_selects_the_worker_pods_by_their_job_label_or_allows_ingress_is_refused(self) -> None:
        """B-K2: the check judged selectors against one invented job and looked at egress only; 'every job but x', 'this job', and an ingress rule all slipped by."""
        from forgecommand.kube_pod_spec import job_hash
        extras = {
            "not-this-job": {"podSelector": {"matchExpressions": [{"key": "forgecommand-job", "operator": "NotIn", "values": [job_hash("x")]}]}, "policyTypes": ["Egress"], "egress": [{}]},
            "this-job": {"podSelector": {"matchExpressions": [{"key": "forgecommand-job", "operator": "In", "values": [job_hash("some-real-job")]}]}, "policyTypes": ["Egress"], "egress": [{}]},
            "any-role-but-agent": {"podSelector": {"matchExpressions": [{"key": "forgecommand-role", "operator": "NotIn", "values": ["agent"]}]}, "policyTypes": ["Egress"], "egress": [{}]},
            "everything-in": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{}]},
            "cluster-in": {"podSelector": {"matchLabels": {"forgecommand-cluster": CLUSTER}}, "policyTypes": ["Ingress"], "ingress": [{"from": [{"ipBlock": {"cidr": "10.0.0.0/8"}}]}]},
        }
        task_id = self.plan_step("kube-extra-policies")
        for name, body in extras.items():
            with self.subTest(name):
                self.adapter._policy_ok.clear()
                self.adapter._refused.clear()
                self.kube.policies[name] = {"metadata": {"name": name}, "spec": body}
                with self.assertRaises(ConductorError) as caught:
                    self.controller.dispatch_task(task_id)
                self.assertIn(name, str(caught.exception))
                self.assertIn("allows traffic of its own", str(caught.exception))
                del self.kube.policies[name]
                self.controller.reconcile_worker_machines()
        self.adapter._policy_ok.clear()
        self.adapter._refused.clear()
        self.kube.policies["deny-all"] = {"metadata": {"name": "deny-all"}, "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}
        self.controller.reconcile_worker_machines()
        self.assertTrue(self.controller.clusters.standing(CLUSTER)["ready"], "a pure default-deny may coexist")

    def test_a_mismatched_policy_seen_by_the_maintenance_pass_makes_the_cluster_undispatchable_until_it_is_put_right(self) -> None:
        self.assertTrue(self.controller.clusters.standing(CLUSTER)["ready"])
        config = self.controller.clusters.current(CLUSTER).config
        wider = build_network_policy(config, CLUSTER)
        wider["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]})
        self.kube.policies[policy_name(CLUSTER)] = wider
        self.adapter._policy_ok.clear()
        self.controller.reconcile_worker_machines()
        standing = self.controller.clusters.standing(CLUSTER)
        self.assertFalse(standing["ready"])
        self.assertIn("network policy is not the one expected", " ".join(standing["reasons"]))
        self.assertIn("cluster policy --print --cluster-id example-cluster", " ".join(standing["reasons"]))
        self.assertTrue(all(row["dispatchable"] == 0 for row in self.controller.db.query("SELECT dispatchable FROM worker_capabilities WHERE machine_id=?", (CLUSTER,))))
        task_id = self.plan_step("kube-policy-undispatchable")
        self.assertFalse(str(self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0] or "").endswith(f"@{CLUSTER}"))
        self.apply_policy()
        self.adapter._policy_ok.clear()
        self.controller.reconcile_worker_machines()
        self.assertTrue(self.controller.clusters.standing(CLUSTER)["ready"], "put right, it is dispatchable again")
        self.controller.reconcile_worker_machines()
        self.assertTrue(any(row["dispatchable"] for row in self.controller.db.query("SELECT dispatchable FROM worker_capabilities WHERE machine_id=?", (CLUSTER,))))

    def test_a_cluster_that_is_not_ready_is_not_given_a_step(self) -> None:
        self.controller.cluster_change(CLUSTER, self.config_text(active_deadline_seconds=2400), actor="admin", reason="a change")
        self.controller.reconcile_worker_machines()
        task_id = self.plan_step("kube-not-ready")
        self.assertFalse(str(self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0] or "").endswith(f"@{CLUSTER}"))


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class TestJobFailureTests(KubeWorld):
    def test_a_test_job_whose_pod_ran_another_image_fails_the_approval_in_plain_words(self) -> None:
        self.ready_to_check()
        self.assertTrue(self.check_cluster()["passed"])
        self.kube.image_after_finish = True
        self.kube.pod_image_id = "registry.example.test/forgecommand-worker@sha256:" + "c" * 64
        self.approve_cluster(trust_zone="restricted")
        self.pump(lambda: self.cluster_row()["qualification"] == "FAILED", seconds=120, message="the test job to be judged")
        self.assertEqual("QUARANTINED", self.cluster_row()["state"])
        evidence = json.loads(self.cluster_row()["qualification_json"])
        self.assertIn("not the configured sha256:" + self.kube.image_digest, json.dumps(evidence))
        self.assertEqual("FAILED", self.controller.clusters.latest(CLUSTER, "TEST", 1)["outcome"])

    def test_a_test_job_whose_pod_never_starts_fails_in_the_clusters_words_after_the_clusters_own_time(self) -> None:
        from unittest.mock import patch
        self.ready_to_check()
        self.assertTrue(self.check_cluster()["passed"])
        self.kube.unschedulable = True
        with patch("forgecommand.cluster_machines.ClusterMachineMixin._cluster_offer_patience", lambda self_, machine_id: 2):
            self.approve_cluster(trust_zone="restricted")
            self.pump(lambda: self.cluster_row()["qualification"] == "FAILED", seconds=90, message="the test job to fail")
        evidence = json.loads(self.cluster_row()["qualification_json"])
        text = json.dumps(evidence)
        self.assertIn("the test job's pod did not start", text)
        self.assertIn("0/3 nodes are available", text)


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class NeverStartsTests(KubeWorld):
    def test_a_pod_that_never_schedules_is_reported_in_the_clusters_words_after_the_time_a_pod_has_to_start(self) -> None:
        self.make_ready_cluster()
        self.kube.unschedulable = True
        task_id = self.plan_step("kube-pending")
        self.controller.dispatch_task(task_id)
        job = self.job_for(task_id)
        self.assertEqual("OFFERED", job["state"])
        self.pump(lambda: bool(self.controller.db.query("SELECT 1 FROM cluster_pods WHERE reason='Unschedulable'")), seconds=40, message="the watch to see the pod is pending")
        self.assertEqual("OFFERED", self.job_for(task_id)["state"], "inside the time a pod has to start it is only waiting")
        self.offset = 120.0                      # the controller's clock moves past the 60 seconds this cluster gives a pod to start
        self.pump(lambda: self.job_for(task_id)["state"] == "WITHDRAWN", seconds=40, message="the step to be withdrawn")
        proof = self.job_for(task_id)["stop_proof"]
        self.assertIn("The step did not start", proof)
        self.assertIn("no node could run the pod in 1 minutes", proof)
        self.assertIn("0/3 nodes are available", proof)
        ours = self.token_for(self.job_for(task_id)["job_id"])["job_name"]
        self.pump(lambda: ours not in self.kube.jobs, seconds=40, message="the Job to be removed and confirmed gone")


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class CancelTests(KubeWorld):
    def setUp(self) -> None:
        super().setUp()
        self.make_ready_cluster()
        self.task_id = self.plan_step("kube-cancel", goal="HANG until told to stop")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=? AND state='ACCEPTED'", (self.task_id,)) != [], seconds=90, message="the pod to accept the step")
        self.pump(lambda: self.run_state(self.task_id) == "RUNNING", seconds=60, message="the agent to be running in the pod")

    def test_a_cancel_finishes_only_when_the_job_and_its_pods_are_confirmed_gone(self) -> None:
        self.kube.delete_lag = 5.0
        self.controller.cancel_task(self.task_id)
        self.pump(lambda: self.job_for(self.task_id)["state"] == "STOPPED", seconds=60, message="the pod to confirm it stopped")
        proof = self.job_for(self.task_id)["stop_proof"]
        self.assertIn("as the controller asked", proof)
        for _ in range(4):
            self.controller.reconcile_remote_machines()
        self.assertEqual("CANCEL_REQUESTED", self.task_state(self.task_id), "the Job was asked to go but its pods are still there: not cancelled yet")
        self.assertTrue(self.kube.pods)
        self.assertEqual({"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background"}, self.kube.delete_bodies[-1])
        self.pump(lambda: self.task_state(self.task_id) == "CANCELED", seconds=60, message="the cancel to finish once everything is gone")
        ours = self.token_for(self.job_for(self.task_id)["job_id"])["job_name"]
        self.assertNotIn(ours, self.kube.jobs)
        self.assertEqual([], [name for name in self.kube.pods if name.startswith(ours)], "the step's Job and its pods are both gone")

    def test_a_cluster_that_will_not_let_go_keeps_the_cancel_pending_and_the_capacity_held(self) -> None:
        self.kube.refuse_deletes = True
        self.controller.cancel_task(self.task_id)
        self.pump(lambda: self.job_for(self.task_id)["state"] == "STOPPED", seconds=60, message="the pod to stop")
        for _ in range(5):
            self.controller.reconcile_remote_machines()
        self.assertEqual("CANCEL_REQUESTED", self.task_state(self.task_id))
        claims = self.controller.db.query("SELECT 1 FROM capability_claims WHERE state='ACTIVE' AND task_id=?", (self.task_id,))
        self.assertTrue(claims, "the capacity is held until the pods are gone")

    def test_a_pod_that_does_not_hear_the_cancel_is_removed_by_the_controller_after_a_grace(self) -> None:
        from forgecommand.worker.client import ControllerUnreachable
        runner = self.runners[self.token_for(self.job_for(self.task_id)["job_id"])["pod_name"]]

        def unreachable():
            raise ControllerUnreachable("the pod's network is down (test)")
        runner.client = unreachable
        self.controller.cancel_task(self.task_id)
        self.pump(lambda: self.task_state(self.task_id) == "CANCELED", seconds=90, message="the controller to remove the Job itself")
        job = self.job_for(self.task_id)
        self.assertEqual("STOPPED", job["state"])
        self.assertIn("did not stop within", job["stop_proof"])
        self.assertEqual("cancel", job["stop_kind"])


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class ImageTests(KubeWorld):
    def setUp(self) -> None:
        super().setUp()
        self.make_ready_cluster()

    def test_a_pod_that_runs_another_image_is_stopped_at_the_door(self) -> None:
        self.kube.pod_image_id = "registry.example.test/forgecommand-worker@sha256:" + "c" * 64
        task_id = self.plan_step("kube-wrong-image")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=? AND state='STOPPED'", (task_id,)) != [], seconds=90, message="the step to be stopped")
        job = self.job_for(task_id)
        self.assertIn("not the configured sha256:" + self.kube.image_digest, job["stop_proof"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM result_transfers"))
        self.assertEqual("VOID", self.token_for(job["job_id"])["state"])

    def test_the_image_is_judged_again_from_the_record_whenever_a_result_is_judged(self) -> None:
        """Defence in depth: the image is checked at the door, and again whenever a result is judged - a token whose recorded image is not the configured digest never has its result fetched."""
        task_id = self.plan_step("kube-image-late")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], seconds=120, message="the result to come home")
        token = self.token_for(self.job_for(task_id)["job_id"])
        self.assertTrue(token["image_verified_at"], "the image was checked for this step")
        wrong = {**token, "image_id": "registry.example.test/forgecommand-worker@sha256:" + "c" * 64, "image_verified_at": None}
        self.assertEqual(("wrong", wrong["image_id"]), self.adapter.image_verdict(wrong))
        no_name = {**token, "image_id": None, "image_verified_at": None, "pod_name": None, "pod_uid": None}
        self.assertEqual(("unknown", None), self.adapter.image_verdict(no_name))

    def test_a_result_whose_pod_image_the_cluster_never_names_is_refused_after_a_bounded_wait(self) -> None:
        """S-K5: an image that stays 'unknown' after the pod finished must not hold the step for ever."""
        from unittest.mock import patch
        task_id = self.plan_step("kube-image-unknown")
        with patch.object(self.adapter, "image_verdict", lambda token: ("unknown", None)):
            self.pump(lambda: self.job_for(task_id)["state"] == "FINISHED", seconds=120, message="the pod to deliver its result")
            self.assertEqual("FINISHED", self.job_for(task_id)["state"])
            self.assertNotEqual("VOID", self.token_for(self.job_for(task_id)["job_id"])["state"], "inside the wait the result is only waiting")
            self.offset = 400.0               # the controller's clock moves past the bounded wait
            self.pump(lambda: self.token_for(self.job_for(task_id)["job_id"])["state"] == "VOID", seconds=60, message="the result to be refused")
        self.assertIn("did not say which image the pod ran", self.token_for(self.job_for(task_id)["job_id"])["void_reason"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM result_transfers"), "it was never fetched")

    def test_a_pod_whose_image_the_cluster_never_names_gets_no_credential_and_the_step_never_starts(self) -> None:
        """The runtime reports no imageID for the running container: the controller cannot know which image runs, so the pod is never given its credential."""
        self.kube.no_image_id = True
        task_id = self.plan_step("kube-no-image")
        self.pump(lambda: any(pod["status"].get("phase") == "Running" for pod in self.kube.pods.values()) and self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=?", (task_id,)) != [],
                  seconds=60, message="the pod to run")
        time.sleep(3.0)
        job = self.job_for(task_id)
        self.assertEqual("OFFERED", job["state"], "no credential was given to a pod whose image is not named")
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM machine_certificates WHERE job_id=?", (job["job_id"],)))
        self.offset = 400.0                      # past the time a pod has to start
        self.pump(lambda: self.job_for(task_id)["state"] == "WITHDRAWN", seconds=60, message="the step to be withdrawn")

    def test_a_pod_whose_status_the_cluster_shows_late_asks_again_and_the_step_still_completes(self) -> None:
        """B-P1 and the pod's patience: the pod's code runs before the API shows the container as started; its first asks are refused with 'try again', and it gets its credential once
        the cluster says it is running."""
        self.kube.status_lag = 3.0
        task_id = self.plan_step("kube-image-slow-status")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], seconds=150, message="the result to come home")
        token = self.token_for(self.job_for(task_id)["job_id"])
        self.assertTrue(token["image_verified_at"])
        self.assertEqual("REDEEMED", token["state"])


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class PodDeathTests(KubeWorld):
    def test_a_pod_the_cluster_kills_is_reported_in_the_clusters_words_and_not_waited_for(self) -> None:
        self.make_ready_cluster()
        task_id = self.plan_step("kube-oom", goal="HANG until told to stop")
        self.pump(lambda: self.run_state(task_id) == "RUNNING", seconds=90, message="the agent to be running in the pod")
        name = self.token_for(self.job_for(task_id)["job_id"])["pod_name"]
        self.kube.kill_pod(name, "OOMKilled")
        self.pump(lambda: self.job_for(task_id)["state"] == "STOPPED", seconds=60, message="the step to be stopped")
        job = self.job_for(task_id)
        self.assertIn("the pod ended without finishing the step", job["stop_proof"])
        self.assertIn("OOMKilled", job["stop_proof"])
        self.assertIn("from the cluster (untrusted)", job["stop_proof"])
        self.assertEqual("failed", job["stop_kind"])
        ours = self.token_for(self.job_for(task_id)["job_id"])["job_name"]
        self.pump(lambda: ours not in self.kube.jobs, seconds=40, message="the Job to be removed")

    def test_a_deadline_the_cluster_enforces_is_reported_in_the_clusters_words_even_when_the_pod_row_never_ends(self) -> None:
        self.make_ready_cluster()
        task_id = self.plan_step("kube-deadline", goal="HANG until told to stop")
        self.pump(lambda: self.run_state(task_id) == "RUNNING", seconds=90, message="the agent to be running in the pod")
        token = self.token_for(self.job_for(task_id)["job_id"])
        self.kube.add_event(involved_kind="Job", involved_name=token["job_name"], reason="DeadlineExceeded", message="Job was active longer than specified deadline", event_type="Warning")
        self.pump(lambda: bool(self.controller.db.query("SELECT 1 FROM cluster_events WHERE reason='DeadlineExceeded'")), seconds=40, message="the watch to see the event")
        self.offset = 120.0
        self.pump(lambda: self.job_for(task_id)["state"] == "STOPPED", seconds=60, message="the step to be stopped")
        proof = self.job_for(task_id)["stop_proof"]
        self.assertIn("the pod was ended by the cluster", proof)
        self.assertIn("DeadlineExceeded", proof)
        self.assertIn("from the cluster (untrusted)", proof)


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class DirectImageReadTests(KubeWorld):
    def test_the_pods_image_is_read_straight_from_the_cluster_when_the_watch_has_not_delivered_it(self) -> None:
        self.make_ready_cluster()
        task_id = self.plan_step("kube-direct-image", goal="HANG until told to stop")
        self.pump(lambda: self.run_state(task_id) == "RUNNING", seconds=90, message="the agent to be running in the pod")
        token = self.token_for(self.job_for(task_id)["job_id"])
        with self.controller.db.transaction() as connection:
            connection.execute("DELETE FROM cluster_pods WHERE cluster_id=? AND pod_uid=?", (CLUSTER, token["pod_uid"]))
        asked_fresh = {**{key: token[key] for key in token.keys()}, "image_id": None, "image_verified_at": None}      # (the token as it was before any image was recorded)
        verdict = self.adapter.image_verdict(asked_fresh)
        self.assertEqual("ok", verdict[0])
        self.assertIn("sha256:" + self.kube.image_digest, verdict[1])


if __name__ == "__main__":
    unittest.main()
