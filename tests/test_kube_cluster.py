"""Stage 18b: a cluster is added, checked (permissions, network policy digest, probe pod), approved (an administrator or an operator for a sandbox cluster, an administrator only for a pod-only
one), passes its test job, and runs a step end to end - Job, redeem, tripwire, inputs, activity, result bundle, quarantine, verification, review - against the fake Kubernetes API and the real
worker code."""
from __future__ import annotations

import json
import os
import shutil
import socket
import unittest
from types import SimpleNamespace

from forgecommand.cluster_check import ClusterChecker
from forgecommand.enrollment import EnrollmentError
from forgecommand.kube_config import EXAMPLE, parse_config
from forgecommand.kube_pod_spec import PROBE_RESULT_MARKER, build_network_policy, build_probe_job, policy_name, worker_pod_selector
from forgecommand.worker.pod import PodSeams, run_probe
from tests.kube_world import CLUSTER, KubeWorld, setUpModule  # noqa: F401
from tests.test_inference_tls import Authority
from tests.test_machine_dispatch import REPOSITORY
from tests.test_pod_inference_tls_relay import ADDRESS, IMAGE, PORT, TlsWorld, anchor_of, cluster_config, pin_of

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class AddAndCheckTests(KubeWorld):
    def test_a_cluster_is_added_quarantined_with_its_first_configuration_version(self) -> None:
        added = self.add_cluster()
        self.assertEqual((1, "QUARANTINED", "sandbox"), (added["version"], added["state"], added["isolation"]))
        row = self.cluster_row()
        self.assertEqual(("KUBERNETES", "QUARANTINED", None), (row["kind"], row["state"], row["token_id"]), "a cluster has no enrollment code")
        shown = self.controller.cluster_show(CLUSTER)
        self.assertFalse(shown["ready"])
        self.assertEqual(1, shown["configuration_version"])
        self.assertEqual(["forgecommand cluster rbac --print --cluster-id example-cluster", "forgecommand cluster policy --print --cluster-id example-cluster",
                          "forgecommand cluster check --cluster-id example-cluster"], added["next"])
        self.assertEqual([], self.kube.requests, "adding a cluster contacts nothing")
        with self.assertRaises(Exception) as caught:
            self.add_cluster()
        self.assertIn("already exists", str(caught.exception))

    def test_a_cluster_that_is_checked_passes_permissions_policy_probe_image_listener_and_models(self) -> None:
        self.ready_to_check()
        result = self.check_cluster()
        self.assertTrue(result["passed"], result["findings"])
        self.assertEqual(["The cluster can be reached", "Permissions", "Network policy", "Probe pod", "Image", "The controller's listener", "Cut off from everything else", "Model servers"],
                         [item["name"] for item in result["findings"]])
        row = self.controller.clusters.latest(CLUSTER, "CHECK", 1)
        self.assertEqual("PASSED", row["outcome"])
        self.assertEqual(self.controller.clusters.current(CLUSTER).digest, row["config_digest"])
        self.assertTrue(json.loads(self.cluster_row()["endpoints_json"])[0]["healthy"], "the probe pod showed the model server answers")
        self.assertEqual({}, {name: job for name, job in self.kube.jobs.items()}, "the probe Job is removed")
        self.assertTrue(any(method == "DELETE" for method, _ in self.kube.requests))
        self.assertIn("forgecommand machine approve --machine-id example-cluster --trust-zone restricted", result["next"][0])

    def test_a_missing_permission_is_named_and_the_probe_is_not_run(self) -> None:
        self.ready_to_check()
        self.kube.permissions.discard(("", "pods", "log", "get"))
        self.kube.permissions.discard(("networking.k8s.io", "networkpolicies", None, "list"))
        result = self.check_cluster()
        self.assertFalse(result["passed"])
        permissions = next(item for item in result["findings"] if item["name"] == "Permissions")
        self.assertIn("get pods/log", permissions["words"])
        self.assertIn("list networkpolicies", permissions["words"])
        self.assertIn("forgecommand cluster rbac --print --cluster-id example-cluster", permissions["fix"])
        self.assertEqual("Probe pod", result["findings"][-1]["name"])
        self.assertIn("Not run", result["findings"][-1]["words"])
        self.assertEqual({}, self.kube.jobs)

    def test_no_network_policy_is_a_plain_failure_with_the_command_that_prints_it(self) -> None:
        self.add_cluster()
        result = self.check_cluster()
        policy = next(item for item in result["findings"] if item["name"] == "Network policy")
        self.assertFalse(policy["ok"])
        self.assertIn(f"no network policy {policy_name(CLUSTER)}", policy["words"])
        self.assertIn("forgecommand cluster policy --print --cluster-id example-cluster", policy["fix"])

    def test_a_policy_with_other_rules_is_a_mismatch(self) -> None:
        self.ready_to_check()
        config = self.controller.clusters.current(CLUSTER).config
        wider = build_network_policy(config, CLUSTER)
        wider["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]})
        self.kube.policies[policy_name(CLUSTER)] = wider
        result = self.check_cluster()
        policy = next(item for item in result["findings"] if item["name"] == "Network policy")
        self.assertFalse(policy["ok"])
        self.assertIn("is not the one this cluster's configuration needs", policy["words"])

    def test_another_policy_that_selects_the_worker_pods_and_allows_egress_is_refused_but_a_default_deny_is_not(self) -> None:
        self.ready_to_check()
        extra = {"metadata": {"name": "allow-everything"}, "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{}]}}
        self.kube.policies["allow-everything"] = extra
        result = self.check_cluster()
        policy = next(item for item in result["findings"] if item["name"] == "Network policy")
        self.assertFalse(policy["ok"])
        self.assertIn("allow-everything", policy["words"])
        self.assertIn("allows traffic of its own", policy["words"])
        self.kube.policies["allow-everything"] = {"metadata": {"name": "allow-everything"}, "spec": {"podSelector": {}, "policyTypes": ["Egress"]}}      # a default-deny only denies
        self.assertTrue(self.check_cluster()["passed"])
        self.kube.policies["allow-everything"] = {"metadata": {"name": "allow-everything"}, "spec": {"podSelector": {"matchLabels": {"unrelated": "pods"}}, "policyTypes": ["Egress"], "egress": [{}]}}
        self.assertTrue(self.check_cluster()["passed"], "a policy that does not select the worker pods is none of the cluster's business")

    def test_a_network_plugin_that_ignores_the_policy_fails_the_probe(self) -> None:
        self.ready_to_check()
        self.reachable_addresses |= {("10.96.0.10", 53), ("10.0.0.99", 443)}      # the name servers and a canary answer: nothing cuts the pod off
        result = self.check_cluster()
        self.assertFalse(result["passed"])
        cut = next(item for item in result["findings"] if item["name"] == "Cut off from everything else")
        self.assertFalse(cut["ok"])
        self.assertIn("dns 10.96.0.10:53", cut["words"])
        self.assertIn("canary 10.0.0.99:443", cut["words"])
        self.assertIn("not enforcing the network policy", cut["words"])
        self.assertEqual("FAILED", self.controller.clusters.latest(CLUSTER, "CHECK", 1)["outcome"])

    def test_a_probe_pod_that_runs_another_image_fails_the_check(self) -> None:
        self.ready_to_check()
        self.kube.pod_image_id = "registry.example.test/forgecommand-worker@sha256:" + "c" * 64
        result = self.check_cluster()
        image = next(item for item in result["findings"] if item["name"] == "Image")
        self.assertFalse(image["ok"])
        self.assertIn("not the configured", image["words"])

    def test_a_model_server_the_pods_cannot_reach_fails_the_check_and_is_not_shown_as_answering(self) -> None:
        self.ready_to_check()
        self.reachable_addresses.discard(("10.0.0.20", 8000))
        result = self.check_cluster()
        models = next(item for item in result["findings"] if item["name"] == "Model servers")
        self.assertFalse(models["ok"])
        self.assertIn("local-model", models["words"])
        self.assertFalse(json.loads(self.cluster_row()["endpoints_json"])[0]["healthy"])

    def test_a_listener_that_is_not_reachable_fails_the_check(self) -> None:
        self.ready_to_check()
        self.listener.stop()
        result = self.check_cluster()
        listener = next(item for item in result["findings"] if item["name"] == "The controller's listener")
        self.assertFalse(listener["ok"])
        self.assertIn("serve --worker-listen", listener["fix"])

    def test_a_cluster_that_does_not_answer_is_a_plain_failure_not_a_traceback(self) -> None:
        self.ready_to_check()
        self.kube.unauthorised = True
        result = self.check_cluster()
        self.assertFalse(result["passed"])
        self.assertEqual("The cluster can be reached", result["findings"][0]["name"])
        self.assertIn("token", result["findings"][0]["fix"])


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class ApprovalTests(KubeWorld):
    def test_a_cluster_is_not_approved_before_its_current_version_has_passed_its_check(self) -> None:
        self.ready_to_check()
        with self.assertRaises(EnrollmentError) as caught:
            self.approve_cluster(trust_zone="restricted")
        self.assertIn("forgecommand cluster check --cluster-id example-cluster", str(caught.exception))
        self.assertEqual("NONE", self.cluster_row()["qualification"])

    def test_an_administrator_or_an_operator_approves_a_sandbox_cluster_but_only_an_administrator_marks_it_managed(self) -> None:
        self.ready_to_check()
        self.assertTrue(self.check_cluster()["passed"])
        with self.assertRaises(EnrollmentError) as caught:
            self.approve_cluster(trust_zone="managed", admin=False)
        self.assertIn("Only an administrator", str(caught.exception))
        with self.assertRaises(EnrollmentError) as caught:
            self.approve_cluster(trust_zone="untrusted")
        self.assertIn("gives each pod its own user namespace", str(caught.exception))
        outcome = self.approve_cluster(trust_zone="restricted", admin=False)
        record = outcome["approval"]
        self.assertEqual(("restricted", "sandbox", 1), (record["trust_zone"], record["isolation"], record["config_version"]))
        self.assertEqual(self.controller.clusters.current(CLUSTER).digest, record["config_digest"], "the approval is bound to the configuration that was checked")
        self.assertEqual("PENDING", self.cluster_row()["qualification"])

    def test_a_pod_only_cluster_is_approved_by_an_administrator_only_and_only_as_untrusted(self) -> None:
        self.isolation = "pod-only"
        self.ready_to_check()
        self.assertTrue(self.check_cluster()["passed"])
        with self.assertRaises(EnrollmentError) as caught:
            self.approve_cluster(trust_zone="untrusted", admin=False)
        self.assertIn("Only an administrator can approve a cluster whose pods cannot have their own user namespace", str(caught.exception))
        for zone in ("restricted", "managed"):
            with self.assertRaises(EnrollmentError) as caught:
                self.approve_cluster(trust_zone=zone, admin=True)
            self.assertIn("lower trust level", str(caught.exception))
        outcome = self.approve_cluster(trust_zone="untrusted", admin=True)
        self.assertEqual(("untrusted", "pod-only"), (outcome["approval"]["trust_zone"], outcome["approval"]["isolation"]))
        self.assertEqual("untrusted", json.loads(self.cluster_row()["approval_json"])["trust_zone"])

    def test_a_worker_cannot_be_approved_as_untrusted(self) -> None:
        self.enroll_worker()
        with self.assertRaises(EnrollmentError) as caught:
            self.controller.approve_machine(MACHINE_ID, actor="operator", admin=True, trust_zone="untrusted", repositories=[REPOSITORY], concurrency=1)
        self.assertIn("Untrusted is for a Kubernetes cluster", str(caught.exception))

    def test_a_cluster_none_of_whose_models_is_qualified_cannot_be_approved(self) -> None:
        self.ready_to_check()
        self.assertTrue(self.check_cluster()["passed"])
        self.kube.compact()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET endpoints_json='[]' WHERE machine_id=?", (CLUSTER,))
        with self.assertRaises(EnrollmentError) as caught:
            self.approve_cluster(trust_zone="restricted")
        self.assertIn("None of the model endpoints", str(caught.exception))


MACHINE_ID = "example-machine"


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class StepEndToEndTests(KubeWorld):
    def test_a_step_runs_in_a_pod_and_comes_home_verified_and_reviewed(self) -> None:
        self.make_ready_cluster()
        self.assertEqual("APPROVED", self.cluster_row()["state"])
        test = self.controller.clusters.latest(CLUSTER, "TEST", 1)
        self.assertEqual("PASSED", test["outcome"], "the small test job passed through the cluster before it was approved")
        task_id = self.plan_step("kube-step")
        self.assertTrue(self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0].endswith(f"@{CLUSTER}"))
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=?", (task_id,)) != [], message="the step to be offered")
        offered = self.job_for(task_id)
        self.assertEqual(("STEP", CLUSTER), (offered["kind"], offered["machine_id"]))
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], seconds=120, message="the result to come home verified")
        job = self.job_for(task_id)
        self.assertEqual(("FINISHED", "sandbox"), (job["state"], job["isolation"]))
        token = self.token_for(job["job_id"])
        self.assertEqual("REDEEMED", token["state"])
        self.assertEqual(self.kube.image_digest, token["image_id"].rsplit("sha256:", 1)[1], "the pod's image was recorded and is the configured one")
        # the Job the controller made: restricted, no credential, no Secret, the deterministic name
        self.assertIn("dryRun=All", " ".join(path for method, path in self.kube.requests if method == "POST"), "the cluster was asked whether it would admit the pod before the Job was made")
        # the pod's side: redeemed, the tripwire ran, the report was accepted before any input
        self.assertEqual(["pod", "pod"], [kind for kind, _name in self.pod_runs if kind == "pod"], "a pod ran the test job and a pod ran the step")
        report = json.loads(token["report_json"])
        self.assertTrue(report["tripwire"]["ok"])
        self.assertEqual("sandbox", report["isolation"]["running"])
        self.assertLessEqual(token["reported_at"], job["accepted_at"], "the pod reported before it accepted")
        # activity reached the controller from the pod
        attempt_id = str(self.controller.db.query("SELECT attempt_id FROM attempts WHERE task_id=?", (task_id,))[0][0])
        self.pump(lambda: len(self.controller.db.query("SELECT 1 FROM activity_events WHERE attempt_id=?", (attempt_id,))) >= 3, seconds=40, message="the activity to arrive")
        kinds = {item["event_type"] for item in self.controller.db.query("SELECT event_type FROM activity_events WHERE attempt_id=?", (attempt_id,))}
        self.assertTrue({"message", "file_changed", "command_started", "check_result"} <= kinds)
        # quarantine, re-creation and verification ran on the controller's own copy
        transfer = self.controller.db.query("SELECT * FROM result_transfers")[0]
        self.assertTrue(transfer["quarantine_ref"].startswith("refs/forgecommand/quarantine/"))
        self.pump(lambda: self.task_state(task_id) not in ("RESULT_PENDING", "RUNNING", "LEASED"), seconds=60, message="verification and review")
        verification = json.loads(self.controller.db.query("SELECT verification_json FROM attempts WHERE task_id=?", (task_id,))[0][0])
        self.assertEqual("VERIFIED", verification["status"])
        self.assertNotIn(self.task_state(task_id), ("REWORK", "STALLED", "FAILED"))
        # the pod's credential ended with its step: for two minutes after the result it is good for sending that same result again, then the controller revokes it
        self.offset = 300.0
        self.pump(lambda: self.controller.db.query("SELECT state FROM machine_certificates WHERE job_id=?", (job["job_id"],))[0]["state"] == "REVOKED", seconds=30, message="the certificate to be revoked")

    def test_the_pods_job_is_restricted_and_holds_no_credential_and_no_secret_exists(self) -> None:
        self.make_ready_cluster()
        task_id = self.plan_step("kube-restricted")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM pod_job_tokens t JOIN worker_jobs j ON j.job_id=t.job_id WHERE j.task_id=?", (task_id,)) != [], message="the step's Job to be made")
        job = self.job_for(task_id)
        name = self.token_for(job["job_id"])["job_name"]
        seen = [item for item in self.kube.history["jobs"] if item[2]["metadata"]["name"] == name]
        manifest = seen[0][2]
        pod = manifest["spec"]["template"]["spec"]
        self.assertIs(False, pod["automountServiceAccountToken"])
        self.assertIs(False, pod["hostUsers"])
        self.assertNotIn("secret", json.dumps(manifest).lower().replace("secretless", ""))
        self.assertEqual(job["job_id"], manifest["metadata"]["annotations"]["forgecommand-job-id"])
        self.assertEqual("fc-job-", name[:7])

    def test_a_new_configuration_version_makes_the_cluster_undispatchable_until_its_check_and_test_job_pass_again(self) -> None:
        self.make_ready_cluster()
        self.assertTrue(self.controller.clusters.standing(CLUSTER)["ready"])
        body = self.config_body(active_deadline_seconds=1800)
        changed = self.controller.cluster_change(CLUSTER, json.dumps(body), actor="admin", reason="a shorter deadline")
        self.assertEqual((2, True), (changed["version"], changed["changed"]))
        standing = self.controller.clusters.standing(CLUSTER)
        self.assertFalse(standing["ready"])
        self.assertIn("has not passed its check", " ".join(standing["reasons"]))
        self.controller.reconcile_worker_machines()
        capabilities = self.controller.db.query("SELECT availability,dispatchable FROM worker_capabilities WHERE machine_id=?", (CLUSTER,))
        self.assertTrue(capabilities and all(row["availability"] == "UNAVAILABLE" and row["dispatchable"] == 0 for row in capabilities), "no step is routed to it")
        self.apply_policy()
        self.assertTrue(self.check_cluster()["passed"])
        self.assertFalse(self.controller.clusters.standing(CLUSTER)["ready"], "the check alone is not enough: its test job has to pass too")
        self.pump(lambda: self.controller.clusters.standing(CLUSTER)["ready"], seconds=120, message="the new version's test job to pass")
        self.assertEqual(2, self.controller.clusters.latest(CLUSTER, "TEST")["config_version"])
        self.pump(lambda: any(row["dispatchable"] for row in self.controller.db.query("SELECT dispatchable FROM worker_capabilities WHERE machine_id=?", (CLUSTER,))), seconds=30,
                  message="the cluster to be dispatchable again")

    def test_a_change_of_isolation_after_approval_is_refused(self) -> None:
        self.make_ready_cluster()
        with self.assertRaises(Exception) as caught:
            self.controller.cluster_change(CLUSTER, self.config_text(isolation="pod-only"), actor="admin", reason="x")
        self.assertIn("revoke it and add it again", str(caught.exception))

    def test_the_same_configuration_again_changes_nothing(self) -> None:
        self.add_cluster()
        again = self.controller.cluster_change(CLUSTER, self.config_text(), actor="admin", reason="same")
        self.assertEqual((1, False), (again["version"], again["changed"]))


class ProbeVerifiesTlsTests(TlsWorld):
    """The probe pod makes the verified TLS handshake a step's relay makes, to each TLS model server, and sends it no request; the check fails a server that is not verified."""

    def probe(self, tls: dict, *, drop: tuple[str, ...] = ()) -> tuple[dict, dict]:
        """Run the probe pod's code on the environment of the real probe Job; returns (the probe's result line, the Model servers finding)."""
        with socket.socket() as spare:
            spare.bind(("127.0.0.1", 0))
            unused_port = spare.getsockname()[1]          # nothing listens there: the listener check fails quickly and is not what this test is about
        config = cluster_config(tls, controller_port=unused_port)
        job = build_probe_job(config, "example-cluster", "nonce-1", fingerprint="f" * 64)
        container = job["spec"]["template"]["spec"]["containers"][0]
        environ = {item["name"]: item["value"] for item in container["env"] if "value" in item} | {"FORGECOMMAND_POD_NAME": "probe-pod", "FORGECOMMAND_POD_UID": "uid-1",
                                                                                                    "FORGECOMMAND_POD_ROOT": str(self.directory / "pod")}
        targets = json.loads(environ["FORGECOMMAND_POD_PROBE_TARGETS"])
        for key in drop:
            targets.pop(key)
        environ["FORGECOMMAND_POD_PROBE_TARGETS"] = json.dumps(targets)
        lines: list[str] = []
        seams = PodSeams(reachable=lambda host, port, timeout: (host, port) == (ADDRESS, PORT), connector=self.connector, tripwire_wait=0.05, nameservers=lambda: [], say=lambda text: None, emit=lines.append)
        self.assertEqual(0, run_probe(environ, seams=seams))
        result = json.loads(lines[0].removeprefix(PROBE_RESULT_MARKER))
        return result, self.judge(config, result)

    def judge(self, config, result: dict) -> dict:
        stored = SimpleNamespace(config=config)
        findings = ClusterChecker(None, None)._judge_probe(stored, {"created": True, "result": result, "image_id": config.body["image"]})     # type: ignore[arg-type]
        return next(item for item in findings if item["name"] == "Model servers")

    def test_the_certificate_the_cluster_pins_is_verified_and_the_check_passes(self) -> None:
        leaf = Authority("Example Model CA").issue("model", ips=(ADDRESS,))
        server = self.serve(leaf)
        result, finding = self.probe(pin_of(leaf))
        self.assertEqual([{"name": "example-model", "reachable": True, "tls": True, "verified": True, "reason": "the server's certificate was verified"}], result["models"])
        self.assertTrue(finding["ok"], finding)
        self.assertIn("certificate was verified", finding["words"])
        self.assert_nothing_sent(server)           # the handshake only: no request of any kind

    def test_a_certificate_from_the_authority_the_cluster_trusts_is_verified(self) -> None:
        authority = Authority("Example Model CA")
        self.serve(authority.issue("model", ips=(ADDRESS,)))
        result, finding = self.probe(anchor_of(authority))
        self.assertTrue(result["models"][0]["verified"])
        self.assertTrue(finding["ok"], finding)

    def test_a_server_that_is_not_verified_fails_the_check_in_plain_words_and_is_sent_nothing(self) -> None:
        authority = Authority("Example Model CA")
        wrong_leaf = authority.issue("model", ips=("10.42.0.77",))
        cases = {"a different certificate": (pin_of(authority.issue("model", ips=(ADDRESS,))), authority.issue("model", ips=(ADDRESS,)), {}),
                 "a certificate for another address": (pin_of(wrong_leaf), wrong_leaf, {}),
                 "plain HTTP on the https port": (pin_of(authority.issue("model", ips=(ADDRESS,))), None, {"plain": True})}
        for label, (tls, leaf, options) in cases.items():
            with self.subTest(label):
                server = self.serve(leaf, **options)
                result, finding = self.probe(tls)
                self.assertIs(False, result["models"][0]["verified"])
                self.assertTrue(result["models"][0]["reason"])
                self.assertFalse(finding["ok"])
                self.assertIn("example-model", finding["words"])
                self.assertIn("could not verify its TLS certificate", finding["words"])
                self.assertIn("pin_sha256 or ca_pem_sha256", finding["fix"])
                self.assert_nothing_sent(server)

    def test_a_pod_that_was_given_no_certificates_to_trust_verifies_nothing_and_says_why(self) -> None:
        leaf = Authority("Example Model CA").issue("model", ips=(ADDRESS,))
        server = self.serve(leaf)
        for dropped in (("inference_trust",), ("inference_network_policy",)):
            with self.subTest(dropped):
                result, finding = self.probe(pin_of(leaf), drop=dropped)
                self.assertIs(False, result["models"][0]["verified"])
                self.assertTrue(result["models"][0]["reason"])
                self.assertFalse(finding["ok"])
        self.assert_nothing_sent(server)

    def test_a_result_that_does_not_say_verified_fails_closed(self) -> None:
        leaf = Authority("Example Model CA").issue("model", ips=(ADDRESS,))
        self.serve(leaf)
        result, finding = self.probe(pin_of(leaf))
        self.assertTrue(finding["ok"])
        del result["models"][0]["verified"]                    # an older probe image, or one that was changed
        self.assertFalse(self.judge(cluster_config(pin_of(leaf)), result)["ok"])
        result["models"][0]["verified"] = "yes"
        self.assertFalse(self.judge(cluster_config(pin_of(leaf)), result)["ok"])
        self.assertFalse(self.judge(cluster_config(pin_of(leaf)), {**result, "models": [{"name": "example-model", "reachable": True}]})["ok"])

    def test_a_plain_endpoint_is_judged_by_reachability_alone_and_its_probe_carries_no_tls_material(self) -> None:
        config = parse_config(json.loads(json.dumps(EXAMPLE)) | {"image": IMAGE})
        job = build_probe_job(config, "example-cluster", "nonce-1", fingerprint="f" * 64)
        env = {item["name"]: item.get("value") for item in job["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual({"models": [{"name": "example-model", "address": "10.0.0.20", "port": 8000}]}, json.loads(env["FORGECOMMAND_POD_PROBE_TARGETS"]))
        self.assertTrue(self.judge(config, {"models": [{"name": "example-model", "reachable": True}]})["ok"])
        self.assertFalse(self.judge(config, {"models": [{"name": "example-model", "reachable": False}]})["ok"])


if __name__ == "__main__":
    unittest.main()
