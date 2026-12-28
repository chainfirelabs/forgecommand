"""Stage 18b: the manifests ForgeCommand asks a cluster for are pure functions of the configuration, each with a golden file; a pod holds no Kubernetes credential and no Secret is made;
the network policy lets a pod reach only the declared model servers and the controller; the permissions printed are exactly the ones needed and nothing else."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from forgecommand import kube_config, kube_pod_spec as spec
from forgecommand.kube_config import EXAMPLE, parse_config

GOLDEN = Path(__file__).with_name("golden_kube")
BASE = {key: value for key, value in copy.deepcopy(EXAMPLE).items() if key != "insecure_network"} | {"image": "registry.example.test/forgecommand-worker@sha256:" + "b" * 64}   # as stored before insecure_network: the goldens carry its digest
FINGERPRINT = "f" * 64


def golden(name: str):
    return json.loads((GOLDEN / f"{name}.json").read_text(encoding="utf-8"))


class GoldenTests(unittest.TestCase):
    def test_the_job_of_a_sandbox_cluster(self) -> None:
        job = spec.build_job(parse_config(BASE), "example-cluster", "job-1", token="TOKEN", fingerprint=FINGERPRINT)
        self.assertEqual(golden("job_sandbox"), job)

    def test_the_job_of_a_pod_only_cluster_differs_only_in_the_user_namespace_and_its_word(self) -> None:
        sandbox = spec.build_job(parse_config(BASE), "example-cluster", "job-1", token="TOKEN", fingerprint=FINGERPRINT)
        pod_only = spec.build_job(parse_config(BASE | {"isolation": "pod-only"}), "example-cluster", "job-1", token="TOKEN", fingerprint=FINGERPRINT)
        self.assertEqual(golden("job_pod_only"), pod_only)
        self.assertIs(False, sandbox["spec"]["template"]["spec"]["hostUsers"])
        self.assertNotIn("hostUsers", pod_only["spec"]["template"]["spec"])
        sandbox_pod = copy.deepcopy(sandbox["spec"]["template"]["spec"])
        pod_only_pod = copy.deepcopy(pod_only["spec"]["template"]["spec"])
        del sandbox_pod["hostUsers"]
        del sandbox_pod["containers"][0]["securityContext"]["procMount"]
        self.assertEqual("Localhost", sandbox_pod["securityContext"]["seccompProfile"]["type"])         # RC-S5d: the sandbox pod runs under the check profile
        for pod in (sandbox_pod["securityContext"], sandbox_pod["containers"][0]["securityContext"]):
            pod["seccompProfile"] = {"type": "RuntimeDefault"}
        for pod in (sandbox_pod, pod_only_pod):
            for item in pod["containers"][0]["env"]:
                if item["name"] == "FORGECOMMAND_POD_ISOLATION":
                    item["value"] = "x"
        self.assertEqual(sandbox_pod, pod_only_pod)

    def test_the_probe_pod(self) -> None:
        self.assertEqual(golden("probe"), spec.build_probe_job(parse_config(BASE), "example-cluster", "nonce-1", fingerprint=FINGERPRINT))

    def test_the_network_policy(self) -> None:
        self.assertEqual(golden("policy"), spec.build_network_policy(parse_config(BASE), "example-cluster"))

    def test_the_role(self) -> None:
        self.assertEqual(golden("rbac"), spec.build_rbac("example-namespace", "forgecommand-controller"))


class JobSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.job = spec.build_job(parse_config(BASE), "example-cluster", "job-1", token="TOKEN-VALUE", fingerprint=FINGERPRINT)
        self.pod = self.job["spec"]["template"]["spec"]
        self.container = self.pod["containers"][0]

    def test_one_job_per_step_with_a_deterministic_name_and_no_retries(self) -> None:
        again = spec.build_job(parse_config(BASE), "example-cluster", "job-1", token="OTHER", fingerprint=FINGERPRINT)
        self.assertEqual(self.job["metadata"]["name"], again["metadata"]["name"], "a retried launch finds the same Job")
        self.assertNotEqual(self.job["metadata"]["name"], spec.build_job(parse_config(BASE), "example-cluster", "job-2", token="x", fingerprint=FINGERPRINT)["metadata"]["name"])
        self.assertLessEqual(len(self.job["metadata"]["name"]), 63)
        job_spec = self.job["spec"]
        self.assertEqual((0, 1, 1, 3600, 600), (job_spec["backoffLimit"], job_spec["completions"], job_spec["parallelism"], job_spec["activeDeadlineSeconds"], job_spec["ttlSecondsAfterFinished"]))
        self.assertEqual("Never", self.pod["restartPolicy"])
        self.assertEqual("job-1", self.job["metadata"]["annotations"][spec.ANNOTATION_JOB])
        self.assertEqual("agent", self.job["metadata"]["labels"][spec.LABEL_ROLE])

    def test_a_pod_holds_no_kubernetes_credential_and_no_secret_is_made_or_mounted(self) -> None:
        self.assertIs(False, self.pod["automountServiceAccountToken"])
        self.assertNotIn("serviceAccountName", self.pod)
        text = json.dumps(self.job)
        for forbidden in ("secretKeyRef", "\"secret\"", "secretName", "imagePullSecrets", "projected", "serviceAccountToken", "kind\": \"Secret"):
            self.assertNotIn(forbidden, text)
        self.assertEqual(["snapshots", "tmp", "work"], sorted(volume["name"] for volume in self.pod["volumes"]), "only the work, tmp and snapshot volumes")
        self.assertTrue(all("emptyDir" in volume for volume in self.pod["volumes"]))

    def test_the_pod_is_restricted(self) -> None:
        context = self.container["securityContext"]
        self.assertEqual((False, False, True, True), (context["allowPrivilegeEscalation"], context["privileged"], context["readOnlyRootFilesystem"], context["runAsNonRoot"]))
        self.assertEqual({"drop": ["ALL"]}, context["capabilities"])
        self.assertEqual({"type": "Localhost", "localhostProfile": spec.SANDBOX_PROFILE}, context["seccompProfile"])      # (a sandbox cluster: RC-S5d)
        self.assertEqual((False, False, False, False, False), (self.pod["hostNetwork"], self.pod["hostPID"], self.pod["hostIPC"], self.pod["shareProcessNamespace"], self.pod["enableServiceLinks"]))
        self.assertGreater(self.container["securityContext"]["runAsUser"], 0)
        self.assertEqual({"cpu", "memory"}, set(self.container["resources"]["limits"]))

    def test_the_work_volume_is_limited_and_tmp_is_memory_backed(self) -> None:
        work = next(volume for volume in self.pod["volumes"] if volume["name"] == "work")
        tmp = next(volume for volume in self.pod["volumes"] if volume["name"] == "tmp")
        self.assertEqual({"sizeLimit": "2Gi"}, work["emptyDir"])
        self.assertEqual({"medium": "Memory", "sizeLimit": "64Mi"}, tmp["emptyDir"])

    def test_the_pods_name_and_uid_come_from_the_downward_api_and_the_token_is_only_in_the_environment(self) -> None:
        env = {item["name"]: item for item in self.container["env"]}
        self.assertEqual("metadata.name", env["FORGECOMMAND_POD_NAME"]["valueFrom"]["fieldRef"]["fieldPath"])
        self.assertEqual("metadata.uid", env["FORGECOMMAND_POD_UID"]["valueFrom"]["fieldRef"]["fieldPath"])
        self.assertEqual("TOKEN-VALUE", env["FORGECOMMAND_POD_TOKEN"]["value"])
        self.assertEqual(1, json.dumps(self.job).count("TOKEN-VALUE"), "the token appears once, in the container's environment")
        self.assertEqual(FINGERPRINT, env["FORGECOMMAND_POD_AUTHORITY_FINGERPRINT"]["value"])

    def test_the_image_is_the_pinned_one_and_never_pulled_by_tag(self) -> None:
        self.assertEqual(BASE["image"], self.container["image"])
        self.assertEqual("IfNotPresent", self.container["imagePullPolicy"])

    def test_no_workstation_or_product_assumption_is_in_a_manifest(self) -> None:
        text = json.dumps([self.job, spec.build_network_policy(parse_config(BASE), "example-cluster")])
        for word in ("opus", "sonnet", "haiku", "claude", "codex", "qwen", "example-family"):
            self.assertNotIn(word, text.lower())


class NetworkPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = parse_config(BASE)
        self.policy = spec.build_network_policy(self.config, "example-cluster")

    def test_egress_is_only_to_the_controller_and_the_declared_model_servers_by_address_and_port(self) -> None:
        destinations = sorted((rule["to"][0]["ipBlock"]["cidr"], rule["ports"][0]["port"]) for rule in self.policy["spec"]["egress"])
        self.assertEqual([("10.0.0.10/32", 9443), ("10.0.0.20/32", 8000)], destinations)
        self.assertEqual([], self.policy["spec"]["ingress"], "nothing may reach a pod")
        self.assertEqual(["Egress", "Ingress"], sorted(self.policy["spec"]["policyTypes"]))
        self.assertTrue(all(len(rule["to"]) == 1 and set(rule["to"][0]) == {"ipBlock"} for rule in self.policy["spec"]["egress"]), "no namespace, pod or name selector, so no name lookup and no cluster API")

    def test_the_policy_digest_is_its_effect_not_its_labels_or_order(self) -> None:
        digest = spec.policy_spec_digest(self.policy)
        reordered = copy.deepcopy(self.policy)
        reordered["spec"]["egress"].reverse()
        reordered["metadata"]["labels"]["added"] = "label"
        self.assertEqual(digest, spec.policy_spec_digest(reordered))
        wider = copy.deepcopy(self.policy)
        wider["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]})
        self.assertNotEqual(digest, spec.policy_spec_digest(wider))
        other_port = copy.deepcopy(self.policy)
        other_port["spec"]["egress"][0]["ports"][0]["port"] = 22
        self.assertNotEqual(digest, spec.policy_spec_digest(other_port))

    def test_which_policies_select_the_worker_pods(self) -> None:
        self.assertTrue(spec.selects_worker_pods(self.policy, "example-cluster"))
        self.assertFalse(spec.selects_worker_pods(self.policy, "another-cluster"))
        everything = {"spec": {"podSelector": {}}}
        self.assertTrue(spec.selects_worker_pods(everything, "example-cluster"))
        self.assertFalse(spec.selects_worker_pods({"spec": {"podSelector": {"matchLabels": {"app": "something-else"}}}}, "example-cluster"))
        self.assertTrue(spec.selects_worker_pods({"spec": {"podSelector": {"matchExpressions": [{"key": "forgecommand-role", "operator": "In", "values": ["agent"]}]}}}, "example-cluster"))
        # (a probe pod has the role "probe": "every role but agent" selects it, so the role is satisfiable by some worker pod whatever the selector says about it)
        self.assertTrue(spec.selects_worker_pods({"spec": {"podSelector": {"matchExpressions": [{"key": "forgecommand-role", "operator": "NotIn", "values": ["agent"]}]}}}, "example-cluster"))
        self.assertFalse(spec.selects_worker_pods({"spec": {"podSelector": {"matchExpressions": [{"key": "forgecommand-role", "operator": "DoesNotExist"}]}}}, "example-cluster"),
                         "every worker pod has a role")

    def test_a_selector_cannot_hide_from_the_check_by_naming_the_job_label(self) -> None:
        """B-K2: the check used to test a selector against one invented job, so 'every job except that one' (or 'this job hash') selected the real pods and was judged not to."""
        for expression in ({"key": "forgecommand-job", "operator": "NotIn", "values": [spec.job_hash("x")]}, {"key": "forgecommand-job", "operator": "In", "values": [spec.job_hash("a-real-job")]},
                           {"key": "forgecommand-job", "operator": "Exists"}, {"key": "forgecommand-job", "operator": "NotIn", "values": ["anything"]}):
            with self.subTest(expression):
                self.assertTrue(spec.selects_worker_pods({"spec": {"podSelector": {"matchExpressions": [expression]}}}, "example-cluster"))
        self.assertTrue(spec.selects_worker_pods({"spec": {"podSelector": {"matchLabels": {"forgecommand-job": spec.job_hash("a-real-job"), "forgecommand-cluster": "example-cluster"}}}}, "example-cluster"))
        self.assertFalse(spec.selects_worker_pods({"spec": {"podSelector": {"matchLabels": {"forgecommand-job": spec.job_hash("a-real-job"), "forgecommand-cluster": "another-cluster"}}}}, "example-cluster"),
                         "a different cluster's pods are still not this cluster's")
        self.assertFalse(spec.selects_worker_pods({"spec": {"podSelector": {"matchExpressions": [{"key": "app.kubernetes.io/name", "operator": "NotIn", "values": ["forgecommand-agent"]}]}}}, "example-cluster"))

    def test_any_policy_with_ingress_or_egress_rules_can_allow_traffic_and_only_a_pure_deny_cannot(self) -> None:
        self.assertTrue(spec.grants_traffic({"spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{}]}}), "ingress [{}] allows everything in")
        self.assertTrue(spec.grants_traffic({"spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{}]}}))
        self.assertFalse(spec.grants_traffic({"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}))
        self.assertFalse(spec.grants_traffic({"spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": []}}))

    def test_only_a_policy_with_egress_rules_can_allow_anything(self) -> None:
        self.assertTrue(spec.grants_egress(self.policy))
        self.assertFalse(spec.grants_egress({"spec": {"podSelector": {}, "policyTypes": ["Egress"]}}), "a default-deny policy only denies")
        self.assertFalse(spec.grants_egress({"spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": []}}))

    def test_policy_names_of_long_cluster_ids_do_not_collide_and_never_end_in_a_dash(self) -> None:
        first, second = spec.policy_name("a" * 60 + "-one"), spec.policy_name("a" * 60 + "-two")
        self.assertNotEqual(first, second)
        for name in (first, second, spec.policy_name("a" * 52 + "-")):
            self.assertLessEqual(len(name), 63)
            self.assertFalse(name.endswith("-"))
            self.assertRegex(name, r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
        self.assertEqual("fc-egress-example-cluster", spec.policy_name("example-cluster"), "a short id keeps its readable name")

    def test_the_policy_names_are_short_enough_for_any_cluster_id(self) -> None:
        self.assertLessEqual(len(spec.policy_name("a" * 63)), 63)


class RoleTests(unittest.TestCase):
    def test_the_permissions_are_exactly_the_ones_the_contract_names_and_nothing_else(self) -> None:
        expected = {("batch", "jobs", verb) for verb in ("create", "get", "list", "watch", "delete")} | {("", "pods", verb) for verb in ("get", "list", "watch")} | {("", "pods/log", "get")} \
            | {("", "events", verb) for verb in ("list", "watch")} | {("networking.k8s.io", "networkpolicies", verb) for verb in ("get", "list")}
        self.assertEqual(expected, set(spec.REQUIRED_PERMISSIONS))
        granted = set()
        for rule in spec.build_rbac("example-namespace", "forgecommand-controller")[0]["rules"]:
            for group in rule["apiGroups"]:
                for resource in rule["resources"]:
                    for verb in rule["verbs"]:
                        granted.add((group, resource, verb))
        self.assertEqual(expected, granted)

    def test_no_secrets_no_namespaces_no_role_changes_and_no_exec(self) -> None:
        text = json.dumps(spec.build_rbac("example-namespace", "forgecommand-controller"))
        for forbidden in ("secrets", "namespaces", "\"roles\"", "rolebindings", "pods/exec", "pods/portforward", "pods/attach", "\"*\"", "clusterroles", "serviceaccounts", "networkpolicies\"], \"verbs\": [\"create"):
            self.assertNotIn(forbidden, text)
        self.assertEqual({"Role", "RoleBinding"}, {item["kind"] for item in spec.build_rbac("example-namespace", "forgecommand-controller")})

    def test_the_binding_can_name_a_user_instead_of_a_service_account(self) -> None:
        binding = spec.build_rbac("example-namespace", "example-user", subject_kind="User")[1]
        self.assertEqual([{"kind": "User", "name": "example-user", "apiGroup": "rbac.authorization.k8s.io"}], binding["subjects"])
        account = spec.build_rbac("example-namespace", "example-account", subject_namespace="other-namespace")[1]
        self.assertEqual([{"kind": "ServiceAccount", "name": "example-account", "namespace": "other-namespace"}], account["subjects"])

    def test_the_check_jobs_permissions_are_a_separate_unchanged_list(self) -> None:
        from forgecommand import check_jobs
        self.assertEqual(8, len(check_jobs.REQUIRED_PERMISSIONS))


if __name__ == "__main__":
    unittest.main()
