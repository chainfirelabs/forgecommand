"""RC-S5d: on a sandbox cluster the step pod gets the controller container's settings (the Localhost check profile and an unmasked /proc, beside hostUsers false).
A pod-only cluster keeps the old pod exactly.  The returned-pod check compares the new settings, the kind node step remounts a read-only /sys, and a pod the node
refuses for the profile or /proc names the node setup step."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import kube_pod_spec as spec
from forgecommand import setup_kubernetes as sk
from forgecommand import setup_kubernetes_nodes as nodes
from forgecommand.kube_adapter import KubeAdapter, node_setup_cause, pod_spec_problem
from forgecommand.kube_config import EXAMPLE, parse_config

GOLDEN = Path(__file__).with_name("golden_kube")
BASE = {key: value for key, value in copy.deepcopy(EXAMPLE).items() if key != "insecure_network"} | {"image": "registry.example.test/forgecommand-worker@sha256:" + "b" * 64}
FINGERPRINT = "f" * 64
OLD_CONTAINER = {"allowPrivilegeEscalation": False, "privileged": False, "readOnlyRootFilesystem": True, "runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
                 "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}}
OLD_POD = {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}}
LOCALHOST = {"type": "Localhost", "localhostProfile": "forgecommand/check-sandbox.json"}


def pod_of(**changes) -> dict:
    return spec.build_job(parse_config(BASE | changes), "example-cluster", "job-1", token="t", fingerprint=FINGERPRINT)["spec"]["template"]["spec"]


class SandboxShapeTests(unittest.TestCase):
    def test_a_sandbox_pod_gets_the_check_profile_and_an_unmasked_proc_and_keeps_everything_else(self) -> None:
        pod = pod_of()
        self.assertEqual(OLD_CONTAINER | {"seccompProfile": LOCALHOST, "procMount": "Unmasked"}, pod["containers"][0]["securityContext"])
        self.assertEqual(OLD_POD | {"seccompProfile": LOCALHOST}, pod["securityContext"])
        self.assertIs(False, pod["hostUsers"])
        for key in ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace", "automountServiceAccountToken", "enableServiceLinks"):
            self.assertIs(False, pod[key], key)

    def test_the_probe_pod_of_a_sandbox_cluster_gets_the_same_settings(self) -> None:
        probe = spec.build_probe_job(parse_config(BASE), "example-cluster", "nonce-1", fingerprint=FINGERPRINT)["spec"]["template"]["spec"]
        self.assertEqual(LOCALHOST, probe["containers"][0]["securityContext"]["seccompProfile"])
        self.assertEqual("Unmasked", probe["containers"][0]["securityContext"]["procMount"])

    def test_a_pod_only_pod_is_the_old_pod_exactly(self) -> None:
        pod = pod_of(isolation="pod-only")
        self.assertEqual(OLD_CONTAINER, pod["containers"][0]["securityContext"])
        self.assertEqual(OLD_POD, pod["securityContext"])
        self.assertNotIn("hostUsers", pod)
        job = spec.build_job(parse_config(BASE | {"isolation": "pod-only"}), "example-cluster", "job-1", token="TOKEN", fingerprint=FINGERPRINT)
        self.assertEqual(json.loads((GOLDEN / "job_pod_only.json").read_text(encoding="utf-8")), job)

    def test_the_profile_name_is_written_once(self) -> None:
        self.assertIs(spec.SANDBOX_PROFILE, sk.SANDBOX_PROFILE)
        self.assertEqual(LOCALHOST["localhostProfile"], spec.SANDBOX_PROFILE)


class ReturnedPodTests(unittest.TestCase):
    def test_the_sandbox_pod_as_asked_is_accepted(self) -> None:
        wanted = pod_of()
        self.assertIsNone(pod_spec_problem(copy.deepcopy(wanted), wanted))

    def test_the_default_proc_mount_a_cluster_fills_in_on_a_pod_only_pod_is_accepted(self) -> None:
        wanted = pod_of(isolation="pod-only")
        observed = copy.deepcopy(wanted)
        observed["containers"][0]["securityContext"]["procMount"] = "Default"
        self.assertIsNone(pod_spec_problem(observed, wanted))

    def test_a_changed_profile_a_missing_proc_mount_or_an_extra_setting_is_refused(self) -> None:
        wanted = pod_of()
        cases = {
            "seccompProfile": lambda pod: pod["containers"][0]["securityContext"].update(seccompProfile={"type": "RuntimeDefault"}),
            "seccompProfile ": lambda pod: pod["containers"][0]["securityContext"].update(seccompProfile={"type": "Localhost", "localhostProfile": "other/profile.json"}),
            "procMount": lambda pod: pod["containers"][0]["securityContext"].pop("procMount"),
            "procMount ": lambda pod: pod["containers"][0]["securityContext"].update(procMount="Default"),
            "pod seccompProfile": lambda pod: pod["securityContext"].update(seccompProfile={"type": "Unconfined"}),
            "appArmorProfile": lambda pod: pod["containers"][0]["securityContext"].update(appArmorProfile={"type": "Unconfined"}),
        }
        for name, change in cases.items():
            with self.subTest(name):
                observed = copy.deepcopy(wanted)
                change(observed)
                self.assertIn(name.strip(), pod_spec_problem(observed, wanted) or "")

    def test_an_unmasked_proc_on_a_pod_only_pod_is_refused(self) -> None:
        wanted = pod_of(isolation="pod-only")
        observed = copy.deepcopy(wanted)
        observed["containers"][0]["securityContext"]["procMount"] = "Unmasked"
        self.assertIn("procMount", pod_spec_problem(observed, wanted) or "")


class NodeCauseTests(unittest.TestCase):
    PROFILE_MISSING = 'Error: failed to generate seccomp spec opts: cannot load seccomp profile "/var/lib/kubelet/seccomp/forgecommand/check-sandbox.json": no such file or directory'
    SYSFS_REFUSED = "failed to create containerd task: mount sysfs to rootfs: operation not permitted"

    def test_a_refused_profile_or_proc_names_the_node_setup_step(self) -> None:
        for text in (self.PROFILE_MISSING, self.SYSFS_REFUSED, "procMount Unmasked is not allowed"):
            with self.subTest(text):
                cause = node_setup_cause([text])
                self.assertIn(sk.NODE_PROFILE_STEP, cause)
                self.assertIn(sk.KUBERNETES_COMMAND, cause)

    def test_other_words_get_no_node_cause(self) -> None:
        self.assertEqual("", node_setup_cause(["Back-off pulling image", None, ""]))

    def stub(self, pod: dict | None, event: dict | None) -> SimpleNamespace:
        def query(sql: str, _args: tuple) -> list[dict]:
            if "cluster_pods" in sql:
                return [pod] if pod else []
            return [event] if event else []
        return SimpleNamespace(db=SimpleNamespace(query=query))

    def test_a_sandbox_step_whose_pod_the_node_refused_says_so(self) -> None:
        pod = {"phase": "Pending", "reason": "CreateContainerError", "message": self.PROFILE_MISSING}
        words = KubeAdapter._cluster_words(self.stub(pod, None), "example-cluster", "fc-job-1", 300, sandbox=True)
        self.assertIn(sk.NODE_PROFILE_STEP, words)
        words = KubeAdapter._cluster_words(self.stub(None, {"reason": "Failed", "message": self.SYSFS_REFUSED}), "example-cluster", "fc-job-1", 300, sandbox=True)
        self.assertIn(sk.NODE_PROFILE_STEP, words)

    def test_a_pod_only_step_keeps_the_old_words(self) -> None:
        pod = {"phase": "Pending", "reason": "CreateContainerError", "message": self.PROFILE_MISSING}
        words = KubeAdapter._cluster_words(self.stub(pod, None), "example-cluster", "fc-job-1", 300)
        self.assertNotIn(sk.NODE_PROFILE_STEP, words)
        self.assertIn("stayed Pending", words)


SYS_RO = "23 28 0:22 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro\n"
SYS_RW = "23 28 0:22 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw\n"
DMI = "/sys/devices/virtual/dmi/id"


class NodePlanTests(unittest.TestCase):
    def test_a_read_only_sys_is_seen_and_the_last_sys_line_wins(self) -> None:
        self.assertTrue(nodes.sys_read_only(SYS_RO))
        self.assertFalse(nodes.sys_read_only(SYS_RW))
        self.assertFalse(nodes.sys_read_only(SYS_RO + SYS_RW))
        self.assertFalse(nodes.sys_read_only("22 28 0:21 / /proc ro - proc proc rw\n"))

    def test_a_node_with_a_read_only_sys_is_not_ready(self) -> None:
        self.assertFalse(nodes._Node("n", True, [], sys_read_only=True).ready)
        self.assertTrue(nodes._Node("n", True, []).ready)

    def test_the_plan_remounts_sys_after_the_dmi_unmounts_only_where_it_is_read_only(self) -> None:
        source = Path("/example/profile.json")
        plan = nodes._plan("docker", source, [nodes._Node("a", False, [DMI + "/product_uuid"], sys_read_only=True), nodes._Node("b", True, [])])
        self.assertEqual([["docker", "exec", "a", "mkdir", "-p", nodes.NODE_PROFILE_DIR], ["docker", "cp", str(source), f"a:{nodes.NODE_PROFILE_PATH}"],
                          ["docker", "exec", "a", "umount", DMI + "/product_uuid"], ["docker", "exec", "a", "mount", "-o", "remount,rw,nosuid,nodev,noexec", "/sys"],
                          ["docker", "exec", "b", "mkdir", "-p", nodes.NODE_PROFILE_DIR], ["docker", "cp", str(source), f"b:{nodes.NODE_PROFILE_PATH}"]], plan)

    def test_the_inspection_reads_the_sys_mount(self) -> None:
        mountinfo = "22 28 0:21 / /proc rw - proc proc rw\n" + SYS_RO
        answers = {"cat": (0, mountinfo, ""), "sha256sum": (1, "", "missing")}
        cluster = SimpleNamespace(run=lambda argv: answers[argv[3]])
        with patch.object(nodes, "dmi_mount_points", return_value=[]):
            node = nodes._inspect(cluster, "docker", "n", "0" * 64)
        self.assertTrue(node.sys_read_only)


if __name__ == "__main__":
    unittest.main()
