"""RC-S5 proof on the pod path: a step that reads a skill file runs in a worker pod of a managed cluster.

The cluster is the fake one in tests/fake_kube.py, and each pod it starts runs the real pod code (``run_pod``) in this process: it redeems its one-use token, reports its features, takes
the skills input, places the files read-only in its working copy, and the stand-in agent reads one of them.  The controller's result check then says VERIFIED.  A second step whose skill
files arrive altered is stopped by the pod and counted on the controller as a skills mismatch.

What this module proves: the managed skills pod path, which is the pod that gets its own user namespace, redeems a token, takes the skills input and runs the agent.  The first classes prove it against the fake cluster.
No real image or kind cluster is used in those.  The last class in this file runs the same three tests in real pods on a kind cluster.  It skips, with a reason that names what is missing, unless
FORGECOMMAND_KIND_TESTS=1, kind, docker and kubectl are on the path and FORGECOMMAND_KIND_IMAGE is set.  It also skips when the kind node mounts /sys read-only: such a node cannot run pods with their own
user namespace.  That is a known limit of this proof's cluster, not of the product.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from forgecommand import skills_flag
from forgecommand.kube_api import KubernetesApi
from forgecommand.kube_config import ClusterConfig
from forgecommand.kube_pod_spec import build_network_policy
from forgecommand.worker_listener import WorkerListener
from forgecommand.settings_store import SKILL_ASSIGNMENTS, SKILLS_REGISTRY, SettingsStore
from forgecommand.skill_store import SkillStore
from tests import worker_e2e
from tests.kube_world import CLUSTER, KubeWorld, setUpModule  # noqa: F401
from tests.test_rc_s4_skills_proof import READS_THE_SKILL, CHANGED, NEEDS, SKILL_FILES, SKILL_ID, SKILL_TITLE
from tests.test_skill_loading import OWNER
from tests.worker_e2e import AGENT_SOURCE, FakeModelServer

KIND_ENABLED = os.environ.get("FORGECOMMAND_KIND_TESTS") == "1"
KIND_TOOLS = bool(shutil.which("kind") and shutil.which("docker") and shutil.which("kubectl"))


def kind_skip_reason() -> str:
    """Name each thing the kind proof is missing, so a skipped run says which one to supply."""
    missing = []
    if not KIND_ENABLED:
        missing.append("FORGECOMMAND_KIND_TESTS=1 is not set")
    absent = [name for name in ("kind", "docker", "kubectl") if not shutil.which(name)]
    if absent:
        missing.append(" and ".join(absent) + " not on the path")
    if not os.environ.get("FORGECOMMAND_KIND_IMAGE"):
        missing.append("FORGECOMMAND_KIND_IMAGE is not set (it names an image built from this tree that holds the skills worker code)")
    found = "; ".join(missing) if missing else "nothing is missing"
    return "the kind proof is skipped: " + found + ". " + KIND_NODE_NOTE


KIND_NODE_NOTE = ("The proof also needs a kind node that can run pods with their own user namespace; a node that cannot (its /sys is mounted read-only) "
                  "is a limit of this proof's cluster, not of the product, and the test then skips with that reason.")
NODE_LIMIT_SKIP_REASON = ("the kind node cannot run pods with their own user namespace: its /sys is mounted read-only, so the kernel refuses a new sysfs "
                          "and the pod would stay in ContainerCreating. This is a limit of the proof's cluster, not of the product. Remount it read-write "
                          "with the command in the class docstring and run again")
KIND_SKIP_REASON = kind_skip_reason()


def node_sys_is_read_only(mounts_text: str) -> bool:
    """True when the node's mount table lists /sys with the read-only option."""
    for line in mounts_text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "/sys":
            return "ro" in parts[3].split(",")
    return False


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class SkillStepInPodTests(KubeWorld):
    agent_shebang: str | None = None      # the kind proof runs the agent from the image, where python lives at another path

    def setUp(self) -> None:      # noqa: N802
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        source = Path(folder.name) / "skill_agent.py"
        text = AGENT_SOURCE.read_text()
        self.assertIn(f'"content": "{CHANGED}"', text)
        text = text.replace(f'"content": "{CHANGED}"', f'"content": {READS_THE_SKILL}')
        if self.agent_shebang:
            text = self.agent_shebang + text[text.index("\n"):]
        source.write_text(text)
        patcher = patch.object(worker_e2e, "AGENT_SOURCE", source)
        patcher.start()
        self.addCleanup(patcher.stop)
        # The grant carries the estimate member (the worker's sign that the controller takes the cause) only on a session ready for the project cache, which this harness is not.
        grant = patch("forgecommand.worker_service.WorkerService._ready_fields", lambda service, job, machine, asked=False: {"workspace_estimate_default_bytes": 2147483648})
        grant.start()
        self.addCleanup(grant.stop)
        super().setUp()
        store = SkillStore(self.controller.settings.runtime_dir)
        self.settings_store = SettingsStore(self.controller.db, skills=store)
        digest = store.add_package(SKILL_FILES)
        entry = {"id": SKILL_ID, "name": "Tidy", "version": "", "digest": digest, "format": "instruction-package", "adapter_kinds": [], "declared_tools": [], "declared_executables": [],
                 "owner": OWNER, "scope": "deployment", "provenance": {"kind": "imported-file", "ref": "example"}, "status": "enabled"}
        self.change({SKILLS_REGISTRY: [entry]})
        self.change({SKILL_ASSIGNMENTS: [{"subject": f"skill:{SKILL_ID}", "target": "deployment", "effect": "allow"}]})
        self.make_ready_cluster()

    def change(self, updates: dict) -> None:
        self.settings_store.change(updates, based_on=self.settings_store.current().version, actor="Alex", reason="a test", may_remove_lock=False)

    def jobs_of(self, task_id: str) -> list:
        return self.controller.db.query("SELECT machine_id,kind,state FROM worker_jobs WHERE task_id=?", (task_id,))

    def stops(self) -> list:
        return self.controller.db.query("SELECT consecutive_failures,flagged FROM machine_skills_flags WHERE machine_id=?", (CLUSTER,))

    def pump(self, until, *, seconds: float = 90.0, message: str = "the condition") -> None:
        try:
            super().pump(until, seconds=seconds, message=message)
        except AssertionError:
            db = self.controller.db
            rows = [tuple(row) for row in db.query("SELECT machine_id,kind,state,task_id,stop_proof FROM worker_jobs")]
            states = [tuple(row) for row in db.query("SELECT task_id,state FROM tasks")]
            self.fail(f"timed out waiting for {message}; jobs {rows}; tasks {states}; pods {self.pod_runs} results {self.pod_results}; flags {[tuple(r) for r in self.stops()]}")

    def test_a_cluster_whose_pod_report_listed_skills_receives_skills_for_the_next_step(self) -> None:
        # The machine test ran in a real pod, and that pod's accepted report lists the skills feature.  The next step is staged before its own pod exists, so the controller can only
        # judge from what the cluster's earlier accepted report showed.
        db = self.controller.db
        test_job = db.query("SELECT job_id FROM worker_jobs WHERE kind='MACHINE_TEST' AND machine_id=?", (CLUSTER,))[0]["job_id"]
        self.assertIn("skills", self.service.reported_features(CLUSTER, test_job), "the pod report listed the skills feature")
        self.assertTrue(self.adapter.receives_skills(CLUSTER), "the controller sends skills to a managed cluster whose pod reported the feature")

    def test_a_skill_step_runs_in_a_pod_and_passes_the_result_check(self) -> None:
        db = self.controller.db
        task_id = self.plan_step("skill-read")
        self.assertTrue(db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0].endswith(f"@{CLUSTER}"))
        self.pump(lambda: db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], seconds=40, message="the result to come home verified")
        self.pump(lambda: self.task_state(task_id) not in ("RESULT_PENDING", "RUNNING", "LEASED"), message="the step to be verified")
        self.assertEqual([(CLUSTER, "STEP", "FINISHED")], [tuple(row) for row in self.jobs_of(task_id)])
        attempt = db.query("SELECT * FROM attempts WHERE task_id=?", (task_id,))[0]
        self.assertEqual("VERIFIED", json.loads(attempt["verification_json"])["status"], "the controller's result check passed")
        result = json.loads(attempt["result_packet_json"])
        self.assertEqual(("SUCCESS", ["feature.py"]), (result["status"], result["changed_files"]))
        sent = db.query("SELECT name FROM worker_job_inputs WHERE job_id IN (SELECT job_id FROM worker_jobs WHERE task_id=?)", (task_id,))
        self.assertIn("skills", {row["name"] for row in sent})
        job = self.job_for(task_id)
        self.assertIn("skills", self.service.reported_features(CLUSTER, job["job_id"]), "the pod report listed the skills feature")
        self.assertEqual("REDEEMED",self.token_for(job["job_id"])["state"], "the pod redeemed its one-use token")
        self.assertEqual(0, db.query("SELECT COUNT(*) FROM machine_skills_flags WHERE flagged=1")[0][0])
        import subprocess
        transfer = db.query("SELECT * FROM result_transfers WHERE state='VERIFIED' ORDER BY rowid DESC")[0]
        shown = subprocess.run(["git", "-C", str(self.repo), "show", f"{transfer['local_candidate_sha']}:feature.py"], capture_output=True, text=True, check=True)
        self.assertEqual(f"# skill: {SKILL_TITLE}", shown.stdout.strip(), "the agent read the skill file the pod placed")

    def test_skill_files_that_arrive_altered_are_stopped_in_the_pod_and_counted_as_a_mismatch(self) -> None:
        real = __import__("forgecommand.skill_loading", fromlist=["placement"]).placement

        def altered(store, capabilities):
            return [(path, data + b"x") for path, data in real(store, capabilities)]
        with patch("forgecommand.skill_loading.placement", altered):
            task_id = self.plan_step("altered", path="altered.py")
            self.pump(lambda: bool(self.stops()), seconds=40, message="the mismatch to be counted")
        self.assertEqual([(1, 0)], [tuple(row) for row in self.stops()])
        self.assertFalse(skills_flag.is_flagged(self.controller.db, CLUSTER))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'"))
        self.assertNotEqual("VERIFIED", self.task_state(task_id))


@unittest.skipUnless(KIND_ENABLED and KIND_TOOLS and os.environ.get("FORGECOMMAND_KIND_IMAGE"), KIND_SKIP_REASON)
class SkillStepInKindPodTests(SkillStepInPodTests):
    """The same three tests, with the pods running for real on a kind cluster.

    Only the cluster side changes.  The controller's API client talks to the kind cluster as a service account of one namespace, the test listener and the stand-in model server bind to
    the gateway address of the docker network "kind" (read at run time), and the Jobs run in real pods of the image in FORGECOMMAND_KIND_IMAGE.

    Setup the image needs, by hand, once.  Build the worker image from this tree, then a thin image on top of it with one more file: the stand-in agent, at the absolute path
    /opt/agent/bin/agent, executable, with the shebang line #!/usr/local/bin/python (the sandbox sees only /usr and the agent file, so the interpreter must live under /usr; its shared library is already under /usr/lib/x86_64-linux-gnu, where the sandbox's loader finds it,
    because the product image puts it there (RC-S5i), so the thin image is only `FROM` the product image plus `COPY --chmod=755 agent /opt/agent/bin/agent`).  Its text is the one the test makes for the cluster (the READS_THE_SKILL variant of
    tests/fake_agent.py with that shebang), byte for byte, because the controller names the agent by its hash.  Use the same tag for the thin image, load it into the cluster
    (kind load docker-image) and point FORGECOMMAND_KIND_IMAGE at it.  The test pins the pod's image by digest itself, from what the cluster's node reports for that tag.

    Setup the cluster needs, once after it is created: the kind node mounts /sys read-only, and the kernel then refuses a new sysfs for a pod with its own user namespace, so the pod stays in
    ContainerCreating.  Remount it read-write with `docker exec <cluster>-control-plane mount -o remount,rw,nosuid,nodev,noexec /sys`.  The test does not do this for you.
    RC-S5h: the kind proof ran with the setup above (the node profile step, the /sys remount, and the thin image with the shebang and a library copy of its own) and passed: 6 tests, OK, no skips.
    RC-S5i: the product image now carries the library copy, the thin image has none of its own, and the proof was run again (see the commit message).

    Environment: FORGECOMMAND_KIND_TESTS=1, FORGECOMMAND_KIND_IMAGE, FORGECOMMAND_KIND_CLUSTER (the cluster name, node container <name>-control-plane) and FORGECOMMAND_KIND_KUBECONFIG.
    The test makes the namespace fc-rcs5-test, and after each test deletes the Jobs and pods in that namespace, and nothing else.  It never touches the cluster itself.
    """
    isolation = "sandbox"      # skills reach only a managed machine, and a cluster is managed only when its pods get their own user namespace
    agent_shebang = "#!/usr/local/bin/python"
    kind_namespace = "fc-rcs5-test"

    # ---- the cluster, through kubectl
    def kubectl(self, *arguments: str, text: str | None = None) -> str:
        done = subprocess.run(["kubectl", "--kubeconfig", os.environ["FORGECOMMAND_KIND_KUBECONFIG"], *arguments], capture_output=True, text=True, input=text, timeout=120)
        self.assertEqual(0, done.returncode, f"kubectl {' '.join(arguments)}: {done.stderr}")
        return done.stdout

    def gateway_address(self) -> str:
        done = subprocess.run(["docker", "network", "inspect", "kind", "-f", "{{range .IPAM.Config}}{{.Gateway}} {{end}}"], capture_output=True, text=True, timeout=60, check=True)
        found = [item for item in done.stdout.split() if ":" not in item]
        self.assertTrue(found, f"the docker network kind has no IPv4 gateway: {done.stdout!r}")
        return found[0]

    def pinned_image(self) -> str:
        """The image as the node knows it by digest (the node holds a loaded image under its tag only, so the digest name is added there)."""
        node = os.environ["FORGECOMMAND_KIND_CLUSTER"] + "-control-plane"
        shown = subprocess.run(["docker", "exec", node, "crictl", "inspecti", os.environ["FORGECOMMAND_KIND_IMAGE"]], capture_output=True, text=True, timeout=60, check=True)
        digest = json.loads(shown.stdout)["status"]["repoDigests"][0].split("@", 1)[1]
        name = "docker.io/library/" + os.environ["FORGECOMMAND_KIND_IMAGE"].split(":", 1)[0] + "@" + digest
        listed = subprocess.run(["docker", "exec", node, "ctr", "-n", "k8s.io", "images", "ls", "-q"], capture_output=True, text=True, timeout=60, check=True).stdout.split()
        if name not in listed:
            source = next(item for item in listed if item.endswith("@" + digest))
            subprocess.run(["docker", "exec", node, "ctr", "-n", "k8s.io", "images", "tag", source, name], capture_output=True, text=True, timeout=60, check=True)
        return name.removeprefix("docker.io/library/")

    def prepare_kind(self) -> None:
        node = os.environ["FORGECOMMAND_KIND_CLUSTER"] + "-control-plane"
        mounts = subprocess.run(["docker", "exec", node, "cat", "/proc/mounts"], capture_output=True, text=True, timeout=60)
        if mounts.returncode == 0 and node_sys_is_read_only(mounts.stdout):
            self.skipTest(NODE_LIMIT_SKIP_REASON)
        gateway = self.gateway_address()
        self.assertNotEqual("127.0.0.1", gateway)
        namespace = self.kind_namespace
        self.kubectl("apply", "-f", "-", text=json.dumps({"apiVersion": "v1", "kind": "List", "items": [
            {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace}},
            {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "controller", "namespace": namespace}},
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "controller", "namespace": namespace},
             "rules": [{"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["create", "get", "list", "watch", "delete"]},
                       {"apiGroups": [""], "resources": ["pods", "pods/log", "events"], "verbs": ["get", "list", "watch", "delete"]},
                       {"apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"], "verbs": ["get", "list", "watch"]}]},
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "controller", "namespace": namespace},
             "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "controller"}, "subjects": [{"kind": "ServiceAccount", "name": "controller", "namespace": namespace}]}]}))
        self.kind_token = self.kubectl("create", "token", "controller", "-n", namespace, "--duration=2h").strip()
        self.addCleanup(self.kubectl_quiet, "delete", "jobs,pods", "--all", "-n", namespace, "--wait=false")
        view = json.loads(self.kubectl("config", "view", "--raw", "--minify", "-o", "json"))["clusters"][0]["cluster"]
        self.kind_server = "https://localhost:" + view["server"].rsplit(":", 1)[1]      # the configuration wants a host name, and the cluster's certificate names localhost
        self.kind_ca = base64.b64decode(view["certificate-authority-data"]).decode()
        self.kind_image = self.pinned_image()
        self.kind_model = FakeModelServer(host=gateway)
        self.addCleanup(self.kind_model.stop)
        self.kind_listener = WorkerListener(self.service, self.controller.enrollment, self.controller.enrollment.authority, listen=f"{gateway}:0", names=["worker.example.test"]).start()
        self.addCleanup(self.kind_listener.stop)
        self.kind_gateway = gateway

    def kubectl_quiet(self, *arguments: str) -> None:
        subprocess.run(["kubectl", "--kubeconfig", os.environ["FORGECOMMAND_KIND_KUBECONFIG"], *arguments], capture_output=True, text=True, timeout=120)

    # ---- the hooks of KubeWorld, pointed at the real cluster
    def api_factory(self, config: ClusterConfig, cluster_id: str) -> KubernetesApi:
        del cluster_id
        access = config.access
        return KubernetesApi.outside(access["server"], ca_pem=access["ca_certificate_pem"], token=lambda: self.kind_token, namespace=config.namespace, timeout=15.0)

    def config_body(self, **changes: Any) -> dict[str, Any]:
        body = super().config_body()
        body["access"] = {"mode": "outside", "server": self.kind_server, "ca_certificate_pem": self.kind_ca, "key": "kind-cluster-token"}
        body["namespace"] = self.kind_namespace
        body["image"] = self.kind_image
        body["agent_executable"] = "/opt/agent/bin/agent"
        body["controller"] = {"address": self.kind_gateway, "port": self.kind_listener.port, "server_name": "worker.example.test"}
        body["model_endpoints"][0].update({"address": self.kind_gateway, "port": self.kind_model.server.server_address[1]})
        body["start_window_seconds"] = 180
        body.update(changes)
        return body

    def apply_policy(self) -> None:
        config = self.controller.clusters.current(self.cluster_id).config
        self.kubectl("apply", "-f", "-", text=json.dumps(build_network_policy(config, self.cluster_id)))

    def make_ready_cluster(self, **changes: Any) -> None:
        self.prepare_kind()
        super().make_ready_cluster(**changes)

    def pump(self, until, *, seconds: float = 90.0, message: str = "the condition") -> None:
        super().pump(until, seconds=max(seconds, 240.0), message=message)


if __name__ == "__main__":
    unittest.main()
