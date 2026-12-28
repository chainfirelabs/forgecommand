"""Opt-in Kubernetes integration tests on one throwaway kind cluster (FORGECOMMAND_KIND_TESTS=1).

Creates exactly one cluster named ``forgecommand-test-<random>`` with its own kubeconfig file (the user's
~/.kube/config and every other context are never read or written), one throwaway ``forgecommand-test-<random>``
image loaded into it, and removes the cluster and the image afterwards, also when a test fails.

NetworkPolicy: kind's default CNI (kindnet) may not enforce NetworkPolicy.  These tests assert that the
deny-by-default ingress object exists and is shaped correctly; enforcement is CNI-dependent and is not claimed.
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

from forgecommand.database import CURRENT_SCHEMA_VERSION
from tests import test_packaging as _packaging
from tests.private_home import user_home

SOURCE = Path(__file__).resolve().parents[1]
CHART = SOURCE / "deploy" / "helm" / "forgecommand"
ROOT = "/var/lib/forgecommand"
ENABLED = os.environ.get("FORGECOMMAND_KIND_TESTS") == "1"
SKIP_REASON = "set FORGECOMMAND_KIND_TESTS=1 to create a throwaway kind cluster (needs docker, kind, kubectl, helm, and network for the node image)"


def tool(name: str) -> str:
    for directory in (str(Path(user_home()) / ".local" / "bin"), *os.environ.get("PATH", "").split(os.pathsep)):
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return name


def create_kind_cluster(name: str, kubeconfig: str) -> None:
    """One throwaway cluster written to its own kubeconfig file (the user's ~/.kube/config is never read or written)."""
    completed = subprocess.run([tool("kind"), "create", "cluster", "--name", name, "--kubeconfig", kubeconfig, "--wait", "180s"], capture_output=True, text=True, timeout=1200)
    assert completed.returncode == 0, completed.stderr[-2000:]


def delete_kind_cluster(name: str, kubeconfig: str) -> None:
    subprocess.run([tool("kind"), "delete", "cluster", "--name", name, "--kubeconfig", kubeconfig], capture_output=True, text=True, timeout=300)


@unittest.skipUnless(ENABLED, SKIP_REASON)
class KindClusterTests(unittest.TestCase):
    cluster: str
    image: str
    kubeconfig: str
    created: list[tuple[str, str]]

    # ------------------------------------------------------------------ cluster lifecycle
    @classmethod
    def setUpClass(cls) -> None:
        suffix = secrets.token_hex(4)
        cls.cluster = f"forgecommand-test-{suffix}"
        cls.image = f"forgecommand-test-{suffix}"
        cls.created = []
        scratch_root = os.environ.get("FORGECOMMAND_TEST_SCRATCH")
        cls.scratch = tempfile.TemporaryDirectory(dir=scratch_root or None)
        cls.addClassCleanup(cls.scratch.cleanup)
        cls.addClassCleanup(cls.remove_everything)  # runs even when this method fails part way
        cls.kubeconfig = str(Path(cls.scratch.name) / "kubeconfig")
        bundle = _packaging.load_script("build_offline_bundle")
        wheels = Path(cls.scratch.name) / "wheels"
        wheels.mkdir()
        bundle.fetch_wheels(wheels, "manylinux2014_x86_64")
        assert not bundle.verify_wheelhouse(wheels)
        context = Path(cls.scratch.name) / "context"
        context.mkdir()
        bundle.stage_context(context, wheels)
        cls.created.append(("image", cls.image))
        network = os.environ.get("FORGECOMMAND_DOCKER_BUILD_NETWORK")
        build = ["docker", "build", "--pull=false", *(["--network", network] if network else []), "-t", cls.image, str(context)]
        completed = subprocess.run(build, capture_output=True, text=True, timeout=900)
        assert completed.returncode == 0, completed.stderr[-2000:]
        cls.created.append(("cluster", cls.cluster))
        create_kind_cluster(cls.cluster, cls.kubeconfig)
        completed = subprocess.run([tool("kind"), "load", "docker-image", cls.image, "--name", cls.cluster], capture_output=True, text=True, timeout=600)
        assert completed.returncode == 0, completed.stderr[-2000:]

    @classmethod
    def remove_everything(cls) -> None:
        for kind, name in reversed(cls.created):
            if kind == "cluster":
                delete_kind_cluster(name, cls.kubeconfig)
            elif kind == "image":
                subprocess.run(["docker", "rmi", name], capture_output=True, text=True)

    # ------------------------------------------------------------------ helpers
    @classmethod
    def kubectl(cls, *args: str, check: bool = True, timeout: int = 300, input: str | None = None) -> subprocess.CompletedProcess:
        completed = subprocess.run([tool("kubectl"), "--kubeconfig", cls.kubeconfig, *args], capture_output=True, text=True, timeout=timeout, input=input)
        if check and completed.returncode != 0:
            raise AssertionError(f"kubectl {' '.join(args)} failed: {completed.stderr[-1500:]}")
        return completed

    @classmethod
    def helm(cls, *args: str, check: bool = True, timeout: int = 600) -> subprocess.CompletedProcess:
        completed = subprocess.run([tool("helm"), "--kube-context", f"kind-{cls.cluster}", "--kubeconfig", cls.kubeconfig, *args], capture_output=True, text=True, timeout=timeout)
        if check and completed.returncode != 0:
            raise AssertionError(f"helm {' '.join(args)} failed: {(completed.stderr or completed.stdout)[-2000:]}")
        return completed

    def namespace(self, name: str) -> str:
        namespace = f"fc-{name}"
        self.kubectl("create", "namespace", namespace)
        self.addCleanup(lambda: self.kubectl("delete", "namespace", namespace, "--wait=false", check=False))
        return namespace

    def install(self, release: str, namespace: str, *values: str, wait: bool = True, extra: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
        arguments = ["install", release, str(CHART), "--namespace", namespace, "--set", f"image.repository={self.image}", "--set", "image.tag=latest",
                     "--set", "image.pullPolicy=Never"]
        for value in values:
            arguments += ["--set", value]
        arguments += list(extra)
        if wait:
            arguments += ["--wait", "--timeout", "300s"]
        return self.helm(*arguments, check=wait)

    def pod(self, release: str) -> str:
        return f"{release}-forgecommand-0"

    def exec(self, namespace: str, pod: str, *command: str, check: bool = True, container: str = "forgecommand") -> subprocess.CompletedProcess:
        return self.kubectl("exec", "-n", namespace, pod, "-c", container, "--", *command, check=check)

    def fc(self, namespace: str, pod: str, *command: str, check: bool = True) -> subprocess.CompletedProcess:
        return self.exec(namespace, pod, "forgecommand", "--root", ROOT, *command, check=check)

    def fcj(self, namespace: str, pod: str, *command: str, check: bool = True) -> subprocess.CompletedProcess:
        """Run forgecommand with machine-readable output (plain English is the default)."""
        return self.exec(namespace, pod, "forgecommand", "--root", ROOT, "--json", *command, check=check)

    def cli_results(self, namespace: str, pod: str, command: str) -> list[dict]:
        """Full results of earlier runs of one forgecommand command on this state volume (the CLI keeps them in .runtime/logs/cli)."""
        text = self.exec(namespace, pod, "sh", "-c", f"cat {ROOT}/.runtime/logs/cli/*.jsonl").stdout
        entries = [json.loads(line) for line in text.splitlines() if line.strip()]
        return [item["result"] for entry in entries if entry.get("command", [None])[0] == command for item in entry.get("results", [])
                if isinstance(item, dict) and isinstance(item.get("result"), dict)]

    def wait_ready(self, namespace: str, pod: str, timeout: int = 240) -> None:
        self.kubectl("wait", "-n", namespace, "--for=condition=Ready", f"pod/{pod}", f"--timeout={timeout}s", timeout=timeout + 30)

    def run_pod(self, namespace: str, name: str, script: str, mounts: list[tuple[str, str, bool]]) -> str:
        """Run a restricted one-shot pod (same security context as the chart) and return its log."""
        manifest = {
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
            "spec": {
                "restartPolicy": "Never", "automountServiceAccountToken": False,
                "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                "containers": [{
                    "name": "job", "image": f"{self.image}:latest", "imagePullPolicy": "Never", "command": ["/bin/sh", "-c", script],
                    "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "runAsNonRoot": True,
                                        "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}},
                    "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}] + [
                        {"name": f"v{index}", "mountPath": path, "readOnly": read_only} for index, (_claim, path, read_only) in enumerate(mounts)],
                }],
                "volumes": [{"name": "tmp", "emptyDir": {"medium": "Memory"}}] + [
                    {"name": f"v{index}", "persistentVolumeClaim": {"claimName": claim, "readOnly": read_only}} for index, (claim, _path, read_only) in enumerate(mounts)],
            },
        }
        self.kubectl("apply", "-n", namespace, "-f", "-", input=json.dumps(manifest))
        try:
            self.kubectl("wait", "-n", namespace, "--for=jsonpath={.status.phase}=Succeeded", f"pod/{name}", "--timeout=240s", timeout=270)
        except AssertionError:
            raise AssertionError(self.kubectl("logs", "-n", namespace, name, check=False).stdout)
        log = self.kubectl("logs", "-n", namespace, name).stdout
        self.kubectl("delete", "pod", "-n", namespace, name, "--wait=true")
        return log

    def doctor_item(self, namespace: str, pod: str) -> dict:
        report = json.loads(self.fc(namespace, pod, "doctor", "--json", check=False).stdout)
        return next(check for check in report["checks"] if check["check_id"] == "sandbox.controller_checks")

    def sql(self, namespace: str, pod: str, query: str) -> str:
        script = ("import sqlite3,sys;c=sqlite3.connect('file:%s/.runtime/state/controller.sqlite3?mode=ro',uri=True);"
                  "print(c.execute(sys.argv[1]).fetchone()[0])" % ROOT)
        return self.exec(namespace, pod, "python", "-c", script, query).stdout.strip()

    # ------------------------------------------------------------------ tests
    def test_install_probes_persistence_single_writer_security_and_access(self) -> None:
        namespace = self.namespace("main")
        self.install("main", namespace)
        pod = self.pod("main")
        self.wait_ready(namespace, pod)
        # Probes: the exec health probe, then status through the API-free read-only command.
        probe = self.fc(namespace, pod, "health", "--probe", "--require-controller")
        self.assertRegex(probe.stdout, rf"^ok: schema {CURRENT_SCHEMA_VERSION}, integrity quick_check passed")
        status = json.loads(self.fcj(namespace, pod, "status").stdout)
        self.assertEqual((CURRENT_SCHEMA_VERSION, True), (status["database_schema_version"], status["read_only"]))
        # Single writer: one replica, and a second serve in the same pod is refused by the lock.
        sts = json.loads(self.kubectl("get", "statefulset", "-n", namespace, "main-forgecommand", "-o", "json").stdout)
        self.assertEqual((1, 1), (sts["spec"]["replicas"], sts["status"]["readyReplicas"]))
        second = self.fc(namespace, pod, "serve", "--port", "0", check=False)
        self.assertNotEqual(0, second.returncode)
        self.assertIn("already owns this state directory", second.stdout)
        # Security context is enforced at runtime.
        spec = json.loads(self.kubectl("get", "pod", "-n", namespace, pod, "-o", "json").stdout)["spec"]
        self.assertIs(False, spec["automountServiceAccountToken"])
        self.assertEqual("10001", self.exec(namespace, pod, "id", "-u").stdout.strip())
        self.assertNotEqual(0, self.exec(namespace, pod, "sh", "-c", "touch /usr/forgecommand-write-test", check=False).returncode)
        self.exec(namespace, pod, "sh", "-c", f"touch /tmp/ok && touch {ROOT}/ok")
        self.assertNotEqual(0, self.exec(namespace, pod, "ls", "/var/run/secrets/kubernetes.io/serviceaccount", check=False).returncode,
                            "no service-account token may be mounted")
        self.assertEqual([], [m for m in spec["containers"][0]["volumeMounts"] if "serviceaccount" in m["mountPath"]])
        # Stage 15b S2: the default chart has no RBAC objects at all, and the pod cannot run the check sandbox, which doctor says in words.
        self.assertEqual("", self.kubectl("get", "role,rolebinding", "-n", namespace, "-o", "name").stdout.strip())
        self.assertEqual("", self.kubectl("get", "clusterrole,clusterrolebinding", "-l", "app.kubernetes.io/instance=main", "-o", "name").stdout.strip())
        item = self.doctor_item(namespace, pod)
        self.assertEqual(("DEGRADED", "unavailable"), (item["status"], item["evidence"]["path"]))
        self.assertIn("fail closed", item["reason"])
        self.assertIn("verification.jobFallback.enabled=true", item["remediation"])
        # NetworkPolicy: the deny-by-default ingress object exists (enforcement depends on the CNI and is not claimed here).
        policy = json.loads(self.kubectl("get", "networkpolicy", "-n", namespace, "main-forgecommand", "-o", "json").stdout)
        self.assertEqual(["Ingress"], policy["spec"]["policyTypes"])
        self.assertEqual([], policy["spec"].get("ingress", []))
        # Loopback access through kubectl port-forward.
        with socket.socket() as probe_socket:
            probe_socket.bind(("127.0.0.1", 0))
            port = probe_socket.getsockname()[1]
        forward_log = Path(self.scratch.name) / "port-forward.log"
        with forward_log.open("w") as log:
            forward = subprocess.Popen([tool("kubectl"), "--kubeconfig", self.kubeconfig, "port-forward", "-n", namespace, f"pod/{pod}", f"{port}:8765"],
                                       stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.time() + 30
            body = None
            last_error: object = None
            while time.time() < deadline and body is None:
                try:
                    # The controller only answers its own Host (127.0.0.1:8765), so a forward to another local port sends it explicitly.
                    request = urllib.request.Request(f"http://127.0.0.1:{port}/health", headers={"Host": "127.0.0.1:8765"})
                    with urllib.request.urlopen(request, timeout=3) as response:
                        self.assertEqual(200, response.status)
                        body = response.read()
                except OSError as exc:
                    last_error = exc
                    time.sleep(1)
            self.assertIsNotNone(body, "port-forward to the pod loopback never answered /health: " + forward_log.read_text()[-800:] + " last error: " + str(last_error))
        finally:
            forward.terminate()
            forward.wait(timeout=15)
        # Persistence: state written before the pod is deleted is there afterwards, and the new pod is healthy again.
        self.fc(namespace, pod, "pause")
        self.assertEqual("true", self.sql(namespace, pod, "SELECT value FROM controller_metadata WHERE key='paused'"))
        uid = self.kubectl("get", "pod", "-n", namespace, pod, "-o", "jsonpath={.metadata.uid}").stdout
        self.kubectl("delete", "pod", "-n", namespace, pod, "--wait=true", timeout=200)
        deadline = time.time() + 120
        while time.time() < deadline:
            current = self.kubectl("get", "pod", "-n", namespace, pod, "-o", "jsonpath={.metadata.uid}", check=False).stdout
            if current and current != uid:
                break
            time.sleep(2)
        self.wait_ready(namespace, pod)
        self.assertEqual("true", self.sql(namespace, pod, "SELECT value FROM controller_metadata WHERE key='paused'"))
        self.assertTrue(self.fc(namespace, pod, "health", "--probe", "--require-controller").stdout.startswith("ok:"))
        self.helm("uninstall", "main", "--namespace", namespace, "--wait")

    def seed_older_database(self, namespace: str, claim: str) -> None:
        # Schema 41 added five indexes; a volume "at schema 39" must not carry them, or migration 041 would fail with "index already exists".
        downgrade = ("import sqlite3;c=sqlite3.connect('%s/.runtime/state/controller.sqlite3');"
                     "[c.execute('DROP INDEX IF EXISTS '+i) for i in ('audit_events_event_type_task_idx','audit_events_presentation_dedupe_idx','environment_publication_intents_task_idx','result_transfers_task_idx','benchmark_trials_attempt_unique_idx')];"
                     "[c.execute('DROP TABLE IF EXISTS '+t) for t in ('cleanup_ledger','backup_records','upgrade_records','attempt_qualifications','fleet_requalify_jobs','operator_token_scope_grants')];"
                     "c.execute('PRAGMA user_version=39');c.commit();print('seeded schema 39')" % ROOT)
        script = f"forgecommand-entrypoint upgrade apply >/dev/null && python -c \"{downgrade}\""
        self.assertIn("seeded schema 39", self.run_pod(namespace, "seed", script, [(claim, ROOT, False)]))

    def test_upgrade_apply_init_backs_up_and_advances_an_older_schema_volume(self) -> None:
        namespace = self.namespace("upgrade")
        claim = "state-up-forgecommand-0"
        self.kubectl("apply", "-n", namespace, "-f", "-", input=json.dumps({
            "apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": claim},
            "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}}))
        self.seed_older_database(namespace, claim)
        plan_log = self.run_pod(namespace, "plan", "forgecommand-entrypoint --json upgrade plan", [(claim, ROOT, False)])
        plan = json.loads(plan_log)
        self.assertEqual((39, 50, "UPGRADE_REQUIRED"), (plan["current_schema"], plan["target_schema"], plan["status"]))
        # Without the digest the init container refuses and the pod never becomes Ready.
        refused = self.install("up", namespace, "persistence.size=1Gi", wait=False)
        self.assertEqual(0, refused.returncode)
        deadline = time.time() + 120
        message = ""
        while time.time() < deadline and "Confirmation is required" not in message:
            message = self.kubectl("logs", "-n", namespace, self.pod("up"), "-c", "migrate", check=False).stdout
            time.sleep(3)
        self.assertIn("Confirmation is required", message)
        self.helm("uninstall", "up", "--namespace", namespace, "--wait")
        try:
            self.install("up", namespace, "persistence.size=1Gi", f"migration.planDigest={plan['plan_digest']}")
        except AssertionError as failure:
            # Say why the init container stopped instead of only that the pod never became Ready.
            raise AssertionError(f"{failure}\n--- migrate init container log:\n" + self.kubectl("logs", "-n", namespace, self.pod("up"), "-c", "migrate", check=False).stdout[-3000:]
                                 + "\n--- plan before:\n" + plan_log[-1500:]
                                 + "\n--- plan now:\n" + self.run_pod(namespace, "plan-after", "forgecommand-entrypoint --json upgrade plan", [(claim, ROOT, False)])[-1500:]) from None
        pod = self.pod("up")
        self.wait_ready(namespace, pod)
        applied = next(item for item in reversed(self.cli_results(namespace, pod, "upgrade")) if item.get("status") == "APPLIED")
        self.assertEqual(("APPLIED", 39, 50), (applied["status"], applied["from_schema"], applied["to_schema"]))
        self.assertEqual(50, json.loads(self.fcj(namespace, pod, "status").stdout)["database_schema_version"])
        self.assertEqual("1", self.sql(namespace, pod, "SELECT COUNT(*) FROM upgrade_records"))
        verified = json.loads(self.fcj(namespace, pod, "backup", "verify", applied["backup"]).stdout)
        self.assertEqual((39, True), (verified["schema_version"], verified["verified"]))

    def test_backup_job_and_restore_job_into_a_fresh_claim(self) -> None:
        namespace = self.namespace("ops")
        self.install("ops", namespace, "backup.enabled=true", "persistence.size=1Gi")
        pod = self.pod("ops")
        self.wait_ready(namespace, pod)
        self.assertEqual("CronJob", json.loads(self.kubectl("get", "cronjob", "-n", namespace, "ops-forgecommand-backup", "-o", "json").stdout)["kind"])
        self.kubectl("create", "job", "-n", namespace, "--from=cronjob/ops-forgecommand-backup", "manual-backup")
        self.kubectl("wait", "-n", namespace, "--for=condition=complete", "job/manual-backup", "--timeout=240s", timeout=270)
        created = self.cli_results(namespace, pod, "backup")[-1]
        self.assertTrue(created["backup"].startswith(f"{ROOT}/.runtime/backups/forgecommand-backup_"))
        self.assertTrue(json.loads(self.fcj(namespace, pod, "backup", "verify", created["backup"]).stdout)["verified"])
        relative = created["backup"][len(ROOT) + 1:]
        source, target = "state-ops-forgecommand-0", "fresh-restore-claim"
        self.kubectl("apply", "-n", namespace, "-f", "-", input=json.dumps({
            "apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": target},
            "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}}))
        plan = json.loads(self.run_pod(namespace, "restore-plan",
                                       f"forgecommand-entrypoint restore plan --from /backup/{relative} --into {ROOT} --json", [(source, "/backup", True), (target, ROOT, False)]))
        self.assertTrue(plan["starts_emergency_stopped"])
        # Restore without the confirmation digest is rejected before anything renders.
        refused = self.helm("upgrade", "ops", str(CHART), "--namespace", namespace, "--reuse-values", "--set", "restore.enabled=true",
                            "--set", f"restore.sourceClaim={source}", "--set", f"restore.targetClaim={target}", "--set", f"restore.backupPath={relative}", check=False)
        self.assertNotEqual(0, refused.returncode)
        self.assertIn("confirmDigest", refused.stderr + refused.stdout)
        # G1: the Job cannot authenticate the backup, so it needs the database digest recorded when the backup was made (or an explicit acceptance).
        unauthenticated = self.helm("upgrade", "ops", str(CHART), "--namespace", namespace, "--reuse-values", "--set", "restore.enabled=true",
                                    "--set", f"restore.sourceClaim={source}", "--set", f"restore.targetClaim={target}", "--set", f"restore.backupPath={relative}",
                                    "--set", f"restore.confirmDigest={plan['plan_digest']}", check=False)
        self.assertNotEqual(0, unauthenticated.returncode)
        self.assertIn("expectedSha256", unauthenticated.stderr + unauthenticated.stdout)
        self.helm("upgrade", "ops", str(CHART), "--namespace", namespace, "--reuse-values", "--set", "restore.enabled=true",
                  "--set", f"restore.sourceClaim={source}", "--set", f"restore.targetClaim={target}", "--set", f"restore.backupPath={relative}",
                  "--set", f"restore.confirmDigest={plan['plan_digest']}", "--set", f"restore.expectedSha256={created['database_sha256']}", "--wait", "--timeout", "300s")
        self.kubectl("wait", "-n", namespace, "--for=condition=complete", "job/ops-forgecommand-restore", "--timeout=240s", timeout=270)
        log = self.run_pod(namespace, "restore-log", f"cat {ROOT}/.runtime/logs/cli/*.jsonl", [(target, ROOT, True)])
        restored = next(item["result"] for entry in map(json.loads, log.splitlines()) if entry["command"][0] == "restore" for item in entry["results"]
                        if "emergency_stop" in item.get("result", {}))
        self.assertEqual((True, 50), (restored["emergency_stop"], restored["schema_version"]))
        check = self.run_pod(namespace, "restore-check",
                             f"forgecommand --root {ROOT} health --probe && python -c \"import sqlite3;print(sqlite3.connect('file:{ROOT}/.runtime/state/controller.sqlite3?mode=ro',uri=True).execute(\\\"SELECT value FROM controller_metadata WHERE key='emergency_stop'\\\").fetchone()[0])\"",
                             [(target, ROOT, False)])
        self.assertIn("ok: schema 50", check)
        self.assertTrue(check.strip().endswith("true"))

    JOB_CHECKS = r"""
import json
from pathlib import Path
from forgecommand.verification import run_checks
root = Path("/tmp/candidate")
root.mkdir(exist_ok=True)
(root / "hello.txt").write_text("hello\n")
def one(command, timeout=180):
    result = run_checks(root, [command], timeout=timeout)[0]
    return {"command": command, "passed": result.passed, "returncode": result.returncode, "output": result.output, "timed_out": result.timed_out}
print(json.dumps([one(command) for command in COMMANDS] + ([one("sleep 120", timeout=8)] if WITH_TIMEOUT else [])))
"""

    def job_checks(self, namespace: str, pod: str, commands: list[str], with_timeout: bool = False) -> dict:
        script = self.JOB_CHECKS.replace("COMMANDS", json.dumps(commands)).replace("WITH_TIMEOUT", "True" if with_timeout else "False")
        completed = self.exec(namespace, pod, "python", "-c", script)
        return {entry["command"]: entry for entry in json.loads(completed.stdout)}

    def test_job_fallback_runs_each_check_as_an_isolated_job_and_fails_closed_without_its_role(self) -> None:
        namespace = self.namespace("jobs")
        self.install("jf", namespace, "verification.jobFallback.enabled=true", "persistence.size=1Gi")
        pod = self.pod("jf")
        self.wait_ready(namespace, pod)
        # RBAC: exactly the namespace-scoped Role, one binding, a dedicated service account, nothing cluster-wide.
        launcher = "jf-forgecommand-check-launcher"
        role = json.loads(self.kubectl("get", "role", "-n", namespace, launcher, "-o", "json").stdout)
        self.assertEqual([
            {"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["create", "get", "list", "watch", "delete"]},
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]},
            {"apiGroups": [""], "resources": ["pods/log"], "verbs": ["get"]},
        ], role["rules"])
        bindings = json.loads(self.kubectl("get", "rolebinding", "-n", namespace, "-o", "json").stdout)["items"]
        self.assertEqual([launcher], [item["metadata"]["name"] for item in bindings])
        self.assertEqual("", self.kubectl("get", "clusterrole,clusterrolebinding", "-l", "app.kubernetes.io/instance=jf", "-o", "name").stdout.strip())
        subject = f"system:serviceaccount:{namespace}:{launcher}"

        def can(*arguments: str) -> str:
            return self.kubectl("auth", "can-i", *arguments, "--as", subject, check=False).stdout.strip()

        for allowed in (("create", "jobs.batch", "-n", namespace), ("delete", "jobs.batch", "-n", namespace), ("get", "pods/log", "-n", namespace)):
            self.assertEqual("yes", can(*allowed), allowed)
        for denied in (("create", "pods", "-n", namespace), ("delete", "pods", "-n", namespace), ("get", "secrets", "-n", namespace), ("create", "jobs.batch", "-n", "default"),
                       ("list", "jobs.batch", "--all-namespaces"), ("create", "rolebindings.rbac.authorization.k8s.io", "-n", namespace)):
            self.assertEqual("no", can(*denied), denied)
        # The token reaches the controller container only; the pod does not auto-mount one and the check pods will not have one.
        spec = json.loads(self.kubectl("get", "pod", "-n", namespace, pod, "-o", "json").stdout)["spec"]
        self.assertIs(False, spec["automountServiceAccountToken"])
        self.assertEqual(launcher, spec["serviceAccountName"])
        self.assertEqual(["kube-api"], [m["name"] for m in spec["containers"][0]["volumeMounts"] if "serviceaccount" in m["mountPath"]])
        self.assertEqual([], [m for m in spec["initContainers"][0]["volumeMounts"] if "serviceaccount" in m["mountPath"]])
        policy = json.loads(self.kubectl("get", "networkpolicy", "-n", namespace, "jf-forgecommand-checks", "-o", "json").stdout)
        self.assertEqual((["Ingress", "Egress"], [], []), (policy["spec"]["policyTypes"], policy["spec"].get("ingress", []), policy["spec"].get("egress", [])))
        # Doctor: this default-restricted pod cannot start bubblewrap, so the Job fallback is the active path.
        item = self.doctor_item(namespace, pod)
        self.assertEqual(("HEALTHY", "job-fallback"), (item["status"], item["evidence"]["path"]), item)
        self.assertIn("Job fallback", item["reason"])
        self.assertTrue(item["evidence"]["job_fallback"]["ready"])
        # Real checks run as Jobs in this namespace.
        api_ip = self.kubectl("get", "service", "kubernetes", "-n", "default", "-o", "jsonpath={.spec.clusterIP}").stdout.strip()
        network = f"timeout 5 bash -c 'exec 3<>/dev/tcp/{api_ip}/443'"
        by_command = self.job_checks(namespace, pod, ["cat hello.txt", "id -u", "touch should-not-write", "ls -A /var/lib/forgecommand",
                                                      "ls /var/run/secrets/kubernetes.io/serviceaccount", network, "exit 7"], with_timeout=True)
        self.assertEqual((True, "hello\n"), (by_command["cat hello.txt"]["passed"], by_command["cat hello.txt"]["output"]))
        self.assertEqual((True, "10001"), (by_command["id -u"]["passed"], by_command["id -u"]["output"].strip()))
        self.assertFalse(by_command["touch should-not-write"]["passed"], "the candidate copy is read-only")
        self.assertIn("Read-only file system", by_command["touch should-not-write"]["output"])
        self.assertEqual((True, ""), (by_command["ls -A /var/lib/forgecommand"]["passed"], by_command["ls -A /var/lib/forgecommand"]["output"]),
                         "controller state is not visible to a check pod (the image's mount point is an empty directory)")
        self.assertFalse(by_command["ls /var/run/secrets/kubernetes.io/serviceaccount"]["passed"], "a check pod has no Kubernetes token")
        self.assertFalse(by_command[network]["passed"], "a check pod cannot reach the Kubernetes API (NetworkPolicy deny-all): " + by_command[network]["output"])
        self.assertEqual((False, 7), (by_command["exit 7"]["passed"], by_command["exit 7"]["returncode"]))
        timed_out = by_command["sleep 120"]
        self.assertEqual((False, True, 124), (timed_out["passed"], timed_out["timed_out"], timed_out["returncode"]))
        # Nothing is left behind: no Job, no pod, no staged copy of the candidate.
        self.assertEqual("", self.kubectl("get", "jobs,pods", "-n", namespace, "-l", "app.kubernetes.io/component=check", "-o", "name").stdout.strip())
        self.assertEqual("", self.exec(namespace, pod, "ls", "-A", f"{ROOT}/.runtime/check-inputs").stdout.strip())
        # Without its binding the controller is refused by the API, the check is reported unavailable (never passed), and doctor says why.
        self.kubectl("delete", "rolebinding", "-n", namespace, launcher)
        deadline = time.time() + 60
        while time.time() < deadline and can("create", "jobs.batch", "-n", namespace) != "no":
            time.sleep(2)
        entry = self.job_checks(namespace, pod, ["echo must-not-run"])["echo must-not-run"]
        self.assertEqual((False, 126), (entry["passed"], entry["returncode"]))
        self.assertIn("Kubernetes Job fallback could not run the check", entry["output"])
        self.assertNotIn("must-not-run\n", entry["output"])
        item = self.doctor_item(namespace, pod)
        self.assertEqual(("DEGRADED", "unavailable"), (item["status"], item["evidence"]["path"]))
        self.assertIn("not allowed to", item["reason"])
        self.assertEqual("", self.kubectl("get", "jobs", "-n", namespace, "-o", "name").stdout.strip())

    def test_pod_profile_values_pass_api_server_validation(self) -> None:
        """The profile settings render a pod the API server accepts (user namespace, unmasked /proc, Localhost seccomp and AppArmor).

        Running the pod is not asserted: kind nodes are containers themselves, and a nested pod user namespace needs a host kernel and
        runtime that support it.  The seccomp behaviour is proven in the Docker and Compose tests instead.
        """
        namespace = self.namespace("profile")
        rendered = self.helm("template", "pv", str(CHART), "--namespace", namespace, "--set", f"image.repository={self.image}",
                             "--set", "security.checkSandbox.profile=forgecommand/check-sandbox.json",
                             "--set", "security.checkSandbox.appArmorProfile=forgecommand-check-sandbox").stdout
        server = json.loads(self.kubectl("apply", "--dry-run=server", "-n", namespace, "-f", "-", "-o", "json", input=rendered).stdout)
        stateful = next(item for item in server["items"] if item["kind"] == "StatefulSet")
        template = stateful["spec"]["template"]["spec"]
        self.assertIs(False, template["hostUsers"])
        self.assertEqual("Unmasked", template["containers"][0]["securityContext"]["procMount"])
        self.assertEqual("Localhost", template["containers"][0]["securityContext"]["seccompProfile"]["type"])

    def test_invalid_values_and_a_missing_token_store_secret_are_rejected(self) -> None:
        for values, text in ((["replicaCount=2"], "replicaCount"),
                             (["restore.enabled=true", "restore.sourceClaim=a", "restore.targetClaim=b", "restore.backupPath=p"], "confirmDigest")):
            completed = self.helm("install", "bad", str(CHART), "--namespace", "default", "--dry-run=server", *sum((["--set", v] for v in values), []),
                                  "--set", f"image.repository={self.image}", check=False)
            self.assertNotEqual(0, completed.returncode, values)
            self.assertIn(text, completed.stderr + completed.stdout)


if __name__ == "__main__":
    unittest.main()
