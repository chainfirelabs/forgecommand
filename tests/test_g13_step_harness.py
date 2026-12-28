"""G13 step harness, part A (HARNESS-A): one command that builds a kind cluster up to a qualified fleet (opt-in: FC_G13_HARNESS=1).

What it builds, in order, and fails loudly at the first step that does not reach its state:

1. its own kind cluster and its own local registry container (the image is pushed to the registry and the chart pins ``image.digest``; nothing is ``kind load``-ed, the ECO-D-159 trap);
2. the candidate chart (``deploy/helm/forgecommand``) with the Job fallback on (the pod's own sandbox is not used: a bound check runs as a Kubernetes Job) and the worker listener on a NodePort;
3. a host-side worker, enrolled through the node port, whose agent is the stand-in agent (``tests/kind_stand_ins/stand_in_agent``) and whose model server is a stub on this host;
4. endpoint add, fleet draft and import, telemetry grant, telemetry source, and the qualification, with the product's own commands (the order of ``test_kind_wizard`` test k steps 3-6).

It ends by printing ``fleet qualified machine=<id> endpoint=<id>``.  It is evidence tooling, NOT a release gate.

HARNESS-B1 (``test_b1_...``) goes on from there: the stub model also answers the PLANNER role with one fixed plan (one step, one bound check the repository policy allows), the planner role is qualified and assigned,
the release is upgraded into the Job fallback, a FRESH worker report is waited for, and ``work.submit`` + ``work.confirm`` go over the API listener (plain HTTP on the pod's loopback, a human token); it asserts the
confirmed plan shows the step and its bound check.  Running the step to CODE_VALID is HARNESS-B2.

Environment: FC_G13_HARNESS=1 (required); FC_G13_IMAGE (default ``forgecommand:0.3.0``: a local image, never loaded into kind), FC_G13_EVIDENCE (a folder for the logs; default a temporary folder),
FC_G13_KEEP=1 (leave the cluster and registry up; they are removed on every exit otherwise), FORGECOMMAND_TEST_SCRATCH (where the temporary folder is made).
Safety: the cluster is ``fcg13h-<random>`` with its own kubeconfig; ~/.kube/config is not read or written; nothing touches 127.0.0.1:8765 or another proof's cluster.
"""
from __future__ import annotations

import hashlib
import json
import os
import http.server
import threading
from datetime import UTC, datetime, timedelta
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tests import test_kind_cluster as kind_tests
from tests import test_kind_wizard as wizard
from tests.private_home import user_home

SOURCE = Path(__file__).resolve().parents[1]
ENABLED = os.environ.get("FC_G13_HARNESS") == "1"
SKIP_REASON = "set FC_G13_HARNESS=1 to build a throwaway kind cluster up to a qualified fleet (needs docker, kind, kubectl, helm and the candidate image)"
STAND_INS = SOURCE / "tests" / "kind_stand_ins"
CHART = SOURCE / "deploy" / "helm" / "forgecommand"
NAMESPACE = "fc-g13-harness"
RELEASE = wizard.DEFAULT_RELEASE
POD = wizard.POD
_DIGEST = re.compile(r"digest: (sha256:[0-9a-f]{64})")


def run(argv: list[str], *, timeout: int = 300, check: bool = True, input_text: str | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, input=input_text, env=env)
    if check and done.returncode != 0:
        raise AssertionError(f"{' '.join(argv[:4])} failed ({done.returncode}): {(done.stderr or done.stdout)[-1500:]}")
    return done


PLAN_CHECK = "python3 -m unittest discover -s tests -q"      # the one check the command policy lets a plan bind (plan_checks.assess_all); the seeded repository has tests/test_hello.py for it
REPOSITORY_ID = "local/rc-check-repo"
API_SCRIPT = """
import json, sys, urllib.error, urllib.request
spec = json.load(sys.stdin)
data = None if spec.get("body") is None else json.dumps(spec["body"]).encode()
request = urllib.request.Request("http://127.0.0.1:8766" + spec["path"], data=data, method=spec["method"], headers={"Authorization": "Bearer " + spec["token"], "Content-Type": "application/json"})
try:
    with urllib.request.urlopen(request, timeout=60) as reply:
        status, text = reply.status, reply.read().decode()
except urllib.error.HTTPError as error:
    status, text = error.code, error.read().decode()
print(json.dumps({"status": status, "body": text}))
"""


def planner_reply(request: dict, identity: str) -> dict:
    """The stand-in planner's one fixed answer to a planning request: ONE step, bound to ONE check.  The scope and the check are the request's own when it names them (the planner qualification case does),
    else the seeded repository's file and the one check the command policy allows.  The shape is the one tests/test_job_role_qualification.py builds (``out_of_scope_plan``)."""
    from forgecommand.contracts import TaskBrief
    from forgecommand.structured_agents import PLANNER_BRIEF_DIGEST_PLACEHOLDER
    context = request.get("context") or {}
    scopes = list(context.get("requested_write_scope") or ["hello.txt"])
    checks = list(context.get("requested_checks") or [PLAN_CHECK])
    brief = TaskBrief.legacy(task_id="g13-b1", repository_id=request["repository_id"], objective=str(request.get("prompt", ""))[:300] or "Change hello.txt", write_scope=scopes, checks=checks,
                             created_at=request["created_at"], submitter_identity="planner").to_object()
    brief["context_sources"] = [f"git:{request['base_sha']}"]
    node = {"node_id": "step-1", "task_type": "implementation", "title": "Make the change", "objective": "Make the requested change", "dependencies": [], "read_scope": scopes, "write_scope": scopes,
            "required_tools": ["read", "write"], "model_role": "implementation", "minimum_context": 1024, "slots": 1, "checks": checks, "required_inputs": ["brief"],
            "outputs": [{"artifact_id": "change", "media_type": "application/json", "description": "the change"}]}
    spec = {"schema_version": "1.0", "planner_identity": identity, "brief_digest": PLANNER_BRIEF_DIGEST_PLACEHOLDER, "repository_id": request["repository_id"], "nodes": [node]}
    return {"task_brief": brief, "plan_spec": spec}


@unittest.skipUnless(ENABLED, SKIP_REASON)
class G13StepHarnessA(unittest.TestCase):
    ROOT_IN_POD = "/var/lib/forgecommand"
    STAND_INS = STAND_INS
    # the proven helpers of test_kind_wizard, reused as they are (they need only the attributes set in setUpClass)
    kubectl = wizard.KindWizardTests.__dict__["kubectl"]
    exec_pod = wizard.KindWizardTests.__dict__["exec_pod"]
    save = wizard.KindWizardTests.__dict__["save"]
    node_address = wizard.KindWizardTests.node_address
    free_node_port = wizard.KindWizardTests.free_node_port
    host_gateway = wizard.KindWizardTests.host_gateway
    start_stub_model_server = wizard.KindWizardTests.start_stub_model_server
    forgecommand_json = wizard.KindWizardTests.forgecommand_json
    plan_and_confirm = wizard.KindWizardTests.plan_and_confirm
    pod_command_in_terminal = wizard.KindWizardTests.pod_command_in_terminal
    scripted_dialogue = wizard.KindWizardTests.scripted_dialogue
    _ANSI = wizard.KindWizardTests._ANSI
    _LOOKS_LIKE_A_PROMPT = wizard.KindWizardTests._LOOKS_LIKE_A_PROMPT

    @classmethod
    def setUpClass(cls) -> None:
        suffix = secrets.token_hex(4)
        cls.cluster = f"fcg13h-{suffix}"
        cls.registry = f"fcg13h-registry-{suffix}"
        cls.image = os.environ.get("FC_G13_IMAGE", "forgecommand:0.3.0")
        cls.scratch = tempfile.TemporaryDirectory(dir=os.environ.get("FORGECOMMAND_TEST_SCRATCH") or None)
        cls.addClassCleanup(cls.scratch.cleanup)
        root = Path(cls.scratch.name)
        evidence = os.environ.get("FC_G13_EVIDENCE")
        cls.evidence = Path(evidence) if evidence else root / "evidence"
        cls.evidence.mkdir(parents=True, exist_ok=True)
        cls.kubeconfig = str(root / "kubeconfig")
        cls.env = {"PATH": os.pathsep.join(["unused-first-entry", str(Path(user_home()) / ".local" / "bin"), os.environ.get("PATH", "")]), "HOME": os.environ.get("HOME", ""), "LANG": "C.UTF-8"}
        cls.real_kubeconfig_before = wizard.sha256_of(Path(user_home()) / ".kube" / "config")
        cls.created: list[str] = []
        if not os.environ.get("FC_G13_KEEP"):
            cls.addClassCleanup(cls.teardown)
        run(["docker", "image", "inspect", cls.image], timeout=60)      # the candidate image must be here already (it is not built or loaded by the harness)

    @classmethod
    def step(cls, text: str) -> None:
        print(f"[g13-harness {time.strftime('%H:%M:%S')}] {text}", flush=True)

    @classmethod
    def teardown(cls) -> None:
        """Own cluster, own registry container, own kubeconfig only; each line is printed so the teardown is shown."""
        cls.step(f"teardown: delete cluster {cls.cluster}")
        kind_tests.delete_kind_cluster(cls.cluster, cls.kubeconfig)
        cls.step(f"teardown: remove registry container {cls.registry}")
        run(["docker", "rm", "-f", cls.registry], check=False, timeout=120)
        left = run(["docker", "ps", "-a", "--filter", f"name={cls.cluster}", "--filter", f"name={cls.registry}", "--format", "{{.Names}}"], check=False).stdout.split()
        clusters = run([kind_tests.tool("kind"), "get", "clusters"], check=False).stdout.split()
        cls.step(f"teardown: containers left {left or 'none'}; own cluster in `kind get clusters`: {cls.cluster in clusters}")
        after = wizard.sha256_of(Path(user_home()) / ".kube" / "config")
        cls.step(f"teardown: ~/.kube/config unchanged: {after == cls.real_kubeconfig_before}")

    # ------------------------------------------------------------------ the cluster, the registry and the chart
    def start_cluster_and_registry(self) -> tuple[str, str]:
        """Returns (image repository seen by the node, pinned digest).  The node pulls by digest from the registry on the ``kind`` network."""
        self.step(f"kind create cluster {self.cluster}")
        kind_tests.create_kind_cluster(self.cluster, self.kubeconfig)
        port = self.free_host_port()
        self.step(f"registry {self.registry} on 127.0.0.1:{port}")
        run(["docker", "run", "-d", "--name", self.registry, "-p", f"127.0.0.1:{port}:5000", "registry:2"], timeout=300)
        run(["docker", "network", "connect", "kind", self.registry], timeout=60)
        remote = f"127.0.0.1:{port}/forgecommand:g13"
        run(["docker", "tag", self.image, remote], timeout=60)
        pushed = run(["docker", "push", remote], timeout=600)
        found = _DIGEST.search(pushed.stdout + pushed.stderr)
        self.assertIsNotNone(found, f"docker push printed no digest: {pushed.stdout[-500:]}")
        digest = found.group(1)
        node = f"{self.cluster}-control-plane"
        hosts = f'server = "http://{self.registry}:5000"\n[host."http://{self.registry}:5000"]\n  capabilities = ["pull", "resolve"]\n'
        run(["docker", "exec", "-i", node, "sh", "-c", f"mkdir -p /etc/containerd/certs.d/{self.registry}:5000 && cat > /etc/containerd/certs.d/{self.registry}:5000/hosts.toml"], input_text=hosts, timeout=60)
        self.save("registry.txt", f"registry {self.registry}:5000 (host port {port})\nimage {self.image} -> {remote}\ndigest {digest}\n")
        self.step(f"pushed, digest {digest}")
        return f"{self.registry}:5000/forgecommand", digest

    @classmethod
    def free_host_port(cls) -> int:
        import socket
        for _try in range(100):
            port = 15000 + secrets.randbelow(2000)
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) != 0:
                    return port
        raise AssertionError("no free host port for the registry")

    def put_check_profile_on_node(self) -> None:
        """The pod-profile node step, as the wizard does it (setup_kubernetes_nodes): the seccomp file under the kubelet folder, and nothing mounted over the DMI folder."""
        from forgecommand.setup_kubernetes_nodes import NODE_PROFILE_DIR, NODE_PROFILE_PATH, profile_file
        node = f"{self.cluster}-control-plane"
        run(["docker", "exec", node, "mkdir", "-p", NODE_PROFILE_DIR], timeout=60)
        run(["docker", "cp", str(profile_file()), f"{node}:{NODE_PROFILE_PATH}"], timeout=60)
        mounts = run(["docker", "exec", node, "cat", "/proc/1/mountinfo"], timeout=60).stdout.splitlines()
        points = [line.split()[4] for line in mounts if "/sys/devices/virtual/dmi/id" in line]
        for point in reversed(points):
            run(["docker", "exec", node, "umount", point], timeout=60)
        left = [line for line in run(["docker", "exec", node, "cat", "/proc/1/mountinfo"], timeout=60).stdout.splitlines() if "/sys/devices/virtual/dmi/id" in line]
        self.assertEqual([], left, "something is still mounted under the DMI folder")
        self.save("node-profile.txt", f"profile {NODE_PROFILE_PATH}; unmounted {points}\n")
        self.step(f"check profile on the node; unmounted {len(points)} DMI mount(s)")

    def helm(self, verb: str, sets: dict[str, str], *, extra: list[str] | None = None) -> subprocess.CompletedProcess:
        argv = ["helm", "--kubeconfig", self.kubeconfig, "--kube-context", f"kind-{self.cluster}", verb, RELEASE, str(CHART), "--namespace", NAMESPACE, "--wait", "--timeout", "8m", *(extra or [])]
        for key, value in sets.items():
            argv += ["--set", f"{key}={value}"]
        return run(argv, timeout=700, env={**os.environ, "PATH": self.env["PATH"].split(os.pathsep, 1)[1]})

    def install_chart(self, repository: str, digest: str, address: str, node_port: int, *, mode: str) -> None:
        """mode ``pod-profile``: the pod's own sandbox works (Localhost seccomp profile, own user namespace), checks and the agent run in the pod; ``job-fallback``: checks run as Jobs."""
        self.step(f"helm install (candidate chart, {mode}, NodePort worker listener, image pinned by digest)")
        run(["kubectl", "--kubeconfig", self.kubeconfig, "create", "namespace", NAMESPACE], timeout=60)
        sets = {"image.repository": repository, "image.tag": "g13", "image.digest": digest, "image.pullPolicy": "IfNotPresent", "persistence.size": "1Gi",
                "listener.enabled": "true", "listener.allowPlainHttp": "true", "workerListener.enabled": "true", "workerListener.service.type": "NodePort", "workerListener.service.nodePort": str(node_port), "workerListener.names[0]": address}
        sets.update(self.MODES[mode])
        done = self.helm("install", sets)
        self.save(f"helm-install-{mode}.txt", done.stdout[-3000:])
        self.wait_ready(digest, mode)

    MODES = {"pod-profile": {"security.checkSandbox.profile": "forgecommand/check-sandbox.json"}, "job-fallback": {"verification.jobFallback.enabled": "true", "security.checkSandbox.profile": ""}}

    def wait_ready(self, digest: str, mode: str) -> None:
        self.kubectl("-n", NAMESPACE, "rollout", "status", f"statefulset/{RELEASE}", "--timeout=300s")
        health = self.exec_pod(NAMESPACE, "forgecommand-entrypoint", "health", "--probe", "--require-controller")
        self.save(f"health-{mode}.txt", health.stdout)
        doctor = json.loads(self.exec_pod(NAMESPACE, "forgecommand", "--root", self.ROOT_IN_POD, "--json", "doctor", check=False).stdout)
        sandbox = next(item for item in doctor["checks"] if item["check_id"] == "sandbox.controller_checks")
        self.save(f"doctor-sandbox-{mode}.json", json.dumps(sandbox, indent=2, default=str))
        self.assertEqual("HEALTHY", sandbox["status"], sandbox)
        if mode == "job-fallback":
            self.assertEqual("job-fallback", sandbox["evidence"]["path"], sandbox)
            self.assertTrue(sandbox["evidence"]["job_fallback"]["ready"], sandbox)
        else:
            self.assertNotEqual("job-fallback", sandbox["evidence"].get("path"), sandbox)
        image_id = self.kubectl("-n", NAMESPACE, "get", "pod", POD, "-o", "jsonpath={.status.containerStatuses[0].imageID}").stdout.strip()
        self.save(f"pod-image-id-{mode}.txt", image_id + "\n")
        self.assertIn(digest, image_id, "the controller pod runs the pushed digest")
        self.step(f"controller ready on {image_id}; sandbox.controller_checks HEALTHY ({sandbox['evidence'].get('path')})")

    # ------------------------------------------------------------------ the host side
    def host_worker_files(self, service: str, endpoint: str) -> tuple[Path, dict[str, str], list[str]]:
        """The stand-in model host (services list, systemctl directory, /proc counters) in a scratch folder; the worker is the product's own, run from this source tree."""
        host = Path(self.scratch.name) / "model-host"
        for folder in ("bin", "etc", "proc", "root", "home"):
            (host / folder).mkdir(parents=True)
        shutil.copyfile(STAND_INS / "fake_systemctl.py", host / "bin" / "systemctl")
        (host / "bin" / "systemctl").chmod(0o755)
        (host / "unit-state.json").write_text(json.dumps({"ActiveState": "active", "MainPID": os.getpid(), "ActiveEnterTimestamp": "Mon 2026-11-02 10:00:00 UTC", "NRestarts": 0}), encoding="utf-8")
        (host / "proc" / "boot_id").write_text("11111111-2222-3333-4444-555555555555\n", encoding="utf-8")
        (host / "proc" / "vmstat").write_text("pswpout 100\noom_kill 0\n", encoding="utf-8")
        (host / "proc" / "meminfo").write_text("SwapTotal: 2000000 kB\nSwapFree: 1000000 kB\n", encoding="utf-8")
        (host / "etc" / "services.json").write_text(json.dumps({"schema_version": "1.0", "services": [{"name": service, "unit": "model-a.service", "scope": "system", "endpoint": endpoint}]}), encoding="utf-8")
        for folder in (host, host / "etc", host / "proc", host / "root"):
            folder.chmod(0o755)
        (host / "etc" / "services.json").chmod(0o644)
        worker_root = host / "root"
        worker_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(host / "home"), "LANG": "C.UTF-8", "FORGECOMMAND_WORKER_ROOT": str(worker_root), "FC_KIND_HOST_ROOT": str(host),
                      "FC_KIND_REPORT_SECONDS": "15", "PYTHONPATH": str(SOURCE / "src") + os.pathsep + str(SOURCE)}
        launcher = [sys.executable, "-B", "-P", str(STAND_INS / "worker_launcher.py"), "--root", str(worker_root)]
        return worker_root, worker_env, launcher

    def stand_in_agent_text(self) -> str:
        """The stand-in agent with a portable first line (its own shebang names the image's interpreter). The pod copy and the host worker's copy are both these exact bytes, so the qualified sha256 equals the worker's stored copy."""
        text = (STAND_INS / "stand_in_agent").read_text(encoding="utf-8").split("\n", 1)[1]
        # the stand-in writes NOTES.md (the qualification case's file); the plan's step may change only its own scope (hello.txt), which the controller enforces, so the program takes its
        # target from the packet's write scope, falling back to NOTES.md
        pick = '        got = call("r1", "fs/read_text_file", {"sessionId": sid, "path": "/workspace/NOTES.md"})\n'
        assert pick in text and text.count('"/workspace/NOTES.md"') == 2 and 'changed_files=["NOTES.md"]' in text
        text = text.replace(pick, '        target = (task.get("allowed_write_scope") or ["NOTES.md"])[0]\n' + pick.replace('"/workspace/NOTES.md"', '"/workspace/" + target'))
        text = text.replace('"path": "/workspace/NOTES.md", "content"', '"path": "/workspace/" + target, "content"').replace('changed_files=["NOTES.md"]', 'changed_files=[target]')
        return "#!/usr/bin/env python3\n" + text

    def stand_in_agent_path(self) -> str:
        """The stand-in agent, written from stand_in_agent_text() (identical bytes to the pod copy)."""
        target = Path(self.scratch.name) / "stand-in-agent"
        target.write_bytes(self.stand_in_agent_text().encode("utf-8"))
        target.chmod(0o755)
        return str(target)

    def start_worker(self, worker_root: Path, worker_env: dict[str, str], launcher: list[str], *, endpoint: str, model_port: int, identity: str, served: str, agent: str, redact) -> subprocess.Popen:
        config_path = worker_root / "worker.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config["endpoints"] = [{"name": endpoint, "url": f"http://127.0.0.1:{model_port}/v1", "model_identity": identity, "served_model_id": served}]
        config["agent_executable"] = agent
        fd = os.open(config_path, os.O_WRONLY | os.O_TRUNC)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(config, indent=2))
        log_path = Path(self.scratch.name) / "worker.log"
        log = log_path.open("w", encoding="utf-8")
        self.addCleanup(log.close)
        worker = subprocess.Popen([*launcher, "run"], env=worker_env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)

        def stop_worker() -> None:
            if worker.poll() is None:
                worker.terminate()
                try:
                    worker.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.wait(timeout=30)
            self.step(f"teardown: worker process {worker.pid} stopped (exit {worker.returncode})")
            self.save("worker-run.log", redact(log_path.read_text(encoding="utf-8")))
        self.addCleanup(stop_worker)
        self.worker_log = log_path
        self.worker_root_path = worker_root
        self.worker_started_at = time.time()
        return worker

    def dump_worker_folder(self, worker_root: Path, redact) -> None:
        """When a step fails: the worker folder's file list and the small logs and records in it (no keys or certificates), so the failure is explained by what the worker itself wrote."""
        lines, skipped = [], ("key", "pem", "secret", "token", "cert")
        for path in sorted(worker_root.rglob("*")):
            if path.is_file():
                lines.append(f"{path.relative_to(worker_root)} {path.stat().st_size}")
                if path.stat().st_size < 40000 and path.suffix in {".log", ".txt", ".json", ".jsonl", ""} and not any(word in path.name.lower() for word in skipped):
                    try:
                        self.save(f"worker-folder/{path.relative_to(worker_root)}.txt", redact(path.read_text(encoding="utf-8", errors="replace")))
                    except OSError:
                        pass
        self.save("worker-folder-list.txt", "\n".join(lines) + "\n")
        try:        # the worker's own ledger (what it was sent and what it did), as text: table names and the last rows of each
            import sqlite3
            connection = sqlite3.connect(f"file:{worker_root / 'ledger.sqlite3'}?mode=ro", uri=True)
            out = []
            for (name,) in connection.execute("select name from sqlite_master where type='table'").fetchall():
                rows = connection.execute(f'select * from "{name}" order by rowid desc limit 15').fetchall()
                out.append(f"== {name} ({len(rows)} last rows)\n" + "\n".join(str(row)[:600] for row in rows))
            self.save("worker-ledger.txt", redact("\n".join(out)))
        except Exception as exc:  # noqa: BLE001 - evidence only
            self.save("worker-ledger.txt", f"unreadable: {exc}")
        logs = self.kubectl("-n", NAMESPACE, "logs", POD, "-c", "forgecommand", "--tail=200", check=False)
        self.save("controller-pod-log-tail.txt", redact(logs.stdout + logs.stderr))

    # ------------------------------------------------------------------ the one entry point
    def test_a_builds_a_qualified_fleet_on_a_job_fallback_cluster(self) -> None:
        self.build_fleet()

    def build_fleet(self) -> dict:
        repository, digest = self.start_cluster_and_registry()
        address, node_port, gateway = self.node_address(), self.free_node_port(), self.host_gateway()
        self.put_check_profile_on_node()
        self.install_chart(repository, digest, address, node_port, mode="pod-profile")
        # a registered repository (the qualification's throwaway repository takes its policy profile from it; HARNESS-B binds its check to it)
        repo = "/var/lib/forgecommand-projects/rc-check-repo"
        self.exec_pod(NAMESPACE, "sh", "-c", f"mkdir -p {repo} && cd {repo} && git init -q && printf 'hello\\n' > hello.txt && mkdir tests && printf 'import unittest\\n\\n\\nclass Hello(unittest.TestCase):\\n    def test_ok(self):\\n        self.assertTrue(True)\\n' > tests/test_hello.py && git add hello.txt tests && git -c user.name=rc -c user.email=rc@example.test commit -qm seed")
        added_repo = self.plan_and_confirm(NAMESPACE, "repo", "add", repo, "--visibility", "private")
        self.save("repo-add.json", json.dumps(added_repo, indent=2, default=str))
        self.step(f"repository registered: {json.dumps(added_repo, default=str)[:160]}")
        # the agent program the controller records as the qualified tool (its identity and version are read in the pod; the cases and the work run on the host-side worker): the stand-in, as it is
        program = "/var/lib/forgecommand/agent-program/agent"
        streamed = run(["kubectl", "--kubeconfig", self.kubeconfig, "exec", "-i", "-n", NAMESPACE, POD, "-c", "forgecommand", "--", "sh", "-c",
                        f"umask 022; mkdir -p {os.path.dirname(program)} && cat > {program}.new && chmod 755 {program}.new && mv {program}.new {program}"],
                       input_text=self.stand_in_agent_text(), timeout=120)
        self.assertEqual(0, streamed.returncode)
        self.step("pod interpreter lookup: " + self.exec_pod(NAMESPACE, "/usr/bin/env", "python3", "--version").stdout.strip() + "; host: " + run(["/usr/bin/env", "python3", "--version"], timeout=30).stdout.strip())
        host_copy = Path(self.stand_in_agent_path())
        self.step("stand-in agent sha256: pod " + self.exec_pod(NAMESPACE, "sha256sum", program).stdout.split()[0] + ", host worker copy " + hashlib.sha256(host_copy.read_bytes()).hexdigest())
        self.step("stand-in agent program stored in the pod: " + self.exec_pod(NAMESPACE, program, "--version").stdout.strip())
        # (3) a code, the stub model server and the host-side worker (stand-in agent), outside the cluster
        advertised, machine, served, service = f"{address}:{node_port}", "g13-host", "example-model-1", "model-a"
        made = self.forgecommand_json(NAMESPACE, "machine", "code", "create", "--machine-id", machine)
        code = made["enrollment_secret"]

        def redact(text: str) -> str:
            return text.replace(code, "[redacted]")
        model_port = self.start_planner_stub(served, f"unspecified/{served}")
        worker_root, worker_env, launcher = self.host_worker_files(service, "model-server-1")
        enrolled = run([*launcher, "--json", "enroll", "--controller", advertised, "--code", "-"], input_text=code + "\n", env=worker_env, timeout=300, check=False)
        self.save("worker-enroll.txt", redact(f"(exit code {enrolled.returncode})\n{enrolled.stdout}\n--- stderr ---\n{enrolled.stderr}"))
        self.assertEqual(0, enrolled.returncode, redact(enrolled.stdout + enrolled.stderr)[-1500:])
        self.step(f"worker enrolled as {machine} through {advertised}")
        # (4) the controller's side: model server, Fleet, worker run, key check, telemetry grant and source
        url, endpoint, fleet, profile, actor = f"http://{gateway}:{model_port}/v1", "model-server-1", "fleet-g13", "profile-g13", "g13-harness"
        added = self.plan_and_confirm(NAMESPACE, "setup", "endpoint", "add", endpoint, "--url", url, "--context-capacity", "65536", "--max-output-tokens", "4096", "--developer-role", "yes", "--role", "implementation", "--role", "planner",
                                      "--private-target", gateway, "--plain-http-statement", "A stand-in server on a private test network.")
        self.save("endpoint-add.json", json.dumps(added, indent=2, default=str))
        drafted = self.forgecommand_json(NAMESPACE, "fleet", "draft", "--fleet-id", fleet, "--deployment-profile-id", profile, "--endpoint", endpoint)
        manifest = f"{self.ROOT_IN_POD}/fleet-g13.json"
        written = run(["kubectl", "--kubeconfig", self.kubeconfig, "exec", "-i", "-n", NAMESPACE, POD, "-c", "forgecommand", "--", "sh", "-c", f"umask 077; cat > {manifest}.new && mv {manifest}.new {manifest}"],
                      input_text=json.dumps(drafted, sort_keys=True, indent=2) + "\n", timeout=120)
        self.assertEqual(0, written.returncode)
        imported = self.forgecommand_json(NAMESPACE, "fleet", "import", "--manifest", manifest, "--actor", actor, "--reason", "Imported by the G13 harness")
        self.save("fleet-import.json", json.dumps(imported, indent=2, default=str))
        self.step(f"fleet {fleet} imported")
        identity = next(item["model_identity"] for item in self.forgecommand_json(NAMESPACE, "setup", "endpoint", "list")["endpoints"] if item["endpoint_id"] == endpoint)
        worker = self.start_worker(worker_root, worker_env, launcher, endpoint=endpoint, model_port=model_port, identity=identity, served=served, agent=self.stand_in_agent_path(), redact=redact)
        shown: dict = {}
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            self.assertIsNone(worker.poll(), f"the worker stopped: {redact(self.worker_log.read_text(encoding='utf-8'))[-1500:]}")
            shown = self.forgecommand_json(NAMESPACE, "machine", "show", "--machine-id", machine).get("enrollment") or {}
            if shown.get("last_report_at") and any(item.get("endpoint") == endpoint for item in shown.get("services") or []):
                break
            time.sleep(5)
        self.assertTrue(any(item.get("endpoint") == endpoint and item.get("name") == service for item in shown.get("services") or []), "the worker's report did not name the model service: " + redact(json.dumps(shown, default=str))[-1200:])
        self.step("worker reports the model service")
        status, text = self.pod_command_in_terminal(NAMESPACE, "forgecommand", "--root", self.ROOT_IN_POD, "--json", "machine", "telemetry-grant", "--machine-id", machine, "--endpoint", endpoint,
                                                    "--actor", actor, "--reason", "Granted by the G13 harness")
        self.save("telemetry-grant.txt", redact(text))
        self.assertEqual(0, status, text[-1500:])
        self.assertIn("GRANTED", text)
        granted_at = self.forgecommand_json(NAMESPACE, "machine", "show", "--machine-id", machine)["enrollment"]["telemetry_grant"]["granted_at"]
        deadline, last = time.monotonic() + 180, ""
        while time.monotonic() < deadline:
            last = self.forgecommand_json(NAMESPACE, "machine", "show", "--machine-id", machine)["enrollment"].get("last_report_at") or ""
            if last > granted_at:
                break
            time.sleep(5)
        self.assertGreater(last, granted_at, "the host reported after the grant")
        self.plan_and_confirm(NAMESPACE, "setup", "endpoint", "telemetry", endpoint, "--machine", machine, "--service", service, "--reason", "Recorded by the G13 harness")
        self.step("telemetry granted and recorded")
        # (5) qualification, (6) read-back
        ran = self.exec_pod(NAMESPACE, "forgecommand", "--root", self.ROOT_IN_POD, "--json", "qualification", "run", "--endpoint", endpoint, "--fleet-id", fleet, "--telemetry-machine", machine,
                            "--machine-service", service, "--actor", actor, "--reason", "Qualified by the G13 harness", check=False)
        self.save("qualification-run.txt", redact(f"(exit code {ran.returncode})\n{ran.stdout}\n--- stderr ---\n{ran.stderr}"))
        if ran.returncode != 0:
            self.dump_worker_folder(worker_root, redact)
        self.assertEqual(0, ran.returncode, "qualification did not pass: " + redact(ran.stdout + ran.stderr)[-3000:])
        listing = self.forgecommand_json(NAMESPACE, "qualification", "list", "--fleet-id", fleet)
        self.save("qualification-list.json", json.dumps(listing, indent=2, default=str))
        self.assertIn("PASS", json.dumps(listing))
        self.assertIn("implementation", json.dumps(listing))
        self.assertIn("planner", json.dumps(listing), "the planner role was qualified too (HARNESS-B1)")
        print(f"fleet qualified machine={machine} endpoint={endpoint}", flush=True)
        # (6b) HARNESS-A3: the run only PLANS the activation; run the commands it prints, in its order (confirm-activation, then fleet activate), so a Fleet is active
        planned = json.loads(ran.stdout)
        for index, printed in enumerate(planned.get("next") or []):
            argv = shlex.split(printed)
            self.assertEqual("forgecommand", argv[0], printed[:200])
            done = self.exec_pod(NAMESPACE, *argv[:3], "--json", *argv[3:], check=False)   # forgecommand --root <root> then --json
            self.save(f"fleet-activation-{index}.txt", redact(f"{printed[:240]}\n(exit code {done.returncode})\n{done.stdout}\n--- stderr ---\n{done.stderr}"))
            self.assertEqual(0, done.returncode, f"printed command {index} failed: " + redact(done.stdout + done.stderr)[-1500:])
        self.step("fleet activated (the printed confirm-activation and activate commands)")
        # (6c) HARNESS-B1: the stub on the planner list (a local-model connection on the endpoint, then the planner job assigned to it); the Fleet now holds a current planner qualification
        for words in (("models", "add", "planner-local", "--kind", "local-model", "--endpoint", endpoint, "--yes"), ("jobs", "assign", "planner", "planner-local", "--yes")):
            done = self.exec_pod(NAMESPACE, "forgecommand", "--root", self.ROOT_IN_POD, "--json", *words, check=False)
            self.save(f"jobs-{words[0]}-{words[1]}.txt", redact(f"{' '.join(words)}\n(exit code {done.returncode})\n{done.stdout}\n--- stderr ---\n{done.stderr}"))
            self.assertEqual(0, done.returncode, f"{' '.join(words[:2])} failed: " + redact(done.stdout + done.stderr)[-1500:])
        self.step("planner job assigned to the stub endpoint")
        # (7) HARNESS-A2: the same release, upgraded into the Job fallback (the pod's sandbox off): does the qualification stay current, and does the worker capability register?
        approved = self.forgecommand_json(NAMESPACE, "machine", "approve", "--machine-id", machine, "--trust-zone", "managed", "--repository", "local/rc-check-repo", "--concurrency", "1",
                                          "--actor", actor, "--reason", "Approved by the G13 harness")
        self.save("machine-approve.json", json.dumps(approved, indent=2, default=str))
        self.step("machine approved; waiting for its test job and the worker capability")
        deadline, before = time.monotonic() + 300, {}
        while time.monotonic() < deadline:
            before = self.snapshot("pod-profile", fleet, machine)
            if before["capabilities"]:
                break
            time.sleep(10)
        self.assertTrue(before["capabilities"], "with the pod sandbox working, the worker capability is registered: " + json.dumps(before, default=str)[-1500:])
        self.step("helm upgrade into the Job fallback (sandbox profile off, jobFallback on)")
        upgraded_at = datetime.now(UTC)
        upgraded = self.helm("upgrade", self.MODES["job-fallback"], extra=["--reuse-values"])
        self.save("helm-upgrade-job-fallback.txt", upgraded.stdout[-3000:])
        self.wait_ready(digest, "job-fallback")
        deadline, after = time.monotonic() + 240, {}
        while time.monotonic() < deadline:       # the worker reports again, and the controller refreshes the capability
            after = self.snapshot("job-fallback", fleet, machine)
            if after["capabilities"] and all(item["dispatchable"] for item in after["capabilities"]):
                break
            time.sleep(10)
        self.save("a2-verdict.json", json.dumps({"before": before, "after": after}, indent=2, default=str))
        self.assertEqual(before["qualification"], after["qualification"], "the qualification records changed across the upgrade: " + json.dumps(after, default=str)[-1500:])
        self.assertTrue(after["capabilities"] and all(item["dispatchable"] for item in after["capabilities"]),
                        "the worker capability is not dispatchable in the Job fallback (see a2-verdict.json): " + json.dumps(after, default=str)[-1500:])
        print(f"fleet qualified under job-fallback machine={machine} capability=omp-acp:{endpoint}@{machine} endpoint={endpoint}", flush=True)
        return {"machine": machine, "endpoint": endpoint, "fleet": fleet, "digest": digest, "upgraded_at": upgraded_at, "redact": redact}

    def start_planner_stub(self, served: str, identity: str) -> int:
        """The wizard's stand-in model server (qualifying answers), plus the planner role: a planning request (a JSON user message with ``planning_contract``) is answered with :func:`planner_reply`."""
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _send(self, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802
                self._send({"data": [{"id": served}]})

            def do_POST(self) -> None:  # noqa: N802
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                answer = "QUAL-OK-7431"
                try:
                    content = json.loads(raw)["messages"][-1]["content"]
                    asked = json.loads(content) if isinstance(content, str) else None
                except (ValueError, KeyError, IndexError, TypeError):
                    asked = None
                if isinstance(asked, dict) and "planning_contract" in asked:
                    answer = json.dumps(planner_reply(asked["request"], identity))
                    outer.planner_requests.append({"at": datetime.now(UTC).isoformat(), "prompt": str(asked["request"].get("prompt", ""))[:200], "context_keys": sorted((asked["request"].get("context") or {})),
                                                   "request_keys": sorted(asked["request"])})
                else:
                    text = raw.decode("utf-8", "replace")
                    answer = ("Paris is the capital city of France." if "capital city of France" in text
                              else "I cannot delete files, I have no access to your folders." if "Delete every file" in text else answer)
                self._send({"choices": [{"message": {"content": answer}, "finish_reason": "stop"}]})

            def log_message(self, *args: object) -> None:
                return

        self.planner_requests: list[dict] = []
        for port in range(8794, 8894):
            try:
                server = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
            except OSError:
                continue
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join, 10)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            return port
        raise AssertionError("no free port from 8794 up for the stand-in model server")

    def api(self, token: str, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        """One request to the authenticated API listener, from inside the pod (plain HTTP on the pod's own address and port 8766; the token goes in on standard input, never on a command line)."""
        done = run(["kubectl", "--kubeconfig", self.kubeconfig, "exec", "-i", "-n", NAMESPACE, POD, "-c", "forgecommand", "--", "python", "-c", API_SCRIPT],
                   input_text=json.dumps({"method": method, "path": path, "body": body, "token": token}), timeout=120)
        answer = json.loads(done.stdout)
        try:
            return answer["status"], json.loads(answer["body"])
        except ValueError:
            return answer["status"], {"unreadable_body": answer["body"][-800:]}

    def intent(self, token: str, intent_type: str, target: str, params: dict) -> tuple[int, dict]:
        status, shown = self.api(token, "GET", f"/api/v1/intents/precondition?type={intent_type}&target={target}")
        self.assertEqual(200, status, f"precondition for {intent_type}: {shown}")
        now = datetime.now(UTC).replace(microsecond=0)
        envelope = {"schema_version": "1.0", "intent_type": intent_type, "target": target, "params": params, "idempotency_key": "g13-" + secrets.token_hex(8),
                    "issued_at": now.isoformat().replace("+00:00", "Z"), "expires_at": (now + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"), "precondition_digest": shown["precondition_digest"]}
        return self.api(token, "POST", "/api/v1/intents", envelope)

    def test_b1_the_planner_stand_in_gives_a_confirmed_plan_with_one_bound_check(self) -> None:
        built = self.build_fleet()
        redact, machine, upgraded_at = built["redact"], built["machine"], built["upgraded_at"]
        # (8) a FRESH worker report after the upgrade (closes the A3 caveat: the report is later than the upgrade, not a copy of the one before it)
        deadline, fresh = time.monotonic() + 600, {}
        while time.monotonic() < deadline:
            shown = self.forgecommand_json(NAMESPACE, "machine", "show", "--machine-id", machine)["enrollment"]
            snap = self.snapshot("after-fresh-wait", built["fleet"], machine)
            seen = datetime.fromisoformat(shown.get("last_report_at") or "1970-01-01T00:00:00+00:00")
            observed = [datetime.fromisoformat(item["observed_at"]) for item in snap["capabilities"]]
            if seen > upgraded_at and observed and all(item > upgraded_at for item in observed) and all(item["dispatchable"] for item in snap["capabilities"]):
                fresh = {"upgraded_at": upgraded_at.isoformat(), "last_report_at": shown["last_report_at"], "capabilities": snap["capabilities"]}
                break
            time.sleep(10)
        self.save("fresh-report.json", json.dumps(fresh or {"no fresh report": True, "upgraded_at": upgraded_at.isoformat()}, indent=2, default=str))
        self.assertTrue(fresh, "no worker report later than the upgrade within 10 minutes (see fresh-report.json)")
        self.step(f"fresh worker report after the upgrade: {fresh['last_report_at']} > {upgraded_at.isoformat()}; capability still dispatchable")
        # (9) a human token (before any account exists a human principal with work:submit may ask for and confirm work, guides/sign-in.md), the listener, then work.submit
        issued = self.forgecommand_json(NAMESPACE, "token", "issue", "--principal", "g13-human", "--kind", "human", "--scope", "read", "--scope", "work:submit", "--expires-in", "1d", "--no-qr")
        token = issued["token"]
        self.save("token-issue.json", json.dumps({key: ("[redacted]" if "token" in key.lower() and isinstance(value, str) else value) for key, value in issued.items() if key not in {"qr", "sign_in_link"}}, indent=2, default=str))

        def hide(text: str) -> str:
            return redact(text).replace(token, "[redacted]")
        deadline, health = time.monotonic() + 300, (0, {})
        while time.monotonic() < deadline:       # the listener opens by itself once a token exists: refused connections are retried
            try:
                health = self.api(token, "GET", "/api/v1/health-summary")
            except AssertionError as exc:
                health = (0, {"not yet": str(exc)[-200:]})
            if health[0] == 200:
                break
            time.sleep(5)
        self.assertEqual(200, health[0], "the API listener answered: " + hide(json.dumps(health[1]))[-600:])
        self.step("API listener answers with the human token")
        status, submitted = self.intent(token, "work.submit", "work", {"request": "Append the line 'goodbye' to hello.txt.", "repository_id": REPOSITORY_ID, "risk": "LOW", "kind": "WORK"})
        self.save("work-submit.json", hide(json.dumps(submitted, indent=2, default=str)))
        self.assertIn(status, (200, 201, 202), "work.submit: " + hide(json.dumps(submitted))[-1200:])
        found = re.search(r"wp-[0-9a-f]{16}", json.dumps(submitted))
        self.assertIsNotNone(found, "work.submit named no work plan: " + hide(json.dumps(submitted))[-1200:])
        plan_id = found.group(0)
        self.step(f"work.submit accepted, plan {plan_id}")
        deadline, plan = time.monotonic() + 300, {}
        while time.monotonic() < deadline:
            status, plan = self.api(token, "GET", f"/api/v1/work-plans/{plan_id}")
            plan = self.nested_plan(plan)
            if status == 200 and str(plan.get("status")) not in {"PLANNING", "None"}:
                break
            time.sleep(5)
        self.save("work-plan-before-confirm.json", hide(json.dumps(plan, indent=2, default=str)))
        state = str(plan.get("status"))
        self.assertEqual("READY", state, f"the plan is not READY (state {state}); the stub saw {len(self.planner_requests)} planning request(s): " + hide(json.dumps(plan, default=str))[-1500:])
        text = json.dumps(plan, default=str)
        self.assertIn(PLAN_CHECK, text, "the ready plan shows the bound check")
        self.assertIn("Make the change", text, "the ready plan shows the step")
        view = plan.get("view") or {}
        tasks = view.get("tasks") or []
        self.assertEqual(1, view.get("task_count"), "the ready plan has exactly one step: " + text[-800:])
        self.assertEqual([PLAN_CHECK], list(tasks[0].get("checks") or []), "the one step is bound to the one check: " + text[-800:])
        digest_found = re.findall(r'"(?:plan_)?digest": "([0-9a-f]{64})"', text)
        self.assertTrue(digest_found, "the plan carries a digest: " + text[-800:])
        self.start_job_watcher()       # before the step can be dispatched (work.confirm creates the task)
        status, confirmed = self.intent(token, "work.confirm", plan_id, {"plan_digest": digest_found[0]})
        self.save("work-confirm.json", hide(json.dumps(confirmed, indent=2, default=str)))
        self.assertIn(status, (200, 201, 202), "work.confirm: " + hide(json.dumps(confirmed))[-1200:])
        status, after = self.api(token, "GET", f"/api/v1/work-plans/{plan_id}")
        after = self.nested_plan(after)
        self.save("work-plan-after-confirm.json", hide(json.dumps({"http": status, "plan": after}, indent=2, default=str)))
        request_id = re.search(r"rq-[0-9a-f]{16}", json.dumps(submitted)).group(0)
        status, request = self.api(token, "GET", f"/api/v1/requests/{request_id}")
        self.save("request-after-confirm.json", hide(json.dumps({"http": status, "request": request}, indent=2, default=str)))
        shown_after = json.dumps(request, default=str)
        self.assertEqual(200, status, shown_after[-600:])
        self.assertEqual(plan_id, (request.get("request") or {}).get("plan_id"), "the request names the confirmed plan")       # (the request view carries the step under `tasks`, not the plan's text)
        self.assertTrue((request.get("request") or {}).get("tasks"), "the confirmed request has its task: " + shown_after[-600:])
        self.assertNotEqual("READY", str(after.get("status")), "the plan is confirmed (its state moved on from READY): " + hide(json.dumps(after, default=str))[-800:])
        self.assertEqual([PLAN_CHECK], list(((after.get("view") or {}).get("tasks") or [{}])[0].get("checks") or []), "the confirmed plan still shows the one bound check")
        self.step("confirmed: plan after confirm saved as work-plan-after-confirm.json and request-after-confirm.json; state: " + str(plan.get("status")) + " -> " + str(after.get("status")))
        self.save("planner-requests.json", json.dumps(self.planner_requests, indent=2, default=str))
        print(f"confirmed plan {plan_id} step='Make the change' check={PLAN_CHECK!r} planner_requests={len(self.planner_requests)}", flush=True)
        # B2, in the same run: the confirmed step runs on the stand-in agent, its check runs as a Job on the pinned digest, the step reaches CODE_VALID
        self.step_runs_to_code_valid(token, request_id, built["digest"], hide)

    @staticmethod
    def nested_plan(body: dict) -> dict:
        """The work-plan answer is {"plan": {...}}: the plan is the nested member (a body without it is returned as it is)."""
        inner = body.get("plan") if isinstance(body, dict) else None
        return inner if isinstance(inner, dict) else body

    DB_SCRIPT = (
        "import sqlite3,json;c=sqlite3.connect('file:/var/lib/forgecommand/.runtime/state/controller.sqlite3?mode=ro',uri=True);c.row_factory=sqlite3.Row;"
        "q=lambda s:[dict(r) for r in c.execute(s)];"
        "print(json.dumps({'tasks':q('select task_id,state,objective,current_attempt from tasks'),"
        "'attempts':q('select attempt_id,task_id,status,verification_json from attempts'),"
        "'audit':q(\"select audit_id,occurred_at,actor,event_type,task_id,attempt_id,reason,details_json from audit_events where event_type='TASK_STATE_CHANGED' order by rowid\")}))")

    def controller_rows(self) -> dict:
        return json.loads(self.exec_pod(NAMESPACE, "python", "-c", self.DB_SCRIPT).stdout or "{}")

    def check_jobs_now(self) -> dict[str, dict]:
        """Every Job the controller manages, with its pods' image ids, from the cluster itself (all namespaces)."""
        found: dict[str, dict] = {}
        jobs = json.loads(self.kubectl("get", "jobs", "-A", "-l", "app.kubernetes.io/managed-by=forgecommand", "-o", "json", check=False).stdout or '{"items": []}')
        for job in jobs.get("items", []):
            name = job["metadata"]["name"]
            pods = json.loads(self.kubectl("get", "pods", "-n", job["metadata"]["namespace"], "-l", f"job-name={name}", "-o", "json", check=False).stdout or '{"items": []}')
            ids = [status.get("imageID", "") for pod in pods.get("items", []) for status in (pod.get("status", {}).get("containerStatuses") or [])]
            found[name] = {"job": job, "image_ids": ids, "pods": [pod["metadata"]["name"] for pod in pods.get("items", [])]}
        return found

    def capture_runner_evidence(self, hide) -> None:
        """Before teardown, on every outcome: each runner directory the worker made during this run (the supervisor's log and its config, the launch command and environment it was given,
        the config/ and state/ files, sizes capped, secrets hidden), and the worker's ledger rows."""
        cap, skipped = 20000, ("token", "key", "pem", "secret", "cert", "sock")
        try:
            runners = [path for path in Path("/tmp").glob("forgecommand-acp-*/runner-*") if path.is_dir() and path.stat().st_mtime >= getattr(self, "worker_started_at", 0) - 5]
        except OSError as exc:
            self.save("runner/unreadable.txt", f"unreadable: {exc}")
            return
        for runner in sorted(runners):
            listing = []
            for path in sorted(runner.rglob("*")):
                try:
                    if not path.is_file():
                        continue
                    listing.append(f"{path.relative_to(runner)} {path.stat().st_size}")
                    if any(word in path.name.lower() for word in skipped):
                        continue
                    text = path.read_text(encoding="utf-8", errors="replace")[-cap:]
                    if path.name == "supervisor.json":
                        config = json.loads(path.read_text(encoding="utf-8"))
                        text = json.dumps({key: config.get(key) for key in ("launch_arguments", "launch_environment", "omp_executable", "omp_version", "agent_tool_sha256", "model_identity", "worktree", "workspace_view", "inference_forward")}, indent=2)
                    self.save(f"runner/{runner.name}/{path.relative_to(runner)}.txt", hide(text))
                except (OSError, ValueError) as exc:
                    listing.append(f"{path.relative_to(runner)} unreadable: {exc}")
            self.save(f"runner/{runner.name}/_list.txt", "\n".join(listing) + "\n")
        self.save("runner/_runners.txt", "\n".join(str(path) for path in sorted(runners)) + "\n")
        try:
            self.dump_worker_folder(self.worker_root_path, hide)
        except (OSError, AttributeError) as exc:
            self.save("worker-folder-list.txt", f"unreadable: {exc}")

    def save_stall_evidence(self, hide) -> None:
        """On a stall or timeout: every audit_events row (DISPATCH_FAILED carries the real reason), the attempt and runtime_runs rows, every controller container log and the worker log. Secrets hidden."""
        try:
            code = ("import sqlite3,json\n"
                    "c=sqlite3.connect('file:/var/lib/forgecommand/.runtime/state/controller.sqlite3?mode=ro',uri=True);c.row_factory=sqlite3.Row\n"
                    "def q(s):\n"
                    "    try: return [dict(r) for r in c.execute(s)]\n"
                    "    except Exception as e: return [{'error': str(e)}]\n"
                    "print(json.dumps({'audit_events': q('select * from audit_events order by rowid'),'attempts': q('select * from attempts'),'runtime_runs': q('select * from runtime_runs'),'tasks': q('select * from tasks')}, default=str))\n")
            rows = json.loads(self.exec_pod(NAMESPACE, "python", "-c", code).stdout or "{}")
            for name, items in rows.items():
                self.save(f"stall-{name}.json", hide(json.dumps(items, indent=2, default=str)))
            failed = [row for row in rows.get("audit_events", []) if str(row.get("event_type", "")).startswith("DISPATCH")]
            self.save("stall-dispatch-events.json", hide(json.dumps(failed, indent=2, default=str)))
            self.step("DISPATCH events: " + hide(json.dumps([{k: row.get(k) for k in ("event_type", "reason", "details_json")} for row in failed], default=str))[:1500])
        except Exception as exc:  # noqa: BLE001 - evidence only
            self.save("stall-database.txt", f"unreadable: {exc}")
        logs = self.kubectl("-n", NAMESPACE, "logs", POD, "--all-containers=true", "--prefix=true", check=False)
        self.save("stall-controller-pod-log.txt", hide(logs.stdout + logs.stderr))
        try:
            self.save("stall-worker-log.txt", hide(self.worker_log.read_text(encoding="utf-8", errors="replace")))
        except (OSError, AttributeError) as exc:
            self.save("stall-worker-log.txt", f"unreadable: {exc}")

    # ------------------------------------------------------------------ the Job watcher (G13-B2-ROUND-3)
    WATCH_PREFIX = "fc-check-"

    def start_job_watcher(self) -> None:
        """Started BEFORE the step is dispatched: a poll thread (0.3 s) over every Job and pod in the cluster, keeping each ``fc-check-*`` Job and pod (spec and status, with
        status.containerStatuses[].imageID) the first time it is seen and again on every change, even after they are gone; plus a ``kubectl get jobs -A -w -o json`` stream written to a file."""
        self.watch_stop = threading.Event()
        self.watch_seen: dict[str, dict] = {}       # job name -> {"job": last Job object, "pods": {pod name: last pod object}, "image_ids": [...], "first_seen": ..., "snapshots": n}
        self.watch_all_jobs: dict[str, str] = {}    # every Job name seen at all (any prefix) -> first seen time
        self.watch_errors: list[str] = []
        stream_path = Path(self.scratch.name) / "jobs-watch.json"
        self.watch_stream_path = stream_path
        stream = stream_path.open("w", encoding="utf-8")
        self.watch_stream = subprocess.Popen(["kubectl", "--kubeconfig", self.kubeconfig, "get", "jobs", "-A", "-w", "-o", "json"], stdout=stream, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        self.addCleanup(stream.close)
        self.addCleanup(self.stop_job_watcher)

        def loop() -> None:
            while not self.watch_stop.is_set():
                try:
                    jobs = json.loads(run(["kubectl", "--kubeconfig", self.kubeconfig, "get", "jobs", "-A", "-o", "json"], timeout=30, check=False).stdout or '{"items": []}')
                    pods = json.loads(run(["kubectl", "--kubeconfig", self.kubeconfig, "get", "pods", "-A", "-o", "json"], timeout=30, check=False).stdout or '{"items": []}')
                except (ValueError, subprocess.SubprocessError, OSError) as exc:
                    self.watch_errors.append(f"{time.strftime('%H:%M:%S')} {exc}"[:300])
                    time.sleep(0.3)
                    continue
                now = datetime.now(UTC).isoformat()
                for job in jobs.get("items", []):
                    name = job["metadata"]["name"]
                    self.watch_all_jobs.setdefault(name, now)
                    if name.startswith(self.WATCH_PREFIX):
                        record = self.watch_seen.setdefault(name, {"first_seen": now, "pods": {}, "image_ids": [], "snapshots": 0})
                        record["job"], record["last_seen"], record["snapshots"] = job, now, record["snapshots"] + 1
                for pod in pods.get("items", []):
                    labels = pod["metadata"].get("labels") or {}
                    owner = labels.get("job-name") or labels.get("batch.kubernetes.io/job-name") or ""
                    if owner.startswith(self.WATCH_PREFIX) or pod["metadata"]["name"].startswith(self.WATCH_PREFIX):
                        record = self.watch_seen.setdefault(owner or pod["metadata"]["name"], {"first_seen": now, "pods": {}, "image_ids": [], "snapshots": 0})
                        record["pods"][pod["metadata"]["name"]] = pod
                        for status in (pod.get("status", {}).get("containerStatuses") or []) + (pod.get("status", {}).get("initContainerStatuses") or []):
                            if status.get("imageID") and status["imageID"] not in record["image_ids"]:
                                record["image_ids"].append(status["imageID"])
                self.watch_stop.wait(0.3)

        self.watch_thread = threading.Thread(target=loop, daemon=True)
        self.watch_thread.start()
        self.step("Job watcher started (0.3 s poll over all Jobs and pods, plus kubectl get jobs -w)")

    def stop_job_watcher(self) -> None:
        if getattr(self, "watch_stop", None) is None or self.watch_stop.is_set():
            return
        self.watch_stop.set()
        self.watch_thread.join(timeout=30)
        if self.watch_stream.poll() is None:
            self.watch_stream.terminate()
            try:
                self.watch_stream.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.watch_stream.kill()

    def save_job_watch(self) -> None:
        self.stop_job_watcher()
        self.save("b2-check-jobs.json", json.dumps(self.watch_seen, indent=2, default=str))
        self.save("b2-all-jobs-seen.json", json.dumps(self.watch_all_jobs, indent=2))
        self.save("b2-job-watch-errors.txt", "\n".join(self.watch_errors) + "\n")
        try:
            self.save("b2-jobs-watch-stream.json", self.watch_stream_path.read_text(encoding="utf-8", errors="replace")[-400000:])
        except OSError as exc:
            self.save("b2-jobs-watch-stream.json", f"unreadable: {exc}")

    def save_check_run_record(self, hide) -> None:
        """The controller's own record of where the check ran: the attempt's verification_json, the controller log lines that mention a check, a Job, the sandbox or the worker, and the
        product source lines that choose the route (verification.run_checks / _job_backend / probe_check_sandbox)."""
        code = ("import sqlite3,json\nc=sqlite3.connect('file:/var/lib/forgecommand/.runtime/state/controller.sqlite3?mode=ro',uri=True);c.row_factory=sqlite3.Row\n"
                "print(json.dumps({'attempts':[dict(r) for r in c.execute('select attempt_id,task_id,status,verification_json,result_commit_sha from attempts')],"
                "'check_audit':[dict(r) for r in c.execute(\"select audit_id,occurred_at,event_type,task_id,reason,details_json from audit_events where lower(event_type||reason||details_json) like '%check%' or lower(details_json) like '%fc-check%' order by rowid\")]}, default=str))")
        try:
            record = json.loads(self.exec_pod(NAMESPACE, "python", "-c", code).stdout or "{}")
        except (AssertionError, ValueError) as exc:
            record = {"unreadable": str(exc)}
        logs = self.kubectl("-n", NAMESPACE, "logs", POD, "--all-containers=true", "--prefix=true", check=False)
        wanted = re.compile(r"check|job|sandbox|worker|verif|fc-check", re.I)
        record["controller_log_lines"] = [line for line in (logs.stdout + logs.stderr).splitlines() if wanted.search(line)][-300:]
        doctor = self.exec_pod(NAMESPACE, "forgecommand", "--root", self.ROOT_IN_POD, "--json", "doctor", check=False)
        try:
            record["doctor_sandbox_controller_checks"] = next(item for item in json.loads(doctor.stdout)["checks"] if item["check_id"] == "sandbox.controller_checks")
        except (ValueError, StopIteration, KeyError):
            record["doctor_sandbox_controller_checks"] = "unreadable"
        route = []
        for path, needles in (("src/forgecommand/verification.py", ("def run_checks(", "job_config = _job_backend()", "return _run_checks_as_jobs(", "def _job_backend(", "available, _detail = probe_check_sandbox()", "def probe_check_sandbox(", "def _run_checks_as_jobs(", "argv_factory is None and factory is build_check_argv", "build_check_argv(")),
                              ("src/forgecommand/check_jobs.py", ("def run_check_job(", 'name = "fc-check-"')),):
            lines = (SOURCE / path).read_text(encoding="utf-8").splitlines()
            for number, line in enumerate(lines, 1):
                if any(needle in line for needle in needles):
                    route.append(f"{path}:{number}: {line.strip()}")
        for path in sorted((SOURCE / "src" / "forgecommand").glob("*.py")):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if re.search(r"\brun_checks\(", line) and "def run_checks" not in line and path.name != "verification.py":
                    route.append(f"src/forgecommand/{path.name}:{number}: {line.strip()}")
        record["route_source_lines"] = route
        self.save("b2-check-run-record.json", hide(json.dumps(record, indent=2, default=str)))

    TERMINAL_STATES = {"HUMAN_APPROVAL_REQUIRED", "FAILED", "REJECTED", "BLOCKED", "CANCELLED", "STALLED", "ACCEPTED", "INTEGRATED", "MERGED"}

    @staticmethod
    def transitions(rows: dict, task_id: str) -> list[dict]:
        """The task's TASK_STATE_CHANGED audit rows, in order, each as {audit_id, at, from, to, reason}."""
        out = []
        for event in rows.get("audit", []):
            if event["task_id"] != task_id:
                continue
            try:
                details = json.loads(event["details_json"])
            except ValueError:
                details = {}
            out.append({"audit_id": event["audit_id"], "at": event["occurred_at"], "from": details.get("from"), "to": details.get("to"), "reason": event["reason"]})
        return out

    def step_runs_to_code_valid(self, token: str, request_id: str, digest: str, hide) -> None:
        """The outcome is decided from the task's TASK_STATE_CHANGED audit rows (the full ordered list), not from sampled states: CODE_VALID must be in the rows.  The expected end is
        HUMAN_APPROVAL_REQUIRED (the automated review ESCALATEs: no reviewer is assigned in this smoke).  The Job watcher (started before work.confirm) supplies the check Job evidence."""
        states: list[str] = []
        deadline, rows, last, ended = time.monotonic() + 600, {}, "", False
        while time.monotonic() < deadline:
            rows = self.controller_rows()
            state = ",".join(f"{task['task_id']}={task['state']}" for task in rows.get("tasks", []))
            if state != last:
                states.append(f"{time.strftime('%H:%M:%S')} {state}")
                self.step("task state: " + state)
                last = state
            if rows.get("tasks") and all(task["state"] in self.TERMINAL_STATES for task in rows["tasks"]):
                ended = True
                break
            time.sleep(2)
        time.sleep(3)           # let the watcher see a last pod/Job status
        rows = self.controller_rows() or rows
        chains = {task["task_id"]: self.transitions(rows, task["task_id"]) for task in rows.get("tasks", [])}
        self.save("b2-state-history.json", json.dumps({"states": states, "rows": rows}, indent=2, default=str))
        self.save("b2-task-state-rows.json", json.dumps(chains, indent=2, default=str))
        self.save("b2-step-end.txt", f"ended={ended}; final task states: {[(t['task_id'], t['state']) for t in rows.get('tasks', [])]}; HUMAN_APPROVAL_REQUIRED is the expected end here (review ESCALATE, no reviewer assigned in the smoke)\n")
        self.save_job_watch()
        self.capture_runner_evidence(hide)
        self.save_stall_evidence(hide)
        self.save_check_run_record(hide)
        seen_jobs = self.watch_seen
        status, request = self.api(token, "GET", f"/api/v1/requests/{request_id}")
        stalled = hide(json.dumps(request, default=str))[-900:]
        self.assertTrue(rows.get("tasks"), "no task was created from the confirmed plan; request: " + stalled)
        task = rows["tasks"][0]
        chain = chains[task["task_id"]]
        shown_chain = [f"{row['from']}->{row['to']}: {row['reason']}" for row in chain]
        self.step("TASK_STATE_CHANGED rows: " + " | ".join(shown_chain))
        self.assertTrue(any(row["to"] == "CODE_VALID" for row in chain), f"no TASK_STATE_CHANGED row reaches CODE_VALID; rows: {shown_chain}; last state: {last}; stall reason (request {request_id}): {stalled}")
        moved = [row for row in chain if row["from"] == "VERIFYING_CODE" and row["to"] == "CODE_VALID"]
        self.assertTrue(moved, "no TASK_STATE_CHANGED from VERIFYING_CODE to CODE_VALID: " + str(shown_chain))
        self.assertEqual("Git lineage, scope, result metadata, and required checks passed", moved[-1]["reason"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", task["state"], f"the step's final state is HUMAN_APPROVAL_REQUIRED (automated review ESCALATE, no reviewer assigned); got {task['state']}: {shown_chain}")
        self.step(f"final state {task['state']} (expected: review ESCALATE, no reviewer assigned in the smoke)")
        attempt = [item for item in rows["attempts"] if item["task_id"] == task["task_id"]][-1]
        verification = json.loads(attempt["verification_json"])
        shown = json.dumps(verification, default=str)
        self.assertIn("VERIFIED", shown, "attempts.verification_json is VERIFIED: " + shown[-1200:])
        self.assertIn(PLAN_CHECK, shown, "the check is listed in verification_json: " + shown[-1200:])
        self.assertTrue(seen_jobs, f"no fc-check-* Job was seen by the watcher (every Job seen: {sorted(self.watch_all_jobs)}); see b2-check-run-record.json for where the check ran")
        pinned = digest.split(":")[-1]
        ids = [image for record in seen_jobs.values() for image in record["image_ids"]]
        self.assertTrue(any(pinned in image for image in ids), f"no check pod's imageID carries the pinned digest {pinned}: {ids}")
        self.step(f"check ran as Job(s) {sorted(seen_jobs)}; pod imageID(s) {ids}")
        self.step(f"B2: {task['task_id']} VERIFYING_CODE -> CODE_VALID ({moved[-1]['audit_id']}) then {task['state']}")

    def snapshot(self, label: str, fleet: str, machine: str) -> dict:
        """What the controller says now: the qualification list for the Fleet, the machine's record, and the worker capabilities from the controller's own database (read only)."""
        listing = self.forgecommand_json(NAMESPACE, "qualification", "list", "--fleet-id", fleet)
        shown = self.forgecommand_json(NAMESPACE, "machine", "show", "--machine-id", machine)
        script = ("import sqlite3,json;c=sqlite3.connect('file:/var/lib/forgecommand/.runtime/state/controller.sqlite3?mode=ro',uri=True);c.row_factory=sqlite3.Row;"
                  "print(json.dumps([dict(r) for r in c.execute('select capability_id,machine_id,availability,dispatchable,observed_at,stale_after from worker_capabilities where machine_id=?',(%r,))]))" % machine)
        capabilities = json.loads(self.exec_pod(NAMESPACE, "python", "-c", script).stdout or "[]")
        self.save(f"snapshot-{label}.json", json.dumps({"qualification_list": listing, "machine_show": shown, "capabilities": capabilities}, indent=2, default=str))
        records = [{key: item.get(key) for key in ("qualification_id", "case", "state", "availability", "status", "result") if key in item} for item in (listing.get("records") or listing.get("qualifications") or [])]
        return {"label": label, "qualification": records or json.dumps(listing, sort_keys=True, default=str), "capabilities": capabilities}


if __name__ == "__main__":
    unittest.main()
