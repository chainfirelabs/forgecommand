"""FC-41.4a3a: the host half of the Kubernetes setup (``forgecommand setup kubernetes``).

Fakes only: a fake ``kubectl``, ``helm``, ``kind`` and ``docker`` on a scratch PATH that record every argument list and answer from small files.  No test reaches a cluster, a registry,
a network or a port.  The chart tests render with the real ``helm template`` when it is installed.
"""
from __future__ import annotations

import io
import json
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import setup_kubernetes as sk

FAKE = r'''#!{python}
import json, os, sys
from pathlib import Path

fake = Path(os.environ["FAKE_DIR"])
program = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(fake / "argv.log", "a") as handle:
    handle.write(json.dumps([program, *args]) + "\n")


def read(name, default=""):
    path = fake / name
    return path.read_text().strip() if path.exists() else default


if program == "kubectl":
    rest = args[:]
    while rest[:1] in (["--kubeconfig"], ["--context"]):
        rest = rest[2:]
    if rest[:2] == ["config", "current-context"]:
        if read("ctx"):
            print(read("ctx"))
            sys.exit(0)
        sys.exit(1)
    if rest[:2] == ["config", "view"]:
        print("" if (fake / "noserver").exists() else "https://10.0.0.20:6443")
    elif rest[:1] == ["version"]:
        print(read("server_version", json.dumps({{"serverVersion": {{"major": "1", "minor": "33"}}}})))
    elif rest[:2] == ["get", "storageclass"]:
        if read("sc_fail"):
            sys.stderr.write('Error from server (Forbidden): storageclasses.storage.k8s.io is forbidden\n')
            sys.exit(1)
        print(read("sc", json.dumps({{"items": [{{"metadata": {{"name": "standard", "annotations": {{"storageclass.kubernetes.io/is-default-class": "true"}}}}}}]}})))
    elif rest[:2] == ["get", "namespace"]:
        state = read("ns", "absent")
        if state == "absent":
            sys.stderr.write('Error from server (NotFound): namespaces "x" not found\n')
            sys.exit(1)
        labels = {{"app.kubernetes.io/managed-by": "forgecommand-setup"}} if state == "ours" else {{}}
        print(json.dumps({{"metadata": {{"labels": labels}}}}))
    elif rest[:1] == ["exec"]:
        if rest[-2:] == ["upgrade", "plan"]:
            sys.stdout.write(read("plan_out", json.dumps({{"status": "UP_TO_DATE", "current_schema": 14, "target_schema": 14, "pending_migrations": [], "plan_digest": "a" * 64}})) + "\n")
            sys.exit(int(read("plan_rc", "0")))
        if rest[-1:] in (["pause"], ["drain"], ["workers-drain"]):
            if read("pause_fail") or (read("drain_fail") and rest[-1:] in (["drain"], ["workers-drain"])) or (read("drain_old_only") and rest[-1:] == ["drain"]):
                sys.stderr.write("error: unable to upgrade connection: container not found\n")
                sys.exit(1)
            sys.exit(0)
        if rest[-2:] == ["--json", "status"]:
            sys.stdout.write(read("status_out", json.dumps({{"active_worker_count": 0}})) + "\n")
            sys.exit(int(read("status_rc", "0")))
        if rest[-1:] == ["resume"] or rest[-1:] == ["workers-resume"]:
            refused = (read("resume_fail") and rest[-2:] != ["workers", "resume"]) or (read("workers_resume_old_only") and rest[-2:] == ["workers", "resume"]) or (read("workers_resume_fail") and rest[-1:] == ["workers-resume"])
            if refused:
                sys.stderr.write("error: resume refused\n")
                sys.exit(1)
            sys.exit(0)
        if "--pending-host-action" in rest:
            sys.stdout.write(read("pending", '{{"pending_host_action": null}}') + "\n")
            sys.exit(int(read("pending_rc", "0")))
        if rest[-3:-1] == ["sh", "-c"] and "record-present" in rest[-1]:
            sys.stdout.write(read("record", "record-present") + "\n")
            sys.exit(0)
        if rest[-2:-1] == ["-c"] and "--answers" in rest[-1]:
            (fake / "pod_answers.json").write_text(sys.stdin.read())
            (fake / "pod_script.txt").write_text(rest[-1])
            sys.stdout.write(read("pod_out", "pod wizard output") + "\n")
            sys.exit(int(read("pod_rc", "1")))
        if "import-bundle" in rest:
            if not (fake / "imp_noread").exists():
                import hashlib
                data = sys.stdin.buffer.read()
                (fake / "imp_stdin.json").write_text(json.dumps({{"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}}))
            sys.stdout.write(read("imp_out", json.dumps({{"status": "PLAN", "checkout": "/var/lib/forgecommand-projects/proj", "digest": "d" * 64, "repository_id": "example/proj",
                                                         "entry": {{"remote_url": "https://example.test/example/proj.git"}}}})) + "\n")
            sys.exit(int(read("imp_rc", "4")))
        if "add" in rest:
            sys.stdout.write(read("add_out", "{{}}") + "\n")
            sys.exit(int(read("add_rc", "0")))
    elif rest[:1] == ["get"] and rest[1].startswith(("pod/", "statefulset/")) and rest[-1] == "json":
        name = "pod_json" if rest[1].startswith("pod/") else "sts_json"
        if not (fake / name).exists():
            sys.stderr.write('Error from server (NotFound): not found\n')
            sys.exit(1)
        print(read(name))
    elif rest[:1] == ["delete"]:
        if read("delete_fail") and rest[1] == "pod" or read("plan_delete_fail") and rest[1].startswith("pod/"):
            sys.stderr.write("Error from server (Forbidden): pods is forbidden\n")
            sys.exit(1)
    elif rest[:2] == ["get", "statefulset/forgecommand"] or (rest[:1] == ["get"] and rest[1].startswith("statefulset/")):
        spec = rest[-1]
        if "imagePullPolicy" in spec:
            print(read("pull_policy", "IfNotPresent"), end="")
        elif "imagePullSecrets" in spec:
            print(read("pull_secrets", ""), end="")
        else:
            print(read("sts_image", "registry.example.test/team/forgecommand@sha256:" + "b" * 64), end="")
    elif rest[:1] == ["scale"]:
        if read("scale_down_fail") and "--replicas=0" in rest:
            sys.stderr.write("forbidden\n")
            sys.exit(1)
        if read("scale_up_fail") and "--replicas=1" in rest:
            sys.stderr.write("forbidden\n")
            sys.exit(1)
    elif rest[:1] == ["run"]:
        if read("run_fail"):
            sys.stderr.write("already exists\n")
            sys.exit(1)
    elif rest[:2] in (["rollout", "restart"], ["rollout", "status"]):
        if read("rollout_fail") and rest[1] == "status":
            sys.stderr.write("error: timed out\n")
            sys.exit(1)
    elif rest[:2] == ["create", "namespace"]:
        (fake / "ns").write_text("exists")
    elif rest[:2] == ["label", "namespace"]:
        (fake / "ns").write_text("ours")
elif program == "helm":
    rest = args[:]
    while rest[:1] in (["--kubeconfig"], ["--kube-context"]):
        rest = rest[2:]
    if rest[:1] == ["status"]:
        state = read("release", "absent")
        if state == "absent":
            sys.stderr.write("Error: release: not found\n")
            sys.exit(1)
        body = {{"info": {{"status": state}}}}
        if read("revision", "3") != "none":
            body["version"] = json.loads(read("revision", "3"))
        print(json.dumps(body))
    elif rest[:1] == ["rollback"]:
        if read("rollback_fail"):
            sys.stderr.write("Error: rollback failed\n")
            sys.exit(1)
    elif rest[:2] == ["get", "values"]:
        stamp = read("sts_stamp")
        body = {{"podAnnotations": {{"forgecommand-setup-wizard": stamp}}}} if stamp else {{}}
        saved = Path(os.environ.get("FAKE_STATE", "/nonexistent")) / "values.yaml"
        if stamp and saved.exists():
            try:
                body = json.loads(saved.read_text())      # the release holds what the setup last applied (P4-08: the wizard compares it with the saved file)
                body["podAnnotations"] = {{"forgecommand-setup-wizard": stamp}}
            except ValueError:                            # a corrupt saved file is the wizard's own refusal to make, not the release's
                pass
        if (fake / "hand_values.json").exists():          # options set on the release with Helm
            def merge(into, extra):
                for key, value in extra.items():
                    if isinstance(value, dict) and isinstance(into.get(key), dict):
                        merge(into[key], value)
                    else:
                        into[key] = value
            merge(body, json.loads(read("hand_values.json")))
        if read("get_values_rc"):
            sys.stderr.write("Error: Kubernetes cluster unreachable\n")
            sys.exit(1)
        print(read("get_values_raw") or json.dumps(body))
    elif rest[:1] in (["install"], ["upgrade"]):
        if read("helm_fail"):
            sys.stderr.write("Error: timed out waiting for the condition\n")
            sys.exit(1)
        files = [rest[index + 1] for index, word in enumerate(rest) if word == "-f"]
        values = json.loads(Path(files[0]).read_text())
        if len(files) > 1:
            (fake / "carried_seen.json").write_text(json.dumps({{"path": files[1], "mode": os.stat(files[1]).st_mode & 0o777, "values": json.loads(Path(files[1]).read_text())}}))
        (fake / "values_seen.json").write_text(json.dumps(values))
        (fake / "release").write_text("deployed")
        (fake / "sts_stamp").write_text(values["podAnnotations"]["forgecommand-setup-wizard"])
elif program in ("docker", "podman"):
    if args[:1] == ["save"]:
        if read("docker_save_fail"):
            sys.stderr.write("Error response from daemon: No such image\n")
            sys.exit(1)
        import tarfile
        out = args[args.index("--output") + 1]
        with open(fake / "saved.json", "w") as handle:
            json.dump({{"path": out, "file_mode": os.stat(out).st_mode & 0o777, "dir_mode": os.stat(os.path.dirname(out)).st_mode & 0o777}}, handle)
        index = json.dumps({{"manifests": [{{"digest": read("img_digest", "sha256:" + "a" * 64)}}]}}).encode()
        with tarfile.open(out, "w") as archive:
            info = tarfile.TarInfo("index.json")
            info.size = len(index)
            import io
            archive.addfile(info, io.BytesIO(index))
    elif args[:1] == ["exec"] and args[2:6] == ["ctr", "--namespace=k8s.io", "images", "ls"]:
        if read("ctr_fail"):
            sys.stderr.write("Cannot connect to the Docker daemon\n")
            sys.exit(1)
        print(read("ctr_names", "docker.io/library/forgecommand:1.0") + "\nsha256:" + "c" * 64)
    elif args[:1] == ["exec"] and args[2:5] == ["ctr", "--namespace=k8s.io", "images"] and "tag" in args:
        if read("ctr_tag_fail"):
            sys.stderr.write("ctr: failed\n")
            sys.exit(1)
    else:
        sys.stderr.write("unexpected docker call\n")
        sys.exit(2)
elif program == "kind":
    if args[:2] == ["get", "nodes"]:
        print("\n".join(read("kind_nodes", args[3] + "-control-plane").split()))
        sys.exit(0)
    if args[:2] == ["load", "image-archive"]:
        with open(fake / "kind_saw.json", "w") as handle:
            json.dump({{"path": args[2], "exists": os.path.isfile(args[2])}}, handle)
    if read("kind_fail"):
        sys.stderr.write("no such cluster\n")
        sys.exit(1)
'''
DIGEST = "sha256:" + "b" * 64
REGISTRY_IMAGE = "registry.example.test/team/forgecommand@" + DIGEST


class Case(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.fake = base / "fake"
        self.fake.mkdir()
        for name in ("kubectl", "helm", "kind", "docker", "podman"):
            path = self.fake / name
            path.write_text(FAKE.format(python=sys.executable))
            path.chmod(0o755)
        self.chart = base / "chart"
        self.chart.mkdir()
        (self.chart / "Chart.yaml").write_text("name: forgecommand\n")
        self.state = base / "state"
        self.env = {"PATH": f"{self.fake}:/usr/bin:/bin", "FAKE_DIR": str(self.fake), "HOME": str(base), "TERM": "dumb", "FAKE_STATE": str(self.state)}
        self.put("ctx", "dev-context")

    def put(self, name: str, text: str) -> None:
        (self.fake / name).write_text(text)

    def log(self) -> list[list[str]]:
        path = self.fake / "argv.log"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def answers(self, *, inputs: dict | None = None, confirm: tuple[str, ...] = ("cluster-context", "cluster-namespace", "cluster-release")) -> str:
        shape = {"cluster-context": {"namespace": "forge"}, "cluster-choices": {"model_placement": "none", "check_sandbox": "job"},
                 "cluster-image": {"image": REGISTRY_IMAGE}}
        for step, values in (inputs or {}).items():
            shape.setdefault(step, {}).update(values)
        path = Path(self.tmp.name) / "answers.json"
        path.write_text(json.dumps({"schema_version": "1.0", "confirmations": {name: True for name in confirm}, "inputs": shape}))
        path.chmod(0o600)
        return str(path)

    def run_setup(self, answers: str | None = None, **extra) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        arguments = {"kubeconfig": None, "context": None, "namespace": None, "chart": str(self.chart), "answers_path": answers or self.answers(), "plain": True,
                     "state_root": str(self.state), "out": out, "err": err, "env": self.env, "interactive": False}
        arguments.update(extra)
        code = sk.run_from_arguments(**arguments)
        return code, out.getvalue(), err.getvalue()

    def programs(self, name: str) -> list[list[str]]:
        return [entry for entry in self.log() if entry[0] == name]

    def loads(self) -> list[list[str]]:
        return [entry for entry in self.log() if entry[:3] == ["kind", "load", "image-archive"]]

    def digest_names(self) -> list[list[str]]:
        """The calls that gave the loaded image its digest name on a node (docker exec NODE ctr ... images tag ...)."""
        return [entry for entry in self.programs("docker") if entry[1:2] == ["exec"] and "tag" in entry]


class InstallTests(Case):
    def test_a_clean_install_uses_the_pins_the_file_and_no_set(self) -> None:
        code, out, _err = self.run_setup()
        self.assertEqual(1, code, out)                      # installed; the fake pod's wizard (run headless with the answers, P3b) then stops with exit code 1
        self.assertIn("The setup in the pod stopped (exit code 1)", out)
        helm_calls, kubectl_calls = self.programs("helm"), self.programs("kubectl")
        self.assertTrue(helm_calls and kubectl_calls)
        self.assertEqual(["kubectl", "config", "current-context"], kubectl_calls[0])       # the one call that has no context yet: it finds it
        for call in kubectl_calls[1:]:
            self.assertIn("--context", call, call)
            self.assertEqual("dev-context", call[call.index("--context") + 1] if "--context" in call else "")
        for call in helm_calls:
            self.assertEqual("dev-context", call[call.index("--kube-context") + 1], call)
        installs = [call for call in helm_calls if "install" in call]
        self.assertEqual(1, len(installs))
        install = installs[0]
        self.assertEqual(str(self.state / "values.yaml"), install[install.index("-f") + 1])
        self.assertIn("--wait", install)
        self.assertEqual("10m", install[install.index("--timeout") + 1])
        for call in helm_calls:
            self.assertNotIn("--set", call)
            self.assertFalse([item for item in call if item.startswith("--set")], call)
            self.assertNotIn("--atomic", call)
            self.assertNotIn("uninstall", call)
            self.assertNotIn("--install", call)
        self.assertEqual("forge", install[install.index("--namespace") + 1])

    def test_kubeconfig_is_passed_on_every_call_and_never_written(self) -> None:
        kubeconfig = Path(self.tmp.name) / "kubeconfig"
        kubeconfig.write_text("apiVersion: v1\n")
        before = kubeconfig.read_bytes()
        self.run_setup(kubeconfig=str(kubeconfig), context="chosen")
        for call in self.programs("kubectl")[1:] + self.programs("helm"):
            self.assertEqual(str(kubeconfig), call[call.index("--kubeconfig") + 1], call)
        for call in self.programs("helm"):
            self.assertEqual("chosen", call[call.index("--kube-context") + 1])
        self.assertEqual(before, kubeconfig.read_bytes())
        self.assertFalse([call for call in self.programs("kubectl") if "set-context" in call or "use-context" in call])

    def test_values_file_modes_content_and_no_secret(self) -> None:
        self.run_setup()
        values = self.state / "values.yaml"
        self.assertEqual(0o600, stat.S_IMODE(values.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(self.state.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE((self.state / "release-stamp.json").stat().st_mode))
        data = json.loads(values.read_text())
        self.assertEqual({"registry": "registry.example.test", "repository": "team/forgecommand", "digest": DIGEST}, data["image"])
        self.assertFalse(data["listener"]["enabled"])
        self.assertFalse(data["workerListener"]["enabled"])
        self.assertTrue(data["verification"]["jobFallback"]["enabled"])
        stamp = json.loads((self.state / "release-stamp.json").read_text())["stamp"]
        self.assertEqual(stamp, data["podAnnotations"][sk.STAMP_ANNOTATION])
        self.assertNotRegex(values.read_text().lower(), "password|token|secret|credential")

    def test_the_values_are_shown_before_the_install(self) -> None:
        _code, out, _err = self.run_setup()
        self.assertLess(out.index('"image"'), out.index("Install the release"))

    def test_model_elsewhere_renders_the_listener_with_its_names(self) -> None:
        answers = self.answers(inputs={"cluster-choices": {"model_placement": "elsewhere", "worker_names": "10.0.0.20, controller.example.test", "check_sandbox": "pod-profile"}})
        self.run_setup(answers)
        data = json.loads((self.state / "values.yaml").read_text())
        self.assertEqual({"enabled": True, "names": ["10.0.0.20", "controller.example.test"], "service": {"type": "LoadBalancer"}}, data["workerListener"])
        self.assertEqual({"checkSandbox": {"profile": sk.SANDBOX_PROFILE}}, data["security"])
        self.assertNotIn("verification", data)

    def test_this_network_asks_for_the_node_port_and_stores_it(self) -> None:
        answers = self.answers(inputs={"cluster-choices": {"model_placement": "this-network", "worker_names": "10.0.0.20", "worker_node_port": "31234", "check_sandbox": "job"}})
        _code, out, _err = self.run_setup(answers)
        data = json.loads((self.state / "values.yaml").read_text())
        self.assertEqual({"enabled": True, "names": ["10.0.0.20"], "service": {"type": "NodePort", "nodePort": 31234}}, data["workerListener"])
        self.assertIn("port 31234", out)

    def test_the_node_port_is_asked_only_for_this_network(self) -> None:
        self.run_setup(self.answers(inputs={"cluster-choices": {"model_placement": "elsewhere", "worker_names": "10.0.0.20", "worker_node_port": "31234", "check_sandbox": "job"}}))
        self.assertEqual({"type": "LoadBalancer"}, json.loads((self.state / "values.yaml").read_text())["workerListener"]["service"])

    def test_an_invalid_node_port_is_refused_before_anything_is_written(self) -> None:
        for bad in ("0", "65536", "-1", "abc", "30.5", ""):
            with self.subTest(port=bad):
                answers = self.answers(inputs={"cluster-choices": {"model_placement": "this-network", "worker_names": "10.0.0.20", "worker_node_port": bad, "check_sandbox": "job"}})
                code, out, _err = self.run_setup(answers)
                self.assertEqual(1, code)
                self.assertIn("is not a port number", out)
                self.assertFalse((self.state / "values.yaml").exists())
                self.assertFalse(self.programs("helm"))

    def test_bad_listener_names_are_refused_before_anything_is_written(self) -> None:
        answers = self.answers(inputs={"cluster-choices": {"model_placement": "this-network", "worker_names": "bad name;rm", "check_sandbox": "job"}})
        code, out, _err = self.run_setup(answers)
        self.assertEqual(1, code)
        self.assertIn("host names or addresses", out)
        self.assertFalse((self.state / "values.yaml").exists())
        self.assertFalse(self.programs("helm"))


class RefusalTests(Case):
    def test_no_context_is_a_plain_stop(self) -> None:
        (self.fake / "ctx").unlink()
        code, out, _err = self.run_setup()
        self.assertEqual(1, code)
        self.assertIn("no current context", out)
        self.assertFalse(self.programs("helm"))
        self.assertFalse([call for call in self.programs("kubectl") if "install" in call or "create" in call])

    def test_a_context_without_a_server_is_refused(self) -> None:
        self.put("noserver", "1")
        code, out, _err = self.run_setup()
        self.assertEqual(1, code)
        self.assertIn("does not name a cluster server", out)
        self.assertFalse(self.programs("helm"))

    def test_the_context_needs_a_yes(self) -> None:
        code, out, _err = self.run_setup(self.answers(confirm=()))
        self.assertEqual(1, code)
        self.assertFalse(self.programs("helm"))
        self.assertIn("does not say true", out)

    def test_an_image_without_a_digest_is_refused(self) -> None:
        for reference in ("registry.example.test/team/forgecommand:1.0", "registry.example.test/team/forgecommand@sha256:abc"):
            with self.subTest(reference=reference):
                code, out, _err = self.run_setup(self.answers(inputs={"cluster-image": {"image": reference}}))
                self.assertEqual(1, code)
                self.assertIn("@sha256:", out)
                self.assertFalse(self.programs("helm"))
                self.assertFalse((self.state / "values.yaml").exists())

    def test_a_release_without_the_stamp_is_refused_naming_the_upgrade_path(self) -> None:
        self.put("release", "deployed")
        code, out, _err = self.run_setup()
        self.assertEqual(1, code)
        self.assertIn("did not make it", out)
        self.assertIn("helm upgrade", out)
        self.assertFalse([call for call in self.programs("helm") if "install" in call or "upgrade" in call])

    def test_a_missing_helm_is_a_plain_message(self) -> None:
        (self.fake / "helm").unlink()
        self.env["PATH"] = str(self.fake)
        code, out, _err = self.run_setup()
        self.assertEqual(1, code)
        self.assertIn("`helm` was not found", out)

    def test_a_failed_install_is_kept_and_names_the_way_on(self) -> None:
        self.put("helm_fail", "1")
        code, out, _err = self.run_setup()
        self.assertEqual(1, code)
        self.assertIn("kept as it is", out)
        self.assertFalse([call for call in self.programs("helm") if "uninstall" in call])
        self.assertNotIn("edit", out.lower().split("to continue")[-1])


class RepairTests(Case):
    def stamp(self) -> None:
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-namespace")))      # writes the stamp and values, stops at the install's yes
        self.assertTrue((self.state / "release-stamp.json").exists())
        self.put("sts_stamp", json.loads((self.state / "release-stamp.json").read_text())["stamp"])
        (self.fake / "argv.log").unlink()

    def test_the_wizards_own_failed_release_is_repaired_with_upgrade_after_a_yes(self) -> None:
        self.stamp()
        self.put("release", "failed")
        code, _out, _err = self.run_setup()
        calls = [call for call in self.programs("helm") if "upgrade" in call or "install" in call]
        self.assertEqual(1, len(calls), calls)
        call = calls[0]
        self.assertIn("upgrade", call)
        self.assertNotIn("--install", call)
        self.assertNotIn("--atomic", call)
        self.assertNotIn("--wait", call)
        self.assertEqual(str(self.state / "values.yaml"), call[call.index("-f") + 1])
        self.assertEqual(str(self.chart), call[call.index("upgrade") + 2])
        self.assertEqual(1, code)

    def test_repair_without_a_yes_changes_nothing(self) -> None:
        self.stamp()
        self.put("release", "pending-install")
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-namespace")))
        self.assertFalse([call for call in self.programs("helm") if "upgrade" in call or "install" in call])

    def test_a_stamped_deployed_release_is_done_and_nothing_is_run(self) -> None:
        self.stamp()
        self.put("release", "deployed")
        self.run_setup()
        self.assertFalse([call for call in self.programs("helm") if "upgrade" in call or "install" in call])

    def test_a_release_that_is_uninstalling_is_not_repaired(self) -> None:
        self.stamp()
        self.put("release", "uninstalling")
        self.run_setup()
        self.assertFalse([call for call in self.programs("helm") if "upgrade" in call or "install" in call])

    def test_a_stamp_from_another_namespace_does_not_count(self) -> None:
        self.stamp()
        self.put("release", "failed")
        code, out, _err = self.run_setup(self.answers(inputs={"cluster-context": {"namespace": "other"}}))
        self.assertEqual(1, code)
        self.assertIn("did not make it", out)
        self.assertFalse([call for call in self.programs("helm") if "upgrade" in call])


class StuckPodTests(Case):
    """FC-41.4b1r: after the repair upgrade a pod stuck on an old image is replaced (its own yes, that pod only), then the rollout is awaited."""
    OLD = "registry.example.test/team/forgecommand@sha256:" + "0" * 64
    NEW = "registry.example.test/team/forgecommand@sha256:" + "b" * 64
    CONFIRM = ("cluster-context", "cluster-namespace", "cluster-release")

    def cluster_state(self, *, pod_image: str | None = None, ready: str = "False", owner_kind: str = "StatefulSet", owner_name: str = "forgecommand", owner_uid: str = "sts-uid",
                      pod: bool = True, terminating: bool = False, stamp: str | None = None) -> None:
        stamp = self.stamp_value() if stamp is None else stamp
        self.put("sts_json", json.dumps({"metadata": {"uid": "sts-uid"}, "spec": {"template": {"metadata": {"annotations": {sk.STAMP_ANNOTATION: stamp}},
                 "spec": {"containers": [{"name": "sidecar", "image": "other"}, {"name": "forgecommand", "image": self.NEW}]}}}}))
        if pod:
            body = {"metadata": {"name": "forgecommand-0", "ownerReferences": [{"kind": owner_kind, "name": owner_name, "uid": owner_uid, "controller": True}]},
                    "spec": {"containers": [{"name": "forgecommand", "image": pod_image or self.OLD}]}, "status": {"conditions": [{"type": "Ready", "status": ready}]}}
            if terminating:
                body["metadata"]["deletionTimestamp"] = "2026-11-12T00:00:00Z"
            self.put("pod_json", json.dumps(body))
        else:
            (self.fake / "pod_json").unlink(missing_ok=True)

    def stamp(self) -> None:
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-namespace")))      # writes the stamp and values, stops at the install's yes
        self.put("sts_stamp", self.stamp_value())
        (self.fake / "argv.log").unlink()

    def stamp_value(self) -> str:
        return json.loads((self.state / "release-stamp.json").read_text())["stamp"]

    def repair(self, *, delete: bool | None, **state) -> tuple[int, str, str]:
        self.stamp()
        self.put("release", "failed")
        self.cluster_state(**state)
        inputs = {} if delete is None else {"cluster-release": {"confirm_delete_stuck_pod": delete}}
        return self.run_setup(self.answers(inputs=inputs))

    def deletes(self) -> list[list[str]]:
        return [call for call in self.programs("kubectl") if "delete" in call]

    def rollouts(self) -> list[list[str]]:
        return [call for call in self.programs("kubectl") if "rollout" in call]

    def test_a_stuck_pod_is_shown_deleted_after_a_yes_then_the_rollout_is_awaited(self) -> None:
        code, out, _err = self.repair(delete=True)
        self.assertEqual(["kubectl", "--context", "dev-context", "delete", "pod", "forgecommand-0", "-n", "forge"], self.deletes()[0] if len(self.deletes()) == 1 else None)
        self.assertEqual(1, len(self.deletes()))
        self.assertIn("Delete the pod forgecommand-0 so the cluster starts it with the corrected image (the stored data is kept).", out)
        self.assertIn("kubectl --context dev-context delete pod forgecommand-0 -n forge", out)
        self.assertEqual([["kubectl", "--context", "dev-context", "rollout", "status", "statefulset/forgecommand", "-n", "forge", f"--timeout={sk.HELM_TIMEOUT}"]], self.rollouts())
        log = self.log()
        self.assertLess(log.index(self.deletes()[0]), log.index(self.rollouts()[0]))
        self.assertLess(next(i for i, call in enumerate(log) if call[0] == "helm" and "upgrade" in call), log.index(self.deletes()[0]))
        self.assertNotIn("--wait", [call for call in self.programs("helm") if "upgrade" in call][0])
        self.assertFalse([call for call in self.programs("kubectl") if "pvc" in " ".join(call) and ("delete" in call or "patch" in call)])
        self.assertFalse((self.state / sk.REPAIR_RECORD).exists())

    def test_the_step_confirmation_alone_does_not_delete_a_pod(self) -> None:
        code, out, err = self.repair(delete=None)
        self.assertEqual([], self.deletes())
        self.assertIn("confirm_delete_stuck_pod", out + err)
        self.assertEqual([], self.rollouts())

    def test_no_to_the_delete_deletes_nothing_and_names_resume(self) -> None:
        code, out, err = self.repair(delete=False)
        self.assertEqual(1, code)
        self.assertEqual([], self.deletes())
        self.assertEqual([], self.rollouts())
        self.assertTrue((self.state / sk.REPAIR_RECORD).exists())
        self.assertIn("forgecommand setup kubernetes --resume", out + err)

    def typed(self, lines: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "stdin", io.StringIO(lines)):
            code = sk.run_from_arguments(kubeconfig=None, context=None, namespace=None, chart=str(self.chart), answers_path=None, plain=True, state_root=str(self.state),
                                         out=out, err=err, env=self.env, interactive=True, resume=True)
        return code, out.getvalue(), err.getvalue()

    def test_a_typed_no_deletes_nothing_and_a_typed_yes_deletes_exactly_that_pod(self) -> None:
        self.stamp()
        self.put("release", "failed")
        self.cluster_state()
        code, out, err = self.typed("forge\nyes\nnone\njob\n" + REGISTRY_IMAGE + "\nyes\nno\n")
        self.assertEqual([], self.deletes(), out + err)
        self.assertIn("so it was not deleted", out + err)
        self.assertIn("Run `forgecommand setup kubernetes --resume` when you are ready", out + err)
        self.assertEqual([], self.rollouts())
        code, out, err = self.typed("forge\nyes\nnone\njob\n" + REGISTRY_IMAGE + "\nyes\n")
        self.assertEqual(1, len(self.deletes()), out + err)
        self.assertEqual(["delete", "pod", "forgecommand-0", "-n", "forge"], self.deletes()[0][-5:])
        self.assertEqual(1, len(self.rollouts()))

    def test_a_ready_pod_is_not_offered(self) -> None:
        self.repair(delete=True, ready="True")
        self.assertEqual([], self.deletes())
        self.assertEqual(1, len(self.rollouts()))

    def test_a_pod_with_the_templates_image_is_not_offered(self) -> None:
        self.repair(delete=True, pod_image=self.NEW)
        self.assertEqual([], self.deletes())
        self.assertEqual(1, len(self.rollouts()))

    def test_a_pod_owned_by_something_else_is_never_deleted(self) -> None:
        for kind, name, uid in (("Job", "forgecommand", "sts-uid"), ("StatefulSet", "another", "sts-uid"), ("StatefulSet", "forgecommand", "other-uid")):
            with self.subTest(kind=kind, name=name, uid=uid):
                (self.fake / "argv.log").unlink(missing_ok=True)
                self.repair(delete=True, owner_kind=kind, owner_name=name, owner_uid=uid)
                self.assertEqual([], self.deletes())

    def test_a_missing_pod_a_terminating_pod_or_an_unstamped_statefulset_is_never_deleted(self) -> None:
        for state in ({"pod": False}, {"terminating": True}, {"stamp": "f" * 32}, {"ready": "Unknown"}):
            with self.subTest(state=state):
                (self.fake / "argv.log").unlink(missing_ok=True)
                self.repair(delete=True, **state)
                self.assertEqual([], self.deletes())

    def test_unreadable_answers_from_the_cluster_delete_nothing(self) -> None:
        self.stamp()
        self.put("release", "failed")
        for text in ("not json", "[]", "{}"):
            with self.subTest(text=text):
                (self.fake / "argv.log").unlink(missing_ok=True)
                self.put("sts_json", text)
                self.put("pod_json", text)
                self.run_setup(self.answers(inputs={"cluster-release": {"confirm_delete_stuck_pod": True}}))
                self.assertEqual([], self.deletes())

    def test_a_failed_delete_is_a_plain_message_and_the_rollout_is_not_awaited(self) -> None:
        self.put("delete_fail", "1")
        code, out, err = self.repair(delete=True)
        self.assertEqual(1, code)
        self.assertIn("could not be deleted", out + err)
        self.assertEqual([], self.rollouts())

    def test_a_rollout_that_fails_is_a_plain_message_naming_describe_and_the_kept_release(self) -> None:
        self.put("rollout_fail", "1")
        code, out, err = self.repair(delete=True)
        self.assertEqual(1, code)
        text = out + err
        self.assertIn("did not become ready", text)
        self.assertIn("kubectl describe pod forgecommand-0 -n forge", text)
        self.assertIn("kept as it is", text)
        self.assertFalse([call for call in self.programs("helm") if "uninstall" in call or "rollback" in call])

    def test_resume_after_a_no_offers_the_delete_again_without_another_upgrade(self) -> None:
        self.repair(delete=False)
        self.put("release", "deployed")                 # the upgrade has been made; only the pod is left
        (self.fake / "argv.log").unlink(missing_ok=True)
        code, _out, _err = self.run_setup(self.answers(inputs={"cluster-release": {"confirm_delete_stuck_pod": True}}))
        self.assertEqual(1, len(self.deletes()))
        self.assertEqual(1, len(self.rollouts()))
        self.assertFalse([call for call in self.programs("helm") if "upgrade" in call or "install" in call])

    def test_a_clean_install_does_not_look_at_pods(self) -> None:
        self.run_setup()
        self.assertEqual([], self.deletes())
        self.assertEqual([], self.rollouts())


class NamespaceTests(Case):
    def test_an_absent_namespace_is_created_and_labelled_after_a_yes(self) -> None:
        self.run_setup()
        kubectl = [call for call in self.programs("kubectl")]
        creates = [call for call in kubectl if "create" in call]
        labels = [call for call in kubectl if "label" in call]
        self.assertEqual(1, len(creates))
        self.assertEqual(1, len(labels))
        self.assertIn(sk.NAMESPACE_LABEL, labels[0])

    def test_an_absent_namespace_is_not_created_without_a_yes(self) -> None:
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-release")))
        self.assertFalse([call for call in self.programs("kubectl") if "create" in call])
        self.assertFalse([call for call in self.programs("helm") if "install" in call])

    def test_an_existing_namespace_is_used_only_after_a_yes(self) -> None:
        self.put("ns", "exists")
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-release")))
        self.assertFalse([call for call in self.programs("helm") if "install" in call])
        self.assertFalse([call for call in self.programs("kubectl") if "create" in call or "label" in call])
        (self.fake / "argv.log").unlink()
        self.run_setup()
        self.assertTrue([call for call in self.programs("helm") if "install" in call])
        self.assertFalse([call for call in self.programs("kubectl") if "create" in call or "label" in call])

    def test_our_own_labelled_namespace_needs_no_question(self) -> None:
        self.put("ns", "ours")
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-release")))
        self.assertTrue([call for call in self.programs("helm") if "install" in call])


class ImageTests(Case):
    def test_kind_loads_the_image_after_a_yes_and_pins_its_digest(self) -> None:
        self.put("ctx", "kind-demo")
        answers = self.answers(inputs={"cluster-image": {"load_into_kind": True, "image_local": "forgecommand:1.0"}})
        self.run_setup(answers)
        (load,) = self.loads()
        saved = json.loads((self.fake / "saved.json").read_text())
        self.assertEqual(["kind", "load", "image-archive", saved["path"], "--name", "demo"], load)
        self.assertEqual(["docker", "save", "--output", saved["path"], "forgecommand:1.0"], self.programs("docker")[0])
        self.assertFalse([call for call in self.log() if "docker-image" in call or "inspect" in call])
        self.assertFalse([call for call in self.log() if "push" in call or "login" in call])
        image = json.loads((self.state / "values.yaml").read_text())["image"]
        self.assertEqual({"repository": "forgecommand", "digest": "sha256:" + "a" * 64, "pullPolicy": "Never"}, image)

    def test_kind_without_a_yes_uses_the_registry_reference(self) -> None:
        self.put("ctx", "kind-demo")
        self.run_setup()
        self.assertFalse(self.programs("kind"))
        self.assertEqual(DIGEST, json.loads((self.state / "values.yaml").read_text())["image"]["digest"])

    def test_a_non_kind_context_never_loads(self) -> None:
        self.run_setup(self.answers(inputs={"cluster-image": {"load_into_kind": True, "image_local": "forgecommand:1.0"}}))
        self.assertFalse(self.programs("kind"))

    def test_a_failed_kind_load_stops_before_the_install(self) -> None:
        self.put("ctx", "kind-demo")
        self.put("kind_fail", "1")
        code, out, _err = self.run_setup(self.answers(inputs={"cluster-image": {"load_into_kind": True, "image_local": "forgecommand:1.0"}}))
        self.assertEqual(1, code)
        self.assertIn("kind could not load the image", out)
        self.assertFalse(self.programs("helm"))


def write_archive(path: Path, digest: str) -> Path:
    """A small OCI-shaped image archive whose index.json records ``digest``."""
    index = json.dumps({"manifests": [{"digest": digest}]}).encode()
    with tarfile.open(path, "w") as archive:
        info = tarfile.TarInfo("index.json")
        info.size = len(index)
        archive.addfile(info, io.BytesIO(index))
    return path


class ImageArchiveTests(Case):
    def setUp(self) -> None:
        super().setUp()
        self.archive = write_archive(Path(self.tmp.name) / "image.tar", DIGEST)

    def archive_answers(self, **image_inputs) -> str:
        return self.answers(inputs={"cluster-image": {"load_into_kind": True, **image_inputs}})

    def test_the_docker_save_path_uses_a_private_temp_file_and_always_removes_it(self) -> None:
        self.put("ctx", "kind-demo")
        code, out, err = self.run_setup(self.archive_answers(image_local="forgecommand:1.0"))
        self.assertEqual(1, code, out + err)
        saved = json.loads((self.fake / "saved.json").read_text())
        self.assertEqual((0o600, 0o700), (saved["file_mode"], saved["dir_mode"]))
        self.assertTrue(json.loads((self.fake / "kind_saw.json").read_text())["exists"], "the archive existed when kind loaded it")
        self.assertFalse(Path(saved["path"]).exists())
        self.assertFalse(Path(saved["path"]).parent.exists(), "the private folder is removed too")

    def test_the_docker_save_temp_file_is_removed_when_kind_fails(self) -> None:
        self.put("ctx", "kind-demo")
        self.put("kind_fail", "1")
        code, out, _err = self.run_setup(self.archive_answers(image_local="forgecommand:1.0"))
        self.assertEqual(1, code)
        self.assertIn("kind could not load the image", out)
        self.assertFalse(Path(json.loads((self.fake / "saved.json").read_text())["path"]).parent.exists())

    def test_the_docker_save_temp_file_is_removed_when_the_archive_is_unreadable(self) -> None:
        self.put("ctx", "kind-demo")
        self.put("img_digest", "not-a-digest")
        code, out, _err = self.run_setup(self.archive_answers(image_local="forgecommand:1.0"))
        self.assertEqual(1, code)
        self.assertIn("could not be verified", out)
        self.assertIn("Nothing was loaded or installed", out)
        self.assertFalse(self.programs("kind"))
        self.assertFalse(Path(json.loads((self.fake / "saved.json").read_text())["path"]).parent.exists())

    # FC-41.4b1: on a real kind cluster the loaded image is found only by its tag, so a pod pinned by digest (pullPolicy Never) never starts; the digest name is added on every node
    def test_the_loaded_image_gets_its_digest_name_on_every_node_before_the_install(self) -> None:
        self.put("ctx", "kind-demo")
        self.put("kind_nodes", "demo-control-plane demo-worker")
        self.run_setup(self.archive_answers(), image_archive=str(self.archive), image_digest=DIGEST)
        wanted = [["docker", "exec", node, "ctr", "--namespace=k8s.io", "images", "tag", "--force", "docker.io/library/forgecommand:1.0", "docker.io/library/forgecommand@" + DIGEST]
                  for node in ("demo-control-plane", "demo-worker")]
        self.assertEqual(wanted, self.digest_names())
        asked = [call for call in self.programs("docker") if call[1:2] == ["exec"] and "ls" in call]
        self.assertEqual([["docker", "exec", node, "ctr", "--namespace=k8s.io", "images", "ls", "-q", "target.digest==" + DIGEST] for node in ("demo-control-plane", "demo-worker")], asked)
        calls = self.log()
        last_tag = max(index for index, entry in enumerate(calls) if entry[0] == "docker" and "tag" in entry)
        first_install = min(index for index, entry in enumerate(calls) if entry[0] == "helm" and "install" in entry)
        self.assertLess(last_tag, first_install)
        self.assertTrue([call for call in self.programs("helm") if "install" in call])

    def test_the_docker_save_path_names_the_digest_too(self) -> None:
        self.put("ctx", "kind-demo")
        self.put("img_digest", "sha256:" + "d" * 64)
        self.run_setup(self.archive_answers(image_local="forgecommand:1.0"))
        self.assertEqual(["docker.io/library/forgecommand@sha256:" + "d" * 64], [call[-1] for call in self.digest_names()])

    def test_podman_is_used_when_kind_is_told_to_run_on_it(self) -> None:
        self.put("ctx", "kind-demo")
        self.env["KIND_EXPERIMENTAL_PROVIDER"] = "podman"
        self.run_setup(self.archive_answers(), image_archive=str(self.archive), image_digest=DIGEST)
        self.assertEqual(1, len([call for call in self.programs("podman") if "tag" in call]))
        self.assertFalse([call for call in self.programs("docker") if call[1:2] == ["exec"]])

    def test_a_provider_other_than_docker_or_podman_is_refused_before_the_install(self) -> None:
        self.put("ctx", "kind-demo")
        self.env["KIND_EXPERIMENTAL_PROVIDER"] = "nerdctl"
        code, out, _err = self.run_setup(self.archive_answers(), image_archive=str(self.archive), image_digest=DIGEST)
        self.assertEqual(1, code)
        self.assertIn("can only give the loaded image its digest name through docker or podman", out)
        self.assertIn("nothing was installed", out)
        self.assertFalse(self.programs("helm"))
        self.assertFalse((self.state / "values.yaml").exists())

    def test_an_image_the_node_holds_under_another_name_is_refused_before_the_install(self) -> None:
        self.put("ctx", "kind-demo")
        self.put("ctr_names", "docker.io/library/something-else:1.0")
        code, out, _err = self.run_setup(self.archive_answers(), image_archive=str(self.archive), image_digest=DIGEST)
        self.assertEqual(1, code)
        self.assertIn("not under the name docker.io/library/forgecommand:TAG", out)
        self.assertFalse(self.digest_names())
        self.assertFalse(self.programs("helm"))
        self.assertFalse((self.state / "values.yaml").exists())

    def test_each_failure_to_name_the_digest_is_a_plain_message_and_nothing_is_installed(self) -> None:
        self.put("ctx", "kind-demo")
        for fault, expected in (("kind_nodes", "kind did not list the nodes"), ("ctr_fail", "could not ask the node"), ("ctr_tag_fail", "could not name it by its digest")):
            with self.subTest(fault):
                for name in ("kind_nodes", "ctr_fail", "ctr_tag_fail", "argv.log"):
                    (self.fake / name).unlink(missing_ok=True)
                self.put(fault, " " if fault == "kind_nodes" else "1")
                code, out, _err = self.run_setup(self.archive_answers(), image_archive=str(self.archive), image_digest=DIGEST)
                self.assertEqual(1, code)
                self.assertIn(expected, out)
                self.assertIn("nothing was installed", out)
                self.assertFalse(self.programs("helm"))

    def test_a_local_image_that_docker_cannot_save_is_a_plain_message(self) -> None:
        self.put("ctx", "kind-demo")
        self.put("docker_save_fail", "1")
        code, out, _err = self.run_setup(self.archive_answers(image_local="forgecommand:1.0"))
        self.assertEqual(1, code)
        self.assertIn("was not found", out)
        self.assertFalse(self.programs("kind"))
        self.assertFalse(self.programs("helm"))

    def test_an_archive_with_its_digest_is_loaded_into_kind_and_pinned_by_digest(self) -> None:
        self.put("ctx", "kind-demo")
        self.put("ctr_names", "docker.io/team/forgecommand:1.0")
        self.run_setup(self.archive_answers(), image_archive=str(self.archive), image_digest=DIGEST, image_reference="team/forgecommand")
        (load,) = self.loads()
        self.assertEqual(["kind", "load", "image-archive", str(self.archive), "--name", "demo"], load)
        self.assertFalse([call for call in self.programs("docker") if "save" in call], "a given archive is never saved from docker")
        self.assertEqual({"repository": "team/forgecommand", "digest": DIGEST, "pullPolicy": "Never"}, json.loads((self.state / "values.yaml").read_text())["image"])
        self.assertFalse([call for call in self.log() if "push" in call or "login" in call])

    def test_the_default_repository_is_used_when_none_is_named(self) -> None:
        self.put("ctx", "kind-demo")
        self.run_setup(self.archive_answers(), image_archive=str(self.archive), image_digest=DIGEST)
        self.assertEqual("forgecommand", json.loads((self.state / "values.yaml").read_text())["image"]["repository"])

    def test_an_archive_that_records_another_digest_is_refused_before_kind_loads_it(self) -> None:
        self.put("ctx", "kind-demo")
        write_archive(self.archive, "sha256:" + "c" * 64)             # changed after it was verified
        code, out, _err = self.run_setup(self.archive_answers(), image_archive=str(self.archive), image_digest=DIGEST)
        self.assertEqual(1, code)
        self.assertIn("not the " + DIGEST, out)
        self.assertIn("nothing was installed", out)
        self.assertFalse(self.programs("kind"))
        self.assertFalse(self.programs("helm"))
        self.assertFalse((self.state / "values.yaml").exists())

    def test_a_missing_checker_fails_closed_with_a_plain_message(self) -> None:
        self.put("ctx", "kind-demo")
        real = sk._checker_script
        sk._checker_script = lambda env: None                          # type: ignore[assignment]
        self.addCleanup(setattr, sk, "_checker_script", real)
        code, out, _err = self.run_setup(self.archive_answers(), image_archive=str(self.archive), image_digest=DIGEST)
        self.assertEqual(1, code)
        self.assertIn("scripts/install_check.py) was not found", out)
        self.assertIn("nothing was loaded", out)
        self.assertFalse(self.programs("kind"))

    def test_off_kind_an_archive_is_never_loaded_and_the_person_is_told_to_push_it_themselves(self) -> None:
        code, out, _err = self.run_setup(self.archive_answers(), image_archive=str(self.archive), image_digest=DIGEST)
        self.assertEqual(1, code, out)
        self.assertIn("push the archive's image to your own registry", out)
        self.assertIn(DIGEST, out)
        self.assertFalse(self.programs("kind"))
        self.assertFalse(self.programs("docker"))
        self.assertFalse([call for call in self.log() if "push" in call or "login" in call])
        self.assertEqual(REGISTRY_IMAGE.split("@")[1], json.loads((self.state / "values.yaml").read_text())["image"]["digest"])

    def test_a_declined_load_falls_back_to_the_registry_question(self) -> None:
        self.put("ctx", "kind-demo")
        self.run_setup(self.answers(), image_archive=str(self.archive), image_digest=DIGEST)
        self.assertFalse(self.programs("kind"))
        self.assertEqual("registry.example.test", json.loads((self.state / "values.yaml").read_text())["image"]["registry"])

    def test_option_pairing_errors_are_plain_and_change_nothing(self) -> None:
        wrong = {
            "archive without digest": ({"image_archive": str(self.archive)}, "go together"),
            "digest without archive": ({"image_digest": DIGEST}, "go together"),
            "reference without archive": ({"image_reference": "forgecommand"}, "needs --image-archive"),
            "malformed digest": ({"image_archive": str(self.archive), "image_digest": "sha256:xyz"}, "64 lower-case hex"),
            "reference with a tag": ({"image_archive": str(self.archive), "image_digest": DIGEST, "image_reference": "forgecommand:1.0"}, "no tag and no digest"),
            "reference with a digest": ({"image_archive": str(self.archive), "image_digest": DIGEST, "image_reference": "forgecommand@" + DIGEST}, "no tag and no digest"),
            "archive missing": ({"image_archive": str(self.archive) + ".gone", "image_digest": DIGEST}, "must be an image archive file"),
        }
        for label, (extra, words) in wrong.items():
            with self.subTest(label):
                code, out, err = self.run_setup(**extra)
                self.assertEqual(1, code)
                self.assertIn(words, err)
                self.assertIn("Nothing was changed", err)
                self.assertFalse(self.log(), out)
                self.assertFalse(self.state.exists())

    def test_a_linked_archive_is_refused(self) -> None:
        link = Path(self.tmp.name) / "link.tar"
        link.symlink_to(self.archive)
        code, _out, err = self.run_setup(image_archive=str(link), image_digest=DIGEST)
        self.assertEqual(1, code)
        self.assertIn("not a link", err)


NEW_DIGEST = "sha256:" + "c" * 64
NEW_REFERENCE = "registry.example.test/team/forgecommand@" + NEW_DIGEST


class UpgradeBase(Case):
    """FC-41.4-UP1: a rerun with a bundle image that differs from the release's own offers a guided upgrade, with a rollback."""

    CONTEXT = "dev-context"

    def setUp(self) -> None:
        super().setUp()
        self.put("ctx", self.CONTEXT)
        self.archive = write_archive(Path(self.tmp.name) / "new.tar", NEW_DIGEST)
        self.run_setup()                  # the first install: the fake release is deployed and stamped (the run then stops: there is no pod to attach to)
        (self.fake / "argv.log").unlink()
        self.before = (self.state / "values.yaml").read_text()

    def upgrades(self) -> list[list[str]]:
        return [call for call in self.programs("helm") if "upgrade" in call]

    def rollouts(self) -> list[list[str]]:
        return [call for call in self.programs("kubectl") if "rollout" in call]

    def deletes(self) -> list[list[str]]:
        return [call for call in self.programs("kubectl") if "delete" in call and "pod/forgecommand-plan" not in call]

    def stuck_cluster(self) -> None:
        """The release is back on its old image (the template) while its one pod never became ready on the image that could not start."""
        stamp = json.loads((self.state / "release-stamp.json").read_text())["stamp"]
        template = "registry.example.test/team/forgecommand@" + DIGEST
        self.put("sts_json", json.dumps({"metadata": {"uid": "sts-uid"}, "spec": {"template": {"metadata": {"annotations": {sk.STAMP_ANNOTATION: stamp}},
                 "spec": {"containers": [{"name": "forgecommand", "image": template}]}}}}))
        self.put("pod_json", json.dumps({"metadata": {"name": "forgecommand-0", "ownerReferences": [{"kind": "StatefulSet", "name": "forgecommand", "uid": "sts-uid", "controller": True}]},
                 "spec": {"containers": [{"name": "forgecommand", "image": NEW_REFERENCE}]}, "status": {"conditions": [{"type": "Ready", "status": "False"}]}}))

    def rerun(self, *, load: bool = False, reference: str = NEW_REFERENCE, archive: bool = True, confirm=("cluster-context", "cluster-namespace", "cluster-release"), **extra):
        inputs = {"cluster-release": ({"upgrade_load_into_kind": True} if load else {"upgrade_image": reference})}
        arguments = dict(image_archive=str(self.archive), image_digest=NEW_DIGEST) if archive else {}
        arguments.update(extra)
        return self.run_setup(self.answers(inputs=inputs, confirm=confirm), **arguments)


class UpgradeTests(UpgradeBase):
    def test_an_upgrade_is_offered_shown_and_swaps_the_values_after_a_yes(self) -> None:
        _code, out, _err = self.rerun()
        self.assertIn("is not current", out)
        self.assertIn(DIGEST, out)
        self.assertIn(NEW_DIGEST, out)
        (call,) = self.upgrades()
        self.assertIn("This is exactly what will run on your machine", out)
        side = call[call.index("-f") + 1]
        self.assertEqual(str(self.state / "values.upgrade.yaml"), side)
        for flag in ("--wait", "--timeout"):
            self.assertIn(flag, call)
        self.assertIn(" ".join(sk._quote(part) for part in call), out)
        self.assertEqual(NEW_DIGEST, json.loads((self.state / "values.yaml").read_text())["image"]["digest"])
        self.assertFalse((self.state / "values.upgrade.yaml").exists())
        self.assertFalse([call for call in self.log() if "uninstall" in call or ("delete" in call and "pod/forgecommand-plan" not in call)])
        self.assertNotIn("edit values", out.lower())

    def test_declining_changes_nothing(self) -> None:
        code, out, _err = self.rerun(confirm=("cluster-context", "cluster-namespace"))
        self.assertEqual(1, code)
        self.assertIn("Stopped at step 8", out)
        self.assertFalse(self.upgrades())
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())
        self.assertFalse((self.state / "values.upgrade.yaml").exists())

    def test_a_failed_upgrade_rolls_back_to_the_revision_read_first(self) -> None:
        self.put("revision", "7")
        self.put("helm_fail", "1")
        code, out, _err = self.rerun()
        self.assertEqual(1, code)
        (rollback,) = [call for call in self.programs("helm") if "rollback" in call]
        self.assertEqual(["helm", "--kube-context", "dev-context", "rollback", "forgecommand", "7", "--namespace", "forge"], rollback)
        self.assertNotIn("--wait", rollback)           # UP1R: nothing waits on a pod that cannot start
        self.assertNotIn("--timeout", rollback)
        self.assertIn("rolled back to revision 7", out)
        self.assertEqual(1, len(self.rollouts()))      # the settle step awaits the StatefulSet instead
        self.assertFalse((self.state / sk.REPAIR_RECORD).exists())
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())
        self.assertFalse((self.state / "values.upgrade.yaml").exists())
        self.assertFalse([call for call in self.log() if "uninstall" in call])
        self.assertNotIn("edit values", out.lower())

    # ---- P4-02: the controller is paused and stopped and the new image's plan digest reaches the chart for this one upgrade
    PENDING = {"status": "UPGRADE_REQUIRED", "current_schema": 12, "target_schema": 14, "pending_migrations": [{"version": 13}, {"version": 14}], "plan_digest": "d" * 64,
               "backup_destination": "/var/lib/forgecommand/runtime/backups"}

    def kubectl_words(self) -> list[str]:
        """One word per kubectl call, in order, naming what it did to the controller or to the plan pod."""
        names = []
        for call in self.programs("kubectl"):
            if "--context" not in call:
                continue
            tail = call[call.index("--context") + 2:]
            if tail[:1] == ["exec"]:
                names.append("plan" if tail[-2:] == ["upgrade", "plan"] else tail[-1])
            elif tail[:1] == ["scale"]:
                names.append("scale-" + tail[-1].split("=")[1])
            elif tail[:1] in (["wait"], ["run"], ["delete"], ["rollout"]):
                names.append(tail[0])
        return names

    def seen_values(self) -> dict:
        return json.loads((self.fake / "values_seen.json").read_text())

    def test_a_pending_migration_passes_its_plan_digest_to_this_upgrade_only(self) -> None:
        self.put("plan_out", json.dumps(self.PENDING))
        _code, out, _err = self.rerun()
        self.assertEqual(1, len(self.upgrades()))
        self.assertEqual({"planDigest": "d" * 64}, self.seen_values()["migration"])
        self.assertEqual(["pause", "drain", "status", "scale-0", "wait", "delete", "run", "wait", "plan", "delete"], self.kubectl_words()[:10])
        self.assertIn("schema 12", out)
        self.assertIn("schema 14", out)
        self.assertIn("2 migration step(s)", out)
        self.assertIn("is not saved", out)
        saved = (self.state / "values.yaml").read_text()
        self.assertNotIn("migration", saved)
        self.assertNotIn("d" * 64, saved)
        self.assertEqual(NEW_DIGEST, json.loads(saved)["image"]["digest"])
        # the saved file is still what the setup would write, so a later run adopts it and offers nothing
        (self.fake / "argv.log").unlink()
        _code, out2, _err = self.run_setup(image_archive=str(self.archive), image_digest=NEW_DIGEST)
        self.assertNotIn("not current", out2)
        self.assertNotIn("could not be read back", out2)
        self.assertEqual([], self.upgrades())

    def test_the_plan_pod_runs_the_new_image_on_the_state_volume_only(self) -> None:
        self.rerun()
        (run,) = [call for call in self.programs("kubectl") if "run" in call]
        self.assertIn("--image=" + NEW_REFERENCE, run)
        spec = json.loads(run[[i for i, word in enumerate(run) if word.startswith("--overrides=")][0]][len("--overrides="):])["spec"]
        self.assertEqual(["state", "tmp"], [volume["name"] for volume in spec["volumes"]])
        self.assertFalse(spec["automountServiceAccountToken"])
        plan = [call for call in self.programs("kubectl") if call[-2:] == ["upgrade", "plan"]][0]
        self.assertEqual(["--root", "/var/lib/forgecommand", "--json", "upgrade", "plan"], plan[-5:])

    def test_an_up_to_date_database_passes_no_digest(self) -> None:
        _code, out, _err = self.rerun()
        self.assertIn("no migration and no plan digest are needed", out)
        self.assertNotIn("migration", self.seen_values())
        self.assertEqual(NEW_DIGEST, json.loads((self.state / "values.yaml").read_text())["image"]["digest"])

    def test_a_fresh_database_passes_no_digest(self) -> None:
        self.put("plan_out", json.dumps({"status": "FRESH_INSTALL", "current_schema": None, "target_schema": 14, "pending_migrations": [], "plan_digest": "e" * 64}))
        self.rerun()
        self.assertNotIn("migration", self.seen_values())

    def test_a_pause_that_fails_is_said_and_the_upgrade_goes_on_without_the_resume_note(self) -> None:
        self.put("pause_fail", "1")
        _code, out, _err = self.rerun()
        self.assertIn("could not be paused and drained completely", out)
        self.assertNotIn("starts that way", out)
        self.assertEqual(1, len(self.upgrades()))

    def test_a_release_that_only_knows_the_older_drain_spelling_is_still_drained(self) -> None:
        self.put("drain_old_only", "1")
        _code, out, _err = self.rerun()
        self.assertNotIn("could not be paused and drained completely", out)
        self.assertIn("workers-drain", [call[-1] for call in self.programs("kubectl")])
        self.assertEqual(1, len(self.upgrades()))

    def resume_calls(self) -> list[str]:
        return [call[-2] + " " + call[-1] if call[-2:-1] == ["workers"] else call[-1] for call in self.programs("kubectl") if call[-1:] and call[-1].endswith("resume")]

    def test_a_successful_upgrade_allows_work_again_after_helm(self) -> None:
        _code, out, _err = self.rerun()
        self.assertIn("Work is allowed again.", out)
        self.assertNotIn("starts that way", out)
        self.assertEqual(["resume", "workers resume"], self.resume_calls())
        log = self.log()
        helm = next(i for i, call in enumerate(log) if call[0] == "helm" and "upgrade" in call)
        self.assertLess(helm, next(i for i, call in enumerate(log) if call[-1:] == ["resume"]))

    def test_a_pause_that_never_happened_is_not_resumed(self) -> None:
        self.put("pause_fail", "1")
        self.rerun()
        self.assertEqual([], self.resume_calls())

    def test_a_refused_resume_does_not_raise_and_names_the_commands(self) -> None:
        self.put("resume_fail", "1")
        _code, out, _err = self.rerun()
        self.assertEqual(1, len(self.upgrades()))
        self.assertIn("Work could not be allowed again completely", out)
        self.assertIn("forgecommand --root /var/lib/forgecommand resume", out)
        self.assertIn("forgecommand --root /var/lib/forgecommand workers resume", out)
        self.assertNotIn("Work is allowed again.", out)

    def test_an_older_workers_resume_spelling_is_used_only_when_the_new_one_is_refused(self) -> None:
        self.put("workers_resume_old_only", "1")
        _code, out, _err = self.rerun()
        self.assertIn("Work is allowed again.", out)
        self.assertEqual(["resume", "workers resume", "workers-resume"], self.resume_calls())

    def test_both_workers_resume_spellings_refused_is_said_not_raised(self) -> None:
        self.put("workers_resume_old_only", "1")
        self.put("workers_resume_fail", "1")
        _code, out, _err = self.rerun()
        self.assertEqual(1, len(self.upgrades()))
        self.assertIn("Work could not be allowed again completely", out)

    def test_a_failure_before_helm_starts_the_controller_again_and_allows_work(self) -> None:
        self.put("plan_out", "not json")
        code, out, _err = self.rerun()
        self.assertEqual(1, code)
        self.assertEqual([], self.upgrades())
        self.assertEqual(["scale-1", "rollout", "resume", "resume"], self.kubectl_words()[-4:])
        self.assertIn("The controller was started again", out)
        self.assertIn("Work is allowed again.", out)
        self.assertNotIn("stays so", out)

    def test_a_failure_before_helm_with_a_refused_resume_names_the_commands(self) -> None:
        self.put("plan_out", "not json")
        self.put("resume_fail", "1")
        code, out, _err = self.rerun()
        self.assertEqual(1, code)
        self.assertIn("Work could not be allowed again completely", out)
        self.assertIn("forgecommand --root /var/lib/forgecommand workers resume", out)

    def test_a_plan_pod_that_fails_is_removed_the_controller_started_again_and_nothing_upgraded(self) -> None:
        self.put("plan_out", json.dumps({"error": {"code": "CONFIGURATION_ERROR", "message": "the database is at schema 99, newer than this release"}}))
        self.put("plan_rc", "1")
        code, out, _err = self.rerun()
        self.assertEqual(1, code)
        self.assertEqual([], self.upgrades())
        words = self.kubectl_words()
        self.assertEqual(["plan", "delete", "scale-1", "rollout", "resume", "resume"], words[-6:])
        self.assertIn("refused to make the upgrade plan", out)
        self.assertIn("newer than this release", out)
        self.assertIn("The controller was started again", out)
        self.assertNotIn("nothing was changed", out.lower().split("refused to make the upgrade plan")[1])
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())
        self.assertFalse((self.state / "values.upgrade.yaml").exists())

    def test_a_plan_pod_that_cannot_start_is_removed_and_the_controller_started_again(self) -> None:
        self.put("run_fail", "1")
        code, out, _err = self.rerun()
        self.assertEqual(1, code)
        self.assertIn("could not be created", out)
        self.assertEqual(["delete", "scale-1", "rollout", "resume", "resume"], self.kubectl_words()[-5:])
        self.assertEqual([], self.upgrades())

    def test_malformed_plan_output_is_refused_and_no_digest_is_passed(self) -> None:
        pending = dict(self.PENDING)
        bad = ["not json", "[1]", json.dumps({**pending, "plan_digest": "D" * 64}), json.dumps({**pending, "plan_digest": "d" * 63}), json.dumps({**pending, "plan_digest": "sha256:" + "d" * 64}),
               json.dumps({**pending, "plan_digest": 7}), json.dumps({**pending, "status": "SOMETHING_ELSE"}), json.dumps({**pending, "target_schema": True}),
               json.dumps({**pending, "current_schema": 14}), json.dumps({**pending, "pending_migrations": []}), json.dumps({**pending, "current_schema": "12"}),
               json.dumps({"status": "UP_TO_DATE", "current_schema": 3, "target_schema": 14})]
        for text in bad:
            with self.subTest(text=text[:60]):
                self.put("plan_out", text)
                code, out, _err = self.rerun()
                self.assertEqual(1, code)
                self.assertIn("not in the expected form", out)
                self.assertEqual([], self.upgrades())
                self.assertEqual("scale-1", self.kubectl_words()[-4])
                self.assertEqual(self.before, (self.state / "values.yaml").read_text())
                (self.fake / "argv.log").unlink()

    def test_a_plan_pod_that_cannot_be_removed_names_the_command_and_the_controller_is_still_started(self) -> None:
        self.put("plan_delete_fail", "1")
        code, out, _err = self.rerun()
        self.assertEqual(1, code)
        self.assertIn("could not be removed", out)
        self.assertIn("kubectl --context dev-context delete pod/forgecommand-plan -n forge", out)
        self.assertEqual("scale-1", self.kubectl_words()[-4])
        self.assertEqual([], self.upgrades())

    def test_a_controller_that_cannot_be_stopped_is_not_upgraded(self) -> None:
        self.put("scale_down_fail", "1")
        code, out, _err = self.rerun()
        self.assertEqual(1, code)
        self.assertIn("could not be stopped", out)
        self.assertEqual([], self.upgrades())
        self.assertNotIn("run", self.kubectl_words())

    def test_a_failed_upgrade_with_a_migration_names_the_restore_and_the_paused_controller(self) -> None:
        self.put("plan_out", json.dumps(self.PENDING))
        self.put("helm_fail", "1")
        code, out, _err = self.rerun()
        self.assertEqual(1, code)
        self.assertIn("rolled back to revision 3", out)
        self.assertIn("schema migration", out)
        self.assertIn("forgecommand restore apply", out)
        self.assertIn("-c migrate", out)
        self.assertIn("stays so until you allow work again", out)
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())
        self.assertNotIn("d" * 64, (self.state / "values.yaml").read_text())

    def failed_upgrade(self, *, delete: bool | None):
        self.put("revision", "7")
        self.put("helm_fail", "1")
        self.stuck_cluster()
        extra = {} if delete is None else {"confirm_delete_stuck_pod": delete}
        return self.run_setup(self.answers(inputs={"cluster-release": {"upgrade_image": NEW_REFERENCE, **extra}}, confirm=("cluster-context", "cluster-namespace", "cluster-release")),
                              image_archive=str(self.archive), image_digest=NEW_DIGEST)

    def test_a_failed_upgrade_offers_the_stuck_pod_deletes_it_after_a_yes_then_awaits_the_rollout(self) -> None:
        code, out, err = self.failed_upgrade(delete=True)
        self.assertEqual(1, code)
        self.assertEqual([["kubectl", "--context", "dev-context", "delete", "pod", "forgecommand-0", "-n", "forge"]], self.deletes())
        self.assertIn("The upgrade failed and the release was rolled back to revision 7, but the pod forgecommand-0 still runs the image that could not start", out)
        self.assertIn("kubectl --context dev-context delete pod forgecommand-0 -n forge", out)
        self.assertEqual([["kubectl", "--context", "dev-context", "rollout", "status", "statefulset/forgecommand", "-n", "forge", f"--timeout={sk.HELM_TIMEOUT}"]], self.rollouts())
        log = self.log()
        rollback = next(i for i, call in enumerate(log) if call[0] == "helm" and "rollback" in call)
        self.assertLess(rollback, log.index(self.deletes()[0]))
        self.assertLess(log.index(self.deletes()[0]), log.index(self.rollouts()[0]))
        self.assertIn("rolled back to revision 7", out + err)
        self.assertFalse((self.state / sk.REPAIR_RECORD).exists())
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())
        self.assertFalse([call for call in self.log() if "uninstall" in call or "pvc" in " ".join(call)])

    def test_no_to_the_delete_names_resume_keeps_the_record_and_a_rerun_offers_the_delete_not_the_upgrade(self) -> None:
        code, out, err = self.failed_upgrade(delete=False)
        self.assertEqual(1, code)
        self.assertEqual([], self.deletes())
        self.assertEqual([], self.rollouts())
        text = out + err
        self.assertIn("The upgrade failed and the release was rolled back to revision 7", text)
        self.assertIn("still runs the image that could not start", text)
        self.assertIn(sk.RESUME_COMMAND, text)
        self.assertNotIn("old image", text)
        self.assertEqual(7, json.loads((self.state / sk.REPAIR_RECORD).read_text())[sk.ROLLED_BACK_KEY])
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())
        (self.fake / "argv.log").unlink()
        self.put("helm_fail", "")
        code, out, _err = self.run_setup(self.answers(inputs={"cluster-release": {"confirm_delete_stuck_pod": True}}), image_archive=str(self.archive), image_digest=NEW_DIGEST)
        self.assertIn("was rolled back after a failed upgrade", out)
        self.assertEqual(1, len(self.deletes()))
        self.assertEqual(1, len(self.rollouts()))
        self.assertLess(out.index("rolled back after a failed upgrade"), out.index("Delete the pod forgecommand-0"))
        self.assertEqual([], self.upgrades())           # the delete is settled first; the upgrade is not run without its own answers and yes

    def test_a_rerun_settles_the_pod_before_the_upgrade_is_offered_again(self) -> None:
        self.failed_upgrade(delete=False)
        (self.fake / "argv.log").unlink()
        self.put("helm_fail", "")
        code, out, _err = self.run_setup(self.answers(inputs={"cluster-release": {"confirm_delete_stuck_pod": True, "upgrade_image": NEW_REFERENCE}},
                                                      confirm=("cluster-context", "cluster-namespace", "cluster-release")), image_archive=str(self.archive), image_digest=NEW_DIGEST)
        log = self.log()
        self.assertLess(log.index(self.deletes()[0]), log.index(self.upgrades()[0]))
        self.assertLess(out.index("rolled back to revision 7"), out.index("is not current"))
        self.assertFalse((self.state / sk.REPAIR_RECORD).exists())
        self.assertEqual(NEW_DIGEST, json.loads((self.state / "values.yaml").read_text())["image"]["digest"])

    def test_a_failed_delete_or_rollout_after_the_rollback_says_the_upgrade_failed_and_names_resume(self) -> None:
        for name, flag, fragment in (("delete", "delete_fail", "could not be deleted"), ("rollout", "rollout_fail", "did not become ready")):
            with self.subTest(name):
                self.put(flag, "1")
                code, out, err = self.failed_upgrade(delete=True)
                self.assertEqual(1, code)
                text = out + err
                self.assertIn(fragment, text)
                self.assertIn("The upgrade failed and the release was rolled back to revision 7", text)
                self.assertIn("image that could not start", text)
                self.assertIn(sk.RESUME_COMMAND, text)
                self.assertTrue((self.state / sk.REPAIR_RECORD).exists())
                self.assertEqual(self.before, (self.state / "values.yaml").read_text())
                (self.fake / flag).unlink()
                (self.fake / "argv.log").unlink()

    def test_a_failed_rollback_names_helm_history_and_rollback(self) -> None:
        self.put("helm_fail", "1")
        self.put("rollback_fail", "1")
        code, out, _err = self.rerun()
        self.assertEqual(1, code)
        self.assertIn("also failed", out)
        self.assertIn("helm history forgecommand --namespace forge", out)
        self.assertIn("helm rollback forgecommand 3 --namespace forge", out)
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())
        self.assertFalse((self.state / sk.REPAIR_RECORD).exists())
        self.assertEqual([], self.rollouts())
        self.assertEqual([], self.deletes())

    def test_an_unreadable_revision_refuses_with_nothing_changed(self) -> None:
        for revision in ("none", '"7"', "0", "true"):
            with self.subTest(revision=revision):
                self.put("revision", revision)
                code, out, _err = self.rerun()
                self.assertEqual(1, code)
                self.assertIn("did not report which revision", out)
                self.assertFalse(self.upgrades())
                self.assertEqual(self.before, (self.state / "values.yaml").read_text())

    def test_off_kind_a_reference_with_another_digest_is_refused(self) -> None:
        code, out, _err = self.rerun(reference="registry.example.test/team/forgecommand@sha256:" + "e" * 64)
        self.assertEqual(1, code)
        self.assertIn("not the " + NEW_DIGEST, out)
        self.assertFalse(self.upgrades())
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())

    def test_the_same_digest_or_no_bundle_digest_offers_nothing(self) -> None:
        same = write_archive(Path(self.tmp.name) / "same.tar", DIGEST)
        for arguments in ({"image_archive": str(same), "image_digest": DIGEST}, {}):
            with self.subTest(arguments=arguments):
                _code, out, _err = self.run_setup(**arguments)
                self.assertNotIn("not current", out)
                self.assertFalse(self.upgrades())

    def test_an_unstamped_release_is_still_refused(self) -> None:
        self.put("sts_stamp", "")
        code, out, _err = self.rerun()
        self.assertEqual(1, code)
        self.assertIn("this setup did not make it", out)
        self.assertFalse(self.upgrades())


class RestoredReleaseTests(UpgradeBase):
    """After `setup kubernetes restore` handed its release over, the setup record names it; the plain setup then manages it and never offers a fresh `forgecommand`."""

    RESTORED = "forgecommand-restored"

    def setUp(self) -> None:
        super().setUp()
        path = self.state / "release-stamp.json"
        record = json.loads(path.read_text())
        record["release"] = self.RESTORED
        path.write_text(json.dumps(record))
        self.put("release", "deployed")

    def helm_names(self) -> set[str]:
        return {call[call.index(word) + 1] for call in self.programs("helm") for word in ("status", "install", "upgrade") if word in call}

    def test_a_rerun_finds_the_restored_release_ready_asks_nothing_and_never_installs(self) -> None:
        _code, out, _err = self.run_setup()
        self.assertIn("'forgecommand-restored' is installed and ready (made by this setup)", out)
        self.assertEqual({self.RESTORED}, self.helm_names())
        self.assertFalse([call for call in self.programs("helm") if "install" in call or "upgrade" in call])
        self.assertNotIn("is not installed yet", out)

    def test_a_resume_manages_the_restored_release_too(self) -> None:
        _code, out, _err = self.run_setup(resume=True)
        self.assertIn("'forgecommand-restored' is installed and ready (made by this setup)", out)
        self.assertEqual({self.RESTORED}, self.helm_names())

    def test_the_image_upgrade_targets_the_restored_release(self) -> None:
        _code, out, _err = self.rerun()
        self.assertIn("The release 'forgecommand-restored' is not current", out)
        (call,) = self.upgrades()
        self.assertEqual(self.RESTORED, call[call.index("upgrade") + 1])
        self.assertIn("statefulset/forgecommand-restored", " ".join(" ".join(c) for c in self.programs("kubectl")))
        self.assertEqual(self.RESTORED, json.loads((self.state / "release-stamp.json").read_text())["release"])

    def test_a_record_for_another_context_or_namespace_keeps_the_default_name(self) -> None:
        self.assertEqual("forgecommand", sk.recorded_release(self.state, "other-context", "forge"))
        self.assertEqual("forgecommand", sk.recorded_release(self.state, "dev-context", "other"))
        self.assertEqual(self.RESTORED, sk.recorded_release(self.state, "dev-context", "forge"))
        (self.state / "release-stamp.json").write_text(json.dumps({"release": "Bad Name", "namespace": "forge", "context": "dev-context", "stamp": "a" * 32}))
        self.assertEqual("forgecommand", sk.recorded_release(self.state, "dev-context", "forge"))


class KindUpgradeTests(UpgradeBase):
    CONTEXT = "kind-demo"

    def test_on_kind_the_archive_is_loaded_before_the_upgrade(self) -> None:
        self.rerun(load=True)
        names = [call[0] + " " + ("load" if "load" in call else "upgrade") for call in self.log() if call[:3] == ["kind", "load", "image-archive"] or (call[0] == "helm" and "upgrade" in call)]
        self.assertEqual(["kind load", "helm upgrade"], names)
        (load,) = self.loads()
        self.assertEqual(["kind", "load", "image-archive", str(self.archive), "--name", "demo"], load)
        self.assertEqual(NEW_DIGEST, json.loads((self.state / "values.yaml").read_text())["image"]["digest"])

    def test_on_kind_an_archive_changed_since_it_was_checked_is_refused(self) -> None:
        write_archive(self.archive, "sha256:" + "d" * 64)
        code, out, _err = self.rerun(load=True)
        self.assertEqual(1, code)
        self.assertIn("not the " + NEW_DIGEST, out)
        self.assertFalse(self.programs("kind"))
        self.assertFalse(self.upgrades())
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())


class PackagedChartTests(Case):
    def test_a_packaged_chart_is_accepted_and_given_to_helm_as_it_is(self) -> None:
        packed = Path(self.tmp.name) / "forgecommand-0.1.0.tgz"
        packed.write_bytes(b"chart")
        code, out, err = self.run_setup(chart=str(packed))
        self.assertEqual(1, code, out + err)
        (install,) = [call for call in self.programs("helm") if "install" in call]
        self.assertEqual(str(packed), install[install.index("install") + 2])

    def test_a_chart_that_is_neither_a_folder_with_chart_yaml_nor_a_tgz_is_refused(self) -> None:
        other = Path(self.tmp.name) / "chart.zip"
        other.write_bytes(b"x")
        for chart in (str(other), str(Path(self.tmp.name) / "missing.tgz"), str(Path(self.tmp.name))):
            with self.subTest(chart):
                code, _out, err = self.run_setup(chart=chart)
                self.assertEqual(1, code)
                self.assertIn("ending in .tgz", err)
                self.assertFalse(self.log())


class ChartListenerTests(unittest.TestCase):
    CHART = Path(__file__).resolve().parents[1] / "deploy" / "helm" / "forgecommand"

    def render(self, extra: dict | None) -> list[dict]:
        import shutil
        import subprocess
        if shutil.which("helm") is None:
            self.skipTest("helm is not installed")
        with tempfile.TemporaryDirectory() as folder:
            arguments = ["helm", "template", "forgecommand", str(self.CHART)]
            if extra is not None:
                path = Path(folder) / "v.json"
                path.write_text(json.dumps(extra))
                arguments += ["-f", str(path)]
            done = subprocess.run(arguments, capture_output=True, text=True, check=True, timeout=120)
        import yaml  # noqa: PLC0415 - only this test reads the chart's YAML
        return [item for item in yaml.safe_load_all(done.stdout) if item]

    def env_of(self, extra: dict | None) -> dict[str, dict]:
        (stateful,) = [item for item in self.render(extra) if item["kind"] == "StatefulSet"]
        (container,) = stateful["spec"]["template"]["spec"]["containers"]
        return {item["name"]: item for item in container["env"]}

    def test_default_render_has_no_listener_signal(self) -> None:
        env = self.env_of(None)
        self.assertNotIn("FORGECOMMAND_WORKER_LISTEN", env)
        self.assertNotIn("FORGECOMMAND_WORKER_ADDRESS", env)

    def test_explicitly_off_renders_no_listener_signal(self) -> None:
        env = self.env_of({"workerListener": {"enabled": False, "names": ["10.0.0.20"]}})
        self.assertNotIn("FORGECOMMAND_WORKER_LISTEN", env)

    def test_enabled_exports_the_address_the_pod_wizard_reads(self) -> None:
        env = self.env_of({"workerListener": {"enabled": True, "port": 9500, "names": ["10.0.0.20", "controller.example.test"]}})
        self.assertEqual("$(FORGECOMMAND_POD_IP):9500", env["FORGECOMMAND_WORKER_LISTEN"]["value"])
        self.assertEqual("10.0.0.20 controller.example.test", env["FORGECOMMAND_WORKER_NAMES"]["value"])
        self.assertEqual("10.0.0.20:9500", env["FORGECOMMAND_WORKER_ADDRESS"]["value"])

    def test_an_ipv6_name_is_bracketed(self) -> None:
        env = self.env_of({"workerListener": {"enabled": True, "names": ["fd00::20"]}})
        self.assertEqual("[fd00::20]:9443", env["FORGECOMMAND_WORKER_ADDRESS"]["value"])

    def test_the_pod_wizard_reads_it_as_a_listener(self) -> None:
        from forgecommand import setup_wizard_steps as steps

        class Context:
            environment = {"FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_WORKER_LISTEN": "1", "FORGECOMMAND_WORKER_ADDRESS": "10.0.0.20:9443"}

        self.assertEqual("10.0.0.20:9443", steps._listener_address(Context()))     # type: ignore[arg-type]


class HostActionTests(Case):
    """FC-41.4a3c1: after the host steps, the pod's one pending action is carried out after a yes, then the terminal joins the pod's wizard."""

    CONFIRM = ("cluster-context", "cluster-namespace", "cluster-release", "cluster-host-action")

    def setUp(self) -> None:
        super().setUp()
        self.attached: list[list[str]] = []
        self.attach_code = 0
        self.kube = str(Path(self.tmp.name) / "kube")
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-namespace")))      # writes the stamp and values, stops at the install's yes
        self.put("sts_stamp", json.loads((self.state / "release-stamp.json").read_text())["stamp"])
        self.put("release", "deployed")
        (self.fake / "argv.log").unlink()
        self.put("pod_rc", "1")      # a headless run with an answers file runs the pod's wizard (P3b); by default the fake pod's wizard stops, so the host-action tests keep their exit 1

    def fake_attach(self, argv, env) -> int:
        self.attached.append(list(argv))
        return self.attach_code

    def go(self, pending: str | None = None, *, confirm: tuple[str, ...] | None = None, inputs: dict | None = None, **extra) -> tuple[int, str, str]:
        if pending is not None:
            self.put("pending", pending)
        return self.run_setup(self.answers(confirm=self.CONFIRM if confirm is None else confirm, inputs=inputs), attach=self.fake_attach, kubeconfig=self.kube, **extra)

    def typed(self, lines: str) -> tuple[int, str, str]:
        """A run at a (faked) terminal: the answers are typed in the order the steps ask."""
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "stdin", io.StringIO(lines)):
            code = sk.run_from_arguments(kubeconfig=self.kube, context=None, namespace=None, chart=str(self.chart), answers_path=None, plain=True, state_root=str(self.state),
                                         out=out, err=err, env=self.env, interactive=True, attach=self.fake_attach, resume=True)
        return code, out.getvalue(), err.getvalue()

    def assert_pinned(self) -> None:
        for call in self.programs("kubectl")[1:]:
            self.assertEqual(["--kubeconfig", self.kube, "--context", "dev-context"], call[1:5], call)
        for call in self.programs("helm"):
            self.assertEqual(["--kubeconfig", self.kube, "--kube-context", "dev-context"], call[1:5], call)
        for argv in self.attached:
            self.assertEqual(["kubectl", "--kubeconfig", self.kube, "--context", "dev-context"], argv[:5], argv)

    def changes(self) -> list[list[str]]:
        return [call for call in self.log() if call[0] in ("kubectl", "helm") and any(word in call for word in ("restart", "install", "upgrade"))]

    def pending_reads(self) -> list[list[str]]:
        return [call for call in self.programs("kubectl") if "exec" in call]

    def test_nothing_pending_changes_nothing_and_attaches_to_the_pod_wizard_with_its_exit_code(self) -> None:
        self.attach_code = 7
        code, out, err = self.typed("forge\nyes\nnone\njob\n" + REGISTRY_IMAGE + "\n")
        self.assertEqual(7, code, out + err)
        self.assertEqual([], self.changes())
        self.assertEqual(["kubectl", "--kubeconfig", self.kube, "--context", "dev-context", "exec", "-n", "forge", "forgecommand-0", "-c", "forgecommand", "--",
                          "forgecommand", "setup", "wizard", "--pending-host-action"], self.pending_reads()[0])
        self.assertEqual([["kubectl", "--kubeconfig", self.kube, "--context", "dev-context", "exec", "-it", "-n", "forge", "forgecommand-0", "-c", "forgecommand", "--",
                           "forgecommand", "setup", "wizard", "--resume"]], self.attached)
        self.assert_pinned()

    def test_a_complete_pod_wizard_makes_the_host_complete(self) -> None:
        code, out, err = self.typed("forge\nyes\nnone\njob\n" + REGISTRY_IMAGE + "\n")
        self.assertEqual(0, code, out + err)

    def test_a_restart_shows_its_argv_then_restarts_and_waits(self) -> None:
        code, out, _err = self.go('{"pending_host_action": "restart"}')
        self.assertEqual(1, code, out)
        restart = ["kubectl", "--kubeconfig", self.kube, "--context", "dev-context", "rollout", "restart", "statefulset/forgecommand", "-n", "forge"]
        status = ["kubectl", "--kubeconfig", self.kube, "--context", "dev-context", "rollout", "status", "statefulset/forgecommand", "-n", "forge", "--timeout=10m"]
        calls = self.programs("kubectl")
        self.assertIn(restart, calls)
        self.assertLess(calls.index(restart), calls.index(status))
        self.assertIn("rollout restart statefulset/forgecommand", out)
        self.assertEqual([], self.attached)
        self.assert_pinned()

    def test_a_restart_that_does_not_become_ready_is_a_plain_stop(self) -> None:
        self.put("rollout_fail", "1")
        code, out, _err = self.go('{"pending_host_action": "restart"}')
        self.assertEqual(1, code)
        self.assertIn("did not become ready", out)
        self.assertIn("data volume is untouched", out)

    def test_a_reconfigure_asks_again_renders_shows_and_upgrades_the_stamped_release(self) -> None:
        inputs = {"cluster-host-action": {"model_placement": "this-network", "worker_names": "10.0.0.20", "worker_node_port": "30943", "check_sandbox": "pod-profile", "nodes_have_profile": True}}
        code, out, _err = self.go('{"pending_host_action": "reconfigure"}', inputs=inputs)
        self.assertEqual(1, code, out)
        upgrades = [call for call in self.programs("helm") if "upgrade" in call]
        self.assertEqual(1, len(upgrades), upgrades)
        call = upgrades[0]
        self.assertEqual(str(self.chart), call[call.index("upgrade") + 2])
        self.assertEqual(str(self.state / "values.yaml"), call[call.index("-f") + 1])
        self.assertIn("--wait", call)
        self.assertEqual("10m", call[call.index("--timeout") + 1])
        for word in ("--atomic", "--install", "--set", "--reuse-values"):
            self.assertNotIn(word, call)
        values = json.loads((self.state / "values.yaml").read_text())
        self.assertEqual(["10.0.0.20"], values["workerListener"]["names"])
        self.assertEqual(30943, values["workerListener"]["service"]["nodePort"])
        self.assertIn("workerListener", out)                      # shown before the upgrade
        self.assertFalse([c for c in self.log() if "uninstall" in c or "delete" in c])
        self.assert_pinned()

    @staticmethod
    def classes_json(*names: str) -> str:
        return json.dumps({"items": [{"metadata": {"name": name}} for name in names]})

    def test_a_reconfigure_with_no_default_asks_and_sets_only_the_projects_class(self) -> None:
        self.put("sc", self.classes_json("fast", "slow"))
        inputs = {"cluster-host-action": {"model_placement": "none", "check_sandbox": "job", "storage_class": "fast"}}
        code, out, _err = self.go('{"pending_host_action": "reconfigure"}', inputs=inputs)
        self.assertEqual(1, code, out)
        values = json.loads((self.state / "values.yaml").read_text())
        self.assertEqual({"storageClassName": "fast"}, values["projects"])
        self.assertNotIn("persistence", values)
        self.assertEqual(1, len([call for call in self.programs("helm") if "upgrade" in call]))

    def test_a_reconfigure_with_one_default_writes_no_class(self) -> None:
        inputs = {"cluster-host-action": {"model_placement": "none", "check_sandbox": "job"}}
        code, out, _err = self.go('{"pending_host_action": "reconfigure"}', inputs=inputs)
        self.assertEqual(1, code, out)
        self.assertIn("default storage class standard", out)
        values = json.loads((self.state / "values.yaml").read_text())
        self.assertNotIn("projects", values)

    def test_a_reconfigure_of_a_release_this_setup_did_not_stamp_is_refused(self) -> None:
        self.put("pending", '{"pending_host_action": "reconfigure"}')
        (self.fake / "sts_stamp").unlink()
        code, out, _err = self.go()
        self.assertEqual(1, code)
        self.assertFalse([call for call in self.programs("helm") if "upgrade" in call])

    def test_malformed_pending_output_is_refused_and_nothing_runs(self) -> None:
        for text in ("not json", '{"pending_host_action": 5}', '{"pending_host_action": null, "argv": ["rm"]}', '["restart"]', '{"pending_host_action": null}\n{"pending_host_action": "restart"}'):
            with self.subTest(text=text):
                (self.fake / "argv.log").unlink(missing_ok=True)
                code, out, _err = self.go(text)
                self.assertEqual(1, code, out)
                self.assertIn("not in the expected form", out)
                self.assertEqual([], self.changes())
                self.assertEqual([], self.attached)

    def test_an_unknown_action_name_is_refused_and_nothing_runs(self) -> None:
        code, out, _err = self.go('{"pending_host_action": "delete-everything"}')
        self.assertEqual(1, code)
        self.assertIn("does not know", out)
        self.assertEqual([], self.changes())

    def test_a_pod_that_cannot_answer_is_a_plain_stop(self) -> None:
        self.put("pending_rc", "1")
        code, out, _err = self.go('{"pending_host_action": null}')
        self.assertEqual(1, code)
        self.assertEqual([], self.attached)

    def test_a_no_at_the_prompt_changes_nothing(self) -> None:
        code, out, _err = self.go('{"pending_host_action": "restart"}', confirm=("cluster-context", "cluster-namespace", "cluster-release"))
        self.assertEqual(1, code)
        self.assertEqual([], self.changes())
        self.assertEqual([], self.attached)
        code, out, _err = self.typed("forge\nyes\nnone\njob\n" + REGISTRY_IMAGE + "\nno\nexit\n")
        self.assertEqual([], self.changes())
        self.assertEqual([], self.attached)

    def test_with_no_terminal_it_does_not_attach_and_names_the_resume_command(self) -> None:
        code, out, _err = self.go('{"pending_host_action": null}')
        self.assertEqual(1, code)
        self.assertEqual([], self.attached)
        self.assertIn("forgecommand setup kubernetes --resume", out)
        self.assertNotIn("edit", out.lower())

    def headless(self, *, rc: int, out: str = "pod wizard output", skip: bool = False) -> tuple[int, str, str]:
        self.put("pod_rc", str(rc))
        self.put("pod_out", out)
        inputs = {"agent-program": {"skip_agent_program": True}} if skip else None
        return self.go('{"pending_host_action": null}', inputs=inputs)

    def test_headless_skip_runs_the_pod_wizard_with_the_same_answers_and_ends_except_the_agent_tool(self) -> None:
        code, out, err = self.headless(rc=3, skip=True, out="Set up except the agent tool")
        self.assertEqual(3, code, out + err)
        self.assertEqual([], self.attached)       # no terminal was handed over
        sent = json.loads((self.fake / "pod_answers.json").read_text())
        self.assertEqual({"agent-program": {"skip_agent_program": True}}, {k: v for k, v in sent["inputs"].items() if k == "agent-program"})
        self.assertFalse([k for k in list(sent["inputs"]) + list(sent["confirmations"]) if k.startswith("cluster-")], sent)      # this machine's own steps stay here
        script = (self.fake / "pod_script.txt").read_text()
        self.assertIn("umask 077", script)
        self.assertIn("setup-state", script)
        self.assertNotIn("--resume", script)
        self.assertIn("Set up except the agent tool", out)
        self.assertIn("Skipped, because they need the agent tool: the pod's setup steps that need the agent tool (listed above).", out)
        self.assertNotIn("(listed above)..", out)      # P3c: the real run showed a doubled full stop
        self.assertIn("Next: copy the agent program into the pod", out)
        self.assertIn("forgecommand setup kubernetes --resume", out)
        self.assertNotIn("Complete:", out)
        self.assertNotIn("Not complete", out)
        self.assert_pinned()

    def test_headless_pod_exit_zero_is_complete(self) -> None:
        code, out, err = self.headless(rc=0)
        self.assertEqual(0, code, out + err)
        self.assertIn("Complete", out)
        self.assertIn("pod wizard output", out)
        self.assertNotIn("Not complete", out)
        # P4-07: the host half names both resume commands in the kubectl form and the dashboard's port-forward
        self.assertIn("if the controller is paused or its workers are drained, these commands start work", out)
        self.assertRegex(out, r"kubectl .*exec -it .* -c forgecommand -- forgecommand --root \S+ resume\b")
        self.assertRegex(out, r"forgecommand --root \S+ workers resume\b")
        self.assertRegex(out, r"port-forward .*pod/\S+ 8765:8765")
        self.assertIn("http://127.0.0.1:8765", out)

    def test_headless_other_pod_code_names_what_stopped_and_the_resume_command(self) -> None:
        code, out, _err = self.headless(rc=1, out="Stopped: the check failed")
        self.assertEqual(1, code)
        self.assertIn("Stopped: the check failed", out)
        self.assertIn("The setup in the pod stopped (exit code 1)", out)
        self.assertIn("forgecommand setup kubernetes --resume", out)
        self.assertNotIn("setup is not complete.", out)

    def test_no_answers_and_no_terminal_stops_plainly_and_names_a_resume_command_that_works(self) -> None:
        out_io, err_io = io.StringIO(), io.StringIO()
        launcher = Path(self.tmp.name) / ".local" / "bin" / "forgecommand"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("#!/bin/sh\n")
        launcher.chmod(0o755)
        code = sk.run_from_arguments(kubeconfig=self.kube, context=None, namespace=None, chart=str(self.chart), answers_path=None, plain=True, state_root=str(self.state),
                                     out=out_io, err=err_io, env=self.env, interactive=False, attach=self.fake_attach, resume=True)
        out = out_io.getvalue()
        self.assertEqual(1, code, out)
        self.assertEqual([], self.attached)
        self.assertIn(f"{launcher} setup kubernetes --resume --state-root {self.state}", out)      # not on PATH: the full path
        self.assertIn("Not complete: Stopped at step 1 of 10.", out)
        self.assertIn("No step finished in this run; the rest has not run and nothing was undone. Continue with the command above.", out)
        self.assertNotIn("setup is not complete.", out)
        self.assertFalse((self.fake / "pod_answers.json").exists())

    def test_the_final_step_with_no_terminal_and_no_answers_says_the_release_is_ready_and_the_pod_setup_has_not_run(self) -> None:
        cluster = sk.Cluster("", "c", self.env)
        found = sk.attach_to_wizard(cluster, sk.Choices(namespace="forge"), interactive=False)
        self.assertFalse(found.done)
        self.assertEqual("The release is installed and ready, but the setup inside the pod has not run yet. It needs you at a terminal, or an answers file given with --answers. "
                         "Nothing else is needed. To run it, open a terminal and use the command below (or run it again with --answers FILE).", found.reason)

    def test_the_launcher_on_path_is_named_by_its_short_name(self) -> None:
        folder = Path(self.tmp.name) / ".local" / "bin"
        folder.mkdir(parents=True)
        (folder / "forgecommand").write_text("#!/bin/sh\n")
        (folder / "forgecommand").chmod(0o755)
        self.env["PATH"] = f"{folder}:{self.env['PATH']}"
        code, out, _err = self.go('{"pending_host_action": null}')
        self.assertEqual(1, code)
        self.assertIn("forgecommand setup kubernetes --resume", out)
        self.assertNotIn(str(folder), out)

    def test_resume_on_a_deployed_release_reads_the_shape_back_and_keeps_values_yaml_byte_identical(self) -> None:
        before = (self.state / "values.yaml").read_bytes()
        # different answers in the file must not matter: the stored shape is used and nothing is asked
        inputs = {"cluster-choices": {"model_placement": "elsewhere", "worker_names": "x.example.test", "check_sandbox": "pod-profile"}}
        code, out, _err = self.go('{"pending_host_action": null}', inputs=inputs, resume=True)
        self.assertEqual(before, (self.state / "values.yaml").read_bytes())
        self.assertEqual([], [call for call in self.programs("helm") if "install" in call or "upgrade" in call])
        self.assertIn("read back from the saved settings", out)
        self.assertEqual(1, code)

    def test_a_corrupt_stored_values_yaml_is_a_plain_refusal_naming_resume(self) -> None:
        for text in ("{not json", '{"workerListener": {"enabled": false}}', json.dumps({"extra": 1})):
            with self.subTest(text=text):
                (self.state / "values.yaml").write_text(text)
                code, out, _err = self.go('{"pending_host_action": null}', resume=True)
                self.assertEqual(1, code)
                self.assertIn("could not be read back", out)
                self.assertIn("forgecommand setup kubernetes --resume", out)
                self.assertEqual([], [call for call in self.programs("helm") if "install" in call or "upgrade" in call])

    def test_the_stored_node_port_is_read_back_and_a_stored_file_without_it_is_the_plain_refusal(self) -> None:
        path = self.state / "values.yaml"
        data = json.loads(path.read_text())
        data["workerListener"] = {"enabled": True, "names": ["10.0.0.20"], "service": {"type": "NodePort", "nodePort": 31234}}
        path.write_text(json.dumps(data))
        before = path.read_bytes()
        code, out, _err = self.go('{"pending_host_action": null}', resume=True)
        self.assertIn("read back from the saved settings", out)
        self.assertEqual(before, path.read_bytes())
        for service in ({"type": "NodePort"}, {"type": "NodePort", "nodePort": 0}, {"type": "NodePort", "nodePort": "31234"}, {"type": "NodePort", "nodePort": 70000}):
            with self.subTest(service=service):
                data["workerListener"]["service"] = service
                path.write_text(json.dumps(data))
                code, out, _err = self.go('{"pending_host_action": null}', resume=True)
                self.assertEqual(1, code)
                self.assertIn("could not be read back", out)

    def test_resume_on_a_deployed_stamped_release_does_not_reinstall(self) -> None:
        code, out, _err = self.go(resume=True)
        self.assertEqual([], [call for call in self.programs("helm") if "install" in call or "upgrade" in call])
        self.assertIn("Resuming", out)
        self.assertIn("installed and ready", out)



class ImportRepositoryTests(Case):
    """FC-41.4a3c2: the host streams a clean local repository into an importer pod that holds the state volume while the controller is stopped."""

    CONFIRM = HostActionTests.CONFIRM
    def setUp(self) -> None:
        Case.setUp(self)
        self.attached: list[list[str]] = []
        self.attach_code = 0
        self.kube = str(Path(self.tmp.name) / "kube")
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-namespace")))
        self.put("sts_stamp", json.loads((self.state / "release-stamp.json").read_text())["stamp"])
        self.put("release", "deployed")
        (self.fake / "argv.log").unlink()

    fake_attach = HostActionTests.fake_attach
    go = HostActionTests.go

    def make_repo(self, name: str = "src", *, origin: str | None = "https://example.test/example/proj.git") -> Path:
        repo = Path(self.tmp.name) / name
        repo.mkdir()
        env = {"PATH": "/usr/bin:/bin", "HOME": self.tmp.name, "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.test", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@example.test"}

        def git(*args: str) -> str:
            return subprocess.run(["git", "-C", str(repo), *args], env=env, check=True, capture_output=True, text=True).stdout.strip()

        git("init", "-q", "-b", "main")
        (repo / "a.txt").write_text("one\n")
        git("add", "a.txt")
        git("commit", "-q", "-m", "first")
        if origin:
            git("remote", "add", "origin", origin)
        self.git = git
        self.commit = git("rev-parse", "HEAD")
        return repo

    def importing(self, repo: Path, *, visibility: str = "private", name: str = "-", provider: str = "-", **extra) -> tuple[int, str, str]:
        inputs = {"cluster-host-action": {"repository_folder": str(repo), "repository_visibility": visibility, "repository_name": name, "repository_provider": provider}}
        return self.go('{"pending_host_action": "import-repository"}', inputs=inputs, **extra)

    def cluster_calls(self) -> list[list[str]]:
        return [call for call in self.programs("kubectl") if len(call) > 5 and call[1:2] == ["--kubeconfig"] and "--pending-host-action" not in call and call[5] not in ("config",)
                and call[5:7] != ["get", "namespace"]]

    def verbs(self) -> list[str]:
        out = []
        for call in self.cluster_calls():
            rest = call[5:]
            out.append(" ".join(rest[:2]) if rest[0] in ("rollout", "get") else rest[0])
        return out

    def bundles_left(self) -> list[str]:
        return sorted(str(p) for p in self.state.rglob("*.bundle"))

    def test_the_happy_path_runs_in_order_streams_the_bundle_and_registers_after_a_yes(self) -> None:
        repo = self.make_repo()
        code, out, err = self.importing(repo)
        self.assertIn("The repository is registered.", out + err)
        self.assertEqual(["get statefulset/forgecommand"] * 3 + ["scale", "wait", "run", "wait", "exec", "exec", "delete", "scale", "rollout status", "exec"], self.verbs())
        calls = self.cluster_calls()
        stream = next(call for call in calls if "import-bundle" in call)
        self.assertEqual(["exec", "-i", "-n", "forge", "forgecommand-import", "--", "forgecommand", "--root", "/var/lib/forgecommand", "--json", "repo", "import-bundle", "--plan"], stream[5:18])
        self.assertIn(self.commit, stream)
        self.assertIn("--origin=https://example.test/example/proj.git", stream)
        self.assertEqual(["--visibility", "private"], stream[stream.index("--visibility"):stream.index("--visibility") + 2])
        sha = stream[stream.index("--sha256") + 1]
        self.assertEqual(sha, json.loads((self.fake / "imp_stdin.json").read_text())["sha256"])
        add = next(call for call in calls if "add" in call and "forgecommand" in call and "import-bundle" not in call and call[5] == "exec")
        self.assertEqual(["repo", "add", "/var/lib/forgecommand-projects/proj", "--visibility", "private", "--confirm", "d" * 64], add[add.index("repo"):])
        run = next(call for call in calls if call[5] == "run")
        overrides = json.loads(next(item for item in run if item.startswith("--overrides="))[len("--overrides="):])["spec"]
        self.assertIs(False, overrides["automountServiceAccountToken"])
        self.assertEqual("state-forgecommand-0", overrides["volumes"][0]["persistentVolumeClaim"]["claimName"])
        self.assertEqual("/var/lib/forgecommand", overrides["containers"][0]["volumeMounts"][0]["mountPath"])
        self.assertEqual({"name": "projects", "persistentVolumeClaim": {"claimName": "forgecommand-projects"}}, overrides["volumes"][1])
        self.assertIn({"name": "projects", "mountPath": "/var/lib/forgecommand-projects"}, overrides["containers"][0]["volumeMounts"])
        self.assertIs(True, overrides["containers"][0]["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(["sleep", "3600"], overrides["containers"][0]["command"])
        for call in calls:
            self.assertEqual(["--kubeconfig", self.kube, "--context", "dev-context"], call[1:5])
        self.assertEqual([], self.bundles_left())
        self.assertIn("The repository is registered.", out)
        self.assertEqual(["--replicas=1"], [item for item in calls[-3] if item.startswith("--replicas")])      # the scale-up is followed by the rollout wait and the pod wizard (P3b)

    def test_the_bundle_is_a_private_copy_and_the_source_is_untouched(self) -> None:
        repo = self.make_repo()
        before = self.git("status", "--porcelain")
        self.put("imp_noread", "1")
        code, out, err = self.importing(repo)
        self.assertIn("The repository is registered.", out + err)
        self.assertEqual("", before)
        self.assertEqual(self.commit, self.git("rev-parse", "HEAD"))
        self.assertEqual("", self.git("status", "--porcelain"))

    def test_no_at_the_confirmation_runs_nothing_on_the_cluster_and_removes_the_copy(self) -> None:
        repo = self.make_repo()
        code, out, _err = self.importing(repo, confirm=("cluster-context", "cluster-namespace", "cluster-release"))
        self.assertNotEqual(0, code)
        self.assertEqual(["get statefulset/forgecommand"] * 3, self.verbs())      # only the fixed read-only reads; nothing is stopped or created
        self.assertEqual([], self.bundles_left())

    def refusal_runs_no_cluster_call(self, repo: Path, words: str, **extra) -> None:
        code, out, err = self.importing(repo, **extra)
        self.assertNotEqual(0, code)
        self.assertIn(words, out + err)
        self.assertEqual([], self.verbs())      # no call but the read of the pending action
        self.assertEqual([], self.bundles_left())

    def test_a_dirty_tree_is_refused_before_any_cluster_call(self) -> None:
        repo = self.make_repo()
        (repo / "new.txt").write_text("x")
        self.refusal_runs_no_cluster_call(repo, "not committed")

    def test_a_modified_tracked_file_is_refused(self) -> None:
        repo = self.make_repo()
        (repo / "a.txt").write_text("two\n")
        self.refusal_runs_no_cluster_call(repo, "not committed")

    def test_submodules_are_refused(self) -> None:
        repo = self.make_repo()
        (repo / ".gitmodules").write_text('[submodule "x"]\n\tpath = x\n\turl = https://example.test/x.git\n')
        self.git("add", ".gitmodules")
        self.git("-c", "user.name=a", "-c", "user.email=a@example.test", "commit", "-q", "-m", "m")
        self.refusal_runs_no_cluster_call(repo, "submodules")

    def test_lfs_is_refused(self) -> None:
        repo = self.make_repo()
        (repo / ".gitattributes").write_text("*.bin filter=lfs diff=lfs merge=lfs -text\n")
        self.git("add", ".gitattributes")
        self.git("-c", "user.name=a", "-c", "user.email=a@example.test", "commit", "-q", "-m", "m")
        self.refusal_runs_no_cluster_call(repo, "Git LFS")

    def test_no_origin_is_refused(self) -> None:
        self.refusal_runs_no_cluster_call(self.make_repo(origin=None), "no remote named origin")

    def test_a_credential_in_the_origin_is_refused_and_never_printed(self) -> None:
        repo = self.make_repo(origin="https://user:s3cret@example.test/example/proj.git")
        code, out, err = self.importing(repo)
        self.assertNotEqual(0, code)
        self.assertNotIn("s3cret", out + err)
        self.assertNotIn("s3cret", json.dumps(self.log()))
        self.assertEqual([], self.verbs())

    def test_a_named_provider_goes_to_both_the_plan_and_the_registration(self) -> None:
        repo = self.make_repo()
        code, out, err = self.importing(repo, provider=" GitLab ")
        self.assertIn("The repository is registered.", out + err)
        calls = self.cluster_calls()
        stream = next(call for call in calls if "import-bundle" in call)
        self.assertEqual(["--provider", "gitlab"], stream[stream.index("--provider"):stream.index("--provider") + 2])
        add = next(call for call in calls if "add" in call and "forgecommand" in call and "import-bundle" not in call and call[5] == "exec")
        self.assertEqual(["repo", "add", "/var/lib/forgecommand-projects/proj", "--visibility", "private", "--provider", "gitlab", "--confirm", "d" * 64], add[add.index("repo"):])
        self.assertIn("provider gitlab", out + err)

    def test_no_provider_leaves_both_commands_unchanged(self) -> None:
        repo = self.make_repo()
        code, out, err = self.importing(repo)
        self.assertIn("The repository is registered.", out + err)
        self.assertFalse([call for call in self.cluster_calls() if "--provider" in call])

    def test_an_unknown_provider_is_refused_before_the_cluster_is_touched(self) -> None:
        repo = self.make_repo()
        code, out, err = self.importing(repo, provider="bitbucket")
        self.assertNotEqual(0, code)
        self.assertIn("not a known provider", out + err)
        self.assertIn("Nothing was changed", out + err)
        self.assertEqual([], self.verbs())

    def test_a_non_repository_and_a_missing_visibility_are_refused(self) -> None:
        plain = Path(self.tmp.name) / "plain"
        plain.mkdir()
        self.refusal_runs_no_cluster_call(plain, "not a git working folder")
        self.refusal_runs_no_cluster_call(self.make_repo("second"), "never guessed", visibility="maybe")

    def test_a_refusal_from_the_pod_still_deletes_the_importer_and_restores_one_replica(self) -> None:
        repo = self.make_repo()
        self.put("imp_rc", "1")
        self.put("imp_out", json.dumps({"schema_version": "1.0", "error": {"code": "CONTROLLER_RUNNING", "message": "A controller holds this lock."}}))
        code, out, err = self.importing(repo)
        self.assertNotEqual(0, code)
        self.assertIn("CONTROLLER_RUNNING", out + err)
        self.assertIn("Nothing was registered", out + err)
        self.assertEqual(["delete", "scale", "rollout status"], self.verbs()[-3:])
        self.assertNotIn("add", [c[c.index("repo") + 1] for c in self.cluster_calls() if "repo" in c])
        self.assertEqual([], self.bundles_left())

    def test_a_pod_that_does_not_read_the_bundle_is_tolerated(self) -> None:
        repo = self.make_repo()
        self.put("imp_noread", "1")
        code, out, err = self.importing(repo)
        self.assertIn("The repository is registered.", out + err)

    def test_a_failed_create_still_restores_the_controller(self) -> None:
        repo = self.make_repo()
        self.put("run_fail", "1")
        code, out, err = self.importing(repo)
        self.assertNotEqual(0, code)
        self.assertEqual(["delete", "scale", "rollout status"], self.verbs()[-3:])
        self.assertEqual([], self.bundles_left())

    def test_a_restore_failure_says_the_state_and_the_command_that_restores_it(self) -> None:
        repo = self.make_repo()
        self.put("scale_up_fail", "1")
        code, out, err = self.importing(repo)
        self.assertNotEqual(0, code)
        text = out + err
        self.assertIn("could not be started again", text)
        self.assertIn("no running pod", text)
        self.assertIn("--replicas=1", text)
        self.assertIn("--context dev-context", text)
        self.assertIn("untouched", text)
        self.assertEqual([], self.bundles_left())

    def test_a_failed_scale_down_changes_nothing_else_and_tries_to_restore(self) -> None:
        repo = self.make_repo()
        self.put("scale_down_fail", "1")
        code, out, err = self.importing(repo)
        self.assertNotEqual(0, code)
        self.assertNotIn("run", self.verbs())
        self.assertIn("could not be stopped", out + err)

    def test_the_plan_shows_every_command_before_the_yes(self) -> None:
        repo = self.make_repo()
        _code, out, _err = self.importing(repo, confirm=("cluster-context", "cluster-namespace", "cluster-release"))
        for word in ("--replicas=0", "--for=delete", "kubectl", "run forgecommand-import", "import-bundle", "delete pod/forgecommand-import", "--replicas=1", "rollout status"):
            self.assertIn(word, out)
        self.assertIn("SHA-256", out)

    def test_a_checkout_in_the_state_volume_is_not_used_and_one_in_the_projects_volume_is(self) -> None:
        from forgecommand import setup_kubernetes as sk
        self.assertIsNone(sk._CHECKOUT_IN_POD.fullmatch("/var/lib/forgecommand/proj"))
        self.assertIsNone(sk._CHECKOUT_IN_POD.fullmatch("/var/lib/forgecommand-projects"))
        self.assertIsNone(sk._CHECKOUT_IN_POD.fullmatch("/var/lib/forgecommand-projects/../x"))
        self.assertIsNotNone(sk._CHECKOUT_IN_POD.fullmatch("/var/lib/forgecommand-projects/proj"))

    def test_a_pod_answer_with_an_unexpected_checkout_is_not_used(self) -> None:
        repo = self.make_repo()
        self.put("imp_out", json.dumps({"status": "PLAN", "checkout": "/etc/passwd", "digest": "d" * 64}))
        code, out, err = self.importing(repo)
        self.assertNotEqual(0, code)
        self.assertEqual(["delete", "scale", "rollout status"], self.verbs()[-3:])
        self.assertFalse([c for c in self.cluster_calls() if "add" in c and c[5] == "exec" and "--confirm" in c])


class StorageClassTests(Case):
    """FC-41.4-W1c: the wizard finds the default storage class or asks for one; nobody edits values.yaml."""

    @staticmethod
    def classes(*names: str, default: tuple[str, ...] = (), beta: tuple[str, ...] = ()) -> str:
        items = []
        for name in names:
            notes = {}
            if name in default:
                notes["storageclass.kubernetes.io/is-default-class"] = "true"
            if name in beta:
                notes["storageclass.beta.kubernetes.io/is-default-class"] = "true"
            items.append({"metadata": {"name": name, "annotations": notes}})
        return json.dumps({"items": items})

    def values(self) -> dict:
        return json.loads((self.state / "values.yaml").read_text())

    def installs(self) -> list[list[str]]:
        return [call for call in self.programs("helm") if "install" in call or "upgrade" in call]

    def test_one_default_is_named_and_nothing_is_written(self) -> None:
        code, out, _err = self.run_setup()
        self.assertEqual(1, code, out)
        self.assertIn("The data volumes use the cluster's default storage class standard.", out)
        self.assertNotIn("persistence", self.values())
        self.assertNotIn("projects", self.values())

    def test_the_beta_default_annotation_counts(self) -> None:
        self.put("sc", self.classes("old", "other", beta=("old",)))
        code, out, _err = self.run_setup()
        self.assertEqual(1, code, out)
        self.assertIn("default storage class old.", out)

    def test_two_defaults_make_the_wizard_ask(self) -> None:
        self.put("sc", self.classes("a", "b", default=("a", "b")))
        code, out, _err = self.run_setup(self.answers(inputs={"cluster-values": {"storage_class": "b"}}))
        self.assertEqual(1, code, out)
        self.assertIn("more than one default", out)
        self.assertEqual({"storageClassName": "b"}, self.values()["persistence"])
        self.assertEqual({"storageClassName": "b"}, self.values()["projects"])

    def test_no_default_then_choose_sets_both_classes_and_shows_them_before_the_yes(self) -> None:
        self.put("sc", self.classes("fast", "slow"))
        code, out, _err = self.run_setup(self.answers(inputs={"cluster-values": {"storage_class": "slow"}}))
        self.assertEqual(1, code, out)
        self.assertIn("no default storage class", out)
        self.assertIn("fast, slow", out)
        self.assertEqual({"storageClassName": "slow"}, self.values()["persistence"])
        self.assertEqual({"storageClassName": "slow"}, self.values()["projects"])
        self.assertLess(out.index('"storageClassName": "slow"'), out.index("Install the release"))

    def test_repairing_the_wizards_failed_release_sets_only_the_projects_class(self) -> None:
        self.put("sc", self.classes("fast", "slow"))
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-namespace"), inputs={"cluster-values": {"storage_class": "slow"}}))
        self.put("sts_stamp", json.loads((self.state / "release-stamp.json").read_text())["stamp"])
        (self.fake / "argv.log").unlink()
        (self.state / "values.yaml").unlink()
        self.put("release", "failed")
        code, out, _err = self.run_setup(self.answers(inputs={"cluster-values": {"storage_class": "fast"}}))
        self.assertEqual(1, code, out)
        self.assertNotIn("persistence", self.values())
        self.assertEqual({"storageClassName": "fast"}, self.values()["projects"])
        self.assertTrue(any("upgrade" in call for call in self.installs()), self.installs())

    def test_a_choice_that_is_not_in_the_list_is_refused_and_nothing_runs(self) -> None:
        self.put("sc", self.classes("fast", "slow"))
        code, out, err = self.run_setup(self.answers(inputs={"cluster-values": {"storage_class": "nope"}}))
        self.assertNotEqual(0, code)
        self.assertIn("not one of this cluster's storage classes", out + err)
        self.assertEqual([], self.installs())
        self.assertFalse((self.state / "values.yaml").exists())

    def test_a_cluster_with_no_classes_is_refused_and_nothing_runs(self) -> None:
        self.put("sc", self.classes())
        code, out, err = self.run_setup()
        self.assertNotEqual(0, code)
        self.assertIn("has no storage classes", out + err)
        self.assertIn("nothing was changed", out + err)
        self.assertEqual([], self.installs())

    def test_listing_forbidden_asks_for_a_name_and_validates_it(self) -> None:
        self.put("sc_fail", "1")
        code, out, _err = self.run_setup(self.answers(inputs={"cluster-values": {"storage_class": "my-class"}}))
        self.assertEqual(1, code, out)
        self.assertIn("would not list its storage classes", out)
        self.assertEqual({"storageClassName": "my-class"}, self.values()["projects"])
        code, out, err = self.run_setup(self.answers(inputs={"cluster-values": {"storage_class": "Bad Name"}}), state_root=str(Path(self.tmp.name) / "state2"))
        self.assertNotEqual(0, code)
        self.assertIn("not a usable storage class name", out + err)

    def test_listing_forbidden_and_empty_means_the_cluster_default(self) -> None:
        self.put("sc_fail", "1")
        code, out, _err = self.run_setup(self.answers(inputs={"cluster-values": {"storage_class": ""}}))
        self.assertEqual(1, code, out)
        self.assertNotIn("persistence", self.values())

    def test_adopt_round_trip_with_an_existing_claim_and_a_stored_class(self) -> None:
        choices = sk.Choices(namespace="forge", placement="none", sandbox="job", image={"repository": "r", "digest": DIGEST},
                             persistence_class="fast", projects_class="slow", projects_claim="mine")
        values = sk.build_values(choices, "0" * 32)
        self.assertEqual({"storageClassName": "fast"}, values["persistence"])
        self.assertEqual({"storageClassName": "slow", "existingClaim": "mine"}, values["projects"])
        self.assertEqual("mine", sk.projects_claim_name(choices))
        self.assertEqual("forgecommand-projects", sk.projects_claim_name(sk.Choices()))

    def adopt(self, mutate) -> tuple[int, str, str, sk.Choices]:
        self.run_setup()                                      # writes the stamp and values; the release is installed by the fake
        stamp = json.loads((self.state / "release-stamp.json").read_text())["stamp"]
        self.put("sts_stamp", stamp)
        self.put("release", "deployed")
        values = self.values()
        mutate(values)
        (self.state / "values.yaml").write_text(json.dumps(values, indent=2) + "\n")
        choices = sk.Choices(namespace="forge")
        cluster = sk.Cluster(None, "dev-context", self.env)
        try:
            sk._adopt_stored_shape(cluster, choices, self.state)
        except sk.WizardError as problem:
            return 1, str(problem), "", choices
        return 0, "", "", choices

    def test_adopt_reads_back_an_existing_claim_and_classes_exactly(self) -> None:
        def mutate(values: dict) -> None:
            values["persistence"] = {"storageClassName": "fast"}
            values["projects"] = {"storageClassName": "slow", "existingClaim": "mine"}
        code, text, _x, choices = self.adopt(mutate)
        self.assertEqual(0, code, text)
        self.assertEqual(("fast", "slow", "mine"), (choices.persistence_class, choices.projects_class, choices.projects_claim))

    def test_adopt_refuses_a_bad_stored_storage_value_plainly(self) -> None:
        for bad in (5, "Bad_Name", ["x"]):
            with self.subTest(bad=bad):
                def mutate(values: dict, bad=bad) -> None:
                    values["projects"] = {"existingClaim": bad}
                code, text, _x, _c = self.adopt(mutate)
                self.assertEqual(1, code)
                self.assertIn("could not be read back", text)

    def test_stored_values_from_before_w1b_without_projects_round_trip(self) -> None:
        code, text, _x, choices = self.adopt(lambda values: None)
        self.assertEqual(0, code, text)
        self.assertEqual(("", "", ""), (choices.persistence_class, choices.projects_class, choices.projects_claim))
        self.assertEqual("forgecommand-projects", sk.projects_claim_name(choices))

    def test_the_importer_pod_mounts_the_existing_claim(self) -> None:
        choices = sk.Choices(namespace="forge", projects_claim="mine")
        self.assertEqual("mine", sk.projects_claim_name(choices))
        spec = json.loads(sk._importer_manifest_overrides(choices, REGISTRY_IMAGE, "IfNotPresent", [], "importer"))
        claims = [volume["persistentVolumeClaim"]["claimName"] for volume in spec["spec"]["volumes"] if "persistentVolumeClaim" in volume]
        self.assertIn("mine", claims)
        self.assertNotIn("forge-projects", claims)


class StubCluster(sk.Cluster):
    """A cluster whose record check answers from a script and whose terminal hand-over is recorded, so no program runs."""

    def __init__(self, check: tuple[int, str, str] | None, code: int = 0) -> None:
        super().__init__("", "ctx", {"PATH": "/usr/bin:/bin"})
        self.check, self.checked, self.attached, self.code = check, [], [], code

    def run(self, argv):  # type: ignore[no-untyped-def]
        self.checked.append(list(argv))
        if self.check is None:
            raise sk.WizardError("kubectl could not be started")
        return self.check

    def attach(self, argv):  # type: ignore[no-untyped-def]
        self.attached.append(list(argv))
        return self.code


class AttachRecordTests(unittest.TestCase):
    def go(self, cluster: StubCluster):  # type: ignore[no-untyped-def]
        choices = sk.Choices(namespace="forge")
        return sk.attach_to_wizard(cluster, choices, interactive=True), choices

    def test_a_fresh_pod_with_no_record_attaches_without_resume(self) -> None:
        cluster = StubCluster((0, "record-absent\n", ""))
        found, choices = self.go(cluster)
        self.assertTrue(found.done)
        self.assertEqual(["forgecommand", "setup", "wizard"], cluster.attached[0][-3:])
        self.assertNotIn("--resume", cluster.attached[0])
        self.assertEqual(0, choices.attached_code)
        self.assertIn("exec", cluster.checked[0])
        self.assertNotIn("-it", cluster.checked[0])

    def test_a_pod_with_a_record_attaches_with_resume(self) -> None:
        cluster = StubCluster((0, "record-present\n", ""))
        found, _choices = self.go(cluster)
        self.assertTrue(found.done)
        self.assertEqual(["forgecommand", "setup", "wizard", "--resume"], cluster.attached[0][-4:])

    def test_a_failed_check_refuses_plainly_and_does_not_attach(self) -> None:
        for check in ((1, "", "pods not found"), (0, "something else", ""), (0, "", ""), None):
            with self.subTest(check=check):
                cluster = StubCluster(check)
                if check is None:
                    with self.assertRaises(sk.WizardError):
                        self.go(cluster)
                else:
                    found, _choices = self.go(cluster)
                    self.assertFalse(found.done)
                    self.assertIn("could not tell whether the pod already has an earlier setup record", found.reason)
                    self.assertIn("forgecommand setup kubernetes --resume", found.reason)
                self.assertEqual([], cluster.attached)

    def test_the_wizards_exit_code_decides_the_result_on_either_path(self) -> None:
        for marker in ("record-absent", "record-present"):
            with self.subTest(marker=marker):
                cluster = StubCluster((0, marker, ""), code=3)
                found, choices = self.go(cluster)
                self.assertFalse(found.done)
                self.assertEqual(3, choices.attached_code)
                self.assertIn("exit code 3", found.reason)


class CliTests(unittest.TestCase):
    def test_the_command_is_registered(self) -> None:
        from forgecommand import cli
        parser = cli.build_parser() if hasattr(cli, "build_parser") else None
        if parser is None:
            self.skipTest("no build_parser")
        args = parser.parse_args(["setup", "kubernetes", "--context", "c", "--kubeconfig", "/k", "--namespace", "n", "--plain", "--image-archive", "/a.tar",
                                  "--image-digest", DIGEST, "--image-reference", "r", "--resume"])
        self.assertTrue(args.resume)
        self.assertEqual(("kubernetes", "c", "/k", "n"), (args.setup_command, args.context, args.kubeconfig, args.namespace))
        self.assertEqual(("/a.tar", DIGEST, "r"), (args.image_archive, args.image_digest, args.image_reference))


if __name__ == "__main__":
    unittest.main()
