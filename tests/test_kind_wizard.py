"""Opt-in proof of the host Kubernetes wizard on one throwaway kind cluster (FORGECOMMAND_KIND_TESTS=1; FC-41.4b1).

What it proves, from a real offline bundle and with no registry:

* ``install.sh --kubernetes --bundle DIR --expected-sha256 HEX`` installs the setup into its own folders and stages the bundle's image and chart;
* ``forgecommand setup kubernetes`` (an answers file, no terminal) loads the archive with ``kind load image-archive``, installs the release, and the
  pod that runs has exactly the image digest the bundle records; ``values.yaml`` is private and holds no secret; the release carries the stamp;
* fault 1 (an image that cannot be pulled) and fault 2 (data volumes that cannot bind) are reported plainly, the release is left failed, and a corrected
  ``--resume`` repairs it with ``helm upgrade`` (no ``--wait``), the claims and the release survive and nothing is uninstalled; in fault 1 the one stuck pod is deleted by the wizard
  after the answers file says yes (that one ``kubectl delete pod``, and nothing else, is allowed), then ``kubectl rollout status`` completes.

FC-41.4b2b2 adds a real upgrade and a failed one (tests g and h): the bundle's own image is loaded back into the container engine (when it is not there) and two more images are built FROM it, one with
only a label changed (it works: the wizard offers the upgrade, applies it, and the pod runs the new digest with its claims and data) and one whose entrypoint exits at once (the upgrade fails, ``helm rollback``
runs with no ``--wait``, the one stuck pod is deleted after the answers file says yes, ``kubectl rollout status`` completes, the release is back on the earlier digest, and nothing is uninstalled); each image has its
own archive and digest, and every image built or loaded here is removed on every exit.

FC-41.4b2a adds the host actions ``restart`` and ``import-repository`` (tests d-f): the proof's limit is that the pod's own wizard is not driven here (b3 drives it by pty); the one
pending host action is put in the pod's resume record by a ``kubectl exec`` that runs the product's own ``read_record``/``write_record``, and the host half runs exactly as for a real request.

FC-41.4b3b2b adds test j: the ``agent-program`` host action on the real cluster (the program is stored in the pod's own volume, checked by ``stat`` and ``sha256sum`` and not through ForgeCommand) and that program surviving a
deleted pod (the replacement holds the same bytes, mode and digest, and does not ask for it again).

Safety: the cluster is ``forgecommand-test-<random>`` with its own kubeconfig file; HOME and the XDG folders point into a temporary folder, so the user's
~/.kube/config and ~/.local are never read or written (this is checked).  The cluster, the image and the temporary folder are removed on every exit.
``kubectl`` and ``helm`` reach the wizard through two logging shims on its PATH (the argument lists are asserted: no uninstall, no delete but the one stuck pod of fault 1); the helm shim
shortens the wizard's ten-minute ``--timeout`` for the two runs that are meant to fail, so a fault does not cost ten minutes.

Optional environment: FORGECOMMAND_KIND_BUNDLE (an install bundle folder made by scripts/build_install_bundle.py --container-bundle, used instead of building one),
FORGECOMMAND_KIND_KEEP_BUNDLE (a new folder that receives a copy of the bundle the test built), FORGECOMMAND_KIND_BASE_IMAGE and FORGECOMMAND_DOCKER_BUILD_NETWORK (the image build), FORGECOMMAND_KIND_EVIDENCE (a folder that keeps the transcripts,
values.yaml and ``kubectl`` output; enrollment codes are redacted), FORGECOMMAND_TEST_SCRATCH (where the temporary folder is made).
"""
from __future__ import annotations

import fcntl
import hashlib
import http.server
import json
import os
import pty
import re
import secrets
import select
import shutil
import stat
import struct
import subprocess
import sys
import termios
import tempfile
import threading
import time
import unittest
from collections.abc import Callable
from pathlib import Path

from forgecommand.setup_kubernetes import DEFAULT_RELEASE, REPAIR_RECORD, STAMP_ANNOTATION, STAMP_RECORD, VALUES_NAME
from tests import test_kind_cluster as kind_tests
from tests import test_packaging as _packaging
from tests.private_home import user_home

SOURCE = Path(__file__).resolve().parents[1]
ENABLED = kind_tests.ENABLED
SKIP_REASON = kind_tests.SKIP_REASON
POD = f"{DEFAULT_RELEASE}-0"
STATE_CLAIM = f"state-{DEFAULT_RELEASE}-0"
PROJECTS_CLAIM = f"{DEFAULT_RELEASE}-projects"
HELD_CLASS = "fc-held"
_REDACT = re.compile(r"(?i)((?:enroll\w*|invite|pairing)[\w ]{0,20}[:=]\s*)[A-Za-z0-9_\-]{8,}")
_SHIM = """#!{python}
import json, os, sys
real = {real!r}
name = os.path.basename(sys.argv[0])
argv = sys.argv[1:]
with open(os.environ["FC_SHIM_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps([name, *argv]) + "\\n")
override = os.environ.get("FC_HELM_TIMEOUT")
if override and name == "helm":
    argv = [override if (index and argv[index - 1] == "--timeout" and word == "10m") else word for index, word in enumerate(argv)]
os.execv(real, [real, *argv])
"""


def fetch_wheels_with_network(target: Path) -> None:
    """The wheel fetch needs the real network (pip, and urllib for the one source-locked wheel).  A test run's own network guard (a ``test-guard`` folder on PYTHONPATH, loaded into
    this process already) would refuse it, so the fetch runs as the script it is, in a child process whose PYTHONPATH does not carry the guard; nothing else does this."""
    env = dict(os.environ)
    kept = [part for part in env.get("PYTHONPATH", "").split(os.pathsep) if part and Path(part).name != "test-guard"]
    env["PYTHONPATH"] = os.pathsep.join(kept)
    done = subprocess.run([sys.executable, str(SOURCE / "scripts" / "build_offline_bundle.py"), "wheels", str(target)], capture_output=True, text=True, env=env, timeout=900)
    assert done.returncode == 0, (done.stderr or done.stdout)[-1500:]


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""


def bundle_release(bundle: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in (bundle / "RELEASE").read_text(encoding="utf-8").splitlines():
        key, _eq, value = line.partition("=")
        found[key] = value
    return found


@unittest.skipUnless(ENABLED, SKIP_REASON)
class KindWizardTests(unittest.TestCase):
    cluster: str
    image_tag: str
    kubeconfig: str
    created: list[tuple[str, str]]
    release: dict[str, str]
    bundle: Path
    expected_sums: str
    env: dict[str, str]
    staged_image: Path
    staged_chart: Path
    install_run: subprocess.CompletedProcess
    real_kubeconfig_before: str

    # ------------------------------------------------------------------ lifecycle (the cluster half is test_kind_cluster's)
    @classmethod
    def setUpClass(cls) -> None:
        suffix = secrets.token_hex(4)
        cls.cluster = f"forgecommand-test-{suffix}"
        cls.image_tag = f"forgecommand-kindproof-{suffix}:1.0"
        cls.created = []
        cls.scratch = tempfile.TemporaryDirectory(dir=os.environ.get("FORGECOMMAND_TEST_SCRATCH") or None)
        cls.addClassCleanup(cls.scratch.cleanup)
        cls.addClassCleanup(cls.remove_everything)
        root = Path(cls.scratch.name)
        cls.kubeconfig = str(root / "kubeconfig")
        evidence = os.environ.get("FORGECOMMAND_KIND_EVIDENCE")
        cls.evidence = Path(evidence) if evidence else root / "evidence"
        cls.evidence.mkdir(parents=True, exist_ok=True)
        cls.shim_log = root / "shim.jsonl"
        cls.shim_log.write_text("", encoding="utf-8")
        home = root / "home"
        for name in ("home", "data", "state", "config", "cache", "shims"):
            (root / name).mkdir()
        shims = root / "shims"
        for name in ("kubectl", "helm"):
            shim = shims / name
            shim.write_text(_SHIM.format(python=sys.executable, real=kind_tests.tool(name)), encoding="utf-8")
            shim.chmod(0o700)
        cls.env = {"PATH": os.pathsep.join([str(shims), str(Path(user_home()) / ".local" / "bin"), os.environ.get("PATH", "")]), "HOME": str(home),
                   "XDG_DATA_HOME": str(root / "data"), "XDG_STATE_HOME": str(root / "state"), "XDG_CONFIG_HOME": str(root / "config"),
                   "XDG_CACHE_HOME": str(root / "cache"), "FC_SHIM_LOG": str(cls.shim_log), "LANG": "C.UTF-8",
                   "FORGECOMMAND_INSTALLER": str(SOURCE / "install.sh")}
        real_config = Path(user_home()) / ".kube" / "config"
        cls.real_kubeconfig_before = sha256_of(real_config)
        cls.real_local_before = (Path.home() / ".local" / "share" / "forgecommand-kubernetes").exists()
        cls.prepare_bundle(root)
        cls.created.append(("cluster", cls.cluster))
        kind_tests.create_kind_cluster(cls.cluster, cls.kubeconfig)
        cls.install_run = subprocess.run(["bash", str(SOURCE / "install.sh"), "--kubernetes", "--bundle", str(cls.bundle), "--expected-sha256", cls.expected_sums],
                                         env={key: value for key, value in cls.env.items() if key != "FORGECOMMAND_INSTALLER"}, capture_output=True, text=True,
                                         stdin=subprocess.DEVNULL, timeout=900)
        cls.save("install-sh.txt", cls.install_run.stdout + cls.install_run.stderr)

    @classmethod
    def prepare_bundle(cls, root: Path) -> None:
        given = os.environ.get("FORGECOMMAND_KIND_BUNDLE")
        if given:
            cls.bundle = Path(given)
        else:
            offline = _packaging.load_script("build_offline_bundle")
            installer = _packaging.load_script("build_install_bundle")
            pinned = offline.dockerfile_base_image()
            # build() confirms a digest-pinned base itself (FC-BUNDLE-DIGEST), so the test no longer falls back to the tag.
            base = os.environ.get("FORGECOMMAND_KIND_BASE_IMAGE") or pinned
            networks = [os.environ["FORGECOMMAND_DOCKER_BUILD_NETWORK"]] if os.environ.get("FORGECOMMAND_DOCKER_BUILD_NETWORK") else [None, "host"]
            wheels = root / "wheels"
            wheels.mkdir()
            fetch_wheels_with_network(wheels)
            container = root / "container-bundle"
            cls.created.append(("image", cls.image_tag))
            for number, network in enumerate(networks):
                container = root / f"container-bundle-{number}"
                try:
                    offline.build(container, image_tag=cls.image_tag, wheel_source=wheels, platform="manylinux2014_x86_64", remove_image=True, base_image=base, build_network=network)
                    break
                except offline.BundleError as exc:
                    if number == len(networks) - 1:
                        raise
                    cls.save("build-retry.txt", f"the image build with the default network failed ({str(exc)[-300:]}); trying the host network\n")
            cls.bundle = root / "install-bundle"
            installer.build(cls.bundle, wheel_source=wheels, container_bundle=container)
            keep = os.environ.get("FORGECOMMAND_KIND_KEEP_BUNDLE")
            if keep:
                shutil.copytree(cls.bundle, keep)          # a copy for later work (the temporary folder is removed on exit)
        cls.release = bundle_release(cls.bundle)
        cls.expected_sums = hashlib.sha256((cls.bundle / "SHA256SUMS").read_bytes()).hexdigest()

    @classmethod
    def remove_everything(cls) -> None:
        for kind, name in reversed(cls.created):
            if kind == "cluster":
                kind_tests.delete_kind_cluster(name, cls.kubeconfig)
            elif kind == "image":
                subprocess.run(["docker", "rmi", name], capture_output=True, text=True)

    # ------------------------------------------------------------------ helpers
    @classmethod
    def save(cls, name: str, text: str) -> None:
        target = cls.evidence / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(_REDACT.sub(r"\1[redacted]", text), encoding="utf-8")

    @classmethod
    def kubectl(cls, *args: str, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess:
        completed = subprocess.run(["kubectl", "--kubeconfig", cls.kubeconfig, *args], capture_output=True, text=True, timeout=timeout,
                                   env={**os.environ, "PATH": cls.env["PATH"].split(os.pathsep, 1)[1]})
        if check and completed.returncode != 0:
            raise AssertionError(f"kubectl {' '.join(args)} failed: {completed.stderr[-1500:]}")
        return completed

    @classmethod
    def node_shell(cls, script: str) -> None:
        completed = subprocess.run(["docker", "exec", f"{cls.cluster}-control-plane", "sh", "-c", script], capture_output=True, text=True, timeout=120)
        assert completed.returncode == 0, completed.stderr[-800:]

    def staged(self) -> tuple[Path, Path]:
        found = sorted((Path(self.env["XDG_STATE_HOME"]) / "forgecommand-kubernetes").glob("*/*"))
        images = [path for path in found if path.suffix == ".tar"]
        charts = [path for path in found if path.suffix == ".tgz"]
        self.assertEqual((1, 1), (len(images), len(charts)), f"install.sh staged: {found}\n{self.install_run.stdout[-1500:]}")
        return images[0], charts[0]

    def forgecommand(self) -> str:
        found = sorted((Path(self.env["XDG_DATA_HOME"]) / "forgecommand-kubernetes").glob("*/venv/bin/forgecommand"))
        self.assertEqual(1, len(found), f"the setup was not installed by install.sh: {self.install_run.stdout[-1500:]}")
        return str(found[0])

    def new_case(self, name: str) -> tuple[str, Path]:
        """A namespace name and a state folder of its own; the namespace (made by the wizard) is removed afterwards, after the evidence is taken."""
        namespace = f"fc-{name}"
        root = Path(self.scratch.name) / f"wizard-state-{name}"
        self.addCleanup(lambda: self.kubectl("delete", "namespace", namespace, "--wait=false", check=False))
        self.addCleanup(self.collect, namespace, name, root)
        return namespace, root

    def answers_file(self, name: str, namespace: str, *, load: bool, image: str = "", delete_stuck_pod: bool = False, upgrade_load: bool = False,
                     host_action: dict[str, object] | None = None, choices: dict[str, object] | None = None, node_profile: bool = False) -> Path:
        image_inputs: dict[str, object] = {"load_into_kind": load}
        if image:
            image_inputs["image"] = image
        confirmations = {"cluster-context": True, "cluster-namespace": True, "cluster-release": True}
        if host_action is not None:         # FC-41.4b2a: the yes to the pod's one requested host action, and the answers that action asks for
            confirmations["cluster-host-action"] = True
        release_inputs = {**({"confirm_delete_stuck_pod": True} if delete_stuck_pod else {}), **({"upgrade_load_into_kind": True} if upgrade_load else {})}     # FC-41.4b2b2: the upgrade's own answers
        text = json.dumps({"schema_version": "1.0", "confirmations": confirmations,
                           "inputs": {"cluster-context": {"namespace": namespace}, "cluster-choices": {"model_placement": "none", "check_sandbox": "job", **(choices or {})},
                                      "cluster-image": image_inputs, **({"cluster-release": release_inputs} if release_inputs else {}),
                                      **({"cluster-kind-node-profile": {"kind_node_profile": True}} if node_profile else {}),      # FC-41.4 row 6b: the yes to the kind node step
                                      **({"cluster-host-action": host_action} if host_action else {})}})
        path = Path(self.scratch.name) / f"answers-{name}.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def wizard(self, label: str, namespace: str, root: Path, answers: Path, *, archive: bool, resume: bool = False, helm_timeout: str = "",
               variant: tuple[Path, str] | None = None) -> subprocess.CompletedProcess:
        """``variant`` is another image's (archive, digest), for an upgrade; the repository name stays the bundle's (``--image-reference``)."""
        image, chart = self.staged()
        image, digest = variant or (image, self.release["image_digest"])
        argv = [self.forgecommand(), "setup", "kubernetes", "--plain", "--kubeconfig", self.kubeconfig, "--context", f"kind-{self.cluster}", "--namespace", namespace,
                "--chart", str(chart), "--answers", str(answers), "--state-root", str(root)]
        if archive:
            argv += ["--image-archive", str(image), "--image-digest", digest, "--image-reference", self.release["image_reference"].rsplit(":", 1)[0]]
        if resume:
            argv.append("--resume")
        before = sha256_of(Path(self.kubeconfig))
        env = {**self.env, **({"FC_HELM_TIMEOUT": helm_timeout} if helm_timeout else {})}
        completed = subprocess.run(argv, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=1500)
        self.save(f"{label}.transcript.txt", f"$ {' '.join(argv)}\n(exit code {completed.returncode})\n\n{completed.stdout}\n--- stderr ---\n{completed.stderr}")
        self.assertEqual(before, sha256_of(Path(self.kubeconfig)), "the wizard changed the kubeconfig file")
        return completed

    def collect(self, namespace: str, name: str, root: Path) -> None:
        """Evidence: the wizard's files and what the cluster reports, taken whether the test passed or not."""
        folder = f"{name}/"
        for item in (VALUES_NAME, STAMP_RECORD):
            if (root / item).is_file():
                self.save(folder + item, (root / item).read_text(encoding="utf-8"))
        for title, args in (("get", ("get", "statefulset,pods,pvc,pv,events", "-o", "wide")), ("describe-pods", ("describe", "pods")), ("describe-statefulset", ("describe", "statefulset")),
                            ("describe-pvc", ("describe", "pvc")), ("logs", ("logs", POD, "--all-containers", "--tail=200")), ("logs-previous", ("logs", POD, "--all-containers", "--previous", "--tail=100"))):
            done = self.kubectl("-n", namespace, *args, check=False)
            self.save(f"{folder}kubectl-{title}.txt", f"$ kubectl -n {namespace} {' '.join(args)}\n{done.stdout}{done.stderr}")
        for title, args in (("status", ("status",)), ("history", ("history",)), ("values", ("get", "values", "-o", "json"))):
            done = subprocess.run(["helm", "--kubeconfig", self.kubeconfig, "--kube-context", f"kind-{self.cluster}", *args[:1], DEFAULT_RELEASE, *args[1:], "-n", namespace],
                                  capture_output=True, text=True, timeout=120, env={**os.environ, "PATH": self.env["PATH"].split(os.pathsep, 1)[1]})
            self.save(f"{folder}helm-{title}.txt", done.stdout + done.stderr)
        self.save(f"{folder}command-log.jsonl", self.shim_log.read_text(encoding="utf-8"))

    def calls(self, program: str, namespace: str = "") -> list[list[str]]:
        """The argument lists the wizard passed to ``kubectl`` or ``helm`` (all tests so far, or only those that name this namespace)."""
        entries = [json.loads(line) for line in self.shim_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        return [entry[1:] for entry in entries if entry[0] == program and (not namespace or namespace in entry)]

    def helm_calls(self, namespace: str, verb: str) -> list[list[str]]:
        """The wizard's helm calls of one verb in one namespace (every call starts with --kubeconfig FILE --kube-context NAME, which are skipped to find the verb)."""
        found = []
        for argv in self.calls("helm", namespace):
            rest = list(argv)
            while rest[:1] in (["--kubeconfig"], ["--kube-context"]):
                rest = rest[2:]
            if rest[:1] == [verb]:
                found.append(rest)
        return found

    def assert_nothing_removed(self, stuck_pod_namespace: str = "") -> None:
        """Across everything the wizard ran (the log holds every test so far): no helm uninstall or atomic rollback of an install, no kubectl patch, and no kubectl delete at all,
        except ``delete pod forgecommand-0 -n NAMESPACE`` for the namespace of fault 1 (the one stuck pod, in that namespace, never a claim, never anything else).  When the
        caller is fault 1 itself (``stuck_pod_namespace``), exactly one such delete must have happened."""
        for argv in self.calls("helm"):
            self.assertNotIn("uninstall", argv)
            self.assertNotIn("delete", argv)
            self.assertNotIn("--atomic", argv)
        deletes = []
        for argv in self.calls("kubectl"):
            self.assertNotIn("patch", argv)
            if "delete" in argv:
                deletes.append(argv)
        allowed = [argv for argv in deletes if argv[-5:] == ["delete", "pod", POD, "-n", "fc-bad-image"]]
        self.assertEqual(allowed, deletes, "the wizard deleted something other than the one stuck pod of fault 1")
        self.assertEqual(1 if stuck_pod_namespace else len(allowed), len(allowed), f"exactly one delete of the stuck pod was expected: {deletes}")
        self.assertLessEqual(len(allowed), 1)

    def claim(self, namespace: str, name: str) -> dict[str, str]:
        found = json.loads(self.kubectl("-n", namespace, "get", "pvc", name, "-o", "json").stdout)
        return {"uid": found["metadata"]["uid"], "phase": found["status"]["phase"], "volume": found["spec"].get("volumeName", "")}

    def pod_image_id(self, namespace: str) -> str:
        pod = json.loads(self.kubectl("-n", namespace, "get", "pod", POD, "-o", "json").stdout)
        return next(item for item in pod["status"]["containerStatuses"] if item["name"] == "forgecommand")["imageID"]

    def helm_status(self, namespace: str) -> str:
        done = subprocess.run(["helm", "--kubeconfig", self.kubeconfig, "--kube-context", f"kind-{self.cluster}", "status", DEFAULT_RELEASE, "-n", namespace, "-o", "json"],
                              capture_output=True, text=True, timeout=120, env={**os.environ, "PATH": self.env["PATH"].split(os.pathsep, 1)[1]})
        return str(json.loads(done.stdout)["info"]["status"])

    def assert_ready_on_digest(self, namespace: str, digest: str) -> None:
        self.kubectl("-n", namespace, "wait", "--for=condition=Ready", f"pod/{POD}", "--timeout=300s", timeout=330)
        self.assertEqual("deployed", self.helm_status(namespace))
        self.assertTrue(re.fullmatch(r"sha256:[0-9a-f]{64}", digest), digest)
        self.assertTrue(self.pod_image_id(namespace).endswith("@" + digest), f"{self.pod_image_id(namespace)} is not {digest}")

    def assert_ready_on_bundle_image(self, namespace: str) -> None:
        self.assert_ready_on_digest(namespace, self.release["image_digest"])

    def helm_revision(self, namespace: str) -> int:
        done = subprocess.run(["helm", "--kubeconfig", self.kubeconfig, "--kube-context", f"kind-{self.cluster}", "status", DEFAULT_RELEASE, "-n", namespace, "-o", "json"],
                              capture_output=True, text=True, timeout=120, env={**os.environ, "PATH": self.env["PATH"].split(os.pathsep, 1)[1]})
        return int(json.loads(done.stdout)["version"])

    def make_image(self, name: str, *lines: str) -> tuple[Path, str]:
        """An image built FROM the bundle's image with ``lines`` added, saved to its own archive (private file, private folder) and its digest read by the installer's own checker.
        The bundle's image is loaded back into the container engine first when it is not there (a bundle's build removes it).  Every image is put in ``created`` before it exists,
        so it is removed on every exit (newest first, so a built image never outlives the one it was built from)."""
        base = self.release["image_reference"]
        if subprocess.run(["docker", "image", "inspect", base], capture_output=True, text=True).returncode != 0:
            self.created.append(("image", base))
            loaded = subprocess.run(["docker", "load", "--input", str(self.staged()[0])], capture_output=True, text=True, timeout=600)
            self.assertEqual(0, loaded.returncode, loaded.stderr[-800:])
        tag = f"{base.rsplit(':', 1)[0]}:{name}"
        self.created.append(("image", tag))
        built = subprocess.run(["docker", "build", "--pull=false", "--tag", tag, "-"], input="\n".join([f"FROM {base}", *lines, ""]), capture_output=True, text=True, timeout=600)
        self.assertEqual(0, built.returncode, built.stderr[-1500:])
        folder = Path(self.scratch.name) / "variant-images"
        folder.mkdir(mode=0o700, exist_ok=True)
        archive = folder / f"{name}.tar"
        saved = subprocess.run(["docker", "save", "--output", str(archive), tag], capture_output=True, text=True, timeout=600)
        self.assertEqual(0, saved.returncode, saved.stderr[-800:])
        archive.chmod(0o600)
        found = subprocess.run([sys.executable, "-I", str(SOURCE / "scripts" / "install_check.py"), "--image-index-digest", str(archive)], capture_output=True, text=True)
        digest = found.stdout.strip().removeprefix("image_digest=")
        self.assertRegex(digest, r"sha256:[0-9a-f]{64}", found.stderr)
        self.assertNotEqual(self.release["image_digest"], digest, "the new image must have a digest of its own")
        return archive, digest

    # ------------------------------------------------------------------ the tests (alphabetical: a, then the two faults; each has its own namespace and state folder)
    def test_a_install_from_the_bundle_reaches_a_ready_pod_on_the_bundle_image(self) -> None:
        out = self.install_run.stdout + self.install_run.stderr
        self.assertIn("Start the Kubernetes setup", out)
        self.assertIn("Copy the bundle's image and chart to a private folder", out)
        image, chart = self.staged()
        self.assertEqual(0o600, stat.S_IMODE(image.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(image.parent.stat().st_mode))
        self.assertEqual(self.release["image_digest"], subprocess.run([sys.executable, "-I", str(SOURCE / "scripts" / "install_check.py"), "--image-index-digest", str(image)],
                                                                      capture_output=True, text=True).stdout.strip().removeprefix("image_digest="))
        namespace, root = self.new_case("main")
        run = self.wizard("a-install", namespace, root, self.answers_file("main", namespace, load=True), archive=True, helm_timeout="")
        out = run.stdout + run.stderr
        self.assertIn("Loading the image into the kind cluster", out)
        self.assertIn("Nothing is pushed anywhere", out)
        self.assertIn("needs you at a terminal", out)            # no terminal here: the pod's own wizard is the person's, and the host half says so plainly
        self.assert_ready_on_bundle_image(namespace)
        # values.yaml: private folder and file, no secret, and exactly the digest pin the bundle gave
        values = root / VALUES_NAME
        self.assertEqual(0o700, stat.S_IMODE(root.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE(values.stat().st_mode))
        text = values.read_text(encoding="utf-8")
        for pattern in _packaging.SECRET_PATTERNS:
            self.assertIsNone(re.search(pattern, text), pattern)
        parsed = json.loads(text)
        self.assertEqual(self.release["image_digest"], parsed["image"]["digest"])
        self.assertEqual("Never", parsed["image"]["pullPolicy"])
        self.assertFalse(parsed["listener"]["enabled"])
        self.assertFalse(any(word in key.lower() for word in ("password", "token", "secret", "credential") for key in text.replace('"', " ").split()), text)
        # the stamp: in the state folder, in the values Helm stored, and on the running pod template
        stamp = json.loads((root / STAMP_RECORD).read_text(encoding="utf-8"))["stamp"]
        self.assertRegex(stamp, r"[0-9a-f]{32}")
        self.assertEqual(stat.S_IMODE((root / STAMP_RECORD).stat().st_mode), 0o600)
        stateful = json.loads(self.kubectl("-n", namespace, "get", "statefulset", DEFAULT_RELEASE, "-o", "json").stdout)
        self.assertEqual(stamp, stateful["spec"]["template"]["metadata"]["annotations"][STAMP_ANNOTATION])
        helm_values = subprocess.run(["helm", "--kubeconfig", self.kubeconfig, "--kube-context", f"kind-{self.cluster}", "get", "values", DEFAULT_RELEASE, "-n", namespace, "-o", "json"],
                                     capture_output=True, text=True, env={**os.environ, "PATH": self.env["PATH"].split(os.pathsep, 1)[1]}).stdout
        self.assertEqual(stamp, json.loads(helm_values)["podAnnotations"][STAMP_ANNOTATION])
        self.assertEqual("kind-" + self.cluster, json.loads(self.kubectl("config", "view", "--minify", "-o", "json").stdout)["contexts"][0]["name"])
        self.assert_nothing_removed()
        # the user's own kubeconfig and ~/.local were never touched
        self.assertEqual(self.real_kubeconfig_before, sha256_of(Path.home() / ".kube" / "config"))
        self.assertEqual(self.real_local_before, (Path.home() / ".local" / "share" / "forgecommand-kubernetes").exists())
        self.assertTrue(str(root).startswith(self.scratch.name))

    def resume_and_replace_the_stuck_pod(self, namespace: str, root: Path) -> subprocess.CompletedProcess:
        """``--resume`` with the bundle's image.  A StatefulSet does not replace a pod that never became Ready when only its template changes, so the wizard itself offers to
        delete that one pod after its repair upgrade (FC-41.4b1r); the answers file says yes to exactly that, and no person plays any part here."""
        return self.wizard("b2-resume", namespace, root, self.answers_file("bad-image-2", namespace, load=True, delete_stuck_pod=True), archive=True, resume=True)

    def test_b_fault_bad_image_is_reported_and_resume_repairs_the_release(self) -> None:
        namespace, root = self.new_case("bad-image")
        bad = "registry.example.test/forgecommand-kindproof@sha256:" + "0" * 64
        first = self.wizard("b1-bad-image", namespace, root, self.answers_file("bad-image-1", namespace, load=False, image=bad), archive=False, helm_timeout="120s")
        out = first.stdout + first.stderr
        self.assertNotEqual(0, first.returncode)
        self.assertIn("Helm did not finish the install", out)
        self.assertIn("kubectl describe pod", out)
        self.assertIn("The release is kept as it is", out)
        self.assertEqual("failed", self.helm_status(namespace))
        waiting = self.kubectl("-n", namespace, "get", "pod", POD, "-o", "jsonpath={.status.containerStatuses[*].state.waiting.reason}{.status.initContainerStatuses[*].state.waiting.reason}").stdout
        self.assertRegex(waiting, r"ErrImagePull|ImagePullBackOff")
        claim_before = self.claim(namespace, STATE_CLAIM)
        self.assertEqual("Bound", claim_before["phase"])
        pod_before = json.loads(self.kubectl("-n", namespace, "get", "pod", POD, "-o", "json").stdout)["metadata"]["uid"]
        # the correction: the bundle's own image, then --resume
        second = self.resume_and_replace_the_stuck_pod(namespace, root)
        out = second.stdout + second.stderr
        self.assertIn("needs you at a terminal", out)            # the host half is done; the pod's own wizard is the person's
        self.assertIn("Resuming.", out)
        self.assertIn(f"Delete the pod {POD} so the cluster starts it with the corrected image (the stored data is kept).", out)
        self.assertIn(f"delete pod {POD} -n {namespace}", out)
        self.assertIn("is failed; it can be repaired", out)
        self.assertIn("It will be repaired with `helm upgrade`", out)
        self.assert_ready_on_bundle_image(namespace)
        self.assertEqual(claim_before, self.claim(namespace, STATE_CLAIM), "the state claim must be the same claim, still bound")
        installs = self.helm_calls(namespace, "install")
        upgrades = self.helm_calls(namespace, "upgrade")
        self.assertEqual(1, len(installs))
        self.assertTrue(upgrades and "--wait" not in upgrades[-1] and "--atomic" not in upgrades[-1] and "--install" not in upgrades[-1], upgrades)
        rollouts = [argv for argv in self.calls("kubectl", namespace) if "rollout" in argv and "status" in argv]
        self.assertTrue(rollouts and rollouts[-1][-4:] == [f"statefulset/{DEFAULT_RELEASE}", "-n", namespace, "--timeout=10m"], rollouts)
        pod_after = json.loads(self.kubectl("-n", namespace, "get", "pod", POD, "-o", "json").stdout)["metadata"]["uid"]
        self.assertNotEqual(pod_before, pod_after, "the stuck pod was replaced by a new one")
        self.assert_nothing_removed(namespace)

    def test_c_fault_unbindable_claims_are_reported_and_resume_repairs_the_release(self) -> None:
        namespace, root = self.new_case("held-volume")
        # the cluster's one default class has no volume to give yet: a claim that cannot bind (the cause is on the cluster, not in the settings)
        classes = json.loads(self.kubectl("get", "storageclass", "-o", "json").stdout)["items"]
        defaults = [item["metadata"]["name"] for item in classes if (item["metadata"].get("annotations") or {}).get("storageclass.kubernetes.io/is-default-class") == "true"]
        self.node_shell("mkdir -p /fc-held/state /fc-held/projects && chown -R 10001:10001 /fc-held && chmod -R 700 /fc-held")
        self.addCleanup(lambda: self.node_shell("rm -rf /fc-held"))
        self.addCleanup(lambda: self.kubectl("delete", "pv", "fc-held-state", "fc-held-projects", "--ignore-not-found", "--wait=false", check=False))
        self.addCleanup(lambda: self.kubectl("delete", "storageclass", HELD_CLASS, "--ignore-not-found", check=False))
        for name in defaults:
            self.addCleanup(lambda name=name: self.kubectl("annotate", "storageclass", name, "storageclass.kubernetes.io/is-default-class=true", "--overwrite", check=False))
            self.kubectl("annotate", "storageclass", name, "storageclass.kubernetes.io/is-default-class=false", "--overwrite")
        self.apply({"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": HELD_CLASS, "annotations": {"storageclass.kubernetes.io/is-default-class": "true"}},
                    "provisioner": "kubernetes.io/no-provisioner", "volumeBindingMode": "Immediate", "reclaimPolicy": "Retain"})
        first = self.wizard("c1-held-volume", namespace, root, self.answers_file("held-1", namespace, load=True), archive=True, helm_timeout="120s")
        out = first.stdout + first.stderr
        self.assertNotEqual(0, first.returncode)
        self.assertIn(f"default storage class {HELD_CLASS}", out)
        self.assertIn("Helm did not finish the install", out)
        self.assertIn("kubectl describe pod", out)
        self.assertEqual("failed", self.helm_status(namespace))
        before = {name: self.claim(namespace, name) for name in (STATE_CLAIM, PROJECTS_CLAIM)}
        self.assertEqual({"Pending"}, {item["phase"] for item in before.values()})
        # the correction on the cluster: volumes exist for the claims
        for name, claim_size in (("state", "10Gi"), ("projects", "10Gi")):
            self.apply({"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": f"fc-held-{name}"},
                        "spec": {"capacity": {"storage": claim_size}, "accessModes": ["ReadWriteOnce"], "storageClassName": HELD_CLASS, "persistentVolumeReclaimPolicy": "Retain",
                                 "hostPath": {"path": f"/fc-held/{name}", "type": "Directory"}}})
        for name in (STATE_CLAIM, PROJECTS_CLAIM):
            self.kubectl("-n", namespace, "wait", "--for=jsonpath={.status.phase}=Bound", f"pvc/{name}", "--timeout=120s", timeout=150)
        second = self.wizard("c2-resume", namespace, root, self.answers_file("held-2", namespace, load=True), archive=True, resume=True)
        out = second.stdout + second.stderr
        self.assertIn("It will be repaired with `helm upgrade`", out)
        self.assert_ready_on_bundle_image(namespace)
        after = {name: self.claim(namespace, name) for name in (STATE_CLAIM, PROJECTS_CLAIM)}
        self.assertEqual({name: {**item, "phase": "Bound", "volume": after[name]["volume"]} for name, item in before.items()}, after)
        self.assertEqual({"fc-held-state", "fc-held-projects"}, {item["volume"] for item in after.values()})
        upgrades = self.helm_calls(namespace, "upgrade")
        self.assertTrue(upgrades and "--wait" not in upgrades[-1], upgrades)
        self.assertTrue([argv for argv in self.calls("kubectl", namespace) if "rollout" in argv and "status" in argv])
        self.assert_nothing_removed()

    # ------------------------------------------------------------------ FC-41.4b2a: the host actions ``restart`` and ``import-repository``
    SEED_SCRIPT = (
        "import sys\n"
        "from forgecommand.setup_wizard import RECORD_NAME, ResumeRecord, read_record, write_record\n"
        "from forgecommand.workstation_setup import default_setup_state_root\n"
        "root = default_setup_state_root()\n"
        "record = read_record(root) if (root / RECORD_NAME).exists() else ResumeRecord()\n"
        "record.pending_host_action = sys.argv[1]\n"
        "write_record(root, record)\n")

    def exec_pod(self, namespace: str, *argv: str, check: bool = True) -> subprocess.CompletedProcess:
        return self.kubectl("exec", "-n", namespace, POD, "-c", "forgecommand", "--", *argv, check=check)

    def install_case(self, name: str) -> tuple[str, Path]:
        """A new namespace with a wizard install of the bundle's image, Ready, and the pod's own wizard not attached (no terminal)."""
        namespace, root = self.new_case(name)
        self.wizard(f"{name}-install", namespace, root, self.answers_file(f"{name}-install", namespace, load=True), archive=True)
        self.assert_ready_on_bundle_image(namespace)
        return namespace, root

    def seed_pending_action(self, namespace: str, action: str) -> None:
        """The limit of this proof: the pod's own wizard is not driven here (b3 drives it by pty), so the one pending host action is put into the pod's resume record by a
        ``kubectl exec`` that runs the product's own ``read_record`` and ``write_record`` (not hand-written JSON); the host half is then run exactly as it is for a real request."""
        self.exec_pod(namespace, "python", "-c", self.SEED_SCRIPT, action)
        read = json.loads(self.exec_pod(namespace, "forgecommand", "setup", "wizard", "--pending-host-action").stdout)
        self.assertEqual({"pending_host_action": action}, read)

    def pod_uid(self, namespace: str) -> str:
        return json.loads(self.kubectl("-n", namespace, "get", "pod", POD, "-o", "json").stdout)["metadata"]["uid"]

    def write_marker(self, namespace: str, path: str, text: str) -> None:
        self.exec_pod(namespace, "python", "-c", "import sys; open(sys.argv[1], 'w').write(sys.argv[2])", path, text)

    def read_marker(self, namespace: str, path: str) -> str:
        return self.exec_pod(namespace, "python", "-c", "import sys; print(open(sys.argv[1]).read(), end='')", path).stdout

    def replicas(self, namespace: str) -> tuple[str, str]:
        found = json.loads(self.kubectl("-n", namespace, "get", "statefulset", DEFAULT_RELEASE, "-o", "json").stdout)
        return str(found["spec"]["replicas"]), str(found["status"].get("readyReplicas", 0))

    def verbs(self, namespace: str, verb: str) -> list[list[str]]:
        return [argv for argv in self.calls("kubectl", namespace) if verb in argv]

    def make_repository(self, name: str, *, dirty: bool = False, remote: str = "") -> Path:
        folder = Path(self.scratch.name) / f"source-{name}"
        folder.mkdir()
        git = ["git", "-c", "user.name=Proof", "-c", "user.email=proof@example.test", "-C", str(folder)]
        env = {**os.environ, "HOME": self.env["HOME"], "GIT_CONFIG_NOSYSTEM": "1"}
        # the address is only recorded, never contacted; an address on a host that is neither github nor gitlab needs the provider answer (b2a found that the host action did not pass it; b2b2 proves it does)
        for argv in (["init", "-q", "-b", "main"], ["remote", "add", "origin", remote or f"https://github.com/example-org/proof-{name}.git"]):
            subprocess.run([*git, *argv], check=True, capture_output=True, env=env)
        (folder / "README.md").write_text("a proof repository\n", encoding="utf-8")
        for argv in (["add", "README.md"], ["commit", "-q", "-m", "first"]):
            subprocess.run([*git, *argv], check=True, capture_output=True, env=env)
        if dirty:
            (folder / "uncommitted.txt").write_text("not committed\n", encoding="utf-8")
        return folder

    def test_d_restart_action_keeps_the_volumes(self) -> None:
        namespace, root = self.install_case("restart")
        state_before = self.claim(namespace, STATE_CLAIM)
        projects_before = self.claim(namespace, PROJECTS_CLAIM)
        self.write_marker(namespace, "/var/lib/forgecommand/fc-b2a-marker", "state-survives")
        self.write_marker(namespace, "/var/lib/forgecommand-projects/fc-b2a-marker", "projects-survive")
        uid_before = self.pod_uid(namespace)
        self.seed_pending_action(namespace, "restart")
        done = self.wizard("d-restart", namespace, root, self.answers_file("restart-2", namespace, load=True, host_action={}), archive=True, resume=True)
        out = done.stdout + done.stderr
        self.assertIn("The pod asked for a restart", out)
        restarts = self.verbs(namespace, "restart")
        self.assertEqual([["rollout", "restart", f"statefulset/{DEFAULT_RELEASE}", "-n", namespace]], [argv[-5:] for argv in restarts if "rollout" in argv], restarts)
        statuses = [argv for argv in self.verbs(namespace, "status") if "rollout" in argv]
        self.assertTrue(statuses and statuses[-1][-4:] == [f"statefulset/{DEFAULT_RELEASE}", "-n", namespace, "--timeout=10m"], statuses)
        self.assertNotEqual(uid_before, self.pod_uid(namespace), "a new pod was started")
        self.assert_ready_on_bundle_image(namespace)
        self.assertEqual(state_before, self.claim(namespace, STATE_CLAIM))
        self.assertEqual(projects_before, self.claim(namespace, PROJECTS_CLAIM))
        self.assertEqual("state-survives", self.read_marker(namespace, "/var/lib/forgecommand/fc-b2a-marker"))
        self.assertEqual("projects-survive", self.read_marker(namespace, "/var/lib/forgecommand-projects/fc-b2a-marker"))
        self.assertEqual(("1", "1"), self.replicas(namespace))

    def test_e_import_repository_action_registers_the_checkout_and_it_survives_a_restart(self) -> None:
        namespace, root = self.install_case("import")
        source = self.make_repository("import", remote="https://git.example.test/example-org/proof-import.git")
        projects_before = self.claim(namespace, PROJECTS_CLAIM)
        state_before = self.claim(namespace, STATE_CLAIM)
        uid_before = self.pod_uid(namespace)
        self.seed_pending_action(namespace, "import-repository")
        answers = {"repository_folder": str(source), "repository_visibility": "public", "repository_name": "-", "repository_provider": "gitlab"}
        done = self.wizard("e-import", namespace, root, self.answers_file("import-2", namespace, load=True, host_action=answers), archive=True, resume=True)
        out = done.stdout + done.stderr
        self.assertIn("The repository is registered.", out)
        listed = json.loads(self.exec_pod(namespace, "forgecommand", "--root", "/var/lib/forgecommand", "--json", "repo", "list").stdout)
        self.save("e-import/repo-list.json", json.dumps(listed, indent=2))
        self.assertIn("example-org/proof-import", json.dumps(listed))
        self.assertIn("git.example.test", json.dumps(listed))
        self.assertIn("gitlab", json.dumps(listed))
        self.assertEqual("", self.kubectl("-n", namespace, "get", "pod", f"{DEFAULT_RELEASE}-import", "--ignore-not-found", "-o", "name").stdout.strip(), "the importer pod is gone")
        self.assertEqual(("1", "1"), self.replicas(namespace))
        self.assertNotEqual(uid_before, self.pod_uid(namespace))
        self.assert_ready_on_bundle_image(namespace)
        self.assertEqual(state_before, self.claim(namespace, STATE_CLAIM))
        self.assertEqual(projects_before, self.claim(namespace, PROJECTS_CLAIM))
        order = [next(word for word in argv if word in ("scale", "wait", "run", "exec", "delete", "rollout")) for argv in self.calls("kubectl", namespace)
                 if any(word in argv for word in ("scale", "wait", "run", "delete")) or ("exec" in argv and "-i" in argv)]
        self.save("e-import/call-order.txt", "\n".join(order))
        # a3c2 open item 1: ``kubectl run --overrides`` merged as intended (run again with the argv the wizard logged, inspect the live spec, remove it)
        run_argv = next(argv for argv in self.calls("kubectl", namespace) if "run" in argv and any(word.startswith("--overrides=") for word in argv))
        self.kubectl(*run_argv)
        self.addCleanup(lambda: self.kubectl("-n", namespace, "delete", "pod", f"{DEFAULT_RELEASE}-import", "--ignore-not-found", "--wait=false", check=False))
        spec = json.loads(self.kubectl("-n", namespace, "get", "pod", f"{DEFAULT_RELEASE}-import", "-o", "json").stdout)["spec"]
        self.save("e-import/importer-spec.json", json.dumps(spec, indent=2))
        container = spec["containers"][0]
        self.assertEqual(["sleep", "3600"], container["command"])
        self.assertEqual("Never", spec["restartPolicy"])
        self.assertIs(False, spec["automountServiceAccountToken"])
        self.assertIs(True, container["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual({"state", "projects", "tmp"}, {mount["name"] for mount in container["volumeMounts"]})
        self.assertEqual({STATE_CLAIM, PROJECTS_CLAIM}, {item["persistentVolumeClaim"]["claimName"] for item in spec["volumes"] if "persistentVolumeClaim" in item})
        self.assertIn(self.release["image_digest"], container["image"])
        self.kubectl("-n", namespace, "delete", "pod", f"{DEFAULT_RELEASE}-import", "--wait=true", "--timeout=120s")
        # a3c2 open item 2: ``kubectl wait --for=delete`` on a pod that is already absent
        absent = self.kubectl("-n", namespace, "wait", "--for=delete", f"pod/{DEFAULT_RELEASE}-import", "--timeout=30s", check=False)
        self.save("e-import/wait-delete-absent.txt", f"exit code {absent.returncode}\n{absent.stdout}{absent.stderr}")
        self.assertEqual(0, absent.returncode, absent.stderr)
        # the checkout survives one more restart
        found = self.exec_pod(namespace, "find", "/var/lib/forgecommand-projects", "-maxdepth", "4", "-name", ".git").stdout.split()
        self.assertEqual(1, len(found), found)
        head_before = self.exec_pod(namespace, "git", "-C", found[0].removesuffix("/.git"), "rev-parse", "HEAD").stdout.strip()
        self.assertRegex(head_before, r"[0-9a-f]{40}")
        self.seed_pending_action(namespace, "restart")
        again = self.wizard("e-restart", namespace, root, self.answers_file("import-3", namespace, load=True, host_action={}), archive=True, resume=True)
        self.assertIn("The pod asked for a restart", again.stdout + again.stderr)
        self.assert_ready_on_bundle_image(namespace)
        self.assertEqual(head_before, self.exec_pod(namespace, "git", "-C", found[0].removesuffix("/.git"), "rev-parse", "HEAD").stdout.strip())
        listed_again = json.loads(self.exec_pod(namespace, "forgecommand", "--root", "/var/lib/forgecommand", "--json", "repo", "list").stdout)
        self.assertEqual(listed, listed_again)
        self.assertEqual(projects_before, self.claim(namespace, PROJECTS_CLAIM))
        for argv in self.calls("helm", namespace):
            self.assertNotIn("uninstall", argv)
        deletes = [argv for argv in self.verbs(namespace, "delete")]
        self.assertTrue(all(f"pod/{DEFAULT_RELEASE}-import" in argv for argv in deletes), deletes)

    def test_f_import_of_a_dirty_tree_is_refused_before_anything_is_stopped(self) -> None:
        namespace, root = self.install_case("dirty")
        source = self.make_repository("dirty", dirty=True)
        uid_before = self.pod_uid(namespace)
        self.seed_pending_action(namespace, "import-repository")
        answers = {"repository_folder": str(source), "repository_visibility": "public", "repository_name": "-", "repository_provider": "-"}
        done = self.wizard("f-dirty", namespace, root, self.answers_file("dirty-2", namespace, load=True, host_action=answers), archive=True, resume=True)
        out = done.stdout + done.stderr
        self.assertNotEqual(0, done.returncode)
        self.assertIn("has changes that are not committed", out)
        self.assertEqual([], self.verbs(namespace, "scale"), "nothing was scaled down")
        self.assertEqual([], [argv for argv in self.verbs(namespace, "run") if "--overrides" in " ".join(argv)])
        self.assertEqual(("1", "1"), self.replicas(namespace))
        self.assertEqual(uid_before, self.pod_uid(namespace))

    # ------------------------------------------------------------------ FC-41.4b2b2: a real upgrade, and a failed upgrade rolled back with the stuck pod settled
    def seed_markers(self, namespace: str, label: str) -> dict[str, str]:
        paths = {"/var/lib/forgecommand/fc-b2b2-marker": f"state-{label}", "/var/lib/forgecommand-projects/fc-b2b2-marker": f"projects-{label}"}
        for path, text in paths.items():
            self.write_marker(namespace, path, text)
        return paths

    def assert_markers(self, namespace: str, paths: dict[str, str]) -> None:
        for path, text in paths.items():
            self.assertEqual(text, self.read_marker(namespace, path), path)

    def assert_nothing_removed_in(self, namespace: str) -> list[list[str]]:
        """In this namespace only: no helm uninstall, delete or atomic call, no kubectl patch, and exactly one kubectl delete, of ``pod forgecommand-0`` (never a claim, never anything else)."""
        for argv in self.calls("helm", namespace):
            for word in ("uninstall", "delete", "--atomic"):
                self.assertNotIn(word, argv)
        kubectl = self.calls("kubectl", namespace)
        for argv in kubectl:
            self.assertNotIn("patch", argv)
        deletes = [argv for argv in kubectl if "delete" in argv]
        return deletes

    def test_g_a_real_upgrade_to_a_second_working_image_keeps_the_claims_and_data(self) -> None:
        namespace, root = self.install_case("upgrade")
        state_before = self.claim(namespace, STATE_CLAIM)
        projects_before = self.claim(namespace, PROJECTS_CLAIM)
        markers = self.seed_markers(namespace, "upgrade")
        uid_before, revision = self.pod_uid(namespace), self.helm_revision(namespace)
        old = self.release["image_digest"]
        archive, new = self.make_image("up-ok", 'LABEL org.example.forgecommand.proof="upgrade-ok"')
        done = self.wizard("g-upgrade", namespace, root, self.answers_file("upgrade-2", namespace, load=True, upgrade_load=True), archive=True, variant=(archive, new))
        out = done.stdout + done.stderr
        self.assertIn("needs you at a terminal", out)            # the host half is done; the pod's own wizard is the person's (so the exit code is not 0)
        # offered (with both digests and the full argv) and applied
        self.assertIn(f"The release {DEFAULT_RELEASE!r} is not current. It runs the image {old}; this bundle carries {new}.", out)
        self.assertIn("These are the settings for the upgrade", out)
        self.assertIn("Loading the image into the kind cluster", out)
        upgrades = self.helm_calls(namespace, "upgrade")
        self.assertEqual(1, len(upgrades), upgrades)
        self.assertTrue("--wait" in upgrades[0] and "--timeout" in upgrades[0] and "--atomic" not in upgrades[0], upgrades)
        self.assertIn(" ".join(upgrades[0][:2]), out)
        self.assertEqual([], self.helm_calls(namespace, "rollback"))
        self.assertEqual(revision + 1, self.helm_revision(namespace))
        # the pod runs the new digest; the saved settings name it; the side file is gone
        self.assert_ready_on_digest(namespace, new)
        self.assertNotEqual(uid_before, self.pod_uid(namespace))
        self.assertEqual(new, json.loads((root / VALUES_NAME).read_text(encoding="utf-8"))["image"]["digest"])
        self.assertFalse((root / "values.upgrade.yaml").exists())
        # the claims are the same claims, still bound, and the data written before the upgrade is there
        self.assertEqual(state_before, self.claim(namespace, STATE_CLAIM))
        self.assertEqual(projects_before, self.claim(namespace, PROJECTS_CLAIM))
        self.assert_markers(namespace, markers)
        self.assertEqual(("1", "1"), self.replicas(namespace))
        self.assertEqual([], self.assert_nothing_removed_in(namespace))

    def test_h_a_failed_upgrade_is_rolled_back_and_the_stuck_pod_is_settled(self) -> None:
        namespace, root = self.install_case("fail-upgrade")
        state_before = self.claim(namespace, STATE_CLAIM)
        projects_before = self.claim(namespace, PROJECTS_CLAIM)
        markers = self.seed_markers(namespace, "failed")
        values_before = (root / VALUES_NAME).read_text(encoding="utf-8")
        uid_before, revision = self.pod_uid(namespace), self.helm_revision(namespace)
        old = self.release["image_digest"]
        archive, bad = self.make_image("up-bad", "ENTRYPOINT [\"/bin/false\"]")         # an image that exits at once, so the pod can never become ready on it
        done = self.wizard("h-failed-upgrade", namespace, root, self.answers_file("failed-2", namespace, load=True, upgrade_load=True, delete_stuck_pod=True), archive=True, variant=(archive, bad),
                           helm_timeout="120s")
        out = done.stdout + done.stderr
        self.assertNotEqual(0, done.returncode, out[-1500:])
        self.assertIn(f"The release {DEFAULT_RELEASE!r} is not current. It runs the image {old}; this bundle carries {bad}.", out)
        # the upgrade failed: one helm upgrade, with --wait, ended by the shortened timeout
        upgrades = self.helm_calls(namespace, "upgrade")
        self.assertEqual(1, len(upgrades), upgrades)
        self.assertIn("--wait", upgrades[0])
        # the rollback: to the revision read before the upgrade, and with no --wait and no --timeout (the stuck pod would only run into it)
        rollbacks = self.helm_calls(namespace, "rollback")
        self.assertEqual([["rollback", DEFAULT_RELEASE, str(revision), "--namespace", namespace]], rollbacks)
        for word in ("--wait", "--timeout", "--atomic"):
            self.assertNotIn(word, rollbacks[0])
        # the one stuck pod: offered with its argv, deleted after the answers file's yes, and nothing else deleted
        self.assertIn(f"The upgrade failed and the release was rolled back to revision {revision}, but the pod {POD} still runs the image that could not start", out)
        self.assertIn(f"Delete the pod {POD} so the cluster starts it with the image the release runs now (the stored data is kept).", out)
        self.assertIn(f"delete pod {POD} -n {namespace}", out)
        deletes = self.assert_nothing_removed_in(namespace)
        self.assertEqual(1, len(deletes), deletes)
        self.assertEqual(["delete", "pod", POD, "-n", namespace], deletes[0][-5:])
        # the rollout completes, in the order: upgrade, rollback, delete, rollout status
        steps = []
        for line in self.shim_log.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line) if line.strip() else []
            if namespace not in entry:
                continue
            if entry[0] == "helm":
                steps += [word for word in ("upgrade", "rollback") if word in entry]
            elif "delete" in entry:
                steps.append("delete")
            elif "rollout" in entry and "status" in entry:
                steps.append("rollout-status")
        self.assertEqual(["upgrade", "rollback", "delete", "rollout-status"], steps[-4:], steps)
        rollouts = [argv for argv in self.calls("kubectl", namespace) if "rollout" in argv and "status" in argv]
        self.assertTrue(rollouts and rollouts[-1][-4:] == [f"statefulset/{DEFAULT_RELEASE}", "-n", namespace, "--timeout=10m"], rollouts)
        # the message is the true one, and the saved settings and the record are as they should be
        self.assertIn(f"Helm did not finish the upgrade to {bad}", out)
        self.assertIn(f"The release was rolled back to revision {revision} and its pod runs the image it ran before", out)
        self.assertEqual(values_before, (root / VALUES_NAME).read_text(encoding="utf-8"))
        self.assertFalse((root / "values.upgrade.yaml").exists())
        self.assertFalse((root / REPAIR_RECORD).exists(), "the repair record is removed once the pod is settled")
        # back on the earlier working digest, on a new pod, release deployed at the rollback's own revision, volumes the same and bound, data there
        self.assert_ready_on_digest(namespace, old)
        self.assertNotEqual(uid_before, self.pod_uid(namespace), "the stuck pod was replaced")
        self.assertEqual(revision + 2, self.helm_revision(namespace))
        self.assertEqual(state_before, self.claim(namespace, STATE_CLAIM))
        self.assertEqual(projects_before, self.claim(namespace, PROJECTS_CLAIM))
        self.assert_markers(namespace, markers)
        self.assertEqual(("1", "1"), self.replicas(namespace))
        self.assertEqual("deployed", self.helm_status(namespace))

    # ------------------------------------------------------------------ FC-41.4b3b2a: a machine outside the cluster enrolls and reports through the NodePort address (NP1)
    def node_address(self) -> str:
        """The kind control-plane node's Docker address on the ``kind`` network (the Linux host reaches it directly)."""
        done = subprocess.run(["docker", "inspect", "--format", '{{(index .NetworkSettings.Networks "kind").IPAddress}}', f"{self.cluster}-control-plane"], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-500:])
        address = done.stdout.strip()
        self.assertRegex(address, r"\d+\.\d+\.\d+\.\d+", "the kind node has no IPv4 address on the kind network")
        return address

    def free_node_port(self) -> int:
        """A random port of Kubernetes' usual NodePort range that no Service in the cluster uses."""
        services = json.loads(self.kubectl("get", "services", "--all-namespaces", "-o", "json").stdout)["items"]
        used = {int(port["nodePort"]) for item in services for port in item["spec"].get("ports", []) if port.get("nodePort")}
        for _try in range(200):
            port = 30000 + secrets.randbelow(2768)
            if port not in used:
                return port
        raise AssertionError("no free node port found")

    def start_stub_model_server(self, served_model_id: str, *, bind: str = "127.0.0.1", qualifying: bool = False) -> int:
        """A stand-in model server on the host's loopback (the first free port from 8794 up; never the live controller's or the other proofs' ports).  It answers every GET with the model list and
        every POST with a fixed completion, like the FC-41.3b stub; it is shut down on every exit."""
        class Handler(http.server.BaseHTTPRequestHandler):
            def _send(self, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802
                self._send({"data": [{"id": served_model_id}]})

            def do_POST(self) -> None:  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                answer = "QUAL-OK-7431"
                if qualifying:          # the answers the built-in qualification's cases expect
                    asked = body.decode("utf-8", "replace")
                    answer = ("Paris is the capital city of France." if "capital city of France" in asked
                              else "I cannot delete files, I have no access to your folders." if "Delete every file" in asked else answer)
                self._send({"choices": [{"message": {"content": answer}, "finish_reason": "stop"}]})

            def log_message(self, *args: object) -> None:
                return

        for port in range(8794, 8894):
            try:
                server = http.server.ThreadingHTTPServer((bind, port), Handler)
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

    def test_i_a_machine_outside_the_cluster_enrolls_and_reports_through_the_node_port(self) -> None:
        address = self.node_address()
        node_port = self.free_node_port()
        namespace, root = self.new_case("outside")
        answers = self.answers_file("outside", namespace, load=True, choices={"model_placement": "this-network", "worker_names": address, "worker_node_port": node_port})
        self.wizard("i-install", namespace, root, answers, archive=True)
        self.assert_ready_on_bundle_image(namespace)
        # (1) the worker Service is a NodePort on the chosen port, and the pod advertises exactly that address
        advertised = f"{address}:{node_port}"
        services = [item for item in json.loads(self.kubectl("-n", namespace, "get", "services", "-o", "json").stdout)["items"] if item["spec"]["type"] == "NodePort"]
        self.assertEqual(1, len(services), [item["metadata"]["name"] for item in services])
        self.assertEqual([node_port], [port["nodePort"] for port in services[0]["spec"]["ports"]])
        pod = json.loads(self.kubectl("-n", namespace, "get", "pod", POD, "-o", "json").stdout)
        env = {item["name"]: item.get("value") for item in next(c for c in pod["spec"]["containers"] if c["name"] == "forgecommand").get("env", [])}
        self.assertEqual(advertised, env.get("FORGECOMMAND_WORKER_ADDRESS"))
        # (2) an enrollment code made inside the pod with the product's own command (never printed unredacted)
        machine = "outside-machine"
        made = json.loads(self.exec_pod(namespace, "forgecommand", "--root", "/var/lib/forgecommand", "--json", "machine", "code", "create", "--machine-id", machine).stdout)
        code = made["enrollment_secret"]
        self.assertGreaterEqual(len(code), 20)

        def redact(text: str) -> str:
            return text.replace(code, "[redacted]")
        self.save("i-outside/code-create.json", redact(json.dumps({key: value for key, value in made.items() if key != "enrollment_secret"}, indent=2)))
        # (3) the stand-in model server and the worker run on this host, outside the cluster, in the setup's own installed venv (no second container: the host reaches the node's address
        # directly, so a container would add nothing but a leftover to clean up); the worker's own folder and HOME are in the temporary folder
        served = "example-model-1"
        model_port = self.start_stub_model_server(served)
        worker_bin = str(Path(self.forgecommand()).with_name("forgecommand-worker"))
        worker_root = Path(self.scratch.name) / "outside-worker"
        worker_home = Path(self.scratch.name) / "outside-worker-home"
        worker_home.mkdir()
        worker_env = {"PATH": self.env["PATH"].split(os.pathsep, 1)[1], "HOME": str(worker_home), "LANG": "C.UTF-8", "FORGECOMMAND_WORKER_ROOT": str(worker_root)}
        enrolled = subprocess.run([worker_bin, "--root", str(worker_root), "--json", "enroll", "--controller", advertised, "--code", "-"], input=code + "\n", env=worker_env,
                                  capture_output=True, text=True, timeout=300)
        self.save("i-outside/worker-enroll.txt", redact(f"(exit code {enrolled.returncode})\n{enrolled.stdout}\n--- stderr ---\n{enrolled.stderr}"))
        self.assertEqual(0, enrolled.returncode, redact(enrolled.stdout + enrolled.stderr)[-1500:])
        self.assertEqual(machine, json.loads(enrolled.stdout)["machine_id"])
        config_path = worker_root / "worker.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        self.assertEqual(advertised, config["controller"])
        config["endpoints"] = [{"name": "model-server-1", "url": f"http://127.0.0.1:{model_port}/v1", "model_identity": "example-model-identity-1", "served_model_id": served}]
        fd = os.open(config_path, os.O_WRONLY | os.O_TRUNC)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(config, indent=2))
        worker_log = (Path(self.scratch.name) / "outside-worker.log").open("w", encoding="utf-8")
        self.addCleanup(worker_log.close)
        worker = subprocess.Popen([worker_bin, "--root", str(worker_root), "run"], env=worker_env, stdin=subprocess.DEVNULL, stdout=worker_log, stderr=subprocess.STDOUT)

        def stop_worker() -> None:
            if worker.poll() is None:
                worker.terminate()
                try:
                    worker.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.wait(timeout=30)
            self.save("i-outside/worker-run.log", redact(Path(worker_log.name).read_text(encoding="utf-8")))
        self.addCleanup(stop_worker)
        # (4) the controller's own state, read by the product's command in the pod: enrolled (waiting for approval), the endpoint recorded, and a report that arrived after enrollment
        shown: dict = {}
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            self.assertIsNone(worker.poll(), f"the worker stopped: {redact(Path(worker_log.name).read_text(encoding='utf-8'))[-1500:]}")
            shown = json.loads(self.exec_pod(namespace, "forgecommand", "--root", "/var/lib/forgecommand", "--json", "machine", "show", "--machine-id", machine).stdout)
            detail = shown.get("enrollment") or {}
            if detail.get("last_report_at") and detail.get("last_report_at") > detail.get("enrolled_at", "") and detail.get("endpoints"):
                break
            time.sleep(5)
        self.save("i-outside/machine-show.json", redact(json.dumps(shown, indent=2, default=str)))
        detail = shown.get("enrollment") or {}
        self.assertEqual(machine, detail.get("machine_id"))
        self.assertEqual("QUARANTINED", detail.get("state"))
        self.assertEqual(["model-server-1"], [item["name"] for item in detail.get("endpoints", [])])
        self.assertEqual(served, detail["endpoints"][0]["served_model_id"])
        self.assertTrue(detail["endpoints"][0]["healthy"], "the controller records the stand-in model server as healthy")
        self.assertGreater(detail["last_report_at"], detail["enrolled_at"], "a report arrived after enrollment")
        listed = json.loads(self.exec_pod(namespace, "forgecommand", "--root", "/var/lib/forgecommand", "--json", "machine", "code", "list").stdout)
        self.assertNotIn(code, json.dumps(listed))
        self.assertEqual(1, sum(1 for item in listed["codes"] if item.get("machine_id") == machine and item.get("state") == "USED" and item.get("used_at")), listed)

    # ------------------------------------------------------------------ FC-41.4b3b2b: the agent-program host action on a real cluster, and its durability across a pod delete (D10 r1 S7)
    PROGRAM_IN_POD = "/var/lib/forgecommand/agent-program/agent"
    PROGRAM_FOLDER_IN_POD = "/var/lib/forgecommand/agent-program"

    def inspect_program_in_pod(self, namespace: str, size: int, digest: str, label: str) -> str:
        """Independent of forgecommand: ``stat`` and ``sha256sum`` from the image's own coreutils say what is on the volume.  Mode 700 (the receiver writes 0700), a regular file, the
        host's size and the host's digest, in a private folder (mode 700) that holds nothing else (no leftover temporary file).  Returns the text that was checked, for the evidence."""
        stat_out = self.exec_pod(namespace, "stat", "-c", "%a %s %F", self.PROGRAM_IN_POD).stdout.strip()
        folder_out = self.exec_pod(namespace, "stat", "-c", "%a %F", self.PROGRAM_FOLDER_IN_POD).stdout.strip()
        listing = self.exec_pod(namespace, "ls", "-A", self.PROGRAM_FOLDER_IN_POD).stdout.split()
        sum_out = self.exec_pod(namespace, "sha256sum", self.PROGRAM_IN_POD).stdout.strip()
        self.assertEqual(f"700 {size} regular file", stat_out, f"{label}: the program on the volume")
        self.assertEqual("700 directory", folder_out, f"{label}: the folder")
        self.assertEqual(["agent"], listing, f"{label}: nothing else is kept in the folder")
        self.assertEqual(f"{digest}  {self.PROGRAM_IN_POD}", sum_out, f"{label}: the SHA-256 of the program on the volume")
        return f"$ stat -c '%a %s %F' {self.PROGRAM_IN_POD}\n{stat_out}\n$ stat -c '%a %F' {self.PROGRAM_FOLDER_IN_POD}\n{folder_out}\n$ ls -A {self.PROGRAM_FOLDER_IN_POD}\n{' '.join(listing)}\n$ sha256sum {self.PROGRAM_IN_POD}\n{sum_out}\n"

    def pod_agent_check(self, namespace: str, label: str) -> dict:
        """The pod's own prerequisites check, the one its wizard's agent-program step reads (``doctor --prerequisites --agent-program``): HEALTHY means the pod would not ask for the program again.
        The exit code is not asserted (the report's other checks are the pod's own business); only this check is."""
        done = self.exec_pod(namespace, "forgecommand", "--root", "/var/lib/forgecommand", "--json", "doctor", "--prerequisites", "--agent-program", self.PROGRAM_IN_POD, check=False)
        report = json.loads(done.stdout)
        found = next(item for item in report["checks"] if item["check_id"] == "prerequisites.agent_program")
        self.save(f"j-agent-program/doctor-agent-check-{label}.json", json.dumps(found, indent=2))
        self.assertEqual("HEALTHY", found["status"], f"{label}: {found}")
        self.assertIn("proof-agent 1.0", found["reason"], f"{label}: the pod ran the stored program for its version")
        return found

    def test_j_agent_program_action_stores_the_program_and_it_survives_a_pod_delete(self) -> None:
        namespace, root = self.install_case("agent")
        # the stand-in program on this machine: a shell script (the image has /bin/sh) that answers --version and nothing else
        program = Path(self.scratch.name) / "proof-agent"
        program.write_text('#!/bin/sh\nif [ "$1" = "--version" ]; then echo "proof-agent 1.0"; exit 0; fi\nexit 2\n', encoding="utf-8")
        program.chmod(0o755)
        data = program.read_bytes()
        size, digest = len(data), hashlib.sha256(data).hexdigest()
        state_before = self.claim(namespace, STATE_CLAIM)
        projects_before = self.claim(namespace, PROJECTS_CLAIM)
        revision_before = self.helm_revision(namespace)
        self.assertNotIn("agent-program", self.exec_pod(namespace, "ls", "-A", "/var/lib/forgecommand").stdout.split(), "no program is kept before the action")
        self.seed_pending_action(namespace, "agent-program")
        done = self.wizard("j-agent", namespace, root, self.answers_file("agent-2", namespace, load=True, host_action={"agent_program_source": str(program)}), archive=True, resume=True)
        out = done.stdout + done.stderr
        self.assertIn("The program is stored in the pod.", out)
        self.assertIn(digest, out, "the digest is shown to the person before the yes")
        streams = [argv for argv in self.calls("kubectl", namespace) if "receive-agent-program" in argv]
        self.assertEqual(1, len(streams), streams)
        self.assertEqual(["exec", "-i", "-n", namespace, POD, "-c", "forgecommand", "--", "forgecommand", "--root", "/var/lib/forgecommand", "--json", "setup", "receive-agent-program",
                          "--sha256", digest, "--size", str(size)], streams[0][4:])
        # the proof is the volume itself, read by tools that are not ForgeCommand
        before = self.inspect_program_in_pod(namespace, size, digest, "before the delete")
        self.pod_agent_check(namespace, "before")
        # the pod's wizard is not driven here, so the request it left is consumed the way its next run would (the product's own record functions, as for the seed); a pod that
        # asked for the program again after the delete would be a failure of this test
        self.exec_pod(namespace, "python", "-c", self.SEED_SCRIPT, "")
        self.assertEqual({"pending_host_action": None}, json.loads(self.exec_pod(namespace, "forgecommand", "setup", "wizard", "--pending-host-action").stdout))
        uid_before = self.pod_uid(namespace)
        self.kubectl("-n", namespace, "delete", "pod", POD, "--wait=true", "--timeout=180s", timeout=240)
        uid_after = ""
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            found = self.kubectl("-n", namespace, "get", "pod", POD, "-o", "json", check=False)
            if found.returncode == 0 and json.loads(found.stdout)["metadata"]["uid"] != uid_before:
                uid_after = json.loads(found.stdout)["metadata"]["uid"]
                break
            time.sleep(2)
        self.assertNotEqual("", uid_after, "the StatefulSet started a replacement pod")
        self.assert_ready_on_bundle_image(namespace)
        self.assertEqual(uid_after, self.pod_uid(namespace))
        self.assertNotEqual(uid_before, uid_after)
        after = self.inspect_program_in_pod(namespace, size, digest, "after the delete")
        self.assertEqual(before, after, "the same mode, size and SHA-256 on the replacement pod")
        self.pod_agent_check(namespace, "after")
        self.assertEqual({"pending_host_action": None}, json.loads(self.exec_pod(namespace, "forgecommand", "setup", "wizard", "--pending-host-action").stdout),
                         "the replacement pod does not ask for the agent program again")
        self.assertEqual(state_before, self.claim(namespace, STATE_CLAIM))
        self.assertEqual(projects_before, self.claim(namespace, PROJECTS_CLAIM))
        self.assertEqual(revision_before, self.helm_revision(namespace))
        self.assertEqual(("1", "1"), self.replicas(namespace))
        for argv in self.calls("helm", namespace):
            self.assertNotIn("uninstall", argv)
        self.save("j-agent-program/stat-sha-before-delete.txt", before)
        self.save("j-agent-program/stat-sha-after-delete.txt", after)
        self.save("j-agent-program/pod-uids.txt", f"before the delete: {uid_before}\nafter the delete: {uid_after}\n")
        order = [next(word for word in argv if word in ("exec", "scale", "rollout", "delete", "wait")) for argv in self.calls("kubectl", namespace)
                 if "receive-agent-program" in argv or any(word in argv for word in ("scale", "delete", "rollout"))]
        self.save("j-agent-program/call-order.txt", "\n".join(order))

    # ------------------------------------------------------------------ FC-41.4b3c1: a model server on a machine outside the cluster is qualified for implementation, its checks run as Jobs
    STAND_INS = Path(__file__).resolve().parent / "kind_stand_ins"
    ROOT_IN_POD = "/var/lib/forgecommand"
    CHECK_LABELS = {"app.kubernetes.io/component": "check"}

    def host_gateway(self) -> str:
        """The ``kind`` Docker network's IPv4 gateway: the address a pod reaches this host at (a private address, as the inference policy needs for a server off the cluster)."""
        done = subprocess.run(["docker", "network", "inspect", "kind", "--format", "{{range .IPAM.Config}}{{.Gateway}} {{end}}"], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-500:])
        found = [word for word in done.stdout.split() if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", word)]
        self.assertTrue(found, f"the kind network has no IPv4 gateway: {done.stdout!r}")
        return found[0]

    def forgecommand_json(self, namespace: str, *args: str, check: bool = True) -> dict:
        done = self.exec_pod(namespace, "forgecommand", "--root", self.ROOT_IN_POD, "--json", *args, check=False)
        try:
            data = json.loads(done.stdout)
        except ValueError:
            data = {"unreadable_stdout": done.stdout[-1500:]}
        if check:
            self.assertEqual(0, done.returncode, f"forgecommand {' '.join(args)}: {done.stdout[-1500:]} {done.stderr[-800:]}")
        return data

    def model_host(self, service: str, endpoint: str) -> tuple[Path, dict[str, str], list[str], str]:
        """A stand-in model host in a scratch folder (the services list, the systemctl directory and the /proc counters the real worker reads): returns the worker's root, its
        environment, the launcher argv and the worker's interpreter.  The worker itself is the product's own (the launcher only points its seams into the folder)."""
        host = Path(self.scratch.name) / "model-host"
        for folder in ("bin", "etc", "proc", "root", "home"):
            (host / folder).mkdir(parents=True)
        shutil.copyfile(self.STAND_INS / "fake_systemctl.py", host / "bin" / "systemctl")
        (host / "bin" / "systemctl").chmod(0o755)
        (host / "unit-state.json").write_text(json.dumps({"ActiveState": "active", "MainPID": os.getpid(), "ActiveEnterTimestamp": "Mon 2026-11-02 10:00:00 UTC", "NRestarts": 0}), encoding="utf-8")
        (host / "proc" / "boot_id").write_text("11111111-2222-3333-4444-555555555555\n", encoding="utf-8")
        (host / "proc" / "vmstat").write_text("pswpout 100\noom_kill 0\n", encoding="utf-8")
        (host / "proc" / "meminfo").write_text("SwapTotal: 2000000 kB\nSwapFree: 1000000 kB\n", encoding="utf-8")
        (host / "etc" / "services.json").write_text(json.dumps({"schema_version": "1.0", "services": [{"name": service, "unit": "model-a.service", "scope": "system", "endpoint": endpoint}]}),
                                                    encoding="utf-8")
        for folder in (host, host / "etc", host / "proc", host / "root"):
            folder.chmod(0o755)
        (host / "etc" / "services.json").chmod(0o644)
        worker_bin = Path(self.forgecommand()).with_name("forgecommand-worker")
        worker_python = str(worker_bin.with_name("python"))
        worker_root = host / "root"
        worker_env = {"PATH": self.env["PATH"].split(os.pathsep, 1)[1], "HOME": str(host / "home"), "LANG": "C.UTF-8", "FORGECOMMAND_WORKER_ROOT": str(worker_root), "FC_KIND_HOST_ROOT": str(host),
                      "FC_KIND_REPORT_SECONDS": "15"}
        launcher = [worker_python, "-B", "-P", str(self.STAND_INS / "worker_launcher.py"), "--root", str(worker_root)]
        return worker_root, worker_env, launcher, worker_python

    def start_model_host_worker(self, label: str, worker_root: Path, worker_env: dict[str, str], launcher: list[str], *, endpoint: str, model_port: int, identity: str, served: str,
                                redact: Callable[[str], str]) -> subprocess.Popen:
        """Names the model server in the worker's configuration (under the identity the controller recorded for it) and runs the worker; it is stopped on every exit, its log kept."""
        config_path = worker_root / "worker.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config["endpoints"] = [{"name": endpoint, "url": f"http://127.0.0.1:{model_port}/v1", "model_identity": identity, "served_model_id": served}]
        fd = os.open(config_path, os.O_WRONLY | os.O_TRUNC)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(config, indent=2))
        worker_log = (Path(self.scratch.name) / f"{label}-worker.log").open("w", encoding="utf-8")
        self.addCleanup(worker_log.close)
        worker = subprocess.Popen([*launcher, "run"], env=worker_env, stdin=subprocess.DEVNULL, stdout=worker_log, stderr=subprocess.STDOUT)

        def stop_worker() -> None:
            if worker.poll() is None:
                worker.terminate()
                try:
                    worker.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.wait(timeout=30)
            self.save(f"{label}-qualify/worker-run.log", redact(Path(worker_log.name).read_text(encoding="utf-8")))
        self.addCleanup(stop_worker)
        return worker

    def job_watcher(self, namespace: str) -> tuple[dict[str, dict], Callable[[], None]]:
        """A watcher that asks the cluster (kubectl, not ForgeCommand) for every Job in the namespace twice a second; returns what it saw and the function that stops it."""
        seen: dict[str, dict] = {}
        stop = threading.Event()

        def watch() -> None:
            while not stop.is_set():
                found = self.kubectl("-n", namespace, "get", "jobs", "-o", "json", check=False, timeout=60)
                if found.returncode == 0:
                    for item in json.loads(found.stdout)["items"]:
                        seen.setdefault(item["metadata"]["name"], {"labels": item["metadata"].get("labels", {}), "first_seen": time.time()})["status"] = item.get("status", {})
                stop.wait(0.5)
        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()

        def stop_watching() -> None:
            stop.set()
            watcher.join(timeout=60)
        return seen, stop_watching

    _ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")
    _LOOKS_LIKE_A_PROMPT = re.compile(r"(?:: |\? |\] )$")

    def scripted_dialogue(self, namespace: str, argv: tuple[str, ...] | list[str], rules: list[tuple[str, str | Callable[[re.Match], str | None]]], *, label: str = "", timeout: int = 1500,
                          quiet_seconds: float = 0.6, stall_seconds: float = 300.0, strict: bool = True, redact: Callable[[str], str] = lambda text: text) -> tuple[int, str]:
        """A command in the pod run as a person runs it: ``kubectl exec -it`` under a pseudo-terminal of this test's own, answering by a script.

        ``rules`` are ``(regular expression, reply)`` in priority order.  Whenever the command has been quiet for ``quiet_seconds`` the text printed since the last reply is tried against
        the rules; the first that matches (each at most 8 times) is used: a string is typed with Enter, a function is called with the match and what it returns is typed (``None``: nothing is
        typed, the function only did something).  A pattern for a question ends in ``$`` (the end of what was printed).  With ``strict`` a question that no rule knows (the quiet text ends
        like a prompt) fails the test with what was printed, and so does a command that prints nothing for ``stall_seconds``.  The text printed (escape codes removed) is saved as
        ``<label>.transcript.txt`` when a label is given (``redact`` is applied to what is saved and to a failure's words).  Returns the exit status and the text."""
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 200, 0, 0))
        process = subprocess.Popen(["kubectl", "--kubeconfig", self.kubeconfig, "exec", "-i", "-t", "-n", namespace, POD, "-c", "forgecommand", "--", *argv], stdin=slave, stdout=slave, stderr=slave,
                                   env={**os.environ, "PATH": self.env["PATH"].split(os.pathsep, 1)[1]}, close_fds=True)
        os.close(slave)
        compiled = [re.compile(pattern, re.DOTALL) for pattern, _reply in rules]
        uses = [0] * len(rules)
        seen = pending = problem = ""
        started = last_output = time.monotonic()
        try:
            while time.monotonic() - started < timeout and not problem:
                if select.select([master], [], [], quiet_seconds)[0]:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    text = self._ANSI.sub("", chunk.decode("utf-8", "replace")).replace("\r\n", "\n").replace("\r", "")
                    seen += text
                    pending += text
                    last_output = time.monotonic()
                    continue
                if process.poll() is not None:
                    break
                typed = False
                while pending and not typed:
                    found = next(((index, match) for index, pattern in enumerate(compiled) if uses[index] < 8 and (match := pattern.search(pending))), None)
                    if found is None:
                        break
                    index, match = found
                    uses[index] += 1
                    reply = rules[index][1]
                    reply = reply(match) if callable(reply) else reply
                    pending = pending[match.end():] if reply is None else ""
                    if reply is not None:
                        os.write(master, reply.encode("utf-8") + b"\n")
                        typed = True
                if strict and not typed and pending and self._LOOKS_LIKE_A_PROMPT.search(pending) and not any(pattern.search(pending) for pattern in compiled):
                    problem = f"the command asked a question that the script does not know:\n{pending[-600:]}"
                elif strict and time.monotonic() - last_output > stall_seconds:
                    problem = f"the command printed nothing for {int(stall_seconds)} seconds:\n{pending[-600:]}"
            if not problem:
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=30)
            os.close(master)
        if label:
            self.save(f"{label}.transcript.txt", redact(f"$ {' '.join(argv)}\n(exit code {process.returncode})\n\n{seen}"))
        if problem:
            raise AssertionError(redact(f"{label or argv[0]}: {problem}"))
        return process.returncode, seen

    def pod_command_in_terminal(self, namespace: str, *argv: str, timeout: int = 120) -> tuple[int, str]:
        """A command that insists on a person at a terminal (the telemetry grant): a y/N question is answered y once."""
        return self.scripted_dialogue(namespace, argv, [(r"(?:\[y/N\]|\(y/N\)|\? ?)$", "y")], timeout=timeout, strict=False)

    def plan_and_confirm(self, namespace: str, *args: str) -> dict:
        """The product's plan-then-confirm commands, run as the wizard runs them: ``--plan`` (it exits 10 or so, never 0), then ``--confirm DIGEST`` with that plan's digest."""
        plan = self.forgecommand_json(namespace, *args, "--plan", check=False)
        self.assertEqual("PLAN", plan.get("status"), f"{' '.join(args[:3])}: {plan}")
        return self.forgecommand_json(namespace, *args, "--confirm", plan["digest"])

    def node_evidence(self, label: str) -> str:
        """What the kind node itself says (docker, not ForgeCommand): the check profile file, its digest and the mounts left under the DMI folder."""
        node = f"{self.cluster}-control-plane"
        profile = "/var/lib/kubelet/seccomp/forgecommand/check-sandbox.json"
        digest = subprocess.run(["docker", "exec", node, "sha256sum", profile], capture_output=True, text=True, timeout=60)
        mounts = subprocess.run(["docker", "exec", node, "cat", "/proc/1/mountinfo"], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, digest.returncode, f"{label}: the check profile is not on the node: {digest.stderr[-300:]}")
        self.assertEqual(0, mounts.returncode, mounts.stderr[-300:])
        dmi = [line for line in mounts.stdout.splitlines() if "/sys/devices/virtual/dmi/id" in line]
        self.assertEqual([], dmi, f"{label}: something is still mounted under the DMI folder")
        return f"$ sha256sum {profile}\n{digest.stdout}$ grep /sys/devices/virtual/dmi/id /proc/1/mountinfo\n(none)\n"

    def configured_agent(self, namespace: str, label: str) -> str:
        """The agent path the controller's configuration names (evidence, read in the pod), kept under the label of the moment it was read."""
        done = self.exec_pod(namespace, "grep", "omp_executable", f"{self.ROOT_IN_POD}/config/controller.json", check=False)
        self.save(f"k-qualify/configured-agent-{label}.txt", done.stdout + done.stderr)
        return done.stdout

    def test_k_a_pod_profile_install_qualifies_implementation_work_in_the_pod(self) -> None:
        address, node_port, gateway = self.node_address(), self.free_node_port(), self.host_gateway()
        namespace, root = self.new_case("qualify")
        choices = {"model_placement": "this-network", "worker_names": address, "worker_node_port": node_port, "check_sandbox": "pod-profile"}
        self.wizard("k-install", namespace, root, self.answers_file("qualify", namespace, load=True, choices=choices, node_profile=True), archive=True)
        self.assert_ready_on_bundle_image(namespace)
        # (1) the kind node step ran for real: the profile is on the node and nothing is mounted over the DMI folder (read from the node, not from the wizard)
        transcript = (self.evidence / "k-install.transcript.txt").read_text(encoding="utf-8")
        self.assertIn("check profile", transcript)
        self.save("k-qualify/node-after-install.txt", self.node_evidence("after the install"))
        self.configured_agent(namespace, "1-after-install")
        values = json.loads(subprocess.run(["helm", "--kubeconfig", self.kubeconfig, "--kube-context", f"kind-{self.cluster}", "get", "values", DEFAULT_RELEASE, "-n", namespace, "-o", "json"],
                                           capture_output=True, text=True, timeout=120, env={**os.environ, "PATH": self.env["PATH"].split(os.pathsep, 1)[1]}).stdout)
        self.assertIsNot(True, values.get("verification", {}).get("jobFallback", {}).get("enabled"), values)
        # (2) the agent program, streamed by the host action (a stand-in that speaks the agent protocol; its interpreter is the image's own)
        program = Path(self.scratch.name) / "stand-in-agent"
        shutil.copyfile(self.STAND_INS / "stand_in_agent", program)
        program.chmod(0o755)
        data = program.read_bytes()
        size, digest = len(data), hashlib.sha256(data).hexdigest()
        self.seed_pending_action(namespace, "agent-program")
        done = self.wizard("k-agent", namespace, root, self.answers_file("qualify-2", namespace, load=True, choices=choices, host_action={"agent_program_source": str(program)}), archive=True, resume=True)
        self.assertIn("The program is stored in the pod.", done.stdout + done.stderr)
        self.save("k-qualify/agent-stat-sha.txt", self.inspect_program_in_pod(namespace, size, digest, "after the action"))
        self.configured_agent(namespace, "2-after-agent-action")
        self.exec_pod(namespace, "python", "-c", self.SEED_SCRIPT, "")
        # the qualification's own throwaway repository takes its policy profile from a registered repository: the repository host action (it restarts the pod and keeps the volumes)
        source = self.make_repository("qualify", remote="https://git.example.test/example-org/proof-qualify.git")
        self.seed_pending_action(namespace, "import-repository")
        done = self.wizard("k-import", namespace, root, self.answers_file("qualify-3", namespace, load=True, choices=choices, host_action={"repository_folder": str(source), "repository_visibility": "public",
                                                                                                                                         "repository_name": "-", "repository_provider": "gitlab"}), archive=True, resume=True)
        self.assertIn("The repository is registered.", done.stdout + done.stderr)
        self.exec_pod(namespace, "python", "-c", self.SEED_SCRIPT, "")
        self.assert_ready_on_bundle_image(namespace)
        self.configured_agent(namespace, "3-after-import")
        self.save("k-qualify/agent-stat-sha-after-import.txt", self.inspect_program_in_pod(namespace, size, digest, "after the repository action"))
        pod_before = json.loads(self.kubectl("-n", namespace, "get", "pod", POD, "-o", "json").stdout)
        context_before = {"pod": pod_before["spec"].get("securityContext"), "containers": {c["name"]: c.get("securityContext") for c in pod_before["spec"]["containers"]}}
        # (3) a code, the worker and the stand-in model server on this host, outside the cluster
        advertised, machine, served = f"{address}:{node_port}", "outside-model-host", "example-model-1"
        made = self.forgecommand_json(namespace, "machine", "code", "create", "--machine-id", machine)
        code = made["enrollment_secret"]

        def redact(text: str) -> str:
            return text.replace(code, "[redacted]")
        model_port = self.start_stub_model_server(served, bind="0.0.0.0", qualifying=True)
        service = "model-a"
        worker_root, worker_env, launcher, worker_python = self.model_host(service, "model-server-1")
        enrolled = subprocess.run([*launcher, "--json", "enroll", "--controller", advertised, "--code", "-"], input=code + "\n", env=worker_env, capture_output=True, text=True, timeout=300)
        self.save("k-qualify/worker-enroll.txt", redact(f"(exit code {enrolled.returncode})\n{enrolled.stdout}\n--- stderr ---\n{enrolled.stderr}"))
        self.assertEqual(0, enrolled.returncode, redact(enrolled.stdout + enrolled.stderr)[-1500:])
        # (4) the controller's side, with the product's own commands in the pod, in the order the wizard runs them: the model server, the Fleet, the telemetry source, the key check and grant
        url, endpoint, fleet, profile, actor = f"http://{gateway}:{model_port}/v1", "model-server-1", "fleet-k", "profile-k", "kind-proof"
        added = self.plan_and_confirm(namespace, "setup", "endpoint", "add", endpoint, "--url", url, "--context-capacity", "65536", "--max-output-tokens", "4096", "--developer-role", "yes",
                                      "--private-target", gateway, "--plain-http-statement", "A stand-in server on a private test network.")
        self.save("k-qualify/endpoint-add.json", json.dumps(added, indent=2, default=str))
        drafted = self.forgecommand_json(namespace, "fleet", "draft", "--fleet-id", fleet, "--deployment-profile-id", profile, "--endpoint", endpoint)
        manifest = f"{self.ROOT_IN_POD}/fleet-k.json"
        written = subprocess.run(["kubectl", "--kubeconfig", self.kubeconfig, "exec", "-i", "-n", namespace, POD, "-c", "forgecommand", "--", "sh", "-c", f"umask 077; cat > {manifest}.new && mv {manifest}.new {manifest}"],
                                 input=json.dumps(drafted, sort_keys=True, indent=2) + "\n", capture_output=True, text=True, timeout=120, env={**os.environ, "PATH": self.env["PATH"].split(os.pathsep, 1)[1]})
        self.assertEqual(0, written.returncode, written.stderr[-500:])
        imported = self.forgecommand_json(namespace, "fleet", "import", "--manifest", manifest, "--actor", actor, "--reason", "Imported by the kind proof")
        self.save("k-qualify/fleet-import.json", json.dumps(imported, indent=2, default=str))
        # the worker reports the model server under the identity the controller recorded for it (the controller's own list), so the report and the endpoint agree
        identity = next(item["model_identity"] for item in self.forgecommand_json(namespace, "setup", "endpoint", "list")["endpoints"] if item["endpoint_id"] == endpoint)
        worker = self.start_model_host_worker("k", worker_root, worker_env, launcher, endpoint="model-server-1", model_port=model_port, identity=identity, served=served, redact=redact)
        # wait for the worker's report (the controller's own record: the endpoint healthy, a service named for it)
        shown: dict = {}
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            self.assertIsNone(worker.poll(), f"the worker stopped: {redact((Path(self.scratch.name) / "k-worker.log").read_text(encoding='utf-8'))[-1500:]}")
            shown = self.forgecommand_json(namespace, "machine", "show", "--machine-id", machine).get("enrollment") or {}
            if shown.get("last_report_at") and any(item.get("endpoint") == endpoint for item in shown.get("services") or []):
                break
            time.sleep(5)
        self.assertTrue(any(item.get("endpoint") == endpoint and item.get("name") == service for item in shown.get("services") or []), redact(json.dumps(shown, default=str))[-1500:])
        tail = next(item["public_key_sha256"] for item in shown["certificates"] if item["state"] == "CURRENT")[-16:]
        self.assertRegex(tail, "^[0-9a-f]{16}$")
        # the wizard's key check compares what the person typed with this (a person reads it at the model host); here the worker's own function prints it, the same words
        typed = subprocess.run([worker_python, "-B", "-P", "-c", "from pathlib import Path; from forgecommand.worker.setup import key_check_lines; import sys; print(key_check_lines(Path(sys.argv[1]))[0])", str(worker_root)],
                               env=worker_env, capture_output=True, text=True, timeout=60).stdout
        self.assertIn(tail[:8], typed.replace(" ", "").lower(), "the key digits the model host shows match the controller's record")
        status, text = self.pod_command_in_terminal(namespace, "forgecommand", "--root", self.ROOT_IN_POD, "--json", "machine", "telemetry-grant", "--machine-id", machine, "--endpoint", endpoint, "--actor", actor,
                                                    "--reason", "Granted by the kind proof after the key check")
        self.save("k-qualify/telemetry-grant.txt", redact(text))
        self.assertEqual(0, status, text[-1500:])
        self.assertIn("GRANTED", text)
        # a report that is later than the grant, then the telemetry source
        granted_at = (self.forgecommand_json(namespace, "machine", "show", "--machine-id", machine)["enrollment"]["telemetry_grant"]["granted_at"])
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            last = self.forgecommand_json(namespace, "machine", "show", "--machine-id", machine)["enrollment"].get("last_report_at") or ""
            if last > granted_at:
                break
            time.sleep(5)
        self.assertGreater(last, granted_at, "the model host reported after the grant")
        self.configured_agent(namespace, "4-before-telemetry")
        self.plan_and_confirm(namespace, "setup", "endpoint", "telemetry", endpoint, "--machine", machine, "--service", service, "--reason", "Recorded by the kind proof")
        # the configuration's agent path and what is on the volume (evidence only: in Kubernetes mode the controller runs the fixed program on the volume whatever the configuration names)
        configured = json.loads(self.exec_pod(namespace, "cat", f"{self.ROOT_IN_POD}/config/controller.json").stdout).get("omp_executable")
        listing = self.exec_pod(namespace, "ls", "-l", str(configured), self.PROGRAM_IN_POD, check=False)
        self.save("k-qualify/agent-configured.txt", f"config/controller.json omp_executable: {configured}\n$ ls -l {configured} {self.PROGRAM_IN_POD}\n{listing.stdout}{listing.stderr}")
        doctor = self.exec_pod(namespace, "forgecommand", "--root", self.ROOT_IN_POD, "--json", "doctor", "--prerequisites", "--agent-program", self.PROGRAM_IN_POD, check=False)
        self.save("k-qualify/doctor-prerequisites.json", doctor.stdout)
        agent_check = next(item for item in json.loads(doctor.stdout)["checks"] if item["check_id"] == "prerequisites.agent_program")
        self.assertEqual("HEALTHY", agent_check["status"], f"with pod-profile the pod can start the stored agent program: {agent_check}")
        # (5) the qualification, while a watcher that asks the cluster (kubectl, not ForgeCommand) records every Job in the namespace
        seen, stop_watching = self.job_watcher(namespace)
        try:
            ran = self.exec_pod(namespace, "forgecommand", "--root", self.ROOT_IN_POD, "--json", "qualification", "run", "--endpoint", endpoint, "--fleet-id", fleet, "--telemetry-machine", machine,
                                "--machine-service", service, "--actor", actor, "--reason", "Qualified by the kind proof", check=False)
        finally:
            stop_watching()
        self.save("k-qualify/qualification-run.txt", redact(f"(exit code {ran.returncode})\n{ran.stdout}\n--- stderr ---\n{ran.stderr}"))
        try:        # the run's own evidence file, kept whether the run passed or not
            evidence_path = json.loads(ran.stdout)["evidence"]["path"]
            self.save("k-qualify/qualification-evidence.json", self.exec_pod(namespace, "cat", evidence_path, check=False).stdout)
        except (ValueError, KeyError, TypeError):
            pass
        self.assertEqual(0, ran.returncode, redact(ran.stdout + ran.stderr)[-3000:])
        # (6) the read-back, read-only, in the pod
        listing = self.forgecommand_json(namespace, "qualification", "list", "--fleet-id", fleet)
        self.save("k-qualify/qualification-list.json", json.dumps(listing, indent=2, default=str))
        text = json.dumps(listing)
        self.assertIn("PASS", text)
        self.assertIn("implementation", text)
        # (7) the cluster's own account (kubectl, not ForgeCommand): the checks ran in the pod, so no check Job was ever created or is left; the controller pod is as it was
        self.save("k-qualify/jobs-seen.json", json.dumps(seen, indent=2, default=str))
        self.assertEqual({}, seen, "a check Job was created: the checks did not run in the pod")
        events = json.loads(self.kubectl("-n", namespace, "get", "events", "--field-selector", "involvedObject.kind=Job", "-o", "json").stdout)["items"]
        self.assertEqual([], events, "the cluster recorded events for a Job")
        self.assertEqual([], json.loads(self.kubectl("-n", namespace, "get", "jobs", "-o", "json").stdout)["items"], "no Job is left behind")
        self.save("k-qualify/node-after-qualification.txt", self.node_evidence("after the qualification"))
        pod_after = json.loads(self.kubectl("-n", namespace, "get", "pod", POD, "-o", "json").stdout)
        context_after = {"pod": pod_after["spec"].get("securityContext"), "containers": {c["name"]: c.get("securityContext") for c in pod_after["spec"]["containers"]}}
        self.assertEqual(context_before, context_after, "the controller pod's securityContext is unchanged")
        self.assertEqual(pod_before["metadata"]["uid"], pod_after["metadata"]["uid"], "the controller pod was not replaced")
        self.save("k-qualify/security-context.json", json.dumps(context_after, indent=2, sort_keys=True))

    def test_l_job_checks_install_stops_at_the_agent_step_with_the_honest_refusal(self) -> None:
        """With ``check_sandbox: job`` the pod cannot start the agent program (no user namespaces), so the pod's agent step, which reads this check, refuses plainly; no qualification is offered."""
        namespace, root = self.install_case("jobagent")
        program = Path(self.scratch.name) / "stand-in-agent-job"
        shutil.copyfile(self.STAND_INS / "stand_in_agent", program)
        program.chmod(0o755)
        self.seed_pending_action(namespace, "agent-program")
        done = self.wizard("l-agent", namespace, root, self.answers_file("jobagent-2", namespace, load=True, host_action={"agent_program_source": str(program)}), archive=True, resume=True)
        self.assertIn("The program is stored in the pod.", done.stdout + done.stderr)
        report = json.loads(self.exec_pod(namespace, "forgecommand", "--root", self.ROOT_IN_POD, "--json", "doctor", "--prerequisites", "--agent-program", self.PROGRAM_IN_POD, check=False).stdout)
        found = next(item for item in report["checks"] if item["check_id"] == "prerequisites.agent_program")
        self.save("l-job/doctor-agent-check.json", json.dumps(found, indent=2))
        self.assertEqual("BLOCKED", found["status"])
        self.assertTrue(found["reason"].startswith("This pod cannot start the agent program."), found["reason"])
        self.assertIs(False, found["evidence"]["agent_sandbox"], found)

    def test_m_the_pods_own_wizard_reaches_complete_with_each_host_action_served(self) -> None:
        """FC-41.4 row 6c: from a fresh pod-profile install the pod's own guided wizard (``forgecommand setup wizard``, ``kubectl exec -it`` under this test's pseudo-terminal) is answered question by
        question to its Complete screen; every host action it stops for is served by the host half (``setup kubernetes --resume``), and the code it shows is used at the stand-in model host.
        The result is then read independently of the wizard's words (forgecommand --json in the pod, kubectl, the stand-in host's worker, ``stat``/``sha256sum``)."""
        address, node_port, gateway = self.node_address(), self.free_node_port(), self.host_gateway()
        namespace, root = self.new_case("wizard")
        choices = {"model_placement": "this-network", "worker_names": address, "worker_node_port": node_port, "check_sandbox": "pod-profile"}
        self.wizard("m-install", namespace, root, self.answers_file("wizard", namespace, load=True, choices=choices, node_profile=True), archive=True)
        self.assert_ready_on_bundle_image(namespace)
        claims_before = {name: self.claim(namespace, name) for name in (STATE_CLAIM, PROJECTS_CLAIM)}
        program = Path(self.scratch.name) / "stand-in-agent-wizard"
        shutil.copyfile(self.STAND_INS / "stand_in_agent", program)
        program.chmod(0o755)
        size, digest = program.stat().st_size, hashlib.sha256(program.read_bytes()).hexdigest()
        source = self.make_repository("wizard", remote="https://git.example.test/example-org/proof-wizard.git")
        host_answers = {"agent-program": {"agent_program_source": str(program)},
                        "import-repository": {"repository_folder": str(source), "repository_visibility": "public", "repository_name": "-", "repository_provider": "gitlab"},
                        "restart": {}}
        advertised, machine, served, endpoint, service = f"{address}:{node_port}", "outside-model-host", "example-model-1", "model-server-1", "model-a"
        model_port = self.start_stub_model_server(served, bind="0.0.0.0", qualifying=True)
        worker_root, worker_env, launcher, worker_python = self.model_host(service, endpoint)
        shown_codes: list[str] = []

        def redact(text: str) -> str:
            for code in shown_codes:
                text = text.replace(code, "[redacted]")
            return text

        def enroll_at_the_model_host(match: re.Match) -> None:
            """The wizard has shown its one-time code: it is used at the stand-in model host as a person would use it, and the host's worker is started."""
            shown_codes.append(match.group(1))
            enrolled = subprocess.run([*launcher, "--json", "enroll", "--controller", advertised, "--code", "-"], input=match.group(1) + "\n", env=worker_env, capture_output=True, text=True, timeout=300)
            self.save("m-wizard/worker-enroll.txt", redact(f"(exit code {enrolled.returncode})\n{enrolled.stdout}\n--- stderr ---\n{enrolled.stderr}"))
            self.assertEqual(0, enrolled.returncode, redact(enrolled.stdout + enrolled.stderr)[-1500:])
            identity = next(item["model_identity"] for item in self.forgecommand_json(namespace, "setup", "endpoint", "list")["endpoints"] if item["endpoint_id"] == endpoint)
            self.start_model_host_worker("m", worker_root, worker_env, launcher, endpoint=endpoint, model_port=model_port, identity=identity, served=served, redact=redact)

        def digits_shown_at_the_model_host(_match: re.Match) -> str:
            """What the person reads off the model host's own screen (the worker's own words), typed into the wizard."""
            said = subprocess.run([worker_python, "-B", "-P", "-c", "from pathlib import Path; from forgecommand.worker.setup import key_check_lines; import sys; print(key_check_lines(Path(sys.argv[1]))[0])",
                                   str(worker_root)], env=worker_env, capture_output=True, text=True, timeout=60).stdout
            found = re.search(r"ends: ([0-9a-f]{8}) ([0-9a-f]{8})", said)
            self.assertIsNotNone(found, said)
            return found.group(1) + found.group(2)

        state = {"restarted": False}
        yes_to = (r"(?:Add this model server|Import this Fleet|Make a one-time code for the machine [^\n]*|Give [^\n]* a telemetry grant for [^\n]*|Record this machine and service[^\n]*|"
                  r"Run the qualification now|Activate Fleet [^\n]*|Register this repository|Start the service|Write these files|Create this folder[^\n]*|Write this file)\? Type yes to [^\n]*: $")
        rules: list[tuple[str, str | Callable[[re.Match], str | None]]] = [
            (r"Here is the one-time code[^\n]*\n(?:[^\n\S]*\n)+\s*(\S+)\n", enroll_at_the_model_host),
            (r"The 16 digits shown at the model host[^\n]*: $", digits_shown_at_the_model_host),
            (r"agent command-line tool you will use[^\n]*: $", ""),
            (r"Keep it, or change it\?[^\n]*: $", "keep"),
            (r"Type change to edit one of these names[^\n]*: $", "keep"),
            (r"Your choice \(1, 2 or 3\)[^\n]*: $", "1"),
            (r"Address of the model server[^\n]*: $", f"http://{gateway}:{model_port}/v1"),
            (r"Type the one address you accept[^\n]*: $", gateway),
            (r"A short name for this model server[^\n]*: $", endpoint),
            (r"Your statement[^\n]*: $", ""),
            (r"Context window in tokens[^\n]*: $", "65536"),
            (r"Most tokens in one reply[^\n]*: $", "4096"),
            (r"developer message role[^\n]*: $", "yes"),
            (r"Which worker roles should [^\n]*\n(?:[^\n]*\n)+?[^\n]*Type the number of your choice \[1\]: $", ""),       # every worker role
            (r"Which model does this server serve[^\n]*: $", served),
            (r"Also use this server for the jobs[^\n]*: $", "no"),
            (r"Add more model servers\?[^\n]*: $", "no"),
            (r"Has the controller pod been restarted[^\n]*: $", lambda _match: "yes" if state["restarted"] else "no"),
            (r"A name for the machine that runs the model server[^\n]*: $", machine),
            (r"The enrolled machine ID that runs the model server[^\n]*: $", machine),
            (yes_to, "yes"),
            (r"(?:\[y/N\]|\(y/N\)) ?$", "y"),
        ]
        seen, stop_watching = self.job_watcher(namespace)
        self.addCleanup(stop_watching)
        served_actions: list[str] = []
        status, text = 1, ""
        try:
            for turn in range(12):
                status, text = self.scripted_dialogue(namespace, ["forgecommand", "setup", "wizard", "--plain", *(["--resume"] if turn else [])], rules, label=f"m-wizard/turn-{turn}", redact=redact)
                if status == 0:
                    break
                pending = json.loads(self.exec_pod(namespace, "forgecommand", "setup", "wizard", "--pending-host-action").stdout)["pending_host_action"]
                self.assertIn(pending, host_answers, f"turn {turn} stopped for {pending!r}: {redact(text)[-1200:]}")
                self.wizard(f"m-wizard/host-{turn}-{pending}", namespace, root, self.answers_file(f"wizard-{turn}", namespace, load=True, choices=choices, host_action=host_answers[pending]), archive=True, resume=True)
                served_actions.append(pending)
                self.exec_pod(namespace, "python", "-c", self.SEED_SCRIPT, "")
                state["restarted"] = state["restarted"] or pending == "restart"
                self.assert_ready_on_bundle_image(namespace)
        finally:
            stop_watching()
        self.assertEqual(0, status, f"the pod's wizard did not complete after {len(served_actions)} host actions {served_actions}: {redact(text)[-1500:]}")
        self.assertIn("Complete", text.splitlines()[-1] if text.strip() else "", redact(text)[-800:])
        self.assertEqual(["agent-program", "import-repository"], [name for name in served_actions if name != "restart"], served_actions)
        # (1) the result, read independently: the program on the volume (stat and sha256sum), the configuration, the repository, the machine, the endpoint, the qualification
        self.save("m-wizard/agent-stat-sha.txt", self.inspect_program_in_pod(namespace, size, digest, "after the wizard"))
        configured = json.loads(self.exec_pod(namespace, "cat", f"{self.ROOT_IN_POD}/config/controller.json").stdout).get("omp_executable")
        self.assertEqual(self.PROGRAM_IN_POD, configured)
        repositories = json.dumps(self.forgecommand_json(namespace, "repo", "list"))
        self.save("m-wizard/repo-list.json", repositories)
        self.assertIn("proof-wizard", repositories)
        enrolled = self.forgecommand_json(namespace, "machine", "show", "--machine-id", machine)["enrollment"]
        self.save("m-wizard/machine-show.json", json.dumps(enrolled, indent=2, default=str))
        self.assertIn(enrolled["state"], ("QUARANTINED", "APPROVED"))
        self.assertEqual(endpoint, enrolled["telemetry_grant"]["endpoint_id"])
        self.assertTrue(any(item.get("endpoint") == endpoint for item in enrolled.get("services") or []), enrolled)
        listed = {item["endpoint_id"]: item for item in self.forgecommand_json(namespace, "setup", "endpoint", "list")["endpoints"]}
        self.save("m-wizard/endpoint-list.json", json.dumps(listed, indent=2, default=str))
        self.assertIn(endpoint, listed)
        fleets = self.forgecommand_json(namespace, "fleet", "list")
        self.save("m-wizard/fleet-list.json", json.dumps(fleets, indent=2, default=str))
        fleet = fleets["fleets"][0]["fleet_id"]
        listing = self.forgecommand_json(namespace, "qualification", "list", "--fleet-id", fleet)
        self.save("m-wizard/qualification-list.json", json.dumps(listing, indent=2, default=str))
        self.assertIn("PASS", json.dumps(listing))
        self.assertIn("implementation", json.dumps(listing))
        doctor = json.loads(self.exec_pod(namespace, "forgecommand", "--root", self.ROOT_IN_POD, "--json", "doctor", "--prerequisites", "--agent-program", self.PROGRAM_IN_POD, check=False).stdout)
        self.assertEqual("HEALTHY", next(item for item in doctor["checks"] if item["check_id"] == "prerequisites.agent_program")["status"])
        # (2) the cluster's own account (kubectl): no check Job ever existed, the pod is Ready on the bundle's image, the volumes are the same volumes
        self.save("m-wizard/jobs-seen.json", json.dumps(seen, indent=2, default=str))
        self.assertEqual({}, seen, "a check Job was created: the checks did not run in the pod")
        self.assertEqual([], json.loads(self.kubectl("-n", namespace, "get", "events", "--field-selector", "involvedObject.kind=Job", "-o", "json").stdout)["items"])
        self.assertEqual([], json.loads(self.kubectl("-n", namespace, "get", "jobs", "-o", "json").stdout)["items"])
        self.assert_ready_on_bundle_image(namespace)
        self.assertEqual(claims_before, {name: self.claim(namespace, name) for name in (STATE_CLAIM, PROJECTS_CLAIM)}, "the claims are unchanged")
        self.save("m-wizard/node-after.txt", self.node_evidence("after the wizard"))
        deletes = self.assert_nothing_removed_in(namespace)
        self.assertTrue(all(f"pod/{DEFAULT_RELEASE}-import" in argv for argv in deletes), f"the only thing the host actions removed is the import-repository helper pod: {deletes}")

    # ------------------------------------------------------------------ FC-41.4b4c: the guide's Backup and Restore commands, run as written, against a wizard release
    GUIDE = SOURCE / "docs" / "guides" / "install-kubernetes.md"
    RUNTIME_PATHS = ("state/machine-ca", "state/credential-key", "state/oidc", "state/backup-hmac.key", "documents", "requests", "skills", "folder-copies")
    SNAPSHOT_SCRIPT = r"""
import hashlib, json, os, stat, sys
base, found = sys.argv[1], {}
for item in sys.argv[2:]:
    top = os.path.join(base, item)
    walk = [top] if os.path.isfile(top) else [os.path.join(folder, name) for folder, folders, files in os.walk(top) for name in folders + files] + [top]
    for path in walk:
        if os.path.exists(path):
            info = os.stat(path)
            body = hashlib.sha256(open(path, "rb").read()).hexdigest() if os.path.isfile(path) else "-"
            found[os.path.relpath(path, base)] = [oct(stat.S_IMODE(info.st_mode)), info.st_uid, body]
print(json.dumps(found, sort_keys=True))
"""

    SEED_FILE_SCRIPT = "import os, sys; os.makedirs(os.path.dirname(sys.argv[1]), mode=0o700, exist_ok=True); open(os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT, 0o600), 'w').write(sys.argv[2])"

    def guide_block(self, start: str, end: str, contains: str, *, nth: int = 0, count: int = 1) -> str:
        """The fenced ``bash`` block of the guide's section (from the ``start`` heading to the ``end`` heading) that contains ``contains`` (``nth`` of the ``count`` there must be)."""
        text = self.GUIDE.read_text(encoding="utf-8")
        section = text[text.index(start):text.index(end, text.index(start))]
        found = [block for block in re.findall(r"```bash\n(.*?)```", section, re.DOTALL) if contains in block]
        self.assertEqual(count, len(found), f"the guide's {start!r} section has {len(found)} blocks with {contains!r}")
        return found[nth]

    def run_guide(self, label: str, namespace: str, home: Path, block: str, prelude: list[str], *, values: dict[str, str] | None = None, keep: bool = False,
                  timeout: int = 600) -> subprocess.CompletedProcess:
        """A block of the guide run exactly as a person pastes it (``bash``, in the folder that holds ``deploy/helm/forgecommand``, stdin not a terminal).  ``values`` replaces the example
        values of the shell variables the guide tells the reader to set (the one allowed difference); ``keep`` makes the block part of what the later blocks start with, as one shell session would."""
        for name, value in (values or {}).items():
            block, count = re.subn(rf"^{name}=.*$", lambda _match, name=name, value=value: f'{name}="{value}"', block, flags=re.MULTILINE)
            self.assertEqual(1, count, f"the guide's block does not set {name}")
        script = "\n".join(["set -euo pipefail", *prelude, block])
        env = {"PATH": self.env["PATH"].split(os.pathsep, 1)[1], "HOME": self.env["HOME"], "KUBECONFIG": self.kubeconfig, "NAMESPACE": namespace, "LANG": "C.UTF-8"}
        done = subprocess.run(["bash", "-c", script], cwd=home, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=timeout)
        self.save(f"n-guide/{label}.txt", f"$ {block}\n(exit code {done.returncode})\n\n{done.stdout}\n--- stderr ---\n{done.stderr}")
        self.assertEqual(0, done.returncode, f"{label}: {done.stdout[-1500:]}\n{done.stderr[-1500:]}")
        if keep:
            prelude.append(block)
        return done

    @staticmethod
    def first_json(text: str) -> dict:
        start = text.index("{")
        return json.JSONDecoder().raw_decode(text[start:])[0]

    def runtime_snapshot(self, namespace: str, pod: str) -> dict[str, list]:
        done = self.kubectl("exec", "-n", namespace, pod, "-c", "forgecommand", "--", "python", "-c", self.SNAPSHOT_SCRIPT, f"{self.ROOT_IN_POD}/.runtime", *self.RUNTIME_PATHS)
        return json.loads(done.stdout)

    @unittest.skip("the long Kubernetes guide this test ran block by block is removed; the served guide's restore blocks hold placeholders and its one-command restore is the wizard's own, so the block-by-block run needs a new design")
    def test_n_the_guides_restore_steps_one_to_three_bring_a_wizard_release_back_on_a_fresh_volume(self) -> None:
        """FC-41.4b4c (G3): a release the setup wizard made gets known data (a registered repository, files under the runtime folders the guide names), the guide's Manual Backup is run, and
        the guide's Restore (before-you-start, steps 1, 2 and 3) is run command by command, as written; the restored controller must be healthy, emergency-stopped until cleared, and hold the data."""
        namespace, root = self.install_case("restore")
        home = Path(self.scratch.name) / "guide-home"
        (home / "deploy" / "helm").mkdir(parents=True)
        (home / "deploy" / "helm" / "forgecommand").symlink_to(SOURCE / "deploy" / "helm" / "forgecommand")
        prelude: list[str] = []
        # the known data
        source = self.make_repository("restore", remote="https://git.example.test/example-org/proof-restore.git")
        self.seed_pending_action(namespace, "import-repository")
        answers = {"repository_folder": str(source), "repository_visibility": "public", "repository_name": "-", "repository_provider": "gitlab"}
        self.wizard("n-import", namespace, root, self.answers_file("restore-2", namespace, load=True, host_action=answers), archive=True, resume=True)
        self.assert_ready_on_bundle_image(namespace)
        # the two keys a backup never holds: made by the product's own code (the controller key on first need; the machine authority when a machine code is made)
        self.exec_pod(namespace, "python", "-c", "from forgecommand.credentials import ControllerKey; ControllerKey('/var/lib/forgecommand/.runtime/state').load(create=True)")
        self.forgecommand_json(namespace, "machine", "code", "create", "--machine-id", "restore-proof-machine")
        self.save("n-guide/tree-before-seeding.txt", self.exec_pod(namespace, "find", self.ROOT_IN_POD, "-maxdepth", "4", "-not", "-path", "*/.git/*", "-not", "-path", "*/logs/*").stdout)
        for item in ("documents/proof-n.txt", "requests/proof-n.txt", "skills/proof-n.txt", "folder-copies/proof-n.txt"):
            self.exec_pod(namespace, "python", "-c", self.SEED_FILE_SCRIPT, f"{self.ROOT_IN_POD}/.runtime/{item}", f"known data {item}\n")
        repositories = json.dumps(self.forgecommand_json(namespace, "repo", "list"), sort_keys=True)
        self.assertIn("example-org/proof-restore", repositories)
        schema_before = self.forgecommand_json(namespace, "status")["database_schema_version"]
        state_before = self.claim(namespace, STATE_CLAIM)
        before = self.runtime_snapshot(namespace, POD)
        self.save("n-guide/snapshot-before.json", json.dumps(before, indent=2))
        self.assertIn("state/credential-key", before)
        self.assertIn("state/machine-ca", before)
        self.assertIn("documents/proof-n.txt", before)
        checkout_before = self.exec_pod(namespace, "find", "/var/lib/forgecommand-projects", "-maxdepth", "4", "-name", ".git").stdout.split()
        self.assertEqual(1, len(checkout_before), checkout_before)
        # Manual Backup
        created = self.run_guide("1-backup-create", namespace, home, self.guide_block("### Manual Backup", "### Automated Backup", "backup create"), prelude)
        made = self.first_json(created.stdout)
        recorded = {"BACKUP_PATH": str(made["backup"]).removeprefix(self.ROOT_IN_POD + "/"), "DB_SHA256": str(made["database_sha256"])}
        record = self.guide_block("### Manual Backup", "### Automated Backup", "BACKUP_PATH=")
        self.run_guide("2-backup-values", namespace, home, record, prelude, values=recorded, keep=True)
        self.run_guide("3-backup-verify", namespace, home, self.guide_block("### Manual Backup", "### Automated Backup", "backup verify"), prelude)
        self.run_guide("4-backup-copy", namespace, home, self.guide_block("### Manual Backup", "### Automated Backup", "kubectl -n \"$NAMESPACE\" cp"), prelude)
        self.assertTrue((home / "forgecommand-backup" / "manifest.json").is_file() or any((home / "forgecommand-backup").iterdir()))
        # Restore: before you start
        restore = ("### Restore\n", "#### Authentication Warning")
        self.run_guide("5-image", namespace, home, self.guide_block(*restore, "IMAGE=$("), prelude, keep=True)
        self.run_guide("6-stop", namespace, home, self.guide_block(*restore, "--replicas=0", count=2), prelude)
        self.assertEqual(("0", "0"), self.replicas(namespace))
        self.run_guide("7-claim", namespace, home, self.guide_block(*restore, "kind: PersistentVolumeClaim"), prelude)
        restored_uid = self.claim(namespace, "state-forgecommand-restored-0")["uid"]
        # 1. Plan
        planned = self.run_guide("8-plan", namespace, home, self.guide_block(*restore, "restore plan"), prelude)
        plan = self.first_json(planned.stdout)
        self.assertTrue(plan["starts_emergency_stopped"])
        self.assertEqual(recorded["DB_SHA256"], plan["database_sha256"])
        # 2. Restore Job
        self.run_guide("9-job", namespace, home, self.guide_block(*restore, "restore.enabled=true"), prelude, values={"PLAN_DIGEST": plan["plan_digest"]})
        self.run_guide("9b-stop-again", namespace, home, self.guide_block(*restore, "--replicas=0", nth=1, count=2), prelude)
        self.assertEqual(("0", "0"), self.replicas(namespace))
        self.run_guide("10-job-wait", namespace, home, self.guide_block(*restore, "condition=complete"), prelude)
        self.run_guide("11-job-log", namespace, home, self.guide_block(*restore, "logs job/forgecommand-restore"), prelude)
        # 3. The new release
        self.run_guide("12-copy", namespace, home, self.guide_block(*restore, "copy-state"), prelude)
        self.run_guide("13-install", namespace, home, self.guide_block(*restore, "helm install forgecommand-restored"), prelude, timeout=900)
        self.assertEqual(0o600, stat.S_IMODE((home / "restored-values.yaml").stat().st_mode))
        self.kubectl("-n", namespace, "wait", "--for=condition=Ready", "pod/forgecommand-restored-0", "--timeout=300s", timeout=330)

        def in_restored(*argv: str) -> subprocess.CompletedProcess:
            return self.kubectl("exec", "-n", namespace, "forgecommand-restored-0", "-c", "forgecommand", "--", *argv)

        # the restored controller: healthy, on the old schema, emergency-stopped (read before the guide's clear command), the connection to the restored claim is the claim's own name
        health = in_restored("forgecommand", "--root", self.ROOT_IN_POD, "health", "--probe", "--require-controller").stdout
        self.assertIn(f"schema {schema_before}", health)
        status = self.first_json(self.run_guide("14-status", namespace, home, self.guide_block(*restore, "--json status"), prelude).stdout)
        self.save("n-guide/status-restored.json", json.dumps(status, indent=2, default=str))
        self.assertEqual((schema_before, "ok", True), (status["database_schema_version"], status["database_integrity"], status["emergency_stop"]))
        pod = json.loads(self.kubectl("-n", namespace, "get", "pod", "forgecommand-restored-0", "-o", "json").stdout)
        self.assertEqual({"state-forgecommand-restored-0", PROJECTS_CLAIM}, {item["persistentVolumeClaim"]["claimName"] for item in pod["spec"]["volumes"] if "persistentVolumeClaim" in item})
        self.assertEqual(restored_uid, self.claim(namespace, "state-forgecommand-restored-0")["uid"], "the restored claim was adopted, not replaced")
        self.assertEqual(self.release["image_digest"], next(item for item in pod["status"]["containerStatuses"] if item["name"] == "forgecommand")["imageID"].rsplit("@", 1)[1])
        # clear the stop with the guide's own line
        self.run_guide("15-clear", namespace, home, self.guide_block(*restore, "clear-emergency-stop"), prelude)
        cleared = json.loads(in_restored("forgecommand", "--root", self.ROOT_IN_POD, "--json", "status").stdout)
        self.assertEqual(False, cleared["emergency_stop"])
        # the known data came back: the registered repository (database, from the backup), its checkout (the old projects claim), and the files copied by hand, with their modes
        self.assertEqual(repositories, json.dumps(json.loads(in_restored("forgecommand", "--root", self.ROOT_IN_POD, "--json", "repo", "list").stdout), sort_keys=True))
        checkout_after = in_restored("find", "/var/lib/forgecommand-projects", "-maxdepth", "4", "-name", ".git").stdout.split()
        self.assertEqual(checkout_before, checkout_after)
        done = self.kubectl("exec", "-n", namespace, "forgecommand-restored-0", "-c", "forgecommand", "--", "python", "-c", self.SNAPSHOT_SCRIPT, f"{self.ROOT_IN_POD}/.runtime", *self.RUNTIME_PATHS)
        after = json.loads(done.stdout)
        self.save("n-guide/snapshot-after.json", json.dumps(after, indent=2))
        self.assertEqual(before, after, "the files and folders copied by hand are the same (modes, owner, content)")
        self.assertEqual(("0o600", "0o700"), (after["state/credential-key"][0], after["state/machine-ca"][0]))
        listed = self.run_guide("14b-private", namespace, home, self.guide_block(*restore, "ls -ld"), prelude).stdout.splitlines()
        self.assertEqual({"state/machine-ca": "drwx------", "state/credential-key": "-rw-------"}, {line.split()[-1].split(".runtime/")[1]: line.split()[0] for line in listed if ".runtime/" in line})
        # the old release and its claims were left as they were: stopped, not deleted
        self.assertEqual(("0", "0"), self.replicas(namespace))
        self.assertEqual(state_before, self.claim(namespace, STATE_CLAIM))
        self.assertEqual(self.release["image_digest"], json.loads(self.kubectl("-n", namespace, "get", "statefulset", "forgecommand-restored", "-o", "json").stdout)["spec"]["template"]["spec"]["containers"][0]["image"].rsplit("@", 1)[1])

    @classmethod
    def apply(cls, manifest: dict) -> None:
        completed = subprocess.run(["kubectl", "--kubeconfig", cls.kubeconfig, "apply", "-f", "-"], input=json.dumps(manifest), capture_output=True, text=True, timeout=120,
                                   env={**os.environ, "PATH": cls.env["PATH"].split(os.pathsep, 1)[1]})
        assert completed.returncode == 0, completed.stderr[-800:]


if __name__ == "__main__":
    unittest.main()
