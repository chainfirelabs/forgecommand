"""RC-F3 pod proof: a pod reads a file of a shared-folder copy through GrantReader from a memory volume, and is refused for a path with .. and for a link.

What this module proves: a bare pod builds its own copy of a folder on a memory volume and reads it through GrantReader.  It is not the managed pod path (no controller, no token, no user
namespace); the managed path is proved in tests/test_rc_s5_skills_pod_proof.py.

Two parts.  The in-process part always runs: GrantReader against a real directory in the test process.  The pod part needs docker, kind, kubectl and a local forgecommand image
(FORGECOMMAND_RCF3_IMAGE, default forgecommand:dep-apply-2); it creates one cluster named fc-rcf3-proof and deletes only that cluster afterwards.  It skips with a reason that names which
tool or image is absent.  The pod asks for no user namespace, so a node that cannot run user-namespace pods (a known limit of the S5 proof's cluster, not of the product) does not stop it;
when the cluster cannot run the pod for any other reason, it fails with the cluster's own error text.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from forgecommand import directory_grants as grants
from tests.test_kind_cluster import tool

CLUSTER = "fc-rcf3-proof"
IMAGE = os.environ.get("FORGECOMMAND_RCF3_IMAGE", "forgecommand:dep-apply-2")
TEXT = "hello from the shared folder copy\n"

# What the pod runs: it builds the copy on the memory volume, then reads through GrantReader and prints one JSON line.
POD_SCRIPT = (
    "import json, os\n"
    "from forgecommand import directory_grants as g\n"
    "root = '/copy'\n"
    "os.makedirs(root + '/sub', exist_ok=True)\n"
    "open(root + '/sub/note.txt', 'w').write(" + repr(TEXT) + ")\n"
    "open(root + '/outside.txt', 'w').write('outside')\n"
    "os.symlink('/copy/outside.txt', root + '/sub/link.txt')\n"
    "st = os.stat(root)\n"
    "reader = g.GrantReader([g.GrantMount('g1', root, '/grants/1', st.st_dev, st.st_ino)])\n"
    "out = {}\n"
    "def attempt(name, path):\n"
    "    try:\n"
    "        out[name] = ['read', reader.read_text(path)]\n"
    "    except g.DirectoryGrantError as exc:\n"
    "        out[name] = ['refused', str(exc)]\n"
    "attempt('plain', '/grants/1/sub/note.txt')\n"
    "attempt('dotdot', '/grants/1/sub/../outside.txt')\n"
    "attempt('link', '/grants/1/sub/link.txt')\n"
    "out['tmpfs'] = any(line.split()[1] == '/copy' and line.split()[2] == 'tmpfs' for line in open('/proc/mounts'))\n"
    "print('RESULT ' + json.dumps(out))\n"
)


def _have(name: str) -> bool:
    return shutil.which(name) is not None or Path(tool(name)).is_file() and os.access(tool(name), os.X_OK)


def _image_present() -> bool:
    if not _have("docker"):
        return False
    return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0


class ReaderOnARealFolderTests(unittest.TestCase):
    """The same three outcomes in the test process, on a real directory."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "copy"
        (self.root / "sub").mkdir(parents=True)
        (self.root / "sub" / "note.txt").write_text(TEXT)
        (self.root / "outside.txt").write_text("outside")
        os.symlink(self.root / "outside.txt", self.root / "sub" / "link.txt")
        status = os.stat(self.root)
        self.reader = grants.GrantReader([grants.GrantMount("g1", str(self.root), "/grants/1", status.st_dev, status.st_ino)])

    def test_a_plain_file_is_read(self) -> None:
        self.assertEqual(self.reader.read_text("/grants/1/sub/note.txt"), TEXT)

    def test_a_path_with_dotdot_is_refused(self) -> None:
        with self.assertRaises(grants.DirectoryGrantError):
            self.reader.read_text("/grants/1/sub/../outside.txt")

    def test_a_link_is_refused(self) -> None:
        with self.assertRaises(grants.DirectoryGrantError):
            self.reader.read_text("/grants/1/sub/link.txt")

    def test_a_link_in_the_middle_of_the_path_is_refused(self) -> None:
        os.symlink(self.root / "sub", self.root / "dirlink")
        with self.assertRaises(grants.DirectoryGrantError):
            self.reader.read_text("/grants/1/dirlink/note.txt")


_ABSENT_TOOLS = [name for name in ("kind", "kubectl", "docker") if not _have(name)]
TOOLS_SKIP_REASON = ("the pod proof is skipped: " + (" and ".join(_ABSENT_TOOLS) if _ABSENT_TOOLS else "no tool") +
                     " not found (kind, kubectl and docker are all needed)")
IMAGE_SKIP_REASON = f"the pod proof is skipped: the local image {IMAGE} is absent (set FORGECOMMAND_RCF3_IMAGE to a present local image; this test never builds or pulls one)"


@unittest.skipUnless(_have("kind") and _have("kubectl") and _have("docker"), TOOLS_SKIP_REASON)
@unittest.skipUnless(_image_present(), IMAGE_SKIP_REASON)
class PodReadsTheCopyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.kubeconfig = str(Path(scratch.name) / "kubeconfig")
        cls.addClassCleanup(cls.delete_cluster)
        done = subprocess.run([tool("kind"), "create", "cluster", "--name", CLUSTER, "--kubeconfig", cls.kubeconfig, "--wait", "180s"], capture_output=True, text=True, timeout=900)
        assert done.returncode == 0, done.stderr[-2000:]
        done = subprocess.run([tool("kind"), "load", "docker-image", IMAGE, "--name", CLUSTER], capture_output=True, text=True, timeout=600)
        assert done.returncode == 0, done.stderr[-2000:]

    @classmethod
    def delete_cluster(cls) -> None:
        subprocess.run([tool("kind"), "delete", "cluster", "--name", CLUSTER], capture_output=True, text=True, timeout=300)

    def kubectl(self, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
        return subprocess.run([tool("kubectl"), "--kubeconfig", self.kubeconfig, *args], capture_output=True, text=True, timeout=timeout)

    def test_the_pod_reads_the_copy_and_is_refused_for_dotdot_and_a_link(self) -> None:
        manifest = {
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "rcf3-reader"},
            "spec": {"restartPolicy": "Never",
                     "containers": [{"name": "reader", "image": IMAGE, "imagePullPolicy": "Never", "command": ["python3", "-c", POD_SCRIPT],
                                     "volumeMounts": [{"name": "copy", "mountPath": "/copy"}]}],
                     "volumes": [{"name": "copy", "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}}]},
        }
        done = subprocess.run([tool("kubectl"), "--kubeconfig", self.kubeconfig, "apply", "-f", "-"], input=json.dumps(manifest), capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr[-1500:])
        phase = ""
        for _ in range(60):
            phase = self.kubectl("get", "pod", "rcf3-reader", "-o", "jsonpath={.status.phase}").stdout
            if phase in {"Succeeded", "Failed"}:
                break
            time.sleep(2)
        logs = self.kubectl("logs", "rcf3-reader").stdout
        self.assertEqual(phase, "Succeeded", self.kubectl("describe", "pod", "rcf3-reader").stdout[-2500:] + logs[-1500:])
        line = next(item for item in logs.splitlines() if item.startswith("RESULT "))
        result = json.loads(line[len("RESULT "):])
        self.assertTrue(result["tmpfs"], "the copy was not on a memory volume")
        self.assertEqual(result["plain"], ["read", TEXT])
        self.assertEqual(result["dotdot"][0], "refused")
        self.assertEqual(result["link"][0], "refused")


if __name__ == "__main__":
    unittest.main()
