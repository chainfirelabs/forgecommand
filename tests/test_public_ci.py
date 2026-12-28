"""The public CI workflow and the contributor guide (FC-38.3)."""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from forgecommand import runner_dirs

SOURCE = Path(__file__).resolve().parents[1]
WORKFLOW = SOURCE / ".github" / "workflows" / "ci.yml"
# Stands in for scripts/run_tests_parallel.py: it records what gate.sh handed to the tests.
FAKE_RUNNER = """import json, os, pathlib, subprocess, sys, tempfile
folder = tempfile.mkdtemp()
root = str(pathlib.Path(__file__).resolve().parents[1])
status = subprocess.run(["git", "-C", root, "status", "--porcelain", "--untracked-files=all", "--", ".pytest_cache"], capture_output=True, text=True)
inside = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=folder, capture_output=True)
seen = {"argv": sys.argv[1:], "TMPDIR": os.environ.get("TMPDIR", ""), "ceiling": os.environ.get("GIT_CEILING_DIRECTORIES", ""),
        "folder": folder, "untracked": status.stdout, "git_in_tmp": inside.returncode}
pathlib.Path(os.environ["GATE_SEEN"]).write_text(json.dumps(seen))
"""


class PublicCiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text()

    def test_runs_on_pull_requests(self) -> None:
        self.assertRegex(self.text, r"(?m)^on:\n(?:  .*\n)*?  pull_request:")

    def test_token_is_read_only(self) -> None:
        match = re.search(r"(?m)^permissions:\n((?:[ ]+.*\n)+)", self.text)
        self.assertIsNotNone(match)
        self.assertEqual(["contents: read"], [line.strip() for line in match.group(1).splitlines()])
        self.assertEqual(1, len(re.findall(r"(?m)^\s*permissions:", self.text)))

    def test_no_secrets(self) -> None:
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("pull_request_target", self.text)

    def test_every_action_is_pinned_to_a_commit(self) -> None:
        uses = re.findall(r"(?m)^\s*(?:-\s+)?uses:\s*(\S+)", self.text)
        self.assertTrue(uses)
        for ref in uses:
            self.assertRegex(ref, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", ref)

    def test_checkout_keeps_no_credentials(self) -> None:
        self.assertIn("persist-credentials: false", self.text)

    def test_runs_the_gate_under_a_memory_cap(self) -> None:
        self.assertRegex(self.text, r"prlimit --as=\d+ timeout \d+ bash scripts/ci/gate\.sh")
        self.assertTrue((SOURCE / "scripts" / "ci" / "gate.sh").is_file())

    def test_installs_from_source(self) -> None:
        self.assertIn("python -m pip install --disable-pip-version-check .\n", self.text)
        self.assertIn('import forgecommand"', self.text)


class GateScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = (SOURCE / "scripts" / "ci" / "gate.sh").read_text()

    def pin(self) -> dict:
        return json.loads((SOURCE / "scripts" / "ci" / "tool-pins.json").read_text())["tools"]["helm"]

    def test_pins_helm_version(self) -> None:
        # The pin moved from this script into scripts/ci/tool-pins.json, which the scan job shares.
        self.assertRegex(self.pin()["version"], r"^v\d+\.\d+\.\d+$")
        self.assertEqual("v4.3.2", self.pin()["version"])
        self.assertIn("scripts/ci/tool-pins.json", self.text)

    def test_pins_a_sha256(self) -> None:
        self.assertRegex(self.pin()["sha256"], r"^[0-9a-f]{64}$")

    def test_download_url_uses_the_pinned_version(self) -> None:
        self.assertEqual(f"https://get.helm.sh/helm-{self.pin()['version']}-linux-amd64.tar.gz", self.pin()["url"])
        self.assertIn('curl --fail --silent --show-error --location --output "$HELM_DIR/helm.tar.gz" "$HELM_URL"', self.text)

    def test_checksum_is_verified_before_extraction(self) -> None:
        self.assertLess(self.text.index("sha256sum -c"), self.text.index("tar -xzf"))
        self.assertIn("HELM_CHECKSUM_MISMATCH", self.text)

    def test_download_happens_before_the_proxy_is_unset(self) -> None:
        self.assertLess(self.text.index("curl --fail"), self.text.index("unset HTTP_PROXY"))
        self.assertLess(self.text.index("sha256sum -c"), self.text.index("unset HTTP_PROXY"))

    def test_suite_runs_with_require_tools(self) -> None:
        self.assertRegex(self.text, r"run_suite python3 scripts/run_tests_parallel\.py (?:--[a-z-]+ )*--require-tools ")

    def test_unprivileged_run_sees_helm_on_path(self) -> None:
        self.assertIn('env PATH="$PATH"', self.text)


class GateStorageTests(unittest.TestCase):
    """gate.sh keeps test state on the job's build volume, or in the system temporary folder when the runner names none,
    and stops when that folder is on a filesystem ForgeCommand refuses.

    The script runs from a throwaway checkout with every tool that would install or download something replaced by a
    stub on PATH, so nothing is installed and nothing reaches the network.
    """

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory(prefix="gate-")
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name).resolve()
        self.checkout, self.builds, self.bin, self.home = (self.base / name for name in ("co", "builds", "bin", "home"))
        for path in (self.checkout / "scripts" / "ci", self.builds, self.bin, self.home):
            path.mkdir(parents=True)
        for name in ("gate.sh", "tool-pins.json"):
            shutil.copy(SOURCE / "scripts" / "ci" / name, self.checkout / "scripts" / "ci" / name)
        (self.checkout / "scripts" / "run_tests_parallel.py").write_text(FAKE_RUNNER, encoding="utf-8")
        git = ["git", "-C", str(self.checkout), "-c", "user.name=Tester", "-c", "user.email=tester@example.com"]
        for arguments in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-q", "-m", "fixture"]):
            subprocess.run(git + arguments, check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
        self.system_tmp = self.base / "system-tmp"
        self.system_tmp.mkdir()
        self.statted = self.base / "statted"
        self.calls = self.base / "calls"
        self.seen = self.base / "seen.json"
        for name in ("apt-get", "sudo", "curl", "tar", "install", "useradd", "chown", "helm"):
            self.stub(name, f'echo "{name} $*" >> "{self.calls}"')
        self.stub("sha256sum", "cat >/dev/null")
        self.stub("python3", f'case "$1" in\n-m) echo "pip $*" >> "{self.calls}" ;;\n-c) echo "v0 https://example.invalid/helm.tar.gz 00" ;;\n'
                             f'*) exec "{sys.executable}" "$@" ;;\nesac')
        self.filesystem("ext2/ext3")
        self.account(1000)

    def stub(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def filesystem(self, name: str) -> None:
        self.stub("stat", f'for last; do :; done\necho "$last" >> "{self.statted}"\necho \'{name}\'')

    def account(self, uid: int) -> None:
        self.stub("id", f'if [ "$1" = "-u" ]; then echo {uid}; fi')

    def run_gate(self, **extra: str) -> subprocess.CompletedProcess:
        env = {"PATH": os.pathsep.join([str(self.bin), "/usr/bin", "/bin"]), "HOME": str(self.home), "GATE_SEEN": str(self.seen), **extra}
        return subprocess.run(["bash", str(self.checkout / "scripts" / "ci" / "gate.sh")], env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=120, check=False)

    def passed(self, **extra: str) -> subprocess.CompletedProcess:
        done = self.run_gate(**extra)
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        return done

    def root_account(self) -> None:
        self.account(0)
        self.stub("getent", f"echo 'forgecommand-ci:x:999:999::{self.home}:/bin/sh'")
        self.stub("setpriv", f'echo "setpriv $*" >> "{self.calls}"\nwhile [ "${{1#--}}" != "$1" ]; do shift; done\nexec "$@"')

    def builds_of_length(self, length: int) -> Path:
        """An empty build folder whose whole path has ``length`` characters.  It sits directly in /tmp because the
        fixture folder is already too long for that."""
        folder = tempfile.TemporaryDirectory(prefix="g" * (length - len("/tmp/") - 8), dir="/tmp")
        self.addCleanup(folder.cleanup)
        self.assertEqual(length, len(folder.name))
        return Path(folder.name)

    def recorded(self) -> dict:
        return json.loads(self.seen.read_text(encoding="utf-8"))

    def test_a_refused_filesystem_stops_the_gate_before_any_install_or_test(self) -> None:
        for name in ("overlayfs", "tmpfs", "nfs"):
            with self.subTest(filesystem=name):
                self.filesystem(name)
                done = self.run_gate(CI_BUILDS_DIR=str(self.builds))
                self.assertNotEqual(0, done.returncode, done.stdout)
                refusal = [line for line in done.stderr.splitlines() if "by design" in line]
                self.assertEqual(1, len(refusal), done.stderr)
                self.assertIn(f" {name}.", refusal[0])
                self.assertIn("build volume on ext4, XFS or Btrfs", refusal[0])
                self.assertFalse(self.calls.exists(), "a tool ran before the refusal")
                self.assertFalse(self.seen.exists(), "the tests ran")
                self.assertEqual([], list(self.builds.iterdir()))

    def test_the_names_stat_prints_for_the_accepted_filesystems_pass(self) -> None:
        for name in ("ext2/ext3", "xfs", "btrfs"):
            with self.subTest(filesystem=name):
                self.filesystem(name)
                self.assertIn(f"filesystem type: {name}", self.passed(CI_BUILDS_DIR=str(self.builds)).stdout)

    def test_the_tests_get_a_short_temporary_folder_on_the_build_volume(self) -> None:
        self.passed(CI_BUILDS_DIR=str(self.builds))
        seen = self.recorded()
        self.assertTrue(seen["TMPDIR"].startswith(f"{self.builds}/"), seen["TMPDIR"])
        self.assertTrue(seen["folder"].startswith(seen["TMPDIR"] + os.sep), seen["folder"])
        self.assertLessEqual(len(seen["TMPDIR"]) - len(str(self.builds)), 16, "socket paths under it must stay short")
        self.assertIn("--module-home", seen["argv"])
        self.assertEqual([], list(self.builds.iterdir()), "the folder is removed when the gate ends")

    def test_a_root_job_hands_the_folder_and_tmpdir_to_the_unprivileged_account(self) -> None:
        self.root_account()
        self.passed(CI_BUILDS_DIR=str(self.builds))
        tmpdir = self.recorded()["TMPDIR"]
        calls = self.calls.read_text(encoding="utf-8")
        self.assertRegex(calls, rf"(?m)^chown -R forgecommand-ci:forgecommand-ci {re.escape(tmpdir)}$")
        self.assertRegex(calls, rf"(?m)^setpriv .* TMPDIR={re.escape(tmpdir)} ")

    def test_the_unprivileged_account_and_the_helm_folder_come_from_named_variables(self) -> None:
        self.root_account()
        self.passed(CI_BUILDS_DIR=str(self.builds), FORGECOMMAND_CI_USER="example-user", FORGECOMMAND_HELM_INSTALL_DIR="/srv/example/bin")
        tmpdir = self.recorded()["TMPDIR"]
        calls = self.calls.read_text(encoding="utf-8")
        self.assertRegex(calls, rf"(?m)^chown -R example-user:example-user {re.escape(tmpdir)}$")
        self.assertRegex(calls, r"(?m)^install -m 0755 \S+/linux-amd64/helm /srv/example/bin/helm$")
        self.assertNotIn("/usr/local/bin/helm", calls)
        self.assertNotIn("forgecommand-ci", calls)

    def test_the_variables_default_to_the_shipped_account_and_helm_folder(self) -> None:
        self.root_account()
        self.passed(CI_BUILDS_DIR=str(self.builds))
        calls = self.calls.read_text(encoding="utf-8")
        self.assertRegex(calls, r"(?m)^install -m 0755 \S+/linux-amd64/helm /usr/local/bin/helm$")
        self.assertIn("forgecommand-ci", calls)

    def test_without_a_builds_folder_the_temporary_folder_is_made_in_the_system_temporary_folder(self) -> None:
        self.passed(TMPDIR=str(self.system_tmp))
        seen = self.recorded()
        self.assertEqual(str(self.system_tmp), os.path.dirname(seen["TMPDIR"]))
        self.assertRegex(os.path.basename(seen["TMPDIR"]), r"^fc\.\w{6}$")
        self.assertEqual([seen["TMPDIR"]], self.statted.read_text(encoding="utf-8").splitlines(), "its filesystem is checked")
        self.assertTrue(seen["folder"].startswith(seen["TMPDIR"] + os.sep), seen["folder"])
        self.assertFalse((self.checkout / ".pytest_cache").exists(), "nothing is made under the checkout")
        self.assertEqual("", seen["ceiling"])
        self.assertNotEqual(0, seen["git_in_tmp"], "a folder under TMPDIR must not look like part of the checkout")
        self.assertIn("--module-home", seen["argv"])
        self.assertEqual([], list(self.system_tmp.iterdir()), "only the folder the gate made is removed")

    def test_a_refused_system_temporary_folder_stops_the_gate_before_any_install_or_test(self) -> None:
        self.filesystem("overlayfs")
        done = self.run_gate(TMPDIR=str(self.system_tmp))
        self.assertNotEqual(0, done.returncode, done.stdout)
        refusal = [line for line in done.stderr.splitlines() if "by design" in line]
        self.assertEqual(1, len(refusal), done.stderr)
        self.assertIn(" overlayfs.", refusal[0])
        self.assertIn("build volume on ext4, XFS or Btrfs", refusal[0])
        self.assertEqual(str(self.system_tmp), os.path.dirname(self.statted.read_text(encoding="utf-8").strip()))
        self.assertFalse(self.calls.exists(), "a tool ran before the refusal")
        self.assertFalse(self.seen.exists(), "the tests ran")
        self.assertFalse((self.checkout / ".pytest_cache").exists())
        self.assertEqual([], list(self.system_tmp.iterdir()))

    def test_a_root_job_never_hands_over_the_system_temporary_folder_itself(self) -> None:
        self.root_account()
        self.passed(TMPDIR=str(self.system_tmp))
        tmpdir = self.recorded()["TMPDIR"]
        calls = self.calls.read_text(encoding="utf-8")
        self.assertRegex(calls, rf"(?m)^chown -R forgecommand-ci:forgecommand-ci {re.escape(tmpdir)}$")
        self.assertNotRegex(calls, rf"(?m)^chown .* {re.escape(str(self.system_tmp))}/?$")
        self.assertTrue(self.system_tmp.is_dir())

    def test_a_builds_folder_that_cannot_be_used_leaves_an_ignored_folder_in_the_checkout(self) -> None:
        self.passed(CI_BUILDS_DIR=str(self.base / "absent"), TMPDIR=str(self.system_tmp))
        seen = self.recorded()
        self.assertTrue(seen["TMPDIR"].startswith(f"{self.checkout}/.pytest_cache/"), seen["TMPDIR"])
        self.assertEqual(str(self.checkout / ".pytest_cache"), seen["ceiling"])
        self.assertEqual("", seen["untracked"], "git must not see the temporary folder")
        self.assertNotEqual(0, seen["git_in_tmp"], "a folder under TMPDIR must not look like part of the checkout")

    def test_only_a_builds_folder_too_long_for_sockets_is_warned_about(self) -> None:
        # The longest socket path tests/test_runner_dirs.py makes: its temporary folder, its stand-in for /tmp,
        # the per-user namespace for a four-digit user id, its runner and the longest socket name.
        namespace = f"{runner_dirs.TMP_PREFIX}1000-{runner_dirs.namespace_for('x')}"
        below = os.path.join("/tmpXXXXXXXX", "tmp", namespace, "runner-attempt-t1", max(runner_dirs.SOCKET_NAMES, key=len))
        longest = runner_dirs.SUN_PATH_LIMIT - len(below)
        for length, warned in ((longest, False), (longest + 1, True)):
            with self.subTest(length=length):
                builds = self.builds_of_length(length - len("/fc.XXXXXX"))
                done = self.passed(CI_BUILDS_DIR=str(builds))
                self.assertEqual(length, len(self.recorded()["TMPDIR"]))
                warnings = [line for line in done.stderr.splitlines() if "warning" in line]
                self.assertEqual(int(warned), len(warnings), done.stderr)
                if warned:
                    self.assertIn(f" {length} characters", warnings[0])
                    self.assertIn("socket tests may fail", warnings[0])


class ContributingTests(unittest.TestCase):
    def test_guide_names_licence_and_sign_off(self) -> None:
        text = (SOURCE / "CONTRIBUTING.md").read_text()
        for needle in ("Developer Certificate of Origin", "Version 1.1", "Signed-off-by", "git commit -s", "Apache License 2.0",
                       "docs/testing/README.md", "(d) I understand and agree that this project and the contribution"):
            self.assertIn(needle, text)
        self.assertTrue((SOURCE / "LICENSE").is_file())


if __name__ == "__main__":
    unittest.main()
