"""FC-41.2b, thinned by FC-INST-PY-b: the bash level of the product's own ``install.sh``, a T3 smoke.

Everything runs in scratch HOME and XDG folders and offline.  The bundle is built in the test with a stub ``forgecommand`` wheel whose
console script prints the arguments and the ``PATH`` it was started with.  What the release and bundle checks decide (every refusal of a
tampered or unfit bundle, the Python choice, the reuse test, the source digest) is proved in-process in ``tests/test_install_check.py``;
here only what bash itself does is run:

* argument parsing, ``--help``, and the refusals before any Python is looked for (no Python 3.12: both install commands, nothing written);
* ``scripts/install_check.py`` missing or not a regular file: one refusal, nothing written;
* one refusal of the checker reaches the person's terminal word for word and nothing is written;
* a good bundle makes the environment, records the install, and starts ``forgecommand setup wizard`` from it with its ``bin`` first on ``PATH``,
  passing the arguments after ``--``; a second run reuses the environment;
* ``--worker`` installs into its own folder and starts ``forgecommand-worker setup``.

Stream order is not asserted: the checker's ``info=`` and ``warn=`` lines are read by bash through a pipe and printed after the checker's own
ERROR text may already have reached a shared terminal, so only each stream's content is checked.
"""
from __future__ import annotations

import fcntl
import hashlib
import io
import json
import os
import shutil
import signal
import stat
import subprocess
import tarfile
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "install.sh"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
RELEASE_ID = "forgecommand-0123456"
WHEEL_NAME = "forgecommand-0.0.1-py3-none-any.whl"
TOOLS = ("dirname", "id", "sed", "awk", "grep", "cut", "sort", "comm", "find", "tr", "cat", "head", "uname", "mkdir", "git", "cmp")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_stub_wheel(path: Path) -> None:
    """A wheel with one module and a ``forgecommand`` console script; pip needs no network to install it."""
    dist = "forgecommand-0.0.1.dist-info"
    files = {
        "forgecommand_stub.py": (
            "import os, sys\n\ndef cli():\n    print('STUB-ARGV', *sys.argv[1:])\n    print('STUB-PATH', os.environ['PATH'])\n"
            "    print('STUB-PYTHON', sys.executable)\n    print('STUB-INSTALLER', os.environ.get('FORGECOMMAND_INSTALLER', ''))\n"
            "\n\ndef worker_cli():\n    print('STUB-WORKER-ARGV', *sys.argv[1:])\n    print('STUB-INSTALLER', os.environ.get('FORGECOMMAND_INSTALLER', ''))\n"
        ),
        "forgecommand/__init__.py": "",
        "forgecommand/release_manifest.py": (ROOT / "src/forgecommand/release_manifest.py").read_text(),
        f"{dist}/METADATA": "Metadata-Version: 2.1\nName: forgecommand\nVersion: 0.0.1\n",
        f"{dist}/WHEEL": "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{dist}/entry_points.txt": "[console_scripts]\nforgecommand = forgecommand_stub:cli\nforgecommand-worker = forgecommand_stub:worker_cli\n",
    }
    record = "".join(f"{name},,\n" for name in files) + f"{dist}/RECORD,,\n"
    files[f"{dist}/RECORD"] = record
    with zipfile.ZipFile(path, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)


def build_bundle(directory: Path, python_tags: str | None = None) -> Path:
    wheelhouse = directory / "wheelhouse"
    wheelhouse.mkdir(parents=True)
    wheel = wheelhouse / WHEEL_NAME
    build_stub_wheel(wheel)
    release = (f"bundle_schema=1\nrelease_id={RELEASE_ID}\nsource_commit={COMMIT}\nwheel=wheelhouse/{WHEEL_NAME}\n"
               f"wheel_sha256={sha256(wheel.read_bytes())}\n")
    if python_tags is not None:
        release += f"python_tags={python_tags}\n"
    (directory / "RELEASE").write_text(release)
    sums = f"{sha256(release.encode())}  RELEASE\n{sha256(wheel.read_bytes())}  wheelhouse/{WHEEL_NAME}\n"
    (directory / "SHA256SUMS").write_text(sums)
    return directory


def with_opt_out(args: tuple[str, ...], opt_out: bool) -> list[str]:
    """The installer's arguments, with --no-expected-sha256 added before any `--` when a bundle is given with neither digest option.

    Most tests here install a bundle on purpose and test something other than its digest; the SEC-07 tests pass ``opt_out=False``."""
    words = list(args)
    if not opt_out or "--bundle" not in words or "--expected-sha256" in words or "--no-expected-sha256" in words:
        return words
    end = words.index("--") if "--" in words else len(words)
    return [*words[:end], "--no-expected-sha256", *words[end:]]


IMAGE_DIGEST = "sha256:" + "ab" * 32


def add_container(directory: Path, digest: str = IMAGE_DIGEST) -> None:
    """Add a small OCI-shaped image archive and a chart to a bundle made by build_bundle, with the RELEASE keys, and rewrite SHA256SUMS."""
    (directory / "images").mkdir()
    (directory / "charts").mkdir()
    index = json.dumps({"manifests": [{"digest": IMAGE_DIGEST}]}).encode()
    with tarfile.open(directory / "images/forgecommand_0.0.1.tar", "w") as archive:
        info = tarfile.TarInfo("index.json")
        info.size = len(index)
        archive.addfile(info, io.BytesIO(index))
    (directory / "charts/forgecommand-0.0.1.tgz").write_bytes(b"chart")
    release = (directory / "RELEASE").read_text() + f"image_reference=forgecommand:0.0.1\nimage_digest={digest}\n"
    (directory / "RELEASE").write_text(release)
    names = ["RELEASE", f"wheelhouse/{WHEEL_NAME}", "images/forgecommand_0.0.1.tar", "charts/forgecommand-0.0.1.tgz"]
    (directory / "SHA256SUMS").write_text("".join(f"{sha256((directory / name).read_bytes())}  {name}\n" for name in sorted(names)))


class InstallScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="fc-install-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.bundle = build_bundle(self.tmp / "bundle")

    def environment(self, path: str | None = None) -> dict[str, str]:
        env = {"HOME": str(self.home), "PATH": path if path is not None else os.environ["PATH"], "LANG": "C", "PIP_CONFIG_FILE": os.devnull,
               "PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1",
               # pip probes `rustc --version`; on a machine with a rustup shim that writes settings under HOME, so keep that out of the scratch HOME.
               "RUSTUP_HOME": str(self.tmp / "rustup-home")}
        return env

    def run_script(self, *args: str, path: str | None = None, opt_out: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["/bin/bash", str(SCRIPT), *with_opt_out(args, opt_out)], cwd=self.tmp, env=self.environment(path), capture_output=True, text=True,
                              timeout=240, check=False)

    def written(self) -> list[str]:
        return sorted(str(p.relative_to(self.home)) for p in self.home.rglob("*"))

    def release_dir(self) -> Path:
        return self.home / ".local/share/forgecommand" / RELEASE_ID


    # ------------------------------------------------------------------ the script itself
    def test_script_is_executable_bash_and_help_runs(self) -> None:
        self.assertTrue(os.stat(SCRIPT).st_mode & stat.S_IXUSR)
        self.assertEqual(SCRIPT.read_text().splitlines()[0], "#!/usr/bin/env bash")
        self.assertIn("set -euo pipefail", SCRIPT.read_text())
        done = self.run_script("--help")
        self.assertEqual(done.returncode, 0, done.stderr)
        for word in ("--bundle", "--expected-sha256", "docs/guides/install.md", "docs/guides/setup-wizard.md", "sudo"):
            self.assertIn(word, done.stdout)
        self.assertIn('With --bundle "<path-to-bundle>" --expected-sha256 "<digest>"', done.stdout)
        self.assertEqual(done.stdout.count("--bundle DIR"), 4, "only the three synopsis lines and the option list keep the short form")
        self.assertIn("skips the digest check", done.stdout)
        self.assertEqual(self.written(), [])

    def test_script_never_runs_sudo(self) -> None:
        for number, line in enumerate(SCRIPT.read_text().splitlines(), 1):
            if "sudo" in line:
                stripped = line.strip()
                self.assertTrue(stripped.startswith("#") or "printf" in stripped or "sudo apt" in stripped or "sudo dnf" in stripped or "never runs sudo" in stripped,
                                f"line {number}: {line}")

    def test_unknown_option_and_stray_expected_digest_are_refused(self) -> None:
        self.assertNotEqual(self.run_script("--nonsense").returncode, 0)
        done = self.run_script("--expected-sha256", "0" * 64)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("only applies with --bundle", done.stderr)
        self.assertEqual(self.written(), [])

    # ------------------------------------------------------------------ no suitable Python
    def test_python_below_3_12_prints_both_commands_and_writes_nothing(self) -> None:
        tools = self.tmp / "fakebin"
        tools.mkdir()
        for tool in TOOLS:
            found = shutil.which(tool)
            if found:
                (tools / tool).symlink_to(found)
        fake = tools / "python3"
        fake.write_text("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Python 3.10.12'; exit 0; fi\nexit 1\n")
        fake.chmod(0o755)
        done = self.run_script("--bundle", str(self.bundle), path=str(tools))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("sudo apt install python3 python3-venv", done.stderr)
        self.assertIn("sudo dnf install python3", done.stderr)
        self.assertIn("Nothing was changed", done.stderr)
        self.assertEqual(self.written(), [])

    def test_no_python_at_all_is_the_same_refusal(self) -> None:
        empty = self.tmp / "emptybin"
        empty.mkdir()
        done = self.run_script("--bundle", str(self.bundle), path=str(empty))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("sudo apt install python3 python3-venv", done.stderr)
        self.assertIn("sudo dnf install python3", done.stderr)
        self.assertEqual(self.written(), [])

    # ------------------------------------------------------------------ a bundle that cannot serve this Python
    def installed_python_tag(self) -> str:
        done = subprocess.run(["python3", "-c", "import sys; print(f'cp{sys.version_info[0]}{sys.version_info[1]}')"], capture_output=True, text=True, check=True)
        return done.stdout.strip()

    def test_bundle_for_another_python_is_refused_before_anything_is_written(self) -> None:
        bundle = build_bundle(self.tmp / "other-python", python_tags="cp399")
        done = self.run_script("--bundle", str(bundle))
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertEqual(self.written(), [])
        self.assertEqual(1, done.stderr.count("ERROR:"), done.stderr)
        self.assertIn("needs Python 3.99", done.stderr)
        found = self.installed_python_tag()
        self.assertIn(f"the Python found is 3.{found[3:]}", done.stderr)
        self.assertIn("nothing was changed", done.stderr)
        self.assertNotIn("Create the environment", done.stdout)

    # ------------------------------------------------------------------ the checker file and one relayed refusal
    def install_tree(self, name: str) -> Path:
        """install.sh in a folder of its own, so the checker beside it can be removed or replaced."""
        tree = self.tmp / name
        (tree / "scripts").mkdir(parents=True)
        shutil.copy2(SCRIPT, tree / "install.sh")
        shutil.copy2(ROOT / "scripts/install_check.py", tree / "scripts/install_check.py")
        return tree

    def run_tree(self, tree: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["/bin/bash", str(tree / "install.sh"), *with_opt_out(args, True)], cwd=self.tmp, env=self.environment(), capture_output=True, text=True, timeout=240, check=False)

    MISSING_CHECKER = ("ERROR: scripts/install_check.py is missing next to this installer. Run install.sh from the whole ForgeCommand folder it came in. "
                       "Nothing was changed.\n")

    def test_a_missing_checker_is_refused_and_nothing_is_written(self) -> None:
        tree = self.install_tree("no-checker")
        (tree / "scripts/install_check.py").unlink()
        done = self.run_tree(tree, "--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertEqual(done.stderr, self.MISSING_CHECKER)
        self.assertNotIn("== ", done.stdout)
        self.assertEqual(self.written(), [])

    def test_a_checker_that_is_not_a_regular_file_is_refused_and_nothing_is_written(self) -> None:
        real = self.tmp / "real_check.py"
        shutil.copy2(ROOT / "scripts/install_check.py", real)
        for kind in ("folder", "link"):
            with self.subTest(kind):
                tree = self.install_tree(f"odd-{kind}")
                (tree / "scripts/install_check.py").unlink()
                if kind == "folder":
                    (tree / "scripts/install_check.py").mkdir()
                else:
                    (tree / "scripts/install_check.py").symlink_to(real)
                done = self.run_tree(tree, "--bundle", str(self.bundle))
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertEqual(done.stderr, self.MISSING_CHECKER)
                self.assertEqual(self.written(), [])

    def test_a_refusal_of_the_checker_reaches_the_terminal_and_nothing_is_written(self) -> None:
        bundle = self.tmp / "tampered"
        shutil.copytree(self.bundle, bundle)
        wheel = bundle / "wheelhouse" / WHEEL_NAME
        wheel.write_bytes(wheel.read_bytes() + b"x")
        done = self.run_script("--bundle", str(bundle))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("ERROR: ", done.stderr)
        self.assertIn("does not match its recorded checksum", done.stderr)
        self.assertEqual(1, done.stderr.count("ERROR:"), done.stderr)
        self.assertNotIn("Create the environment", done.stdout)
        self.assertEqual(self.written(), [])

    # ------------------------------------------------------------------ FC-INST-R1: what the checker says is not trusted, and the files checked are the files used
    def wrapped_tree(self, name: str, rewrite: str = "", after: str = "") -> Path:
        """An install tree whose checker runs the real one, then lets the test change its answer (``rewrite`` sees ``lines``) or the machine (``after``)."""
        tree = self.install_tree(name)
        shutil.move(tree / "scripts/install_check.py", tree / "scripts/real_check.py")
        (tree / "scripts/install_check.py").write_text(
            "import os, subprocess, sys\n"
            "real = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'real_check.py')\n"
            "done = subprocess.run([sys.executable, '-I', real, *sys.argv[1:]], capture_output=True, text=True)\n"
            "sys.stderr.write(done.stderr)\n"
            "lines = done.stdout.splitlines()\n"
            f"{rewrite}\n"
            "sys.stdout.write(''.join(line + '\\n' for line in lines))\n"
            "sys.stdout.flush()\n"
            f"{after}\n"
            "sys.exit(done.returncode)\n")
        return tree

    def staging_left(self) -> list[Path]:
        return sorted(self.home.glob(".local/share/forgecommand/.staging.*"))

    def test_a_release_folder_outside_the_products_folder_is_refused_and_nothing_is_written(self) -> None:
        elsewhere = self.tmp / "elsewhere"
        for label, release_dir in (("outside", f"{elsewhere}/{RELEASE_ID}"), ("dotdot", f"{self.home}/.local/share/forgecommand/../{RELEASE_ID}"),
                                   ("nested", f"{self.home}/.local/share/forgecommand/{RELEASE_ID}/x")):
            with self.subTest(label):
                tree = self.wrapped_tree(f"s1-dir-{label}", rewrite=f"lines = [('release_dir={release_dir}' if line.startswith('release_dir=') else line) for line in lines]")
                done = self.run_tree(tree, "--bundle", str(self.bundle))
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertIn("named a release folder outside", done.stderr)
                self.assertIn("Nothing was changed.", done.stderr)
                self.assertFalse(elsewhere.exists())
                self.assertEqual(self.written(), [])

    def test_a_python_this_installer_did_not_find_is_refused_and_nothing_is_run_or_written(self) -> None:
        foreign = self.tmp / "foreign-python"
        ran = self.tmp / "foreign-ran"
        foreign.write_text(f"#!/bin/sh\ntouch {ran}\nexit 1\n")
        foreign.chmod(0o755)
        tree = self.wrapped_tree("s1-python", rewrite=f"lines = [('python={foreign}' if line.startswith('python=') else line) for line in lines]")
        done = self.run_tree(tree, "--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("chose a Python this installer did not find", done.stderr)
        self.assertIn("Nothing was changed.", done.stderr)
        self.assertFalse(ran.exists())
        self.assertEqual(self.written(), [])

    def test_a_bundle_wheel_changed_after_the_check_is_never_installed(self) -> None:
        wheel = self.bundle / "wheelhouse" / WHEEL_NAME
        original = wheel.read_bytes()
        other = self.tmp / "other.whl"
        other.write_bytes(original + b"tampered")
        for label, change in (("bytes", f"open({str(wheel)!r}, 'ab').write(b'x')"),
                              ("link", f"os.unlink({str(wheel)!r}); os.symlink({str(other)!r}, {str(wheel)!r})")):
            with self.subTest(label):
                shutil.rmtree(self.bundle)
                build_bundle(self.bundle)
                tree = self.wrapped_tree(f"s2-{label}", after=change)
                done = self.run_tree(tree, "--bundle", str(self.bundle))
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertRegex(done.stderr, "(changed after it was checked|cannot be copied as a plain file)")
                self.assertNotIn("Install wheelhouse", done.stdout)
                self.assertFalse(self.release_dir().exists(), "nothing is installed from changed files")
                self.assertEqual(self.staging_left(), [], "the private copy is removed")

    def test_the_install_uses_a_private_copy_and_removes_it(self) -> None:
        tree = self.wrapped_tree("s2-private")
        done = self.run_tree(tree, "--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("Copy the bundle's files to a private folder", done.stdout)
        self.assertEqual(self.staging_left(), [])
        text = SCRIPT.read_text()
        self.assertIn('--find-links "$STAGE/wheelhouse" "$STAGE/$WHEEL_REL"', text)
        self.assertNotIn('"$BUNDLE/$WHEEL_REL"', text)
        self.assertIn('mktemp -d "$PRODUCT_ROOT/.staging.XXXXXX"', text)
        self.assertIn('chmod 700 -- "$STAGE"', text)

    def test_a_second_installer_at_the_same_time_is_refused_cleanly(self) -> None:
        product = self.home / ".local/share/forgecommand"
        product.mkdir(parents=True)
        holder = os.open(product, os.O_RDONLY)
        try:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            done = self.run_script("--bundle", str(self.bundle))
            self.assertEqual(done.returncode, 1, done.stdout)
            self.assertIn("Another ForgeCommand install is already running", done.stderr)
            self.assertIn("Nothing was changed.", done.stderr)
            self.assertEqual(sorted(product.iterdir()), [])
        finally:
            os.close(holder)
        again = self.run_script("--bundle", str(self.bundle))
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)

    def test_a_release_folder_that_appears_after_the_check_is_left_alone(self) -> None:
        release = self.release_dir()
        victim = self.tmp / "victim"
        victim.mkdir()
        for label, make in (("folder", f"os.makedirs({str(release)!r}); open({str(release)!r} + '/mine', 'w').write('keep')"),
                            ("link", f"os.makedirs({str(release.parent)!r}, exist_ok=True); os.symlink({str(victim)!r}, {str(release)!r})")):
            with self.subTest(label):
                shutil.rmtree(self.home / ".local", ignore_errors=True)
                tree = self.wrapped_tree(f"s3-{label}", after=make)
                done = self.run_tree(tree, "--bundle", str(self.bundle))
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertIn("appeared while this installer was running", done.stderr)
                self.assertNotIn("The install stopped before it finished", done.stderr, "an install that never started owns nothing")
                self.assertEqual(sorted(victim.iterdir()), [])
                if label == "folder":
                    self.assertEqual((release / "mine").read_text(), "keep")
                    self.assertEqual(sorted(p.name for p in release.iterdir()), ["mine"])
                self.assertEqual(self.staging_left(), [])

    # ------------------------------------------------------------------ a good bundle
    def test_good_bundle_installs_and_starts_the_wizard_from_the_new_environment(self) -> None:
        digest = sha256((self.bundle / "SHA256SUMS").read_bytes())
        done = self.run_script("--bundle", str(self.bundle), "--expected-sha256", digest.upper(), "--", "--plain", "--state-root", "/x/y")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("docs/guides/install.md", done.stdout.split("== ", 1)[0])
        self.assertIn("docs/guides/setup-wizard.md", done.stdout.split("== ", 1)[0])
        self.assertNotIn("--no-expected-sha256 given", done.stderr)
        self.assertNotIn("WARNING", done.stderr)
        self.assertEqual(done.stdout.count("forgecommand completion bash"), 1)
        self.assertIn("forgecommand completion bash (also zsh and fish) prints a script that adds Tab completion to your shell.", done.stdout)
        venv = self.release_dir() / "venv"
        self.assertIn("STUB-ARGV setup wizard --plain --state-root /x/y", done.stdout)
        path_line = next(line for line in done.stdout.splitlines() if line.startswith("STUB-PATH "))
        self.assertTrue(path_line.split(" ", 1)[1].startswith(f"{venv}/bin:"), path_line)
        python_line = next(line for line in done.stdout.splitlines() if line.startswith("STUB-PYTHON "))
        self.assertEqual(python_line.split(" ", 1)[1], str(venv / "bin" / "python"), "the launcher setup writes would name this interpreter")
        # Only the release folder under the XDG data folder is written: no launcher, service or configuration (the wizard writes those).
        for relative in self.written():
            self.assertTrue(relative in (".local", ".local/share", ".local/share/forgecommand", f".local/share/forgecommand/{RELEASE_ID}")
                            or relative.startswith(f".local/share/forgecommand/{RELEASE_ID}/"), relative)
        record = (self.release_dir() / "INSTALLED").read_text()
        self.assertIn(f"release_id={RELEASE_ID}", record)
        self.assertIn(f"sums_sha256={digest}", record)

    def test_a_bundle_with_image_and_chart_installs_without_copying_them(self) -> None:
        add_container(self.bundle)
        done = self.run_script("--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("bundle verified", done.stdout)
        self.assertEqual(self.staging_left(), [])
        self.assertEqual([], [p for p in self.release_dir().rglob("*.tar")], "the image is not copied into the install")

    def test_a_bundle_whose_image_digest_is_wrong_is_refused_and_nothing_is_written(self) -> None:
        add_container(self.bundle, digest="sha256:" + "00" * 32)
        done = self.run_script("--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("The image archive does not match the image digest in RELEASE.", done.stderr)
        self.assertIn("Nothing was installed.", done.stderr)
        self.assertEqual(self.written(), [])

    def test_the_install_writes_a_manifest_of_what_it_wrote_before_the_install_record(self) -> None:
        done = self.run_script("--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        release = self.release_dir()
        manifest = release / "MANIFEST.json"
        self.assertTrue(manifest.is_file() and (release / "INSTALLED").is_file())
        self.assertLessEqual(manifest.stat().st_mtime_ns, (release / "INSTALLED").stat().st_mtime_ns)
        entries = {item["path"]: item for item in json.loads(manifest.read_text())["entries"]}
        self.assertNotIn("INSTALLED", entries)
        self.assertNotIn("MANIFEST.json", entries)
        self.assertEqual("l", entries["venv/bin/python"]["type"])
        self.assertEqual("f", entries["venv/bin/forgecommand"]["type"])
        self.assertEqual(sha256((release / "venv/bin/forgecommand").read_bytes()), entries["venv/bin/forgecommand"]["sha256"])
        self.assertTrue(any(path.endswith(".pyc") for path in entries), "compileall ran before the manifest")
        script = SCRIPT.read_text()
        self.assertLess(script.index("compileall"), script.index("forgecommand.release_manifest write"))
        self.assertLess(script.index("forgecommand.release_manifest write"), script.index('>"$RELEASE_DIR/INSTALLED"'))
        self.assertIn("-I -m forgecommand.release_manifest", script)
        again = self.run_script("--bundle", str(self.bundle))
        self.assertIn("Reusing it", again.stdout)
        self.assertEqual(json.loads(manifest.read_text())["entries"], list(entries.values()))

    def test_with_the_opt_out_the_warning_is_printed(self) -> None:
        done = self.run_script("--bundle", str(self.bundle), "--no-expected-sha256")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("WARNING: --no-expected-sha256 given: the bundle is checked only against its own SHA256SUMS", done.stderr)
        self.assertIn("internally consistent", done.stderr)
        self.assertIn("STUB-ARGV setup wizard\n", done.stdout)

    # ------------------------------------------------------------------ SEC-07: a bundle is checked against the digest printed when it was built
    def rewritten_bundle(self) -> Path:
        """A copy of the good bundle with the wheel replaced and RELEASE and SHA256SUMS rewritten to match it."""
        bundle = self.tmp / "rewritten"
        shutil.copytree(self.bundle, bundle)
        wheel = bundle / "wheelhouse" / WHEEL_NAME
        wheel.write_bytes(wheel.read_bytes() + b"added")
        release = "".join(line + "\n" if not line.startswith("wheel_sha256=") else f"wheel_sha256={sha256(wheel.read_bytes())}\n"
                          for line in (bundle / "RELEASE").read_text().splitlines())
        (bundle / "RELEASE").write_text(release)
        (bundle / "SHA256SUMS").write_text(f"{sha256(release.encode())}  RELEASE\n{sha256(wheel.read_bytes())}  wheelhouse/{WHEEL_NAME}\n")
        return bundle

    def test_a_rewritten_bundle_without_a_digest_or_the_opt_out_is_refused_and_nothing_is_written(self) -> None:
        bundle = self.rewritten_bundle()
        for route in ((), ("--worker",), ("--kubernetes",)):
            with self.subTest(route=route):
                done = self.run_script(*route, "--bundle", str(bundle), opt_out=False)
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertEqual(1, done.stderr.count("ERROR:"), done.stderr)
                self.assertIn("ERROR: No --expected-sha256 was given, so this bundle cannot be checked against the one that was built", done.stderr)
                self.assertIn('"SHA256SUMS SHA-256:"', done.stderr)
                start = " ".join(["./install.sh", *route, "--bundle", f'"{bundle}"'])
                self.assertIn(f'{start} --expected-sha256 "<digest>"', done.stderr)
                self.assertIn(f"{start} --no-expected-sha256", done.stderr)
                self.assertNotIn("Create the environment", done.stdout)
                self.assertEqual(self.written(), [])

    def test_a_rewritten_bundle_is_refused_against_the_digest_printed_when_it_was_built(self) -> None:
        built = sha256((self.bundle / "SHA256SUMS").read_bytes())
        done = self.run_script("--bundle", str(self.rewritten_bundle()), "--expected-sha256", built)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("SHA256SUMS does not match the digest you supplied", done.stderr)
        self.assertEqual(self.written(), [])

    def test_the_digest_options_are_refused_together_and_the_opt_out_without_a_bundle(self) -> None:
        digest = sha256((self.bundle / "SHA256SUMS").read_bytes())
        both = self.run_script("--bundle", str(self.bundle), "--expected-sha256", digest, "--no-expected-sha256")
        self.assertEqual(both.returncode, 1, both.stdout)
        self.assertIn("ERROR: --expected-sha256 and --no-expected-sha256 cannot be used together.", both.stderr)
        alone = self.run_script("--no-expected-sha256")
        self.assertEqual(alone.returncode, 1, alone.stdout)
        self.assertEqual("ERROR: --no-expected-sha256 only applies with --bundle.\n", alone.stderr)
        self.assertEqual(self.written(), [])

    def test_a_stopped_wizard_resumes_when_the_installer_is_run_again_with_no_wizard_arguments(self) -> None:
        record = self.home / ".local/state/forgecommand-setup/wizard.json"
        record.parent.mkdir(parents=True)
        record.write_text("{}")
        done = self.run_script("--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("STUB-ARGV setup wizard --resume\n", done.stdout)
        explicit = self.run_script("--bundle", str(self.bundle), "--", "--plain")
        self.assertIn("STUB-ARGV setup wizard --plain\n", explicit.stdout)
        record.unlink()
        fresh = self.run_script("--bundle", str(self.bundle))
        self.assertIn("STUB-ARGV setup wizard\n", fresh.stdout)

    def test_the_wizard_is_told_the_installers_absolute_path(self) -> None:
        done = self.run_script("--bundle", str(self.bundle))
        line = next(row for row in done.stdout.splitlines() if row.startswith("STUB-INSTALLER "))
        path = Path(line.split(" ", 1)[1])
        self.assertTrue(path.is_absolute() and path.is_file(), line)
        self.assertEqual(SCRIPT.resolve(), path.resolve())

    # ------------------------------------------------------------------ a stop or a resume is said in one line (no pip: a stand-in checker, Python and program)
    RECORD = ".local/state/forgecommand-setup/wizard.json"

    def stand_in_tree(self, name: str, action: str = "reuse", ready: Path | None = None) -> Path:
        """install.sh beside a stand-in checker that answers ``action`` for the usual release folder. With ``ready`` the checker touches that
        file and then waits, as a slow check would, so a test can stop the installer while it runs."""
        tree = self.tmp / name
        (tree / "scripts").mkdir(parents=True)
        shutil.copy2(SCRIPT, tree / "install.sh")
        waiting = "" if ready is None else (f"open({str(ready)!r}, 'w').close()\nimport time\ntry:\n    time.sleep(60)\n"
                                            "except KeyboardInterrupt:\n    sys.exit(130)\n")
        (tree / "scripts/install_check.py").write_text(
            "import sys\nprint('info=Checking the release.', flush=True)\n" + waiting +
            f"print('action={action}')\nprint('release_id={RELEASE_ID}')\nprint('release_dir={self.release_dir()}')\nprint('marker=source_commit={COMMIT}')\n")
        return tree

    def stand_in_program(self) -> None:
        """A finished environment whose ``forgecommand`` only prints its arguments."""
        program = self.release_dir() / "venv/bin/forgecommand"
        program.parent.mkdir(parents=True)
        program.write_text('#!/bin/sh\necho STUB-ARGV "$@"\n')
        program.chmod(0o755)

    def stand_in_python(self, ready: Path) -> str:
        """A PATH whose python3 is the real one, except that making the environment touches ``ready`` and then waits."""
        folder = self.tmp / "slow-bin"
        folder.mkdir()
        real = shutil.which("python3")
        assert real is not None
        (folder / "python3").write_text(f'#!/bin/sh\nif [ "$1" = -m ] && [ "$2" = venv ]; then : > "{ready}"; exec sleep 60; fi\nexec "{real}" "$@"\n')
        (folder / "python3").chmod(0o755)
        return f"{folder}:{os.environ['PATH']}"

    def record(self) -> None:
        record = self.home / self.RECORD
        record.parent.mkdir(parents=True)
        record.write_text("{}")

    def stop_while_running(self, tree: Path, ready: Path, signal_number: int, whole_group: bool = True, path: str | None = None) -> tuple[int, str, str]:
        """Start the installer, wait until ``ready`` exists, then send ``signal_number`` to it (``whole_group``: to everything it started, as Ctrl-C at a terminal does)."""
        process = subprocess.Popen(["/bin/bash", str(tree / "install.sh")], cwd=self.tmp, env=self.environment(path), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, start_new_session=True)

        def leave_nothing_running() -> None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.addCleanup(leave_nothing_running)
        deadline = time.monotonic() + 60
        while not ready.exists():
            self.assertIsNone(process.poll(), "the installer ended before it reached the point the test stops it at")
            self.assertLess(time.monotonic(), deadline, "the installer never reached the point the test stops it at")
            time.sleep(0.05)
        if whole_group:
            os.killpg(process.pid, signal_number)
        else:
            os.kill(process.pid, signal_number)
            # The installer ends at once; the stand-in checker it started still holds the output pipes, so it is ended here before they are read.
            process.wait(timeout=60)
            leave_nothing_running()
        out, err = process.communicate(timeout=60)
        return process.returncode, out, err

    def stopped_lines(self, err: str) -> list[str]:
        return [line for line in err.splitlines() if line.startswith("Stopped:")]

    def test_ctrl_c_during_the_check_prints_one_line_and_exits_130(self) -> None:
        ready = self.tmp / "checking"
        code, out, err = self.stop_while_running(self.stand_in_tree("int-check", ready=ready), ready, signal.SIGINT)
        self.assertEqual(code, 130, out + err)
        self.assertEqual(self.stopped_lines(err), ["Stopped: you pressed Ctrl-C. Nothing was deleted. Run ./install.sh again to carry on from where it stopped."])
        self.assertNotIn("Traceback", err)
        self.assertNotIn("== Start the setup wizard", out)

    def test_term_during_the_check_prints_one_line_and_exits_130(self) -> None:
        ready = self.tmp / "checking"
        code, out, err = self.stop_while_running(self.stand_in_tree("term-check", ready=ready), ready, signal.SIGTERM, whole_group=False)
        self.assertEqual(code, 130, out + err)
        self.assertEqual(self.stopped_lines(err), ["Stopped: the installer was told to stop. Nothing was deleted. Run ./install.sh again to carry on from where it stopped."])
        self.assertNotIn("== Start the setup wizard", out)

    def test_ctrl_c_while_the_environment_is_made_keeps_it_and_says_so_once(self) -> None:
        ready = self.tmp / "making"
        code, out, err = self.stop_while_running(self.stand_in_tree("int-venv", action="create"), ready, signal.SIGINT, path=self.stand_in_python(ready))
        self.assertEqual(code, 130, out + err)
        self.assertIn("== Create the environment", out)
        self.assertEqual(len(self.stopped_lines(err)), 1, err)
        self.assertNotIn("The install stopped before it finished", err)
        self.assertNotIn("== Start the setup wizard", out)
        self.assertTrue(self.release_dir().is_dir())
        self.assertTrue((self.home / ".local/share/forgecommand" / f".installing-{RELEASE_ID}").is_file())

    def test_ctrl_c_with_a_resume_record_also_names_how_to_start_over(self) -> None:
        """The release is not known yet while the check runs, so the command named is the one the wizard wrote in ~/.local/bin."""
        self.record()
        launcher = self.home / ".local/bin/forgecommand"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("#!/bin/sh\nexit 0\n")
        launcher.chmod(0o755)
        ready = self.tmp / "checking"
        code, out, err = self.stop_while_running(self.stand_in_tree("int-record", ready=ready), ready, signal.SIGINT)
        self.assertEqual(code, 130, out + err)
        lines = self.stopped_lines(err)
        self.assertEqual(len(lines), 1, err)
        self.assertTrue(lines[0].endswith(f" To start over instead, run: {launcher} setup wizard --start-over"), lines[0])
        self.assertTrue((self.home / self.RECORD).is_file())

    def test_once_the_wizard_runs_the_installer_adds_nothing_to_its_stop(self) -> None:
        """The installer hands over to the wizard with exec, so a Ctrl-C in the wizard is answered by the wizard alone."""
        self.record()
        self.stand_in_program()
        ready = self.tmp / "in-wizard"
        tree = self.stand_in_tree("int-in-wizard")
        program = self.release_dir() / "venv/bin/forgecommand"
        program.write_text(f'#!/bin/sh\n: > "{ready}"\nexec sleep 60\n')
        code, out, err = self.stop_while_running(tree, ready, signal.SIGINT)
        self.assertNotEqual(code, 0, out + err)
        self.assertEqual(self.stopped_lines(err), [], err)
        self.assertIn(f"To start over instead, run: {program} setup wizard --start-over", out)

    def test_a_resumed_wizard_is_announced_with_how_to_start_over(self) -> None:
        self.stand_in_program()
        tree = self.stand_in_tree("resume-line")
        fresh = self.run_tree(tree)
        self.assertEqual(fresh.returncode, 0, fresh.stdout + fresh.stderr)
        self.assertIn("STUB-ARGV setup wizard\n", fresh.stdout)
        self.assertNotIn("An earlier setup", fresh.stdout)
        self.record()
        again = self.run_tree(tree)
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertIn("STUB-ARGV setup wizard --resume\n", again.stdout)
        program = self.release_dir() / "venv/bin/forgecommand"
        self.assertIn(f"   An earlier setup was found, so the wizard continues where it stopped. To start over instead, run: {program} setup wizard --start-over "
                      "(it forgets only where the wizard stopped and removes nothing installed). To remove everything the installer put in place, run: "
                      f"{program} setup reset --plan "
                      "(it lists what it would remove and changes nothing until you confirm with the digest it prints).\n", again.stdout)
        self.assertLess(again.stdout.index("An earlier setup was found"), again.stdout.index("STUB-ARGV"))
        explicit = self.run_tree(tree, "--", "--plain")
        self.assertIn("STUB-ARGV setup wizard --plain\n", explicit.stdout)
        self.assertNotIn("An earlier setup", explicit.stdout)

    def test_xdg_data_home_is_honoured(self) -> None:
        share = self.tmp / "share"
        env = self.environment()
        env["XDG_DATA_HOME"] = str(share)
        done = subprocess.run(["/bin/bash", str(SCRIPT), "--bundle", str(self.bundle), "--no-expected-sha256"], cwd=self.tmp, env=env, capture_output=True, text=True, timeout=240, check=False)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue((share / "forgecommand" / RELEASE_ID / "venv" / "bin" / "forgecommand").exists())
        self.assertEqual(self.written(), [])

    def test_second_run_reuses_the_same_install(self) -> None:
        first = self.run_script("--bundle", str(self.bundle))
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        before = sorted(str(p) for p in self.release_dir().rglob("*"))
        second = self.run_script("--bundle", str(self.bundle))
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertIn("Reusing it", second.stdout)
        self.assertEqual(sorted(str(p) for p in self.release_dir().rglob("*")), before)

    # ------------------------------------------------------------------ SEC-06: install-time tools do not stay in the run-time environment
    def assert_no_install_tools(self, release: Path) -> None:
        python = release / "venv/bin/python"
        for module in ("pip", "setuptools"):
            done = subprocess.run([str(python), "-I", "-c", f"import {module}"], capture_output=True, text=True, timeout=60, check=False)
            self.assertNotEqual(done.returncode, 0, f"import {module} still works in the installed environment")
        leftovers = [p.name for p in (release / "venv").glob("lib/python3*/site-packages/*") if p.name.lower().startswith(("pip", "setuptools", "pkg_resources", "_distutils_hack"))]
        self.assertEqual(leftovers, [])
        entries = [item["path"] for item in json.loads((release / "MANIFEST.json").read_text())["entries"]]
        self.assertEqual([p for p in entries if "/site-packages/pip" in p or "/site-packages/setuptools" in p], [], "the file record names files that are no longer there")
        for path in entries:
            self.assertTrue(os.path.lexists(release / path), f"the file record names {path}, which is not on disk")

    def test_a_bundle_install_leaves_neither_pip_nor_setuptools_in_the_environment(self) -> None:
        done = self.run_script("--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assert_no_install_tools(self.release_dir())
        self.assertTrue((self.release_dir() / "venv/bin/forgecommand").exists())

    def test_the_install_fails_plainly_if_pip_is_still_importable(self) -> None:
        script = SCRIPT.read_text()
        self.assertIn("-I -m pip --disable-pip-version-check uninstall -y pip", script)
        self.assertIn("pip is still importable", script)
        self.assertLess(script.index("uninstall -y setuptools"), script.index("uninstall -y pip"))
        self.assertLess(script.index("pip is still importable"), script.index("forgecommand.release_manifest write"))

    # ------------------------------------------------------------------ FC-49d: a source tree with no git history
    def make_source(self, name: str = "source") -> Path:
        """A tiny source tree with no .git: a pure-Python build backend (no network) that ships the stub wheel."""
        tree = self.tmp / name
        (tree / "src/forgecommand").mkdir(parents=True)
        (tree / "deploy/wheelhouse").mkdir(parents=True)
        (tree / "src/forgecommand/__init__.py").write_text('__version__ = "0.0.1"\n')
        (tree / "LICENSE").write_text("licence\n")
        (tree / "THIRD-PARTY-NOTICES.md").write_text("notices\n")
        (tree / "deploy/wheelhouse/runtime.lock").write_text("# lock\n")
        (tree / "deploy/wheelhouse/build.lock").write_text("# build lock\n")
        shutil.copy2(SCRIPT, tree / "install.sh")
        (tree / "scripts").mkdir()
        shutil.copy2(ROOT / "scripts/install_check.py", tree / "scripts/install_check.py")
        self.write_builder(tree, "empty")  # only reached on a machine that is not Linux x86_64 with Python 3.12
        build_stub_wheel(tree / "stub.whl.bin")
        # The build backend is not inside the tree (a tree with no git history may not name one with backend-path): it is found on PYTHONPATH.
        (tree / "pyproject.toml").write_text('[build-system]\nrequires = []\nbuild-backend = "fc_stub_backend"\n')
        (self.tmp / "backend-dir").mkdir(exist_ok=True)
        (self.tmp / "backend-dir/fc_stub_backend.py").write_text(
            "import shutil\n\ndef get_requires_for_build_wheel(config_settings=None):\n    return []\n\n"
            f"def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):\n    shutil.copy('stub.whl.bin', wheel_directory + '/{WHEEL_NAME}')\n    return '{WHEEL_NAME}'\n")
        return tree

    def write_builder(self, tree: Path, mode: str) -> Path:
        """A stand-in for scripts/build_offline_bundle.py that logs how it was run: ``empty`` writes no wheels, ``wheel`` writes one, ``fail`` exits 1."""
        log = self.tmp / "builder.log"
        (tree / "scripts/build_offline_bundle.py").write_text(
            "import pathlib, sys, zipfile\n"
            f"mode = {mode!r}\n"
            f"pathlib.Path({str(log)!r}).open('a').write(repr(sys.argv[1:]) + '\\n')\n"
            "if mode == 'fail':\n    print('builder: no route to the package index', file=sys.stderr)\n    sys.exit(1)\n"
            "target = pathlib.Path(sys.argv[2])\ntarget.mkdir(parents=True, exist_ok=True)\n"
            "if mode == 'wheel':\n"
            "    dist = 'fcdep-1.0.dist-info'\n"
            "    files = {'fcdep.py': 'VALUE = 1\\n', dist + '/METADATA': 'Metadata-Version: 2.1\\nName: fcdep\\nVersion: 1.0\\n',\n"
            "             dist + '/WHEEL': 'Wheel-Version: 1.0\\nGenerator: test\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n'}\n"
            "    files[dist + '/RECORD'] = ''.join(n + ',,\\n' for n in files) + dist + '/RECORD,,\\n'\n"
            "    with zipfile.ZipFile(target / 'fcdep-1.0-py3-none-any.whl', 'w') as archive:\n"
            "        for name, text in files.items():\n            archive.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), text)\n")
        return log

    def write_pip_recorder(self) -> Path:
        """A ``pip`` package that comes first on PYTHONPATH: it appends each command line to pip.log, then runs the real pip."""
        shim = self.tmp / "pip-recorder/pip"
        shim.mkdir(parents=True, exist_ok=True)
        (shim / "__init__.py").write_text("")
        (shim / "__main__.py").write_text(
            "import os, runpy, sys\n"
            f"open({str(self.tmp / 'pip.log')!r}, 'a').write(repr(sys.argv[1:]) + '\\n')\n"
            "here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))\n"
            "sys.path[:] = [p for p in sys.path if os.path.abspath(p or '.') != here]\n"
            "for name in [n for n in sys.modules if n == 'pip' or n.startswith('pip.')]:\n    del sys.modules[name]\n"
            "runpy.run_module('pip', run_name='__main__', alter_sys=True)\n")
        return self.tmp / "pip.log"

    def pip_calls(self) -> list[str]:
        log = self.tmp / "pip.log"
        return [line for line in log.read_text().splitlines() if "'install'" in line] if log.exists() else []

    def off_platform_path(self) -> str:
        """A PATH whose ``uname`` says this is not x86_64, so the source install takes the builder branch whatever Python runs."""
        fake = self.tmp / "uname-bin"
        fake.mkdir(exist_ok=True)
        (fake / "uname").write_text("#!/bin/sh\nif [ \"$1\" = \"-m\" ]; then echo aarch64; else echo Linux; fi\n")
        (fake / "uname").chmod(0o755)
        return f"{fake}:{os.environ['PATH']}"

    def staging_folders(self) -> list[str]:
        base = self.home / ".local/share/forgecommand"
        return sorted(p.name for p in base.glob(".staging.*")) if base.exists() else []

    def run_source(self, tree: Path, path: str | None = None) -> subprocess.CompletedProcess[str]:
        env = self.environment(path)
        self.write_pip_recorder()
        env.update({"PYTHONPATH": f"{self.tmp / 'backend-dir'}:{self.tmp / 'pip-recorder'}", "PIP_NO_BUILD_ISOLATION": "0"})
        return subprocess.run(["/bin/bash", str(tree / "install.sh")], cwd=self.tmp, env=env, capture_output=True, text=True, timeout=240, check=False)

    def source_releases(self) -> list[str]:
        base = self.home / ".local/share/forgecommand"
        return sorted(p.name for p in base.iterdir()) if base.exists() else []

    def test_source_without_git_installs_then_reuses(self) -> None:
        tree = self.make_source()
        first = self.run_source(tree)
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        names = self.source_releases()
        self.assertEqual(len(names), 1)
        self.assertRegex(names[0], r"^forgecommand-0\.0\.1-[0-9a-f]{12}$")
        record = (self.home / ".local/share/forgecommand" / names[0] / "INSTALLED").read_text()
        self.assertRegex(record, r"tree=[0-9a-f]{64}\n")
        second = self.run_source(tree)
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertIn("Reusing it", second.stdout)
        self.assertEqual(self.source_releases(), names)

    def test_a_stale_build_folder_in_the_source_is_never_the_place_the_install_builds(self) -> None:
        """INST-01: the build runs in a private copy that leaves out build/ and *.egg-info, and writes nothing into the source folder."""
        for path in (None, self.off_platform_path()):
            with self.subTest(off_platform=path is not None):
                shutil.rmtree(self.home, ignore_errors=True)
                self.home.mkdir()
                tree = self.make_source(f"source-stale-{path is not None}")
                (tree / "build/lib/forgecommand").mkdir(parents=True)
                (tree / "build/lib/forgecommand/stale.py").write_text("STALE = 1\n")
                (tree / "src/forgecommand.egg-info").mkdir()
                (tree / "src/forgecommand.egg-info/SOURCES.txt").write_text("stale\n")
                before = sorted(str(p.relative_to(tree)) for p in tree.rglob("*"))
                log = self.tmp / f"backend-{path is not None}.log"
                (self.tmp / "backend-dir/fc_stub_backend.py").write_text(
                    "import json, os, shutil\n\ndef get_requires_for_build_wheel(config_settings=None):\n    return []\n\n"
                    "def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):\n"
                    f"    open({str(log)!r}, 'a').write(json.dumps({{'cwd': os.getcwd(), 'entries': sorted(os.listdir('.')), 'egg': os.path.exists('src/forgecommand.egg-info')}}) + '\\n')\n"
                    f"    shutil.copy('stub.whl.bin', wheel_directory + '/{WHEEL_NAME}')\n    return '{WHEEL_NAME}'\n")
                done = self.run_source(tree, path)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                seen = json.loads(log.read_text().splitlines()[-1])
                self.assertNotEqual(Path(seen["cwd"]).resolve(), tree.resolve(), "the build ran inside the source folder")
                self.assertNotIn("build", seen["entries"], seen)
                self.assertFalse(seen["egg"], "a stale egg-info was carried into the build copy")
                self.assertEqual(sorted(str(p.relative_to(tree)) for p in tree.rglob("*")), before, "the install wrote into the source folder")
                self.assertEqual(self.staging_folders(), [])

    def test_source_off_platform_builds_the_checked_wheelhouse_and_installs_offline_by_hash(self) -> None:
        tree = self.make_source()
        log = self.write_builder(tree, "wheel")
        wheel = self.tmp / "expected-fcdep.whl"
        # The same bytes the stand-in builder writes, so the lock's hash is the one pip must find in the private wheelhouse.
        subprocess.run(["python3", "-I", str(tree / "scripts/build_offline_bundle.py"), "wheels", str(self.tmp / "probe")], check=True)
        wheel.write_bytes((self.tmp / "probe/fcdep-1.0-py3-none-any.whl").read_bytes())
        shutil.rmtree(self.tmp / "probe")
        log.unlink()
        (tree / "deploy/wheelhouse/runtime.lock").write_text(f"fcdep==1.0 --hash=sha256:{sha256(wheel.read_bytes())}\n")
        done = self.run_source(tree, self.off_platform_path())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("version range", done.stdout + done.stderr)
        self.assertNotIn("not by hash", done.stdout + done.stderr)
        calls = log.read_text().splitlines()
        self.assertEqual(len(calls), 1, calls)
        self.assertRegex(calls[0], r"^\['wheels', '.*/\.local/share/forgecommand/\.staging\.[A-Za-z0-9]+/wheelhouse'\]$")
        (release,) = (self.home / ".local/share/forgecommand").glob("forgecommand-0.0.1-*")
        self.assertEqual(len(list((release / "venv").glob("lib/python3*/site-packages/fcdep.py"))), 1)  # installed from the checked wheelhouse
        self.assertTrue((release / "venv/bin/forgecommand").exists())
        self.assertEqual(self.staging_folders(), [])

    def test_source_off_platform_with_a_wheel_that_does_not_match_the_lock_installs_nothing(self) -> None:
        tree = self.make_source()
        self.write_builder(tree, "wheel")
        (tree / "deploy/wheelhouse/runtime.lock").write_text(f"fcdep==1.0 --hash=sha256:{'0' * 64}\n")
        done = self.run_source(tree, self.off_platform_path())
        self.assertNotEqual(done.returncode, 0, done.stdout)
        (release,) = (self.home / ".local/share/forgecommand").glob("forgecommand-0.0.1-*")
        self.assertEqual(list((release / "venv").glob("lib/python3*/site-packages/fcdep.py")), [])
        self.assertFalse((release / "venv/bin/forgecommand").exists())
        self.assertEqual(self.staging_folders(), [])

    def test_source_off_platform_with_a_failing_builder_installs_nothing_unchecked_and_names_bundle(self) -> None:
        tree = self.make_source()
        self.write_builder(tree, "fail")
        done = self.run_source(tree, self.off_platform_path())
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("builder: no route to the package index", done.stderr)
        self.assertIn("nothing was installed from the network unchecked", done.stderr)
        self.assertIn('./install.sh --bundle "<path-to-bundle>" --expected-sha256 "<digest>"', done.stderr)
        self.assertNotIn("--bundle DIR", done.stderr)
        self.assertNotIn("version range", done.stdout + done.stderr)
        (release,) = (self.home / ".local/share/forgecommand").glob("forgecommand-0.0.1-*")
        self.assertFalse((release / "venv/bin/forgecommand").exists())  # pip never installed the source unchecked
        self.assertFalse((release / "INSTALLED").exists())
        self.assertEqual(self.staging_folders(), [])

    def test_a_network_failure_leaves_a_folder_the_next_run_carries_on_in_without_a_move(self) -> None:
        """HO-INST-03: the failed run leaves the half-made folder; running the installer again resumes it, never asks for a move."""
        tree = self.make_source()
        self.write_builder(tree, "fail")
        first = self.run_source(tree, self.off_platform_path())
        self.assertNotEqual(first.returncode, 0, first.stdout)
        self.assertIn("run the installer again: it carries on from where it stopped", first.stderr)
        self.write_builder(tree, "empty")
        second = self.run_source(tree, self.off_platform_path())
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertNotIn("already exists and is not provably the same install", second.stderr)
        self.assertNotIn("move it aside", second.stderr)
        (release,) = (self.home / ".local/share/forgecommand").glob("forgecommand-0.0.1-*")
        self.assertTrue((release / "INSTALLED").exists())
        self.assertTrue((release / "venv/bin/forgecommand").exists())
        self.assertEqual(self.source_releases(), [release.name], "no second folder and no in-progress note is left")

    def bin_without_git(self) -> str:
        tools = self.tmp / "nogit-bin"
        tools.mkdir(exist_ok=True)
        for tool in (*TOOLS, "rm", "mktemp", "flock", "cp", "mv", "ls", "chmod", "tee", "env", "sha256sum", "stat", "date", "python3", "basename"):
            found = shutil.which(tool)
            if found and tool != "git" and not (tools / tool).exists():
                (tools / tool).symlink_to(found)
        return str(tools)

    def test_a_git_checkout_without_git_is_stopped_before_anything_is_made_and_names_every_missing_program(self) -> None:
        """HO-INST-05 and HO-INST-06: installing Git afterwards must not name a second release, so the installer stops first and lists everything missing."""
        tree = self.make_source()
        (tree / ".git").mkdir()
        done = self.run_source(tree, self.bin_without_git())
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("Git", done.stderr)
        self.assertIn("bubblewrap", done.stderr)
        self.assertIn("Nothing was changed", done.stderr)
        self.assertEqual(self.source_releases(), [])

    def test_a_bundle_install_lists_every_missing_program_together_and_goes_on(self) -> None:
        """HO-INST-06: git and bubblewrap are both named in one list, before the install, while the install itself still goes ahead."""
        done = self.run_script("--bundle", str(self.bundle), path=self.bin_without_git())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        listed = [line for line in done.stderr.splitlines() if line.startswith("WARNING:  ") or "missing programs" in line]
        self.assertTrue(any("Git" in line for line in listed), done.stderr)
        self.assertTrue(any("bubblewrap" in line for line in listed), done.stderr)
        self.assertIn("Create the environment", done.stdout)

    def test_source_off_platform_without_the_builder_or_the_lock_is_refused_unchecked_nothing_installed(self) -> None:
        for missing in ("scripts/build_offline_bundle.py", "deploy/wheelhouse/runtime.lock"):
            with self.subTest(missing=missing):
                shutil.rmtree(self.home, ignore_errors=True)
                self.home.mkdir()
                tree = self.make_source(f"source-{missing.replace('/', '-')}")
                (tree / missing).unlink()
                done = self.run_source(tree, self.off_platform_path())
                self.assertNotEqual(done.returncode, 0, done.stdout)
                self.assertIn("nothing was installed from the network unchecked", done.stderr)
                self.assertIn('./install.sh --bundle "<path-to-bundle>" --expected-sha256 "<digest>"', done.stderr)
                self.assertNotIn("--bundle DIR", done.stderr)
                for release in (self.home / ".local/share/forgecommand").glob("forgecommand-0.0.1-*"):
                    self.assertFalse((release / "venv/bin/forgecommand").exists())
                self.assertEqual(self.staging_folders(), [])

    def test_source_on_linux_x86_64_python_3_12_keeps_the_direct_hash_checked_path_and_runs_no_builder(self) -> None:
        probe = subprocess.run(["python3", "-c", "import sys; print(sys.version_info[:2] == (3, 12))"], capture_output=True, text=True, check=True)
        if probe.stdout.strip() != "True" or (os.uname().sysname, os.uname().machine) != ("Linux", "x86_64"):
            self.skipTest("the direct path is only taken on Linux x86_64 with Python 3.12")
        tree = self.make_source()
        log = self.write_builder(tree, "fail")
        done = self.run_source(tree)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("checked against deploy/wheelhouse/runtime.lock", done.stdout)
        self.assertFalse(log.exists())

    def test_source_off_platform_installs_the_build_backend_from_build_lock_by_hash_offline_before_building_with_no_isolation(self) -> None:
        tree = self.make_source()
        self.write_builder(tree, "empty")
        done = self.run_source(tree, self.off_platform_path())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        calls = self.pip_calls()
        build = next(i for i, c in enumerate(calls) if "build.lock" in c)
        for flag in ("--require-hashes", "--no-index", "--find-links"):
            self.assertIn(f"'{flag}'", calls[build])
        self.assertLess(next(i for i, c in enumerate(calls) if "runtime.lock" in c), build)
        self.assertEqual(len(calls) - 1, build + 1, calls)
        self.assertIn("'--no-build-isolation'", calls[-1])
        self.assertIn("'--no-index'", calls[-1])
        self.assertNotIn(f"{tree}'", calls[-1])  # INST-01: built from a private copy, not in place

    def test_source_on_linux_x86_64_python_3_12_installs_the_build_backend_from_build_lock_by_hash_before_building_with_no_isolation(self) -> None:
        probe = subprocess.run(["python3", "-c", "import sys; print(sys.version_info[:2] == (3, 12))"], capture_output=True, text=True, check=True)
        if probe.stdout.strip() != "True" or (os.uname().sysname, os.uname().machine) != ("Linux", "x86_64"):
            self.skipTest("the direct path is only taken on Linux x86_64 with Python 3.12")
        tree = self.make_source()
        done = self.run_source(tree)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        calls = self.pip_calls()
        build = next(i for i, c in enumerate(calls) if "build.lock" in c)
        self.assertIn("'--require-hashes'", calls[build])
        self.assertLess(next(i for i, c in enumerate(calls) if "runtime.lock" in c), build)
        self.assertEqual(len(calls) - 1, build + 1, calls)
        self.assertIn("'--no-build-isolation'", calls[-1])
        self.assertNotIn(f"{tree}'", calls[-1])  # INST-01: built from a private copy, not in place

    def test_source_without_build_lock_is_refused_unchecked_and_nothing_is_installed(self) -> None:
        for path in (None, self.off_platform_path()):
            with self.subTest(off_platform=path is not None):
                shutil.rmtree(self.home, ignore_errors=True)
                self.home.mkdir()
                (self.tmp / "pip.log").unlink(missing_ok=True)
                tree = self.make_source(f"source-no-build-lock-{path is not None}")
                (tree / "deploy/wheelhouse/build.lock").unlink()
                done = self.run_source(tree, path)
                self.assertNotEqual(done.returncode, 0, done.stdout)
                self.assertIn("build.lock", done.stderr)
                self.assertIn("nothing was installed from the network unchecked", done.stderr)
                self.assertIn('./install.sh --bundle "<path-to-bundle>" --expected-sha256 "<digest>"', done.stderr)
                self.assertNotIn("--bundle DIR", done.stderr)
                self.assertEqual(self.pip_calls(), [])
                for release in (self.home / ".local/share/forgecommand").glob("forgecommand-0.0.1-*"):
                    self.assertFalse((release / "venv/bin/forgecommand").exists())
                self.assertEqual(self.staging_folders(), [])

    def test_source_without_git_that_names_a_backend_inside_itself_is_refused_and_nothing_is_written(self) -> None:
        tree = self.make_source()
        (tree / "pyproject.toml").write_text('[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["."]\n')
        done = self.run_source(tree)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("ERROR: pyproject.toml asks to build with a program that lives inside this source folder (backend-path)", done.stderr)
        self.assertIn("Nothing was changed.", done.stderr)
        self.assertEqual(self.written(), [])

    # ------------------------------------------------------------------ FC-44k: --worker
    def worker_dir(self) -> Path:
        return self.home / ".local/share/forgecommand-worker" / RELEASE_ID

    def snapshot(self, base: Path) -> dict[str, tuple]:
        result: dict[str, tuple] = {}
        for path in sorted([base, *base.rglob("*")]):
            info = path.lstat()
            key = str(path.relative_to(self.home))
            if path.is_symlink():
                result[key] = ("link", os.readlink(path), stat.S_IMODE(info.st_mode))
            elif path.is_file():
                result[key] = ("file", sha256(path.read_bytes()), stat.S_IMODE(info.st_mode))
            else:
                result[key] = ("dir", stat.S_IMODE(info.st_mode))
        return result

    def test_worker_with_wizard_arguments_is_refused_and_writes_nothing(self) -> None:
        for args in (("--worker", "--bundle", str(self.bundle), "--", "--plain"), ("--worker", "--")):
            done = self.run_script(*args)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("--worker cannot be combined", done.stderr)
            self.assertIn("Nothing was changed", done.stderr)
        self.assertEqual(self.written(), [])

    def test_a_good_bundle_with_worker_installs_into_its_own_folder_and_starts_worker_setup(self) -> None:
        done = self.run_script("--worker", "--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        venv = self.worker_dir() / "venv"
        self.assertIn("STUB-WORKER-ARGV setup\n", done.stdout)
        self.assertTrue((venv / "bin" / "forgecommand-worker").exists())
        self.assertTrue((self.worker_dir() / "MANIFEST").exists() or any(p.name.startswith("MANIFEST") for p in self.worker_dir().iterdir()))
        self.assertIn(f"release_id={RELEASE_ID}", (self.worker_dir() / "INSTALLED").read_text())
        line = next(row for row in done.stdout.splitlines() if row.startswith("STUB-INSTALLER "))
        self.assertEqual(SCRIPT.resolve(), Path(line.split(" ", 1)[1]).resolve())
        for relative in self.written():
            self.assertTrue(relative in (".local", ".local/share", ".local/share/forgecommand-worker", f".local/share/forgecommand-worker/{RELEASE_ID}")
                            or relative.startswith(f".local/share/forgecommand-worker/{RELEASE_ID}/"), relative)
        self.assertFalse((self.home / ".local/share/forgecommand").exists())
        again = self.run_script("--worker", "--bundle", str(self.bundle))
        self.assertIn("Reusing it", again.stdout)

    def test_the_resume_flag_is_added_only_for_a_regular_progress_file(self) -> None:
        root = self.home / ".local/state/forgecommand-worker"
        root.mkdir(parents=True)
        progress = root / "setup-progress.json"
        progress.write_text("{}")
        done = self.run_script("--worker", "--bundle", str(self.bundle))
        self.assertIn("STUB-WORKER-ARGV setup --resume\n", done.stdout, done.stdout + done.stderr)
        progress.unlink()
        target = self.tmp / "elsewhere.json"
        target.write_text("{}")
        progress.symlink_to(target)
        linked = self.run_script("--worker", "--bundle", str(self.bundle))
        self.assertIn("STUB-WORKER-ARGV setup\n", linked.stdout)
        progress.unlink()
        other = self.tmp / "other-root"
        other.mkdir()
        (other / "setup-progress.json").write_text("{}")
        env = self.environment()
        env["FORGECOMMAND_WORKER_ROOT"] = str(other)
        custom = subprocess.run(["/bin/bash", str(SCRIPT), "--worker", "--bundle", str(self.bundle), "--no-expected-sha256"], cwd=self.tmp, env=env, capture_output=True, text=True, timeout=240, check=False)
        self.assertIn("STUB-WORKER-ARGV setup --resume\n", custom.stdout)

    def test_an_existing_controller_install_is_left_byte_for_byte_unchanged(self) -> None:
        self.assertEqual(self.run_script("--bundle", str(self.bundle)).returncode, 0)
        launcher = self.home / ".local/bin/forgecommand"
        launcher.parent.mkdir(parents=True)
        launcher.symlink_to(self.release_dir() / "venv/bin/forgecommand")
        before = {**self.snapshot(self.home / ".local/share/forgecommand"), **self.snapshot(self.home / ".local/bin")}
        done = self.run_script("--worker", "--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        after = {**self.snapshot(self.home / ".local/share/forgecommand"), **self.snapshot(self.home / ".local/bin")}
        self.assertEqual(before, after)
        self.assertEqual(os.readlink(launcher), str(self.release_dir() / "venv/bin/forgecommand"))
        self.assertTrue(self.worker_dir().is_dir())
        self.assertEqual(sorted(p.name for p in (self.home / ".local/bin").iterdir()), ["forgecommand"])

    # ------------------------------------------------------------------ FC-41.4-a3b2: --kubernetes
    def kube_state(self) -> Path:
        return self.home / ".local/state/forgecommand-kubernetes"

    def kube_dir(self) -> Path:
        return self.release_dir_for("forgecommand-kubernetes")

    def release_dir_for(self, product: str) -> Path:
        return self.home / ".local/share" / product / RELEASE_ID

    def test_kubernetes_with_worker_or_wizard_options_is_refused_and_writes_nothing(self) -> None:
        for args, words in ((("--kubernetes", "--worker"), "--kubernetes and --worker cannot be combined"),
                            (("--kubernetes", "--bundle", str(self.bundle), "--", "--plain"), "--kubernetes cannot be combined with '--'"),
                            (("--kubernetes", "--"), "--kubernetes cannot be combined with '--'")):
            with self.subTest(args):
                done = self.run_script(*args)
                self.assertEqual(done.returncode, 1)
                self.assertIn(words, done.stderr)
                self.assertIn("Nothing was changed", done.stderr)
        self.assertEqual(self.written(), [])

    def test_a_bundle_without_image_and_chart_is_refused_with_what_to_do(self) -> None:
        done = self.run_script("--kubernetes", "--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("carries no controller image and chart", done.stderr)
        self.assertIn("--container-bundle", done.stderr)
        self.assertIn("Nothing was changed.", done.stderr)
        self.assertEqual(self.written(), [])

    def test_a_good_bundle_with_kubernetes_stages_private_verified_copies_and_starts_the_setup(self) -> None:
        add_container(self.bundle)
        done = self.run_script("--kubernetes", "--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        state = self.kube_state() / RELEASE_ID
        image, chart = state / "forgecommand_0.0.1.tar", state / "forgecommand-0.0.1.tgz"
        self.assertIn(f"STUB-ARGV setup kubernetes --chart {chart} --image-archive {image} --image-digest {IMAGE_DIGEST} --image-reference forgecommand\n", done.stdout)
        self.assertEqual(sorted(p.name for p in state.iterdir()), [chart.name, image.name], "no temporary copy is left")
        self.assertEqual((stat.S_IMODE(self.kube_state().stat().st_mode), stat.S_IMODE(state.stat().st_mode)), (0o700, 0o700))
        self.assertEqual((stat.S_IMODE(image.stat().st_mode), stat.S_IMODE(chart.stat().st_mode)), (0o600, 0o600))
        self.assertEqual(image.read_bytes(), (self.bundle / "images/forgecommand_0.0.1.tar").read_bytes())
        self.assertEqual(chart.read_bytes(), (self.bundle / "charts/forgecommand-0.0.1.tgz").read_bytes())
        self.assertTrue((self.kube_dir() / "venv/bin/forgecommand").exists(), "its own product folder")
        self.assertFalse((self.home / ".local/share/forgecommand").exists(), "no controller folder")
        self.assertFalse((self.home / ".local/bin").exists())
        line = next(row for row in done.stdout.splitlines() if row.startswith("STUB-INSTALLER "))
        self.assertEqual(SCRIPT.resolve(), Path(line.split(" ", 1)[1]).resolve(), "the setup finds the checker beside the installer")
        again = self.run_script("--kubernetes", "--bundle", str(self.bundle))
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertIn("Reusing it", again.stdout)
        self.assertIn(f"--image-archive {image} ", again.stdout)
        self.assertEqual(sorted(p.name for p in state.iterdir()), [chart.name, image.name])

    def test_an_image_changed_after_the_check_is_never_staged_or_used(self) -> None:
        add_container(self.bundle)
        image = self.bundle / "images/forgecommand_0.0.1.tar"
        other = self.tmp / "other.tar"
        other.write_bytes(image.read_bytes() + b"tampered")
        for label, change in (("bytes", f"open({str(image)!r}, 'ab').write(b'x')"),
                              ("link", f"os.unlink({str(image)!r}); os.symlink({str(other)!r}, {str(image)!r})")):
            with self.subTest(label):
                shutil.rmtree(self.bundle)
                build_bundle(self.bundle)
                add_container(self.bundle)
                tree = self.wrapped_tree(f"k1-{label}", after=change)
                done = self.run_tree(tree, "--kubernetes", "--bundle", str(self.bundle))
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertRegex(done.stderr, "(changed after it was checked|cannot be copied as a plain file)")
                self.assertNotIn("STUB-ARGV", done.stdout)
                self.assertFalse(self.kube_dir().exists(), "nothing is installed")
                self.assertEqual([], [p for p in self.kube_state().rglob("*") if p.is_file()], "no staged or temporary file is left")
                shutil.rmtree(self.kube_state(), ignore_errors=True)

    def test_a_staged_image_whose_own_digest_differs_from_release_is_refused(self) -> None:
        add_container(self.bundle)
        other = "sha256:" + "00" * 32
        tree = self.wrapped_tree("k2", rewrite=f"lines = lines if '--image-index-digest' in sys.argv else [('image_digest={other}' if line.startswith('image_digest=') else line) for line in lines]")
        done = self.run_tree(tree, "--kubernetes", "--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("does not record the image digest named in RELEASE", done.stderr)
        self.assertNotIn("STUB-ARGV", done.stdout)
        self.assertEqual([], [p for p in self.kube_state().rglob("*") if p.is_file()])

    def test_a_chart_changed_after_the_check_is_never_staged(self) -> None:
        add_container(self.bundle)
        chart = self.bundle / "charts/forgecommand-0.0.1.tgz"
        tree = self.wrapped_tree("k3", after=f"open({str(chart)!r}, 'ab').write(b'x')")
        done = self.run_tree(tree, "--kubernetes", "--bundle", str(self.bundle))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("changed after it was checked", done.stderr)
        self.assertEqual([], [p for p in self.kube_state().rglob("*") if p.is_file()])

    def test_a_source_tree_with_kubernetes_uses_its_own_chart_and_starts_the_setup(self) -> None:
        tree = self.make_source()
        (tree / "deploy/helm/forgecommand").mkdir(parents=True)
        (tree / "deploy/helm/forgecommand/Chart.yaml").write_text("name: forgecommand\n")
        env = self.environment()
        env.update({"PYTHONPATH": str(self.tmp / "backend-dir"), "PIP_NO_BUILD_ISOLATION": "0"})
        done = subprocess.run(["/bin/bash", str(tree / "install.sh"), "--kubernetes"], cwd=self.tmp, env=env, capture_output=True, text=True, timeout=240, check=False)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(f"STUB-ARGV setup kubernetes --chart {tree}/deploy/helm/forgecommand\n", done.stdout)
        self.assertFalse((self.home / ".local/share/forgecommand").exists())
        self.assertFalse(self.kube_state().exists(), "no bundle, so nothing is staged")

    def test_the_kubernetes_help_names_the_option(self) -> None:
        done = self.run_script("--help")
        self.assertIn("--kubernetes", done.stdout)
        self.assertIn("forgecommand setup kubernetes", done.stdout)


if __name__ == "__main__":
    unittest.main()
