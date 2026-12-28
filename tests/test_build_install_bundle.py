"""FC-47j: ``scripts/build_install_bundle.py`` builds the bundle that ``install.sh --bundle`` installs offline.

Everything is offline and in scratch folders.  The project is a tiny fixture git repository (not the real source tree) with a
stub pinned wheel, so no network and no real wheels are needed.  The forgecommand wheel is built with ``--no-build-isolation``
(the setuptools installed in this Python), because build isolation would have to install setuptools from a wheelhouse.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
INSTALL = ROOT / "install.sh"
PINNED = "stubdep-1.0-py3-none-any.whl"

PYPROJECT = """[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "forgecommand"
dynamic = ["version"]
requires-python = ">=3.12"

[project.scripts]
forgecommand = "forgecommand.entry:cli"
forgecommand-worker = "forgecommand.entry:worker"

[tool.setuptools]
package-dir = {"" = "src"}

[tool.setuptools.dynamic]
version = {attr = "forgecommand.__version__"}

[tool.setuptools.packages.find]
where = ["src"]
"""
ENTRY = ("import sys\n\n\ndef cli():\n    print('FIXTURE-ARGV', *sys.argv[1:])\n\n\n"
         "def worker():\n    print('FIXTURE-WORKER', *sys.argv[1:])\n")


def load_script():
    sys.path.insert(0, str(SCRIPTS))
    spec = importlib.util.spec_from_file_location("build_install_bundle", SCRIPTS / "build_install_bundle.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git(repo: Path, *args: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.test", "GIT_AUTHOR_DATE": "2024-01-02T03:04:05Z", "GIT_COMMITTER_DATE": "2024-01-02T03:04:05Z",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    return subprocess.run(["git", "-C", str(repo), *args], env=env, capture_output=True, text=True, check=True).stdout


def write_stub_wheel(path: Path) -> None:
    dist = "stubdep-1.0.dist-info"
    files = {"stubdep.py": "", f"{dist}/METADATA": "Metadata-Version: 2.1\nName: stubdep\nVersion: 1.0\n",
             f"{dist}/WHEEL": "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    files[f"{dist}/RECORD"] = "".join(f"{name},,\n" for name in files) + f"{dist}/RECORD,,\n"
    with zipfile.ZipFile(path, "w") as archive:
        for name, text in files.items():
            archive.writestr(zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0)), text)


IMAGE_DIGEST = "sha256:" + "ab" * 32


def write_container_bundle(directory: Path, *, index: bytes | None = None, tag: str = "forgecommand:1.2.3", charts: int = 1) -> Path:
    """A small container bundle shaped like build_offline_bundle's output (no Docker): an OCI-layout tar, a chart, MANIFEST.json, SHA256SUMS."""
    (directory / "images").mkdir(parents=True)
    (directory / "charts").mkdir()
    index = index if index is not None else json.dumps({"manifests": [{"digest": IMAGE_DIGEST}]}).encode()
    with tarfile.open(directory / "images" / "forgecommand_1.2.3.tar", "w") as archive:
        info = tarfile.TarInfo("index.json")
        info.size = len(index)
        archive.addfile(info, io.BytesIO(index))
    for number in range(charts):
        (directory / "charts" / f"forgecommand-{number}.tgz").write_bytes(b"chart" + bytes([number]))
    (directory / "MANIFEST.json").write_text(json.dumps({"image_tag": tag, "schema_version": "1.0"}))
    lines = [f"{sha256(path.read_bytes())}  {path.relative_to(directory)}" for path in sorted(directory.rglob("*")) if path.is_file()]
    (directory / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    return directory


class BuildInstallBundleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = load_script()

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="fc-bundle-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = self.tmp / "repo"
        package = self.repo / "src" / "forgecommand"
        package.mkdir(parents=True)
        (self.repo / "pyproject.toml").write_text(PYPROJECT)
        (package / "__init__.py").write_text('__version__ = "0.0.1"\n')
        (package / "entry.py").write_text(ENTRY)
        shutil.copy2(ROOT / "src/forgecommand/release_manifest.py", package / "release_manifest.py")
        git(self.repo.parent, "init", "-q", str(self.repo))
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "fixture")
        self.commit = git(self.repo, "rev-parse", "HEAD").strip()
        # The pinned wheels: one stub wheel, with a manifest and lock beside it as deploy/wheelhouse has.
        self.source = self.tmp / "wheels"
        self.source.mkdir()
        write_stub_wheel(self.source / PINNED)
        pinned = sha256((self.source / PINNED).read_bytes())
        self.pins = self.tmp / "pins"
        self.pins.mkdir()
        (self.pins / "MANIFEST.sha256").write_text(f"{pinned}  {PINNED}\n")
        (self.pins / "runtime.lock").write_text(f"stubdep==1.0 \\\n    --hash=sha256:{pinned}\n")
        (self.pins / "build.lock").write_text("")

    def build(self, name: str = "out") -> tuple[Path, str]:
        output = self.tmp / name
        digest = self.module.build(output, repo=self.repo, wheel_source=self.source, isolated=False, manifest=self.pins / "MANIFEST.sha256")
        return output, digest

    def test_dirty_tree_is_refused_and_nothing_is_written(self) -> None:
        for change in (lambda: (self.repo / "untracked.txt").write_text("x"), lambda: (self.repo / "pyproject.toml").write_text("changed\n")):
            change()
            output = self.tmp / "out"
            with self.assertRaises(self.module.BundleError) as caught:
                self.build()
            self.assertIn("Commit or remove the changes", str(caught.exception))
            self.assertFalse(output.exists())
            git(self.repo, "checkout", "-q", "--", ".")
            git(self.repo, "clean", "-fdq")

    def test_non_empty_output_is_refused_and_left_alone(self) -> None:
        output = self.tmp / "out"
        output.mkdir()
        (output / "keep.txt").write_text("mine")
        with self.assertRaises(self.module.BundleError) as caught:
            self.build()
        self.assertIn("not an empty directory", str(caught.exception))
        self.assertEqual(["keep.txt"], [p.name for p in output.iterdir()])
        self.assertEqual("mine", (output / "keep.txt").read_text())

    def test_empty_existing_output_is_accepted(self) -> None:
        (self.tmp / "out").mkdir()
        output, _ = self.build()
        self.assertTrue((output / "RELEASE").is_file())

    def test_wheel_that_is_not_pinned_is_refused(self) -> None:
        (self.source / "extra-1.0-py3-none-any.whl").write_bytes(b"not pinned")
        with self.assertRaises(self.module.BundleError) as caught:
            self.build()
        self.assertIn("not pinned", str(caught.exception))
        self.assertFalse((self.tmp / "out").exists())

    def test_symlinked_wheel_is_refused(self) -> None:
        (self.source / PINNED).rename(self.tmp / "real.whl")
        (self.source / PINNED).symlink_to(self.tmp / "real.whl")
        with self.assertRaises(self.module.BundleError) as caught:
            self.build()
        self.assertIn("symbolic link", str(caught.exception))

    def test_release_and_sums_have_the_shape_install_sh_reads(self) -> None:
        output, digest = self.build()
        release = (output / "RELEASE").read_text().splitlines()
        wheels = sorted(p.name for p in (output / "wheelhouse").iterdir())
        self.assertEqual(2, len(wheels))
        built = next(name for name in wheels if name.startswith("forgecommand-"))
        self.assertEqual(["bundle_schema=1", f"release_id=forgecommand-{self.commit[:7]}", f"source_commit={self.commit}",
                          f"wheel=wheelhouse/{built}", f"wheel_sha256={sha256((output / 'wheelhouse' / built).read_bytes())}",
                          "python_tags=py3"], release)
        self.assertRegex(release[2], r"^source_commit=[0-9a-f]{40}$")
        lines = (output / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(sorted(lines, key=lambda line: line.split("  ")[1]), lines)
        for line in lines:
            self.assertRegex(line, r"^[0-9a-f]{64}  (RELEASE|wheelhouse/[A-Za-z0-9._+-]+\.whl)$")
        self.assertEqual(["RELEASE", *(f"wheelhouse/{n}" for n in wheels)], [line.split("  ")[1] for line in lines])
        self.assertEqual(digest, sha256((output / "SHA256SUMS").read_bytes()))
        self.assertEqual([], [p for p in output.rglob("*") if p.is_symlink()])

    def test_python_tags_come_from_the_wheel_file_names(self) -> None:
        tags = self.module.offline.wheel_python_tags
        self.assertEqual("py3", tags(["a-1-py3-none-any.whl", "b-2-py2.py3-none-any.whl", "forgecommand-0.3.0-py3-none-any.whl"]))
        self.assertEqual("cp312", tags(["a-1-py3-none-any.whl", "c-3-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"]))
        self.assertEqual("cp312,cp313", tags(["c-3-cp313-cp313-manylinux_2_17_x86_64.whl", "c-3-cp312-cp312-manylinux_2_17_x86_64.whl",
                                              "a-1-py3-none-any.whl"]))
        self.assertEqual("cp312", tags(["c-3-cp312-abi3-manylinux_2_17_x86_64.whl"]))
        self.assertEqual("py3", tags(["a-1-1-py3-none-any.whl"]))  # a build tag does not shift the fields
        with self.assertRaises(self.module.BundleError):
            tags(["not-a-wheel.whl"])

    def test_compiled_wheel_in_the_wheelhouse_is_named_in_python_tags(self) -> None:
        compiled = "stubdep-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"
        (self.source / PINNED).rename(self.source / compiled)
        pinned = sha256((self.source / compiled).read_bytes())
        (self.pins / "MANIFEST.sha256").write_text(f"{pinned}  {compiled}\n")
        (self.pins / "runtime.lock").write_text(f"stubdep==1.0 \\\n    --hash=sha256:{pinned}\n")
        output, _ = self.build()
        self.assertIn("python_tags=cp312\n", (output / "RELEASE").read_text())

    def test_two_builds_of_one_commit_give_the_same_digest(self) -> None:
        _, first = self.build("one")
        _, second = self.build("two")
        self.assertEqual(first, second)

    def test_command_line_prints_the_install_command(self) -> None:
        output = self.tmp / "cli-out"
        done = subprocess.run([sys.executable, str(SCRIPTS / "build_install_bundle.py"), str(output), "--wheel-source", str(self.source)],
                              cwd=ROOT, capture_output=True, text=True, check=False)
        # Against the real repository (a dirty tree, or pins the stub wheel does not match) it must refuse with a plain error, not a traceback.
        self.assertEqual(1, done.returncode, done.stdout + done.stderr)
        self.assertTrue(done.stderr.startswith("error:"), done.stderr)
        self.assertNotIn("Traceback", done.stderr)

    # ------------------------------------------------------------------ the image and chart (--container-bundle)
    def build_with(self, container: Path, name: str = "out") -> tuple[Path, str]:
        output = self.tmp / name
        digest = self.module.build(output, repo=self.repo, wheel_source=self.source, isolated=False, manifest=self.pins / "MANIFEST.sha256",
                                   container_bundle=container)
        return output, digest

    def test_container_bundle_adds_image_chart_and_the_two_release_keys(self) -> None:
        container = write_container_bundle(self.tmp / "container")
        output, digest = self.build_with(container)
        release = (output / "RELEASE").read_text()
        self.assertTrue(release.endswith(f"python_tags=py3\nimage_reference=forgecommand:1.2.3\nimage_digest={IMAGE_DIGEST}\n"), release)
        self.assertEqual((container / "images/forgecommand_1.2.3.tar").read_bytes(), (output / "images/forgecommand_1.2.3.tar").read_bytes())
        self.assertEqual((container / "charts/forgecommand-0.tgz").read_bytes(), (output / "charts/forgecommand-0.tgz").read_bytes())
        listed = [line.split("  ")[1] for line in (output / "SHA256SUMS").read_text().splitlines()]
        self.assertEqual(sorted(listed), listed)
        self.assertIn("images/forgecommand_1.2.3.tar", listed)
        self.assertIn("charts/forgecommand-0.tgz", listed)
        self.assertEqual(digest, sha256((output / "SHA256SUMS").read_bytes()))
        # The installer's own checker accepts what the builder wrote.
        done = subprocess.run([sys.executable, "-I", str(SCRIPTS / "install_check.py"), "--source-dir", str(self.tmp), "--data-dir", str(self.tmp / "data"),
                               "--product-dir", "forgecommand", "--product-cmd", "forgecommand", "--python", sys.executable, "--bundle", str(output),
                               "--expected-sha256", digest], capture_output=True, text=True, check=False)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertIn(f"image_digest={IMAGE_DIGEST}\n", done.stdout)

    def test_without_the_option_the_bundle_is_as_before(self) -> None:
        output, _ = self.build()
        self.assertEqual(["RELEASE", "SHA256SUMS", "wheelhouse"], sorted(p.name for p in output.iterdir()))
        self.assertNotIn("image_", (output / "RELEASE").read_text())

    def test_container_bundle_problems_are_refused_and_nothing_is_written(self) -> None:
        cases = {
            "two manifests": (dict(index=json.dumps({"manifests": [{"digest": IMAGE_DIGEST}] * 2}).encode()), "exactly one image"),
            "no index": (dict(index=b"[]"), "exactly one image"),
            "two charts": (dict(charts=2), "exactly one plain charts/*.tgz"),
            "no tag": (dict(tag="bad tag"), "no usable image_tag"),
        }
        for label, (options, words) in cases.items():
            with self.subTest(label):
                container = write_container_bundle(self.tmp / f"c-{label.replace(' ', '-')}", **options)
                with self.assertRaises(self.module.BundleError) as caught:
                    self.build_with(container)
                self.assertIn(words, str(caught.exception))
                self.assertFalse((self.tmp / "out").exists())

    def test_container_bundle_that_does_not_verify_is_refused(self) -> None:
        container = write_container_bundle(self.tmp / "container")
        (container / "charts/forgecommand-0.tgz").write_bytes(b"tampered")
        with self.assertRaises(self.module.BundleError) as caught:
            self.build_with(container)
        self.assertIn("does not verify", str(caught.exception))
        with self.assertRaises(self.module.BundleError):
            self.build_with(self.tmp / "missing")

    def test_symlinked_image_in_the_container_bundle_is_refused(self) -> None:
        container = write_container_bundle(self.tmp / "container")
        image = container / "images/forgecommand_1.2.3.tar"
        real = self.tmp / "real.tar"
        image.rename(real)
        image.symlink_to(real)
        with self.assertRaises(self.module.BundleError):
            self.build_with(container)

    # ------------------------------------------------------------------ end to end
    def test_built_bundle_passes_install_sh_offline(self) -> None:
        output, digest = self.build()
        home = self.tmp / "home"
        home.mkdir()
        env = {"HOME": str(home), "PATH": os.environ["PATH"], "LANG": "C", "PIP_CONFIG_FILE": os.devnull, "PIP_NO_INDEX": "1",
               "PIP_DISABLE_PIP_VERSION_CHECK": "1", "RUSTUP_HOME": str(self.tmp / "rustup-home")}
        done = subprocess.run(["/bin/bash", str(INSTALL), "--bundle", str(output), "--expected-sha256", digest, "--", "--plain"],
                              cwd=self.tmp, env=env, capture_output=True, text=True, timeout=300, check=False)
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        self.assertRegex(done.stdout, r"bundle verified: forgecommand-" + self.commit[:7])
        self.assertNotIn("--no-expected-sha256 given", done.stderr)
        self.assertIn("FIXTURE-ARGV", done.stdout)
        wrong = subprocess.run(["/bin/bash", str(INSTALL), "--bundle", str(output), "--expected-sha256", "0" * 64], cwd=self.tmp, env=env,
                               capture_output=True, text=True, timeout=120, check=False)
        self.assertNotEqual(0, wrong.returncode)
        self.assertRegex(wrong.stderr, re.compile("does not match the digest"))


if __name__ == "__main__":
    unittest.main()
