"""R13-DEP-REFRESH: ``scripts/refresh_dependencies.py plan|apply`` moves every lock in one reviewed step.

No network: a fake package index, a fake image registry, a fake Debian snapshot archive and fake release pages are served by an
injected fetch function.  Every fixture repository is a scratch folder in the system temp folder, built from the real Dockerfile
and small lock files whose hashes are those of fake wheel bytes.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import lzma
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
import build_offline_bundle as bo  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("refresh_dependencies", SCRIPTS / "refresh_dependencies.py")
rd = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(rd)

TODAY = "2026-12-01"
PYPI = "https://pypi.org/pypi"
FILES = "https://files.pythonhosted.org/packages/aa"
REGISTRY = "https://registry-1.docker.io/v2/library/python"
TOKEN = "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:pull"
SNAP = "https://snapshot.debian.org/archive"
GH_API = "https://api.github.com/repos"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def blob(name: str) -> bytes:
    return f"fake bytes of {name}\n".encode()


def built_wheel(name: str, version: str) -> bytes:
    return f"pure build of {name} {version}\n".encode()


OLD_ATTRS = "attrs-26.1.0-py3-none-any.whl"
OLD_JS = "jsonschema-4.17.3-py3-none-any.whl"
OLD_PYR = "pyrsistent-0.20.0-py3-none-any.whl"
OLD_PYR_CP = "pyrsistent-0.20.0-cp312-cp312-manylinux_2_17_x86_64.whl"
OLD_PYR_SDIST = "pyrsistent-0.20.0.tar.gz"
OLD_ST = "setuptools-84.2.1-py3-none-any.whl"


def pre_refresh_dockerfile() -> str:
    """The real Dockerfile put back into the state before any refresh: no recorded patch level, an older snapshot date and package comment.

    The fixture must not depend on which refresh the repository last applied, so each of the three refreshed places is reset by pattern.
    """
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    text = re.sub(r"The digest below is Python [0-9.]+ \(pinned [0-9-]+ by scripts/refresh_dependencies\.py\)\.",
                  "The Python patch level of the digest below was not recorded when it was pinned; read it that way at the next refresh.", text)
    text = re.sub(r"once \([0-9-]+, with (git [^,]+, bubblewrap [^,]+, openssh-client [^,]+, ca-certificates )[^)]+\)",
                  r"once (2026-11-02, with \g<1>20250419)", text)
    return re.sub(r"(?m)^ARG DEBIAN_SNAPSHOT=\S+$", "ARG DEBIAN_SNAPSHOT=20261001T000000Z", text)


def pre_refresh_worker_dockerfile() -> str:
    """The real worker Dockerfile with the snapshot date put back to an older one, so a refresh has something to move."""
    text = (ROOT / "deploy" / "docker" / "Dockerfile.worker").read_text(encoding="utf-8")
    return re.sub(r"(?m)^ARG DEBIAN_SNAPSHOT=\S+$", "ARG DEBIAN_SNAPSHOT=20261001T000000Z", text)


def fixture_files(old_base: str) -> dict[str, str]:
    runtime = ("# Runtime dependencies of the forgecommand wheel (jsonschema >=4.10,<5), installed offline with --require-hashes.\n"
               "# pyrsistent 0.20.0 publishes no pure-Python wheel, so the builder makes one from sdist.lock.\n"
               f"attrs==26.1.0 \\\n    --hash=sha256:{sha(blob(OLD_ATTRS))}\n"
               f"jsonschema==4.17.3 \\\n    --hash=sha256:{sha(blob(OLD_JS))}\n"
               f"pyrsistent==0.20.0 \\\n    --hash=sha256:{sha(built_wheel('pyrsistent', '0.20.0'))} \\\n    --hash=sha256:{sha(blob(OLD_PYR_CP))}\n")
    build = ("# Build-time requirements, installed offline with --require-hashes.\n"
             f"setuptools==84.2.1 \\\n    --hash=sha256:{sha(blob(OLD_ST))}\n")
    sdist = ("# Source archives that the builder compiles itself, hash-locked.\n"
             f"# url pyrsistent {FILES}/{OLD_PYR_SDIST}\n"
             f"pyrsistent==0.20.0 \\\n    --hash=sha256:{sha(blob(OLD_PYR_SDIST))}\n")
    manifest = "".join(f"{h}  {n}\n" for n, h in sorted({OLD_ATTRS: sha(blob(OLD_ATTRS)), OLD_JS: sha(blob(OLD_JS)),
                                                          OLD_PYR: sha(built_wheel("pyrsistent", "0.20.0")), OLD_ST: sha(blob(OLD_ST))}.items()))
    pyproject = ('[build-system]\nrequires = ["setuptools>=77"]\nbuild-backend = "setuptools.build_meta"\n\n'
                 '[project]\nname = "forgecommand"\nrequires-python = ">=3.12"\ndependencies = ["jsonschema>=4.10,<5"]\n')
    helm = "helm-v4.3.0-linux-amd64.tar.gz"
    scanner = "scanner_0.70.0_Linux-64bit.tar.gz"
    pins = {"schema": 1, "tools": {
        "helm": {"version": "v4.3.0", "url": f"https://get.helm.sh/{helm}", "sha256": sha(blob(helm)),
                 "checksums_url": f"https://get.helm.sh/{helm}.sha256sum", "released": "2026-09-01", "max_age_days": 120},
        "scanner": {"version": "0.70.0", "url": f"https://github.com/example-org/scanner/releases/download/v0.70.0/{scanner}", "sha256": sha(blob(scanner)),
                    "checksums_url": "https://github.com/example-org/scanner/releases/download/v0.70.0/scanner_0.70.0_checksums.txt",
                    "released": "2026-10-01", "max_age_days": 60}}}
    return {"deploy/wheelhouse/runtime.lock": runtime, "deploy/wheelhouse/build.lock": build, "deploy/wheelhouse/sdist.lock": sdist,
            "deploy/wheelhouse/MANIFEST.sha256": manifest, "pyproject.toml": pyproject,
            "scripts/ci/tool-pins.json": json.dumps(pins, indent=2) + "\n",
            "Dockerfile": pre_refresh_dockerfile(), "deploy/docker/Dockerfile.worker": pre_refresh_worker_dockerfile()}


class World:
    """The fake internet: a url -> bytes map; anything else is a 404."""

    def __init__(self) -> None:
        self.pages: dict[str, bytes] = {}
        self.calls: list[tuple[str, dict]] = []
        self.fail: set[str] = set()
        self.index_digest_override: dict[str, str] = {}
        self.build_pypi()
        self.build_registry()
        self.build_snapshot()
        self.build_tools()

    def fetch(self, url: str, headers: dict | None = None) -> bytes:
        self.calls.append((url, dict(headers or {})))
        if url in self.fail:
            raise rd.FetchError(url, "connection refused")
        if url not in self.pages:
            raise rd.FetchError(url, "HTTP 404", status=404)
        return self.pages[url]

    # -- package index
    def add_project(self, name: str, releases: dict[str, list[str]], requires: dict[str, list[str]]) -> None:
        listing = {}
        for version, files in releases.items():
            entries = []
            for filename in files:
                data = blob(filename)
                self.pages[f"{FILES}/{filename}"] = data
                entries.append({"filename": filename, "url": f"{FILES}/{filename}", "digests": {"sha256": self.index_digest_override.get(filename, sha(data))},
                                "packagetype": "sdist" if filename.endswith(".tar.gz") else "bdist_wheel", "yanked": False, "requires_python": ">=3.8"})
            listing[version] = entries
            self.pages[f"{PYPI}/{name}/{version}/json"] = json.dumps({"info": {"name": name, "version": version, "requires_dist": requires.get(version, []),
                                                                             "requires_python": ">=3.8"}}).encode()
        self.pages[f"{PYPI}/{name}/json"] = json.dumps({"info": {"name": name}, "releases": listing}).encode()

    def build_pypi(self) -> None:
        self.add_project("attrs", {"26.1.0": [OLD_ATTRS], "26.2.0": ["attrs-26.2.0-py3-none-any.whl"],
                                   "26.3.0": ["attrs-26.3.0-cp312-cp312-manylinux_2_17_x86_64.whl", "attrs-26.3.0.tar.gz"]}, {})
        js_requires = ["attrs>=17.4.0", "pyrsistent!=0.17.0,!=0.17.1,!=0.17.2,>=0.14.0",
                       'importlib-resources>=1.4.0; python_version < "3.9"', 'isoduration; extra == "format"']
        self.add_project("jsonschema", {"4.17.3": [OLD_JS], "4.18.0": ["jsonschema-4.18.0-py3-none-any.whl"], "5.0.0": ["jsonschema-5.0.0-py3-none-any.whl"]},
                         {"4.17.3": js_requires, "4.18.0": ["attrs>=22.2.0", "referencing>=0.28.4", "rpds-py>=0.7.1"], "5.0.0": ["attrs>=22.2.0"]})
        self.add_project("pyrsistent", {"0.20.0": [OLD_PYR_SDIST, OLD_PYR_CP],
                                        "0.21.0": ["pyrsistent-0.21.0.tar.gz", "pyrsistent-0.21.0-cp312-cp312-manylinux_2_17_x86_64.whl"]}, {})
        self.add_project("setuptools", {"84.2.1": [OLD_ST], "85.0.0": ["setuptools-85.0.0-py3-none-any.whl"],
                                        "86.0.0rc1": ["setuptools-86.0.0rc1-py3-none-any.whl"]}, {})

    # -- image registry
    def build_registry(self) -> None:
        config = json.dumps({"config": {"Env": ["PATH=/usr/local/bin", "PYTHON_VERSION=3.12.15"]}}).encode()
        manifest = json.dumps({"schemaVersion": 2, "config": {"digest": f"sha256:{sha(config)}"}}).encode()
        index = json.dumps({"schemaVersion": 2, "manifests": [
            {"digest": "sha256:" + "1" * 64, "platform": {"architecture": "arm64", "os": "linux"}},
            {"digest": f"sha256:{sha(manifest)}", "platform": {"architecture": "amd64", "os": "linux"}}]}).encode()
        self.image_digest = f"sha256:{sha(index)}"
        self.config_url = f"{REGISTRY}/blobs/sha256:{sha(config)}"
        self.pages[TOKEN] = json.dumps({"token": "anonymous"}).encode()
        self.pages[f"{REGISTRY}/manifests/3.12-slim"] = index
        self.pages[f"{REGISTRY}/manifests/sha256:{sha(manifest)}"] = manifest
        self.pages[self.config_url] = config

    # -- Debian snapshot
    def build_snapshot(self) -> None:
        suites = {("debian", "trixie"): {"git": "1:2.47.3-0+deb13u1", "bubblewrap": "0.12.0-1~deb13u1", "openssh-client": "1:10.0p1-7+deb13u4",
                                         "ca-certificates": "20250419", "example-lib": "1.0-1", "example-equal": "2.0-1", "example-newer": "2.0-1",
                                         "example-updated": "1.5-1"},
                  ("debian", "trixie-updates"): {"example-updated": "1.6-1"},
                  ("debian-security", "trixie-security"): {"git": "1:2.47.3-0+deb13u2", "openssh-client": "1:10.0p1-7+deb13u3",
                                                           "example-lib": "1.0-1+deb13u1"}}
        for (archive, suite), packages in suites.items():
            text = "".join(f"Package: {name}\nVersion: {version}\nArchitecture: amd64\n\n" for name, version in packages.items())
            packed = lzma.compress(text.encode())
            base = f"{SNAP}/{archive}/20261201T000000Z/dists/{suite}"
            self.pages[f"{base}/main/binary-amd64/Packages.xz"] = packed
            self.pages[f"{base}/InRelease"] = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Debian\nSuite: " + suite + "\nSHA256:\n"
                                               f" {sha(packed)} {len(packed)} main/binary-amd64/Packages.xz\n"
                                               "-----BEGIN PGP SIGNATURE-----\nfake\n-----END PGP SIGNATURE-----\n").encode()

    # -- tool release pages
    def build_tools(self) -> None:
        helm = "helm-v4.3.1-linux-amd64.tar.gz"
        self.pages[f"{GH_API}/helm/helm/releases/latest"] = json.dumps({"tag_name": "v4.3.1", "published_at": "2026-11-12T17:00:00Z"}).encode()
        self.pages[f"https://get.helm.sh/{helm}"] = blob(helm)
        self.pages[f"https://get.helm.sh/{helm}.sha256sum"] = f"{sha(blob(helm))}  {helm}\n".encode()
        self.pages[f"https://get.helm.sh/{helm}.sha256sum.asc"] = b"fake signature"
        scanner = "scanner_0.71.0_Linux-64bit.tar.gz"
        base = "https://github.com/example-org/scanner/releases/download/v0.71.0"
        self.pages[f"{GH_API}/example-org/scanner/releases/latest"] = json.dumps({"tag_name": "v0.71.0", "published_at": "2026-11-20T09:00:00Z"}).encode()
        self.pages[f"{base}/{scanner}"] = blob(scanner)
        self.pages[f"{base}/scanner_0.71.0_checksums.txt"] = (f"{'2' * 64}  scanner_0.71.0_macOS-64bit.tar.gz\n{sha(blob(scanner))}  {scanner}\n").encode()


def fake_build_wheel(name: str, version: str, archive: bytes, setuptools_wheel: bytes) -> tuple[str, bytes]:
    assert archive == blob(f"{name}-{version}.tar.gz"), "the builder is handed the downloaded, hash-checked archive"
    assert setuptools_wheel.startswith(b"fake bytes of setuptools-")
    return f"{name}-{version}-py3-none-any.whl", built_wheel(name, version)


def fake_verify(kind: str, data: bytes, signature: bytes | None) -> str:
    return f"verified ({kind})"


class RefreshTest(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = tempfile.TemporaryDirectory(prefix="fc-dep-refresh-")
        self.addCleanup(self.scratch.cleanup)
        self.repo = Path(self.scratch.name) / "repo"
        self.world = World()
        self.original_dockerfile = pre_refresh_dockerfile()
        self.installed: dict[str, str] | None = None
        self.listed: list[str] = []
        for relative, text in fixture_files(bo.dockerfile_base_image()).items():
            path = self.repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

    def snapshot(self) -> dict[str, bytes]:
        return {str(p.relative_to(self.repo)): p.read_bytes() for p in sorted(self.repo.rglob("*")) if p.is_file()}

    def list_packages(self, reference: str) -> dict[str, str] | None:
        self.listed.append(reference)
        return self.installed

    def kwargs(self) -> dict:
        return {"fetch": self.world.fetch, "today": TODAY, "build_wheel": fake_build_wheel, "verify_signature": fake_verify,
                "list_packages": self.list_packages}

    def plan(self) -> dict:
        return rd.make_plan(self.repo, **self.kwargs())

    def package(self, plan: dict, name: str) -> dict:
        return next(entry for entry in plan["python"] if entry["package"] == name)

    # -- plan
    def test_plan_moves_within_bounds_and_changes_nothing(self) -> None:
        before = self.snapshot()
        plan = self.plan()
        self.assertEqual(before, self.snapshot(), "plan writes nothing in the repository")
        self.assertRegex(plan["digest"], r"^[0-9a-f]{64}$")
        moves = {entry["package"]: (entry["current"], entry["target"]) for entry in plan["python"]}
        self.assertEqual({"attrs": ("26.1.0", "26.2.0"), "jsonschema": ("4.17.3", "4.17.3"), "pyrsistent": ("0.20.0", "0.21.0"),
                          "setuptools": ("84.2.1", "85.0.0")}, moves)
        held = {item["version"]: item["reason"] for item in self.package(plan, "jsonschema")["held"]}
        self.assertIn("outside jsonschema>=4.10,<5", held["5.0.0"])
        self.assertIn("rpds-py", held["4.18.0"])
        self.assertIn("design change", held["4.18.0"])
        self.assertNotIn("86.0.0rc1", [item["version"] for item in self.package(plan, "setuptools")["held"]], "pre-releases are never candidates")
        self.assertEqual(self.world.image_digest, plan["base_image"]["target"])
        self.assertEqual("3.12.15", plan["base_image"]["python_version"])
        registry = [headers for url, headers in self.world.calls if url.startswith(REGISTRY)]
        self.assertTrue(registry and all(h.get("Authorization") == "Bearer anonymous" for h in registry), "registry reads carry the pull token")
        self.assertEqual(("20261001T000000Z", "20261201T000000Z"), (plan["debian_snapshot"]["current"], plan["debian_snapshot"]["target"]))
        self.assertEqual({"git": "1:2.47.3-0+deb13u2", "bubblewrap": "0.12.0-1~deb13u1", "openssh-client": "1:10.0p1-7+deb13u4", "ca-certificates": "20250419"},
                         plan["debian_snapshot"]["packages"], "the highest version across the three suites, by Debian version order")
        helm = plan["tools"]["helm"]
        self.assertEqual(("v4.3.0", "v4.3.1"), (helm["current"]["version"], helm["target"]["version"]))
        self.assertEqual("helm-v4.3.1-linux-amd64.tar.gz.sha256sum.asc: verified (tool)", helm["signature"])
        self.assertIn("no OpenPGP signature", plan["tools"]["scanner"]["signature"])
        self.assertEqual(plan["digest"], self.plan()["digest"], "the same inputs give the same digest")

    def test_compiled_only_release_is_refused_with_a_clear_message(self) -> None:
        held = {item["version"]: item["reason"] for item in self.package(self.plan(), "attrs")["held"]}
        self.assertIn("26.3.0", held)
        self.assertIn("only compiled wheels", held["26.3.0"])
        self.assertIn("pure-Python", held["26.3.0"])

    def test_plan_without_tool_pins_carries_on(self) -> None:
        (self.repo / "scripts/ci/tool-pins.json").unlink()
        plan = self.plan()
        self.assertEqual("no tool pins", plan["tools"])
        self.assertEqual("0.21.0", self.package(plan, "pyrsistent")["target"])

    # -- apply
    def test_apply_refuses_a_wrong_digest_and_changes_nothing(self) -> None:
        before = self.snapshot()
        with self.assertRaises(rd.RefreshError) as caught:
            rd.apply_plan(self.repo, "0" * 64, **self.kwargs())
        self.assertIn("digest", str(caught.exception))
        self.assertEqual(before, self.snapshot())

    def test_apply_output_passes_the_lock_verification_and_manifest_format(self) -> None:
        plan = self.plan()
        summary = rd.apply_plan(self.repo, plan["digest"], **self.kwargs())
        self.assertIn("attrs 26.1.0 -> 26.2.0", summary)
        self.assertIn("helm v4.3.0 -> v4.3.1", summary)
        wheels = {"attrs-26.2.0-py3-none-any.whl": blob("attrs-26.2.0-py3-none-any.whl"), OLD_JS: blob(OLD_JS),
                  "pyrsistent-0.21.0-py3-none-any.whl": built_wheel("pyrsistent", "0.21.0"),
                  "setuptools-85.0.0-py3-none-any.whl": blob("setuptools-85.0.0-py3-none-any.whl")}
        manifest = self.repo / "deploy/wheelhouse/MANIFEST.sha256"
        self.assertEqual("".join(f"{sha(data)}  {name}\n" for name, data in sorted(wheels.items())), manifest.read_text(encoding="utf-8"),
                         "MANIFEST.sha256 keeps its format byte for byte: '<sha256>  <file>' sorted by file name, newline-terminated")
        with tempfile.TemporaryDirectory(prefix="fc-dep-refresh-wheels-") as wheel_dir:
            for name, data in wheels.items():
                Path(wheel_dir, name).write_bytes(data)
            self.assertEqual([], bo.verify_wheelhouse(Path(wheel_dir), manifest))
        runtime = (self.repo / "deploy/wheelhouse/runtime.lock").read_text(encoding="utf-8")
        self.assertIn(f"pyrsistent==0.21.0 \\\n    --hash=sha256:{sha(built_wheel('pyrsistent', '0.21.0'))} \\\n"
                      f"    --hash=sha256:{sha(blob('pyrsistent-0.21.0-cp312-cp312-manylinux_2_17_x86_64.whl'))}\n", runtime)
        self.assertIn("# pyrsistent 0.21.0 publishes no pure-Python wheel", runtime)
        self.assertIn(f"jsonschema==4.17.3 \\\n    --hash=sha256:{sha(blob(OLD_JS))}\n", runtime)
        self.assertEqual({"pyrsistent": ("0.21.0", sha(blob("pyrsistent-0.21.0.tar.gz")), f"{FILES}/pyrsistent-0.21.0.tar.gz")},
                         bo.sdist_pins(self.repo / "deploy/wheelhouse/sdist.lock"))
        build = (self.repo / "deploy/wheelhouse/build.lock").read_text(encoding="utf-8")
        self.assertEqual([("setuptools", "85.0.0", [sha(blob("setuptools-85.0.0-py3-none-any.whl"))])], bo.lock_entries(build))

    def test_apply_with_nothing_newer_keeps_locks_byte_for_byte(self) -> None:
        for name in ("attrs", "pyrsistent", "setuptools"):
            listing = json.loads(self.world.pages[f"{PYPI}/{name}/json"])
            listing["releases"] = {v: f for v, f in listing["releases"].items() if v in {"26.1.0", "0.20.0", "84.2.1"}}
            self.world.pages[f"{PYPI}/{name}/json"] = json.dumps(listing).encode()
        before = self.snapshot()
        rd.apply_plan(self.repo, self.plan()["digest"], **self.kwargs())
        after = self.snapshot()
        for name in ("runtime.lock", "build.lock", "sdist.lock", "MANIFEST.sha256"):
            self.assertEqual(before[f"deploy/wheelhouse/{name}"], after[f"deploy/wheelhouse/{name}"], name)

    def test_tool_download_differing_from_checksums_is_refused_and_nothing_written(self) -> None:
        url = "https://github.com/example-org/scanner/releases/download/v0.71.0/scanner_0.71.0_Linux-64bit.tar.gz"
        self.world.pages[url] = b"tampered bytes"
        before = self.snapshot()
        with self.assertRaises(rd.RefreshError) as caught:
            self.plan()
        self.assertIn(url, str(caught.exception))
        self.assertIn("checksums", str(caught.exception))
        with self.assertRaises(rd.RefreshError):
            rd.apply_plan(self.repo, "f" * 64, **self.kwargs())
        self.assertEqual(before, self.snapshot())

    def test_index_digest_differing_from_download_is_refused(self) -> None:
        self.world.index_digest_override["attrs-26.2.0-py3-none-any.whl"] = "3" * 64
        self.world.build_pypi()
        with self.assertRaises(rd.RefreshError) as caught:
            self.plan()
        self.assertIn(f"{FILES}/attrs-26.2.0-py3-none-any.whl", str(caught.exception))

    def test_tool_pins_move_version_url_sha256_and_released_together(self) -> None:
        rd.apply_plan(self.repo, self.plan()["digest"], **self.kwargs())
        pins = json.loads((self.repo / "scripts/ci/tool-pins.json").read_text(encoding="utf-8"))
        helm = "helm-v4.3.1-linux-amd64.tar.gz"
        self.assertEqual({"version": "v4.3.1", "url": f"https://get.helm.sh/{helm}", "sha256": sha(blob(helm)),
                          "checksums_url": f"https://get.helm.sh/{helm}.sha256sum", "released": "2026-11-12", "max_age_days": 120}, pins["tools"]["helm"])
        scanner = pins["tools"]["scanner"]
        self.assertEqual(("0.71.0", "2026-11-20", 60), (scanner["version"], scanner["released"], scanner["max_age_days"]))
        self.assertEqual(sha(blob("scanner_0.71.0_Linux-64bit.tar.gz")), scanner["sha256"])
        self.assertTrue(scanner["url"].endswith("/v0.71.0/scanner_0.71.0_Linux-64bit.tar.gz"))

    def test_a_release_tag_that_is_not_a_version_is_refused_and_nothing_written(self) -> None:
        # The tag comes from the release host's answer and becomes part of the download address: only a plain version may.
        self.world.pages[f"{GH_API}/example-org/scanner/releases/latest"] = json.dumps(
            {"tag_name": "v0.71.0/../../../other-org/other/releases/download/v9", "published_at": "2026-11-20T09:00:00Z"}).encode()
        before = self.snapshot()
        with self.assertRaises(rd.RefreshError) as caught:
            self.plan()
        self.assertIn("not a version number", str(caught.exception))
        self.assertEqual(before, self.snapshot())

    def test_dockerfile_digest_and_snapshot_lines_rewritten_exactly(self) -> None:
        rd.apply_plan(self.repo, self.plan()["digest"], **self.kwargs())
        old = self.original_dockerfile.splitlines()
        new = (self.repo / "Dockerfile").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(old), len(new))
        changed = {number: (a, b) for number, (a, b) in enumerate(zip(old, new, strict=True), 1) if a != b}
        index = {number for number, line in enumerate(old, 1) if line.startswith(("ARG PYTHON_IMAGE=", "ARG DEBIAN_SNAPSHOT="))}
        patch = next(number for number, line in enumerate(old, 1) if "Python patch level of the digest below" in line)
        packages = next(number for number, line in enumerate(old, 1) if "once (" in line and "with git" in line)
        self.assertEqual(index | {patch, packages}, set(changed), "only the two ARG lines and their two comments change")
        self.assertEqual(f"ARG PYTHON_IMAGE=python:3.12-slim@{self.world.image_digest}", new[min(index) - 1])
        self.assertEqual("ARG DEBIAN_SNAPSHOT=20261201T000000Z", new[max(index) - 1])
        self.assertIn("The digest below is Python 3.12.15 (pinned 2026-12-01 by scripts/refresh_dependencies.py).", new[patch - 1])
        self.assertIn("once (2026-12-01, with git 1:2.47.3-0+deb13u2, bubblewrap 0.12.0-1~deb13u1, openssh-client 1:10.0p1-7+deb13u4, "
                      "ca-certificates 20250419)", new[packages - 1])
        again = rd.make_plan(self.repo, **self.kwargs())
        self.assertEqual("3.12.15", again["base_image"]["current_python_version"], "the next plan reads the recorded patch level back")

    # -- worker Dockerfile and base package comparison
    def test_apply_rewrites_the_worker_dockerfile_digest_and_snapshot_date(self) -> None:
        worker = self.repo / "deploy" / "docker" / "Dockerfile.worker"
        old = worker.read_text(encoding="utf-8")
        self.assertIn("ARG DEBIAN_SNAPSHOT=20261001T000000Z", old)
        rd.apply_plan(self.repo, self.plan()["digest"], **self.kwargs())
        new = worker.read_text(encoding="utf-8")
        self.assertIn("ARG DEBIAN_SNAPSHOT=20261201T000000Z", new)
        self.assertIn(f"ARG PYTHON_IMAGE=python:3.12-slim@{self.world.image_digest}", new)
        changed = [(a, b) for a, b in zip(old.splitlines(), new.splitlines(), strict=True) if a != b]
        self.assertEqual(2, len(changed), "only the digest line and the snapshot line change")
        controller = (self.repo / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("ARG DEBIAN_SNAPSHOT=20261201T000000Z", controller)
        self.assertIn(f"@{self.world.image_digest}", controller)

    def test_installed_package_older_than_the_security_index_is_listed_and_counted(self) -> None:
        self.installed = {"example-lib": "1.0-1", "example-updated": "1.5-1"}
        plan = self.plan()
        found = plan["base_packages"]
        self.assertEqual("compared", found["status"])
        self.assertIn({"package": "example-lib", "installed": "1.0-1", "target": "1.0-1+deb13u1"}, found["updates"])
        self.assertIn({"package": "example-updated", "installed": "1.5-1", "target": "1.6-1"}, found["updates"], "trixie-updates counts too")
        self.assertEqual(2, len(found["updates"]))
        self.assertIn(f"python:3.12-slim@{plan['base_image']['current']}", self.listed[0], "the pinned reference is the one listed")

    def test_equal_or_newer_installed_package_is_not_listed(self) -> None:
        self.installed = {"example-equal": "2.0-1", "example-newer": "3.0-1"}
        found = self.plan()["base_packages"]
        self.assertEqual("compared", found["status"])
        self.assertEqual([], found["updates"])

    def test_package_absent_from_all_three_indexes_is_not_listed(self) -> None:
        self.installed = {"example-gone": "1.0-1", "example-lib": "1.0-1"}
        found = self.plan()["base_packages"]
        self.assertEqual(["example-lib"], [item["package"] for item in found["updates"]])

    def test_docker_absent_says_so_and_does_not_claim_zero_updates(self) -> None:
        self.installed = None
        plan = self.plan()
        self.assertEqual("skipped", plan["base_packages"]["status"])
        text = rd.summary(plan)
        self.assertIn("Base package comparison skipped: docker is not available", text)
        self.assertNotIn("base packages have updates", text)
        self.assertNotIn("0 base packages", text)

    def test_summary_names_the_count_of_base_packages_with_updates(self) -> None:
        self.installed = {"example-lib": "1.0-1", "example-updated": "1.5-1", "example-equal": "2.0-1"}
        text = rd.summary(self.plan())
        self.assertIn("2 base packages have updates", text)
        self.assertIn("  example-lib 1.0-1 -> 1.0-1+deb13u1", text)
        self.installed = {"example-equal": "2.0-1"}
        self.assertIn("0 base packages have updates", rd.summary(self.plan()))

    def test_summary_tools_line_has_a_space_for_a_string_and_keeps_the_table_for_a_dict(self) -> None:
        plan = self.plan()
        text = rd.summary(dict(plan, tools="skipped for this test"))
        self.assertIn("\nTools: skipped for this test\n", text)
        self.assertNotIn("Tools:skipped", text)
        self.assertIn("Tools (scripts/ci/tool-pins.json):", rd.summary(plan))

    def test_plan_digest_covers_the_base_package_result_and_apply_checks_it(self) -> None:
        self.installed = {"example-lib": "1.0-1"}
        digest = self.plan()["digest"]
        self.installed = {"example-equal": "2.0-1"}
        self.assertNotEqual(digest, self.plan()["digest"])
        before = self.snapshot()
        with self.assertRaises(rd.RefreshError):
            rd.apply_plan(self.repo, digest, **self.kwargs())
        self.assertEqual(before, self.snapshot())
        self.installed = {"example-lib": "1.0-1"}
        rd.apply_plan(self.repo, digest, **self.kwargs())

    def test_default_lister_returns_none_without_docker(self) -> None:
        with mock.patch.object(rd.shutil, "which", return_value=None):
            self.assertIsNone(rd.default_list_base_packages("example/image@sha256:" + "a" * 64))

    def test_default_lister_parses_name_version_lines(self) -> None:
        done = mock.Mock(returncode=0, stdout="example-lib 1.0-1\nexample-equal 2:2.0-1\n\n")
        with mock.patch.object(rd.shutil, "which", return_value="/usr/bin/docker-fake"), mock.patch.object(rd.subprocess, "run", return_value=done) as run:
            self.assertEqual({"example-lib": "1.0-1", "example-equal": "2:2.0-1"}, rd.default_list_base_packages("example/image@sha256:" + "a" * 64))
        self.assertIn("dpkg-query", run.call_args.args[0])
        self.assertIn("timeout", run.call_args.kwargs)
        with mock.patch.object(rd.shutil, "which", return_value="/usr/bin/docker-fake"), mock.patch.object(rd.subprocess, "run", return_value=mock.Mock(returncode=1, stdout="")):
            self.assertIsNone(rd.default_list_base_packages("example/image@sha256:" + "a" * 64))

    def test_failed_fetch_names_the_url_and_changes_nothing(self) -> None:
        self.world.fail.add(self.world.config_url)
        before = self.snapshot()
        with self.assertRaises(rd.RefreshError) as caught:
            self.plan()
        self.assertIn(self.world.config_url, str(caught.exception))
        with self.assertRaises(rd.RefreshError):
            rd.apply_plan(self.repo, "a" * 64, **self.kwargs())
        self.assertEqual(before, self.snapshot())

    def test_no_half_written_file_when_a_rename_fails(self) -> None:
        digest = self.plan()["digest"]
        before = self.snapshot()
        real_replace = os.replace
        calls = []

        def flaky(source, target):
            calls.append(target)
            if len(calls) == 3:
                raise OSError("disk full")
            return real_replace(source, target)

        with mock.patch.object(rd.os, "replace", flaky), self.assertRaises(rd.RefreshError):
            rd.apply_plan(self.repo, digest, **self.kwargs())
        self.assertGreaterEqual(len(calls), 3)
        self.assertEqual(before, self.snapshot(), "every file is the old one again and no temp file is left behind")

    def test_cli_plan_writes_json_and_prints_the_digest(self) -> None:
        output = Path(self.scratch.name) / "plan.json"
        with mock.patch("sys.stdout") as stdout:
            code = rd.main(["plan", "--repo", str(self.repo), "--output", str(output)], **self.kwargs())
        self.assertEqual(0, code)
        plan = json.loads(output.read_text(encoding="utf-8"))
        printed = "".join(call.args[0] for call in stdout.write.call_args_list)
        self.assertIn(f"apply --confirm {plan['digest']}", printed)
        with mock.patch("sys.stdout") as stdout:
            self.assertEqual(0, rd.main(["apply", "--repo", str(self.repo), "--confirm", plan["digest"]], **self.kwargs()))
        self.assertIn("Not committed", "".join(call.args[0] for call in stdout.write.call_args_list))


if __name__ == "__main__":
    unittest.main()
