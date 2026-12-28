"""FC-G5-REPRO: the offline bundle's chart archive and image build do not depend on build time.  No Docker or network runs; ``run`` is mocked."""
from __future__ import annotations

import gzip
import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build_offline_bundle.py"
spec = importlib.util.spec_from_file_location("build_offline_bundle_repro", SCRIPT)
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)


def helm_like(path: Path, mtime: int) -> None:
    with tarfile.open(path, "w:gz") as packed:
        for name, data in (("forgecommand/Chart.yaml", b"name: x\n"), ("forgecommand/values.yaml", b"a: 1\n")):
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), mtime
            packed.addfile(info, io.BytesIO(data))


class ContextTimesTests(unittest.TestCase):
    def test_every_staged_file_and_directory_gets_the_epoch(self) -> None:
        import os
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "a" / "b").mkdir(parents=True)
            (root / "a" / "b" / "f.txt").write_text("x")
            os.symlink("f.txt", root / "a" / "b" / "link")
            bundle.normalise_context_times(root, 1_000_000)
            for path in [root, *root.rglob("*")]:
                if not path.is_symlink():
                    self.assertEqual(1_000_000, int(path.stat().st_mtime), str(path))


class ChartArchiveTests(unittest.TestCase):
    def test_two_archives_made_at_different_times_become_identical(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            first, second = Path(folder) / "a.tgz", Path(folder) / "b.tgz"
            helm_like(first, 1_700_000_000)
            helm_like(second, 1_800_000_000)
            for archive in (first, second):
                bundle.normalise_chart_archive(archive, 1_750_000_000)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with tarfile.open(first) as packed:
                self.assertEqual({1_750_000_000}, {member.mtime for member in packed.getmembers()})
                self.assertEqual(b"a: 1\n", packed.extractfile("forgecommand/values.yaml").read())
            self.assertEqual(1_750_000_000, int.from_bytes(first.read_bytes()[4:8], "little"))  # gzip header mtime
            self.assertEqual(b"\x1f\x8b", first.read_bytes()[:2])
            gzip.decompress(first.read_bytes())

    def test_epoch_is_the_commit_time_unless_exported(self) -> None:
        with mock.patch.dict("os.environ", {}, clear=False) as env:
            env.pop("SOURCE_DATE_EPOCH", None)
            with mock.patch.object(bundle, "run", return_value="1750000000\n") as ran:
                self.assertEqual(1_750_000_000, bundle.source_date_epoch())
            self.assertEqual(["git", "log", "-1", "--format=%ct"], ran.call_args.args[0])
            env["SOURCE_DATE_EPOCH"] = "42"
            self.assertEqual(42, bundle.source_date_epoch())
            env["SOURCE_DATE_EPOCH"] = "yesterday"
            with self.assertRaises(bundle.BundleError):
                bundle.source_date_epoch()

    def test_build_passes_no_provenance_or_sbom_and_normalises_the_chart(self) -> None:
        calls: list[list[str]] = []
        def fake_run(argv, **_):
            calls.append(list(argv))
            return "sha256:x\n" if argv[:3] == ["docker", "image", "inspect"] else ""
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(bundle, "run", side_effect=fake_run), \
                mock.patch.object(bundle, "verify_wheelhouse", return_value=[]), \
                mock.patch.object(bundle, "resolve_base_image_id", return_value="sha256:b"), \
                mock.patch.object(bundle, "source_date_epoch", return_value=7), \
                mock.patch.object(bundle, "normalise_chart_archive") as normalise, \
                mock.patch.object(bundle, "stage_context"), \
                mock.patch.object(bundle, "verify_directory", return_value=[]):
            out = Path(folder) / "out"
            def helm_writes(argv, **kw):
                if argv[:2] == ["helm", "package"]:  # the bundle is built in a scratch folder, so helm is told where to write
                    chart = Path(argv[argv.index("--destination") + 1]) / "forgecommand-0.0.0.tgz"
                    chart.parent.mkdir(parents=True, exist_ok=True)
                    chart.write_bytes(b"")
                return fake_run(argv, **kw)
            with mock.patch.object(bundle, "run", side_effect=helm_writes):
                bundle.build(out, image_tag="t:1", wheel_source=Path(folder), platform="p", remove_image=False, base_image="b")
                self.assertEqual("1970-01-01T00:00:07Z", json.loads((out / "MANIFEST.json").read_text())["created_at"])
                calls_default = list(calls)
                calls.clear()
                bundle.build(Path(folder) / "out2", image_tag="t:1", wheel_source=Path(folder), platform="p", remove_image=False, base_image="b", no_cache=True)
                self.assertIn("--no-cache", next(argv for argv in calls if argv[:3] == ["docker", "buildx", "build"]))
        calls = calls_default
        built = next(argv for argv in calls if argv[:3] == ["docker", "buildx", "build"])
        self.assertNotIn("--no-cache", built)
        self.assertIn("--provenance=false", built)
        self.assertIn("--sbom=false", built)
        self.assertIn("SOURCE_DATE_EPOCH=7", built)
        self.assertIn("type=docker,name=t:1,rewrite-timestamp=true", built)
        self.assertEqual([("forgecommand-0.0.0.tgz", 7)] * 2, [(call.args[0].name, call.args[1]) for call in normalise.call_args_list])  # once per build


def made_wheel(path: Path, *, level: int, backwards: bool, stamp: tuple, mode: int, generator: str = "setuptools (84.2.1)") -> None:
    """A small wheel whose bytes depend on how it was zipped, as one built on another host would."""
    import base64
    import hashlib
    import zipfile
    members = {
        "demo/__init__.py": b"VALUE = 1\n",
        "demo-1.0.dist-info/METADATA": b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n",
        "demo-1.0.dist-info/WHEEL": f"Wheel-Version: 1.0\nGenerator: {generator}\nRoot-Is-Purelib: true\nTag: py3-none-any\n".encode(),
    }
    lines = [f"{name},sha256={base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()},{len(data)}\n" for name, data in members.items()]
    members["demo-1.0.dist-info/RECORD"] = ("".join(lines) + "demo-1.0.dist-info/RECORD,,\n").encode()
    names = sorted(members, reverse=backwards)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=level) as archive:
        for name in names:
            info = zipfile.ZipInfo(name, stamp)
            info.external_attr = mode << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, members[name], compresslevel=level)


class PureWheelNormaliseTests(unittest.TestCase):
    def normalised(self, folder: str, name: str, **how) -> bytes:
        path = Path(folder) / name
        made_wheel(path, **how)
        bundle.normalise_wheel(path)
        return path.read_bytes()

    def test_wheels_that_differ_only_in_how_they_were_zipped_become_identical(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            first = self.normalised(folder, "a.whl", level=1, backwards=False, stamp=(1980, 1, 1, 0, 0, 0), mode=0o100644)
            second = self.normalised(folder, "b.whl", level=9, backwards=True, stamp=(2024, 5, 6, 7, 8, 10), mode=0o100664)
            self.assertEqual(first, second)

    def test_the_build_tool_version_is_not_part_of_the_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            old = self.normalised(folder, "a.whl", level=6, backwards=False, stamp=(1980, 1, 1, 0, 0, 0), mode=0o100644, generator="setuptools (84.0.0)")
            new = self.normalised(folder, "b.whl", level=6, backwards=False, stamp=(1980, 1, 1, 0, 0, 0), mode=0o100644, generator="setuptools (84.2.1)")
            self.assertEqual(old, new)

    def test_the_normalised_wheel_is_still_a_valid_wheel(self) -> None:
        import base64
        import hashlib
        import zipfile
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a.whl"
            made_wheel(path, level=9, backwards=True, stamp=(2024, 5, 6, 7, 8, 10), mode=0o100664)
            bundle.normalise_wheel(path)
            with zipfile.ZipFile(path) as archive:
                self.assertIsNone(archive.testzip())
                names = archive.namelist()
                self.assertEqual("demo-1.0.dist-info/RECORD", names[-1])
                self.assertEqual(sorted(names[:-1]), names[:-1])
                record = archive.read("demo-1.0.dist-info/RECORD").decode().splitlines()
                self.assertIn("demo-1.0.dist-info/RECORD,,", record)
                for line in record:
                    name, digest, size = line.split(",")
                    if digest:
                        data = archive.read(name)
                        self.assertEqual("sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode(), digest, name)
                        self.assertEqual(str(len(data)), size, name)
                self.assertEqual({0o100644}, {info.external_attr >> 16 for info in archive.infolist()})
                self.assertEqual({zipfile.ZIP_STORED}, {info.compress_type for info in archive.infolist()})


if __name__ == "__main__":
    unittest.main()
