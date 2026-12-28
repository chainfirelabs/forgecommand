"""FC-INST-PY-a: the release and bundle checks of ``install.sh``, now ``scripts/install_check.py`` (T2 of the FC-INST-PY contract).

The checker is loaded and run in this process (stdlib only, nothing written).  Every refusal keeps the words ``install.sh`` used to print;
the cases the shell left undefined (a malformed or doubled SHA256SUMS line, a file that is not regular, an oversized RELEASE or SHA256SUMS,
an INSTALLED that is a link) have their own refusal.  One test runs the file the way ``install.sh`` does, with ``python -I``.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import re
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts" / "install_check.py"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
RELEASE_ID = "forgecommand-0123456"
WHEEL_NAME = "forgecommand-0.0.1-py3-none-any.whl"
WHEEL_BYTES = b"not a real wheel, the checker never opens one"


def load_checker():
    spec = importlib.util.spec_from_file_location("install_check_under_test", CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = load_checker()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def release_text(python_tags: str | None = None, **changes: str) -> str:
    fields = {"bundle_schema": "1", "release_id": RELEASE_ID, "source_commit": COMMIT, "wheel": f"wheelhouse/{WHEEL_NAME}",
              "wheel_sha256": sha256(WHEEL_BYTES)}
    fields.update(changes)
    text = "".join(f"{key}={value}\n" for key, value in fields.items())
    if python_tags is not None:
        text += f"python_tags={python_tags}\n"
    return text


def write_bundle(directory: Path, release: str | None = None, extra_wheels: tuple[str, ...] = ()) -> Path:
    """A bundle the checker accepts: RELEASE, the wheel, and optionally more wheels (named, content = the name), listed in SHA256SUMS."""
    (directory / "wheelhouse").mkdir(parents=True)
    (directory / "wheelhouse" / WHEEL_NAME).write_bytes(WHEEL_BYTES)
    text = release if release is not None else release_text()
    (directory / "RELEASE").write_text(text)
    rows = [(sha256(text.encode()), "RELEASE"), (sha256(WHEEL_BYTES), f"wheelhouse/{WHEEL_NAME}")]
    for name in extra_wheels:
        (directory / "wheelhouse" / name).write_bytes(name.encode())
        rows.append((sha256(name.encode()), f"wheelhouse/{name}"))
    write_sums(directory, rows)
    return directory


def write_sums(directory: Path, rows: list[tuple[str, str]]) -> None:
    (directory / "SHA256SUMS").write_text("".join(f"{digest}  {path}\n" for digest, path in rows))


IMAGE_DIGEST = "sha256:" + "ab" * 32
IMAGE_REFERENCE = "forgecommand:0.0.1"


def oci_tar(path: Path, index: bytes | None = None, *, kind: bytes = tarfile.REGTYPE, size_pad: int = 0, name: str = "index.json",
            twice: bool = False) -> None:
    """A small ``docker save`` shaped tar: oci-layout, a blob and a top-level index.json (the one thing the checker reads)."""
    if index is None:
        index = json.dumps({"manifests": [{"digest": IMAGE_DIGEST}]}).encode()
    index += b" " * size_pad
    with tarfile.open(path, "w") as archive:
        for entry in ("oci-layout", "blobs/sha256/" + "cd" * 32):
            info = tarfile.TarInfo(entry)
            info.size = 2
            archive.addfile(info, io.BytesIO(b"{}"))
        for _ in range(2 if twice else 1):
            info = tarfile.TarInfo(name)
            info.type = kind
            if kind == tarfile.SYMTYPE:
                info.linkname = "oci-layout"
                archive.addfile(info)
            else:
                info.size = len(index)
                archive.addfile(info, io.BytesIO(index))


def write_container_bundle(directory: Path, *, image: bool = True, chart: bool = True, keys: bool = True, release_changes: dict | None = None,
                           **tar_options: object) -> Path:
    """A bundle that also carries images/forgecommand_0.0.1.tar and charts/forgecommand-0.0.1.tgz, with the two RELEASE keys."""
    changes = {"image_reference": IMAGE_REFERENCE, "image_digest": IMAGE_DIGEST} if keys else {}
    changes.update(release_changes or {})
    text = release_text(**changes)
    write_bundle(directory, text)
    rows = [(sha256(text.encode()), "RELEASE"), (sha256(WHEEL_BYTES), f"wheelhouse/{WHEEL_NAME}")]
    if image:
        (directory / "images").mkdir()
        oci_tar(directory / "images/forgecommand_0.0.1.tar", **tar_options)
        rows.append((sha256((directory / "images/forgecommand_0.0.1.tar").read_bytes()), "images/forgecommand_0.0.1.tar"))
    if chart:
        (directory / "charts").mkdir()
        (directory / "charts/forgecommand-0.0.1.tgz").write_bytes(b"chart")
        rows.append((sha256(b"chart"), "charts/forgecommand-0.0.1.tgz"))
    write_sums(directory, sorted(rows, key=lambda row: row[1]))
    return directory


def fake_python(path: Path, tag: str) -> str:
    """A program that answers ``-I -c CODE`` the way a Python of that tag would (cp313 -> 3.13)."""
    minor = tag[3:]
    path.write_text(f"#!/bin/sh\ncase \"$3\" in *cp%d*) echo {tag};; *) echo 3.{minor};; esac\n")
    path.chmod(0o755)
    return str(path)


class Run:
    def __init__(self, code: int, out: str, err: str) -> None:
        self.code = code
        self.out = out
        self.err = err

    def values(self, key: str) -> list[str]:
        return [line[len(key) + 1:] for line in self.out.splitlines() if line.startswith(f"{key}=")]

    def one(self, key: str) -> str:
        found = self.values(key)
        assert len(found) == 1, (key, self.out)
        return found[0]


class CheckerCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="fc-install-check-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.data = self.tmp / "data"
        self.data.mkdir()
        self.bundle = write_bundle(self.tmp / "bundle")
        self.python = sys.executable

    def run_check(self, *extra: str, bundle: Path | None = None, expected: str | None = None, pythons: tuple[str, ...] | None = None,
                  source: Path | None = None, data: str | None = None, cmd: str = "forgecommand", opt_out: bool | None = None) -> Run:
        """``opt_out`` None: a bundle given without ``expected`` is run with --no-expected-sha256 (the tests of the bundle's contents); False: neither option."""
        argv = ["--source-dir", str(source or self.tmp / "nosource"), "--data-dir", data or str(self.data), "--product-dir", "forgecommand", "--product-cmd", cmd]
        for python in pythons or (self.python,):
            argv += ["--python", python]
        if bundle is not None:
            argv += ["--bundle", str(bundle)]
        if expected is not None:
            argv += ["--expected-sha256", expected]
        if opt_out or (opt_out is None and bundle is not None and expected is None):
            argv += ["--no-expected-sha256"]
        out, err = io.StringIO(), io.StringIO()
        code = check.main([*argv, *extra], out, err)
        return Run(code, out.getvalue(), err.getvalue())

    def refused(self, done: Run, words: str) -> None:
        self.assertEqual(done.code, 1, done.out + done.err)
        self.assertEqual(done.out.count("action="), 0, "a refusal prints no result")
        self.assertIn(f"ERROR: {words}", done.err)
        self.assertEqual(done.err.count("ERROR:"), 1, done.err)

    def written(self) -> list[str]:
        return sorted(str(path.relative_to(self.tmp)) for path in self.tmp.rglob("*"))


class BundleTests(CheckerCase):
    def test_good_bundle_prints_only_key_value_lines_and_the_marker(self) -> None:
        sums = (self.bundle / "SHA256SUMS").read_bytes()
        before = self.written()
        done = self.run_check(bundle=self.bundle, expected=sha256(sums).upper())
        self.assertEqual(done.code, 0, done.err)
        self.assertEqual(done.err, "")
        for line in done.out.splitlines():
            self.assertRegex(line, r"^[a-z_]+=")
        self.assertEqual(done.one("action"), "create")
        self.assertEqual(done.one("release_id"), RELEASE_ID)
        self.assertEqual(done.one("release_dir"), f"{self.data}/forgecommand/{RELEASE_ID}")
        self.assertEqual(done.one("python"), self.python)
        self.assertEqual(done.one("wheel"), f"wheelhouse/{WHEEL_NAME}")
        self.assertEqual(done.values("marker"), ["mode=bundle", f"release_id={RELEASE_ID}", f"sums_sha256={sha256(sums)}", f"wheel_sha256={sha256(WHEEL_BYTES)}"])
        self.assertEqual(done.values("info"), [f"== Verify the bundle {self.bundle}", f"bundle verified: {RELEASE_ID}, source {COMMIT}, 2 files"])
        self.assertEqual(done.values("warn"), [])
        self.assertEqual(self.written(), before, "the checker writes nothing")

    def test_with_the_opt_out_a_warning_line_is_printed_between_the_two_info_lines(self) -> None:
        done = self.run_check(bundle=self.bundle, opt_out=True)
        self.assertEqual(done.code, 0, done.err)
        order = [line.split("=", 1)[0] for line in done.out.splitlines()][:3]
        self.assertEqual(order, ["info", "warn", "info"])
        self.assertEqual(check.NO_DIGEST_WARNING, done.one("warn"))
        self.assertIn("--no-expected-sha256 given: the bundle is checked only against its own SHA256SUMS", done.one("warn"))
        self.assertIn("internally consistent", done.one("warn"))

    # ------------------------------------------------------------------ SEC-07: a bundle is checked against the digest printed when it was built
    def rewritten(self) -> Path:
        """The bundle of setUp with its wheel replaced and RELEASE and SHA256SUMS rewritten to match: consistent, but not the bundle that was built."""
        bundle = self.tmp / "rewritten"
        shutil.copytree(self.bundle, bundle)
        added = b"not the wheel that was built"
        (bundle / "wheelhouse" / WHEEL_NAME).write_bytes(added)
        text = release_text(wheel_sha256=sha256(added))
        (bundle / "RELEASE").write_text(text)
        write_sums(bundle, [(sha256(text.encode()), "RELEASE"), (sha256(added), f"wheelhouse/{WHEEL_NAME}")])
        return bundle

    def test_a_bundle_with_neither_a_digest_nor_the_opt_out_is_refused_and_names_both_commands(self) -> None:
        bundle = self.rewritten()
        before = self.written()
        done = self.run_check(bundle=bundle, opt_out=False)
        self.refused(done, "No --expected-sha256 was given, so this bundle cannot be checked against the one that was built, and nothing was changed.")
        self.assertIn("travels with it, so anyone who could replace the bundle could replace that list too", done.err)
        self.assertIn('the line starting "SHA256SUMS SHA-256:" that scripts/build_install_bundle.py printed', done.err)
        self.assertIn(f'  ./install.sh --bundle "{bundle}" --expected-sha256 "<digest>"\n', done.err)
        self.assertIn(f'  ./install.sh --bundle "{bundle}" --no-expected-sha256\n', done.err)
        self.assertEqual(done.out, "", "the refusal comes before the bundle is even read")
        self.assertEqual(self.written(), before)

    def test_the_refusal_names_the_route_that_was_run(self) -> None:
        for product, option in (("forgecommand-worker", "--worker "), ("forgecommand-kubernetes", "--kubernetes ")):
            with self.subTest(product):
                out, err = io.StringIO(), io.StringIO()
                code = check.main(["--source-dir", str(self.tmp), "--data-dir", str(self.data), "--product-dir", product, "--product-cmd", "forgecommand",
                                   "--python", self.python, "--bundle", str(self.bundle)], out, err)
                self.assertEqual(code, 1)
                self.assertIn(f'./install.sh {option}--bundle "{self.bundle}" --no-expected-sha256', err.getvalue())

    def test_a_rewritten_bundle_is_refused_against_the_digest_printed_when_it_was_built(self) -> None:
        built = sha256((self.bundle / "SHA256SUMS").read_bytes())
        self.refused(self.run_check(bundle=self.rewritten(), expected=built),
                     "SHA256SUMS does not match the digest you supplied. This is not the bundle you meant, or it was changed.")

    def test_the_opt_out_still_installs_a_consistent_bundle_with_the_warning(self) -> None:
        done = self.run_check(bundle=self.rewritten(), opt_out=True)
        self.assertEqual(done.code, 0, done.err)
        self.assertEqual(done.one("warn"), check.NO_DIGEST_WARNING)

    def test_a_digest_and_the_opt_out_together_are_refused(self) -> None:
        digest = sha256((self.bundle / "SHA256SUMS").read_bytes())
        self.refused(self.run_check(bundle=self.bundle, expected=digest, opt_out=True),
                     "--expected-sha256 and --no-expected-sha256 cannot be used together. Give the digest to check the bundle against, "
                     "or --no-expected-sha256 to skip that check. Nothing was changed.")

    def test_the_opt_out_without_a_bundle_is_refused(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stopped:
            self.run_check(opt_out=True)
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("--no-expected-sha256 only applies with --bundle", err.getvalue())

    def test_a_wrong_expected_digest_is_refused_in_either_case(self) -> None:
        self.refused(self.run_check(bundle=self.bundle, expected="0" * 64),
                     "SHA256SUMS does not match the digest you supplied. This is not the bundle you meant, or it was changed.")

    def test_not_a_bundle(self) -> None:
        empty = self.tmp / "empty"
        empty.mkdir()
        self.refused(self.run_check(bundle=empty), f"{empty} is not a release bundle: it needs RELEASE, SHA256SUMS and wheelhouse/.")

    def test_a_symlinked_file_is_refused(self) -> None:
        (self.bundle / "link").symlink_to(self.bundle / "RELEASE")
        self.refused(self.run_check(bundle=self.bundle), "The bundle contains symbolic links; refusing.")

    def test_a_symlinked_folder_is_refused(self) -> None:
        (self.tmp / "elsewhere").mkdir()
        (self.bundle / "wheelhouse" / "more").symlink_to(self.tmp / "elsewhere", target_is_directory=True)
        self.refused(self.run_check(bundle=self.bundle), "The bundle contains symbolic links; refusing.")

    def test_a_listed_file_that_is_a_symlink_is_refused(self) -> None:
        wheel = self.bundle / "wheelhouse" / WHEEL_NAME
        target = self.tmp / "real.whl"
        target.write_bytes(WHEEL_BYTES)
        wheel.unlink()
        wheel.symlink_to(target)
        self.refused(self.run_check(bundle=self.bundle), "The bundle contains symbolic links; refusing.")

    def test_a_symlinked_sums_file_is_refused_even_with_a_digest(self) -> None:
        sums = self.bundle / "SHA256SUMS"
        moved = self.tmp / "sums.real"
        sums.rename(moved)
        sums.symlink_to(moved)
        self.refused(self.run_check(bundle=self.bundle, expected=sha256(moved.read_bytes())), "The bundle contains symbolic links; refusing.")

    def test_extra_hidden_and_unlisted_files_are_refused_with_the_old_trailing_space(self) -> None:
        (self.bundle / "wheelhouse" / "extra.txt").write_text("x")
        (self.bundle / ".hidden").write_text("x")
        self.refused(self.run_check(bundle=self.bundle), "The bundle contains files that SHA256SUMS does not list: .hidden wheelhouse/extra.txt \n")

    def test_a_hidden_file_alone_counts_as_a_file(self) -> None:
        (self.bundle / ".hidden").write_text("x")
        self.refused(self.run_check(bundle=self.bundle), "The bundle contains files that SHA256SUMS does not list: .hidden \n")

    def test_a_nested_file_named_sha256sums_is_not_ignored(self) -> None:
        (self.bundle / "wheelhouse" / "SHA256SUMS").write_text("x")
        self.refused(self.run_check(bundle=self.bundle), "The bundle contains files that SHA256SUMS does not list: wheelhouse/SHA256SUMS \n")

    def test_a_listed_file_that_is_missing_is_refused(self) -> None:
        (self.bundle / "wheelhouse" / WHEEL_NAME).unlink()
        self.refused(self.run_check(bundle=self.bundle), f"SHA256SUMS lists files the bundle does not contain: wheelhouse/{WHEEL_NAME} \n")

    def test_a_changed_byte_is_refused(self) -> None:
        wheel = self.bundle / "wheelhouse" / WHEEL_NAME
        wheel.write_bytes(WHEEL_BYTES + b"!")
        self.refused(self.run_check(bundle=self.bundle),
                     "A bundle file does not match its recorded checksum. Do not install it; rebuild or re-transfer the bundle.")

    def test_an_unexpected_entry_is_refused(self) -> None:
        (self.bundle / "other.txt").write_text("x")
        write_sums(self.bundle, [(sha256(b"x"), "other.txt")])
        self.refused(self.run_check(bundle=self.bundle), "SHA256SUMS lists an unexpected entry: other.txt")
        write_sums(self.bundle, [(sha256(b"x"), "wheelhouse/sub/../x.whl")])
        self.refused(self.run_check(bundle=self.bundle), "SHA256SUMS lists an unexpected entry: wheelhouse/sub/../x.whl")

    def test_a_malformed_sums_line_is_refused(self) -> None:
        good = sha256(WHEEL_BYTES)
        for bad in (f"{good} *wheelhouse/{WHEEL_NAME}", f"{good.upper()}  wheelhouse/{WHEEL_NAME}", f"{good[:-1]}  wheelhouse/{WHEEL_NAME}",
                    f"{good} wheelhouse/{WHEEL_NAME}", f"{good}  ", "", "RELEASE"):
            with self.subTest(bad):
                (self.bundle / "SHA256SUMS").write_text(bad + "\n")
                done = self.run_check(bundle=self.bundle)
                self.assertEqual(done.code, 1)
                self.assertIn("ERROR: SHA256SUMS has a line that is not '<64 lowercase hex digits>, two spaces, a path'", done.err)

    def test_a_path_listed_twice_is_refused(self) -> None:
        rows = [(sha256(release_text().encode()), "RELEASE"), (sha256(WHEEL_BYTES), f"wheelhouse/{WHEEL_NAME}"), (sha256(WHEEL_BYTES), f"wheelhouse/{WHEEL_NAME}")]
        write_sums(self.bundle, rows)
        self.refused(self.run_check(bundle=self.bundle), f"SHA256SUMS lists wheelhouse/{WHEEL_NAME} more than once.")

    def test_a_file_that_is_not_regular_is_refused(self) -> None:
        os.mkfifo(self.bundle / "wheelhouse" / "pipe")
        done = self.run_check(bundle=self.bundle)
        self.assertEqual(done.code, 1)
        self.assertIn("ERROR: The bundle holds wheelhouse/pipe, which is not a regular file; refusing.", done.err)

    @unittest.skipIf(os.geteuid() == 0, "root can read any file")
    def test_an_unreadable_file_is_refused(self) -> None:
        wheel = self.bundle / "wheelhouse" / WHEEL_NAME
        wheel.chmod(0)
        self.addCleanup(wheel.chmod, 0o644)
        self.refused(self.run_check(bundle=self.bundle),
                     f"A bundle file cannot be read as a plain file: wheelhouse/{WHEEL_NAME}. Do not install it; rebuild or re-transfer the bundle.")

    def test_oversized_sums_and_release_are_refused(self) -> None:
        (self.bundle / "SHA256SUMS").write_bytes(b"x" * (1024 * 1024 + 1))
        self.refused(self.run_check(bundle=self.bundle), "SHA256SUMS is larger than 1 MiB; refusing.")
        big = self.tmp / "big"
        write_bundle(big, release_text() + "#" * (64 * 1024))
        self.refused(self.run_check(bundle=big), "RELEASE is larger than 64 KiB; refusing.")

    def test_a_release_at_exactly_the_cap_is_read(self) -> None:
        text = release_text()
        text += "#" * (64 * 1024 - len(text) - 1) + "\n"
        self.assertEqual(len(text.encode()), 64 * 1024)
        big = self.tmp / "exact"
        write_bundle(big, text)
        self.assertEqual(self.run_check(bundle=big, expected=sha256((big / "SHA256SUMS").read_bytes())).code, 0)


class ContainerBundleTests(CheckerCase):
    def bundle_of(self, **options: object) -> Path:
        return write_container_bundle(self.tmp / "container", **options)

    def refusal(self, bundle: Path, words: str) -> None:
        done = self.run_check(bundle=bundle)
        self.assertEqual(done.code, 1, done.out + done.err)
        self.assertEqual(done.out.count("action="), 0)
        self.assertIn(words, done.err)

    def test_accepted_bundle_reports_image_and_chart(self) -> None:
        done = self.run_check(bundle=self.bundle_of())
        self.assertEqual(done.code, 0, done.err)
        self.assertEqual(done.one("image_archive"), "images/forgecommand_0.0.1.tar")
        self.assertEqual(done.one("image_digest"), IMAGE_DIGEST)
        self.assertEqual(done.one("image_reference"), IMAGE_REFERENCE)
        self.assertEqual(done.one("chart"), "charts/forgecommand-0.0.1.tgz")
        self.assertEqual(done.values("info")[-1], f"bundle verified: {RELEASE_ID}, source {COMMIT}, 4 files")

    def test_legacy_bundle_prints_no_image_lines(self) -> None:
        done = self.run_check(bundle=self.bundle)
        self.assertEqual(done.code, 0, done.err)
        for key in ("image_archive", "image_digest", "image_reference", "chart"):
            self.assertEqual(done.values(key), [])

    def test_digest_mismatch_is_refused(self) -> None:
        bundle = self.bundle_of(release_changes={"image_digest": "sha256:" + "00" * 32})
        self.refusal(bundle, "The image archive does not match the image digest in RELEASE.")
        self.assertIn("Nothing was installed.", self.run_check(bundle=bundle).err)

    def test_two_manifests_are_refused(self) -> None:
        index = json.dumps({"manifests": [{"digest": IMAGE_DIGEST}, {"digest": IMAGE_DIGEST}]}).encode()
        self.refusal(self.bundle_of(index=index), "must record exactly one image")

    def test_bad_index_digest_form_is_refused(self) -> None:
        for digest in ("sha256:" + "AB" * 32, "sha256:abc", "md5:" + "ab" * 16, 5):
            index = json.dumps({"manifests": [{"digest": digest}]}).encode()
            shutil.rmtree(self.tmp / "container", ignore_errors=True)
            self.refusal(self.bundle_of(index=index), "records an image digest that is not sha256:")

    def test_index_that_is_not_json_is_refused(self) -> None:
        self.refusal(self.bundle_of(index=b"{not json"), "not valid JSON")

    def test_missing_release_keys_are_refused(self) -> None:
        self.refusal(self.bundle_of(keys=False), "RELEASE must contain exactly one image_reference= line")
        shutil.rmtree(self.tmp / "container")
        bundle = write_container_bundle(self.tmp / "container", keys=True, release_changes={"image_reference": IMAGE_REFERENCE})
        text = (bundle / "RELEASE").read_text().replace(f"image_digest={IMAGE_DIGEST}\n", "")
        (bundle / "RELEASE").write_text(text)
        write_sums(bundle, sorted([(sha256(text.encode()), "RELEASE"), (sha256(WHEEL_BYTES), f"wheelhouse/{WHEEL_NAME}"),
                                   (sha256((bundle / "images/forgecommand_0.0.1.tar").read_bytes()), "images/forgecommand_0.0.1.tar"),
                                   (sha256(b"chart"), "charts/forgecommand-0.0.1.tgz")], key=lambda row: row[1]))
        self.refusal(bundle, "RELEASE must contain exactly one image_digest= line")

    def test_malformed_release_keys_are_refused(self) -> None:
        self.refusal(self.bundle_of(release_changes={"image_digest": "sha256:" + "AB" * 32}), "RELEASE image_digest is not sha256:")
        shutil.rmtree(self.tmp / "container")
        self.refusal(self.bundle_of(release_changes={"image_reference": "bad ref"}), "RELEASE image_reference is not a plain image reference")

    def test_image_without_chart_and_chart_without_image_are_refused(self) -> None:
        self.refusal(self.bundle_of(chart=False), "exactly one image archive and exactly one chart together (it has 1 and 0)")
        shutil.rmtree(self.tmp / "container")
        self.refusal(self.bundle_of(image=False), "exactly one image archive and exactly one chart together (it has 0 and 1)")

    def test_keys_without_any_archive_are_refused(self) -> None:
        self.refusal(self.bundle_of(image=False, chart=False), "exactly one image archive and exactly one chart together (it has 0 and 0)")

    def test_two_image_archives_are_refused(self) -> None:
        bundle = self.bundle_of()
        second = bundle / "images/other.tar"
        oci_tar(second)
        rows = [line.split("  ", 1) for line in (bundle / "SHA256SUMS").read_text().splitlines()]
        rows.append([sha256(second.read_bytes()), "images/other.tar"])
        write_sums(bundle, sorted(((a, b) for a, b in rows), key=lambda row: row[1]))
        self.refusal(bundle, "exactly one image archive and exactly one chart together (it has 2 and 1)")

    def test_symlinked_index_json_is_refused(self) -> None:
        self.refusal(self.bundle_of(kind=tarfile.SYMTYPE), "index.json that is not a regular file")

    def test_a_directory_named_index_json_is_refused(self) -> None:
        self.refusal(self.bundle_of(kind=tarfile.DIRTYPE), "index.json that is not a regular file")

    def test_two_index_json_members_are_refused(self) -> None:
        self.refusal(self.bundle_of(twice=True), "holds 2")

    def test_missing_index_json_is_refused(self) -> None:
        self.refusal(self.bundle_of(name="nested/index.json"), "holds 0")

    def test_oversize_index_json_is_refused(self) -> None:
        self.refusal(self.bundle_of(size_pad=check.MAX_IMAGE_INDEX), "index.json larger than 1 MiB")

    def test_archive_that_is_not_a_tar_is_refused(self) -> None:
        bundle = self.bundle_of()
        (bundle / "images/forgecommand_0.0.1.tar").write_bytes(b"x" * 2048)
        rows = [line.split("  ", 1) for line in (bundle / "SHA256SUMS").read_text().splitlines()]
        rows = [[sha256(b"x" * 2048) if path.startswith("images/") else digest, path] for digest, path in rows]
        write_sums(bundle, [(a, b) for a, b in rows])
        self.refusal(bundle, "is not a readable tar archive")

    def test_symlinked_archive_in_the_bundle_is_refused(self) -> None:
        bundle = self.bundle_of()
        real = self.tmp / "real.tar"
        shutil.copy2(bundle / "images/forgecommand_0.0.1.tar", real)
        (bundle / "images/forgecommand_0.0.1.tar").unlink()
        (bundle / "images/forgecommand_0.0.1.tar").symlink_to(real)
        self.refusal(bundle, "symbolic links")

    def test_unsafe_names_are_refused(self) -> None:
        bundle = self.bundle_of()
        (bundle / "images/forgecommand_0.0.1.tar").rename(bundle / "images/a b.tar")
        rows = [line.split("  ", 1) for line in (bundle / "SHA256SUMS").read_text().splitlines()]
        write_sums(bundle, [(a, "images/a b.tar" if b.startswith("images/") else b) for a, b in rows])
        self.refusal(bundle, "unexpected entry")


class ReleaseFileTests(CheckerCase):
    def bundle_with(self, name: str, release: str, **kwargs: tuple[str, ...]) -> Path:
        return write_bundle(self.tmp / name, release, **kwargs)

    def test_each_refusal_keeps_its_words(self) -> None:
        wrong_digest = release_text(wheel_sha256="0" * 64)
        cases = {
            "schema": (release_text(bundle_schema="2"), "Unsupported bundle_schema in RELEASE."),
            "id": (release_text(release_id="forgecommand-XYZ"), "RELEASE release_id is not of the form forgecommand-<commit>."),
            "commit": (release_text(source_commit="abc"), "RELEASE source_commit is not a full commit id."),
            "mismatch": (release_text(release_id="forgecommand-fedcba9"), "RELEASE release_id does not match source_commit."),
            "no wheel": (release_text(wheel="wheelhouse/forgecommand-9.whl"), "RELEASE names a wheel that is not in the bundle."),
            "bad wheel name": (release_text(wheel="wheelhouse/other-1.whl"), "RELEASE names a wheel that is not in the bundle."),
            "wheel digest": (wrong_digest, "The forgecommand wheel does not match the digest in RELEASE."),
            "uppercase digest": (release_text(wheel_sha256=sha256(WHEEL_BYTES).upper()), "The forgecommand wheel does not match the digest in RELEASE."),
        }
        for name, (release, words) in cases.items():
            with self.subTest(name):
                self.refused(self.run_check(bundle=self.bundle_with(name.replace(" ", "-"), release)), words)

    def test_each_key_must_appear_exactly_once(self) -> None:
        for key in ("bundle_schema", "release_id", "source_commit", "wheel", "wheel_sha256"):
            lines = release_text().splitlines()
            with self.subTest(key, count=0):
                absent = "\n".join(line for line in lines if not line.startswith(f"{key}=")) + "\n"
                self.refused(self.run_check(bundle=self.bundle_with(f"no-{key}", absent)), f"RELEASE must contain exactly one {key}= line (found 0).")
            with self.subTest(key, count=2):
                twice = "\n".join(lines + [next(line for line in lines if line.startswith(f"{key}="))]) + "\n"
                self.refused(self.run_check(bundle=self.bundle_with(f"two-{key}", twice)), f"RELEASE must contain exactly one {key}= line (found 2).")

    def test_the_value_is_everything_after_the_first_equals_sign_and_nothing_is_executed(self) -> None:
        self.assertEqual(check.release_value(["wheel=a=b=c", "other=1"], "wheel"), "a=b=c")
        self.assertEqual(check.release_value(["x=$(touch /nonexistent/evil)"], "x"), "$(touch /nonexistent/evil)")
        self.refused(self.run_check(bundle=self.bundle_with("shell", release_text(source_commit="$(echo 0123456789abcdef0123456789abcdef01234567)"))),
                     "RELEASE source_commit is not a full commit id.")

    def test_a_release_that_is_not_text_is_refused(self) -> None:
        for name, data in (("nul", release_text().encode() + b"\0"), ("utf", release_text().encode() + b"\xff")):
            with self.subTest(name):
                bundle = write_bundle(self.tmp / name)
                (bundle / "RELEASE").write_bytes(data)
                write_sums(bundle, [(sha256(data), "RELEASE"), (sha256(WHEEL_BYTES), f"wheelhouse/{WHEEL_NAME}")])
                done = self.run_check(bundle=bundle)
                self.assertEqual(done.code, 1)
                self.assertIn("ERROR: RELEASE is not plain text", done.err)

    def test_malformed_python_tags_are_refused(self) -> None:
        for tags in ("", "CP312", "cp312;rm", "cp312,,cp313", " cp312", "cp312,"):
            with self.subTest(tags):
                self.refused(self.run_check(bundle=self.bundle_with(f"tags-{abs(hash(tags))}", release_text(tags))),
                             "RELEASE python_tags is not a comma-separated list of Python tags such as py3 or cp312,cp313.")

    def test_python_tags_must_appear_once(self) -> None:
        self.refused(self.run_check(bundle=self.bundle_with("tags-twice", release_text("py3") + "python_tags=py3\n")), "RELEASE must contain exactly one python_tags= line (found 2).")


class PythonChoiceTests(CheckerCase):
    def served(self, name: str, release: str, pythons: tuple[str, ...], extra: tuple[str, ...] = ()) -> Run:
        return self.run_check(bundle=write_bundle(self.tmp / name, release, extra_wheels=extra), pythons=pythons)

    def test_the_first_python_is_kept_when_it_is_served(self) -> None:
        first, second = fake_python(self.tmp / "p312", "cp312"), fake_python(self.tmp / "p313", "cp313")
        done = self.served("both", release_text("cp312,cp313"), (first, second))
        self.assertEqual(done.one("python"), first)

    def test_a_later_python_is_chosen_when_only_it_is_served(self) -> None:
        first, second = fake_python(self.tmp / "p313", "cp313"), fake_python(self.tmp / "p312", "cp312")
        done = self.served("later", release_text("cp312"), (first, second))
        self.assertEqual(done.code, 0, done.err)
        self.assertEqual(done.one("python"), second)

    def test_no_served_python_is_the_old_refusal_naming_every_tag(self) -> None:
        only = fake_python(self.tmp / "p314", "cp314")
        done = self.served("none", release_text("cp312,cp313"), (only,))
        self.refused(done, f"This bundle needs Python 3.12 or 3.13, but the Python found is 3.14 ({only}); nothing was changed. Install Python 3.12 or 3.13 beside it "
                           "and run this installer again, or ask for a bundle built for Python 3.14.")

    def test_py3_serves_any_python(self) -> None:
        only = fake_python(self.tmp / "p314", "cp314")
        self.assertEqual(self.served("any", release_text("py3"), (only,)).one("python"), only)

    def test_a_python_that_cannot_be_asked_is_not_served(self) -> None:
        done = self.served("broken", release_text("cp312"), (str(self.tmp / "missing-python"),))
        self.assertEqual(done.code, 1)
        self.assertIn("the Python found is unknown", done.err)

    def test_tags_derived_from_a_cp312_wheel(self) -> None:
        wheel = "pydantic_core-2.0-cp312-cp312-manylinux_2_17_x86_64.whl"
        only = fake_python(self.tmp / "p313", "cp313")
        done = self.served("derived", release_text(), (only,), extra=(wheel,))
        self.refused(done, f"This bundle needs Python 3.12, but the Python found is 3.13 ({only}); nothing was changed. Install Python 3.12 beside it "
                           "and run this installer again, or ask for a bundle built for Python 3.13.")
        self.assertEqual(check.derive_python_tags([f"wheelhouse/{wheel}", "RELEASE"]), "cp312")

    def test_pure_wheels_derive_py3(self) -> None:
        only = fake_python(self.tmp / "p313", "cp313")
        done = self.served("pure", release_text(), (only,), extra=("six-1.0-py2.py3-none-any.whl",))
        self.assertEqual(done.code, 0, done.err)
        self.assertEqual(check.derive_python_tags([f"wheelhouse/{WHEEL_NAME}", "wheelhouse/six-1.0-py2.py3-none-any.whl"]), "py3")

    def test_several_compiled_tags_are_sorted_and_joined(self) -> None:
        self.assertEqual(check.derive_python_tags(["wheelhouse/a-1-cp313-cp313-x.whl", "wheelhouse/b-1-cp312.cp313-abi3-x.whl", "RELEASE"]), "cp312,cp313")

    def test_a_listed_name_that_is_not_a_wheel_file_name_is_refused(self) -> None:
        done = self.served("shortname", release_text(), (self.python,), extra=("short-name.whl",))
        self.refused(done, "short-name.whl in the bundle is not a wheel file name.")


class ReuseTests(CheckerCase):
    def install(self, record: str | None, program: bool = True) -> Path:
        folder = self.data / "forgecommand" / RELEASE_ID
        folder.mkdir(parents=True)
        if program:
            command = folder / "venv" / "bin" / "forgecommand"
            command.parent.mkdir(parents=True)
            command.write_text("#!/bin/sh\n")
            command.chmod(0o755)
        if record is not None:
            (folder / "INSTALLED").write_text(record)
        return folder

    def marker_text(self) -> str:
        return "\n".join(self.run_check(bundle=self.bundle).values("marker")) + "\n"

    def note_path(self) -> Path:
        return self.data / "forgecommand" / f".installing-{RELEASE_ID}"

    def test_a_stopped_install_with_its_own_note_is_resumed_not_refused(self) -> None:
        """HO-INST-03: a folder the same source began, holding only its environment, is carried on, never refused."""
        marker = self.marker_text()           # asked while the folder is still free
        folder = self.install(None, program=False)
        (folder / "venv").mkdir()
        self.note_path().write_text(marker)
        before = self.written()
        done = self.run_check(bundle=self.bundle)
        self.assertEqual(done.code, 0, done.err)
        self.assertEqual(done.one("action"), "resume")
        self.assertEqual(self.written(), before)

    def test_a_note_for_another_source_or_a_folder_with_other_files_is_still_refused(self) -> None:
        marker = self.marker_text()
        folder = self.install(None, program=False)
        (folder / "venv").mkdir()
        self.note_path().write_text("mode=bundle\nrelease_id=other\n")
        self.assertEqual(self.run_check(bundle=self.bundle).code, 1)
        self.note_path().write_text(marker)
        (folder / "mine").write_text("keep")
        self.assertEqual(self.run_check(bundle=self.bundle).code, 1)

    def test_the_move_command_names_a_place_outside_the_release_folders(self) -> None:
        """HO-INST-04: the suggested destination is not another folder beside the releases, where the wizard would count it as an earlier install."""
        folder = self.install(None)
        done = self.run_check(bundle=self.bundle)
        match = re.search(r"\n  mv (\S+) (\S+)\n", done.err)
        self.assertIsNotNone(match, done.err)
        destination = Path(match.group(2))
        self.assertNotEqual(destination.parent, folder.parent)
        self.assertEqual(destination.parent, folder.parent.parent)

    def test_a_free_folder_is_created(self) -> None:
        self.assertEqual(self.run_check(bundle=self.bundle).one("action"), "create")

    def test_the_same_install_is_reused_and_nothing_is_written(self) -> None:
        self.install(self.marker_text())
        before = self.written()
        done = self.run_check(bundle=self.bundle)
        self.assertEqual(done.code, 0, done.err)
        self.assertEqual(done.one("action"), "reuse")
        self.assertEqual(self.written(), before)

    def test_trailing_newlines_of_the_record_do_not_matter(self) -> None:
        self.install(self.marker_text() + "\n\n")
        self.assertEqual(self.run_check(bundle=self.bundle).one("action"), "reuse")

    def test_no_record_is_refused_with_the_move_command(self) -> None:
        folder = self.install(None)
        done = self.run_check(bundle=self.bundle)
        self.assertEqual(done.code, 1)
        self.assertIn(f"ERROR: {folder} already exists and is not provably the same install: it has no install record (INSTALLED), so this script cannot tell what is in it. "
                      "This script never overwrites or deletes it. To keep it and install again, move it aside with:", done.err)
        self.assertRegex(done.err, rf"\n  mv {folder} {folder.parent.parent}/forgecommand-set-aside-{folder.name}-\d{{8}}-\d{{6}}\nthen run this installer again\. Or install a different release\.\n$")
        self.assertTrue(folder.is_dir())

    def test_a_different_record_is_refused_with_both_sources_named(self) -> None:
        self.install("mode=bundle\nrelease_id=x\nsums_sha256=" + "9" * 64 + "\nwheel_sha256=0\n")
        done = self.run_check(bundle=self.bundle)
        digest = sha256((self.bundle / "SHA256SUMS").read_bytes())
        self.assertEqual(done.code, 1)
        self.assertIn(f"its install record is for a different source (the record says 'bundle files digest {'9' * 64}'; this source is 'bundle files digest {digest}')", done.err)

    def test_a_missing_program_is_refused(self) -> None:
        folder = self.install(self.marker_text(), program=False)
        done = self.run_check(bundle=self.bundle)
        self.assertEqual(done.code, 1)
        self.assertIn(f"it has no working forgecommand program ({folder}/venv/bin/forgecommand is missing or not runnable)", done.err)
        self.assertIn("mv ", done.err)

    def test_a_program_that_is_not_executable_is_refused(self) -> None:
        folder = self.install(self.marker_text())
        (folder / "venv/bin/forgecommand").chmod(0o644)
        self.assertIn("is missing or not runnable", self.run_check(bundle=self.bundle).err)

    def test_the_worker_command_is_the_one_looked_for(self) -> None:
        folder = self.install(self.marker_text())
        done = self.run_check(bundle=self.bundle, cmd="forgecommand-worker")
        self.assertIn(f"it has no working forgecommand-worker program ({folder}/venv/bin/forgecommand-worker is missing or not runnable)", done.err)

    def test_an_installed_that_is_a_link_is_refused_even_when_its_text_is_right(self) -> None:
        folder = self.install(None)
        real = self.tmp / "real-record"
        real.write_text(self.marker_text())
        (folder / "INSTALLED").symlink_to(real)
        done = self.run_check(bundle=self.bundle)
        self.assertEqual(done.code, 1)
        self.assertIn("its install record (INSTALLED) is a symbolic link, so this script will not trust it", done.err)

    def test_an_oversized_installed_is_refused(self) -> None:
        self.install(self.marker_text() + "#" * 5000)
        self.assertIn("is not a plain file of a sensible size (at most 4 KiB)", self.run_check(bundle=self.bundle).err)

    def test_a_folder_that_is_a_link_is_refused(self) -> None:
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        (self.data / "forgecommand").mkdir()
        (self.data / "forgecommand" / RELEASE_ID).symlink_to(elsewhere, target_is_directory=True)
        self.assertIn("it is a symbolic link, so this script will not look inside it", self.run_check(bundle=self.bundle).err)

    def test_the_move_command_quotes_the_way_the_shell_did(self) -> None:
        self.assertEqual(check.bash_quote("/a/b-c_d.e"), "/a/b-c_d.e")
        self.assertEqual(check.bash_quote("/a b/c"), "/a\\ b/c")
        self.assertEqual(check.bash_quote("~x"), "\\~x")
        self.assertEqual(check.bash_quote("a\nb"), "$'a\\nb'")
        self.assertEqual(check.bash_quote(""), "''")
        self.assertEqual(check.bash_quote("it's"), "it\\'s")

    def test_the_refusal_order_is_bundle_then_python_then_folder(self) -> None:
        self.install(None)
        only = fake_python(self.tmp / "p314", "cp314")
        bundle = write_bundle(self.tmp / "tags", release_text("cp312"))
        self.assertIn("This bundle needs Python 3.12", self.run_check(bundle=bundle, pythons=(only,)).err)
        (bundle / "wheelhouse" / "extra").write_text("x")
        self.assertIn("The bundle contains files that SHA256SUMS does not list", self.run_check(bundle=bundle, pythons=(only,)).err)


class SourceTests(CheckerCase):
    def make_source(self, name: str = "source") -> Path:
        tree = self.tmp / name
        (tree / "src/forgecommand").mkdir(parents=True)
        (tree / "deploy/wheelhouse").mkdir(parents=True)
        (tree / "scripts").mkdir()
        (tree / "src/forgecommand/__init__.py").write_text('__version__ = "0.0.1"\n')
        for relative, text in (("pyproject.toml", "[project]\n"), ("install.sh", "#!/bin/bash\n"), ("LICENSE", "licence\n"), ("THIRD-PARTY-NOTICES.md", "notices\n"),
                               ("deploy/wheelhouse/runtime.lock", "# lock\n"), ("scripts/install_check.py", "# the checker\n")):
            (tree / relative).write_text(text)
        return tree

    def git(self, tree: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(tree), "-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", *args],
                       check=True, capture_output=True, stdin=subprocess.DEVNULL)

    def test_a_tree_without_git_is_named_after_its_version_and_digest(self) -> None:
        tree = self.make_source()
        done = self.run_check(source=tree)
        self.assertEqual(done.code, 0, done.err)
        self.assertRegex(done.one("release_id"), r"^forgecommand-0\.0\.1-[0-9a-f]{12}$")
        marker = done.values("marker")
        self.assertEqual(marker[0], "mode=source")
        self.assertEqual(marker[2], "source_commit=none")
        self.assertRegex(marker[3], r"^tree=[0-9a-f]{64}$")
        self.assertTrue(marker[3].startswith(f"tree={done.one('release_id').rsplit('-', 1)[1]}"))
        self.assertEqual((done.values("info"), done.values("warn"), done.values("wheel")), ([], [], []))
        self.assertEqual(done.one("python"), self.python)

    def test_each_file_group_changes_the_release_name_including_the_checker(self) -> None:
        tree = self.make_source()
        seen = {self.run_check(source=tree).one("release_id")}
        for relative in ("src/forgecommand/__init__.py", "LICENSE", "THIRD-PARTY-NOTICES.md", "deploy/wheelhouse/runtime.lock", "install.sh", "pyproject.toml",
                         "scripts/install_check.py"):
            with self.subTest(relative):
                path = tree / relative
                path.write_text(path.read_text() + "# changed\n")
                name = self.run_check(source=tree).one("release_id")
                self.assertNotIn(name, seen)
                seen.add(name)
        before = self.run_check(source=tree).one("release_id")
        (tree / "src/forgecommand/__pycache__").mkdir()
        (tree / "src/forgecommand/__pycache__/x.pyc").write_bytes(b"x")
        (tree / "src/forgecommand/x.pyc").write_bytes(b"x")
        (tree / "src/forgecommand/pkg.egg-info").mkdir()
        (tree / "src/forgecommand/pkg.egg-info/PKG-INFO").write_text("x")
        self.assertEqual(self.run_check(source=tree).one("release_id"), before, "caches and egg-info are not part of the digest")

    def test_a_symlink_in_the_source_is_not_part_of_the_digest(self) -> None:
        tree = self.make_source()
        before = self.run_check(source=tree).one("release_id")
        (tree / "src/forgecommand/link.py").symlink_to(tree / "LICENSE")
        self.assertEqual(self.run_check(source=tree).one("release_id"), before)

    def test_a_tree_without_git_that_builds_with_a_program_from_inside_itself_is_refused(self) -> None:
        tree = self.make_source()
        (tree / "pyproject.toml").write_text('[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["."]\n')
        done = self.run_check(source=tree)
        self.refused(done, "pyproject.toml asks to build with a program that lives inside this source folder (backend-path)")
        self.assertIn("Nothing was changed.", done.err)
        self.assertNotIn("edit", done.err)
        # An ordinary build-system table, and a tree with git history (which identifies the whole tree), are not refused.
        (tree / "pyproject.toml").write_text('[build-system]\nrequires = ["setuptools>=68"]\nbuild-backend = "setuptools.build_meta"\n')
        self.assertEqual(self.run_check(source=tree).code, 0)
        (tree / "pyproject.toml").write_text('[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["."]\n')
        self.git(tree, "init", "-q")
        self.git(tree, "add", "-A")
        self.git(tree, "commit", "-q", "-m", "x")
        self.assertEqual(self.run_check(source=tree).code, 0)

    def test_a_tree_without_git_and_an_unreadable_pyproject_is_refused(self) -> None:
        tree = self.make_source()
        (tree / "pyproject.toml").write_text("[build-system\n")
        self.refused(self.run_check(source=tree), "pyproject.toml cannot be read as a plain TOML file")

    def test_not_a_source_tree_is_refused(self) -> None:
        empty = self.tmp / "empty-tree"
        empty.mkdir()
        self.refused(self.run_check(source=empty), "This script is not inside a ForgeCommand source tree (no pyproject.toml and src/forgecommand next to it). "
                                                   'To install a release bundle, run ./install.sh --bundle "<path-to-bundle>" --expected-sha256 "<digest>".')

    def test_an_unreadable_version_is_refused(self) -> None:
        tree = self.make_source()
        for text in ("", '__version__ = ""\n', "__version__ = '1'\n", '__version__= "1"\n', '__version__ = "1 2"\n'):
            with self.subTest(text):
                (tree / "src/forgecommand/__init__.py").write_text(text)
                self.refused(self.run_check(source=tree), "Could not read the package version from src/forgecommand/__init__.py.")

    def test_the_first_matching_version_line_wins(self) -> None:
        tree = self.make_source()
        (tree / "src/forgecommand/__init__.py").write_text('x = 1\n__version__ = "2.0.1"\n__version__ = "3"\n')
        self.assertIn("forgecommand-2.0.1-", self.run_check(source=tree).one("release_id"))

    @unittest.skipIf(shutil.which("git") is None, "git is not installed")
    def test_a_clean_git_tree_is_named_after_the_commit(self) -> None:
        tree = self.make_source()
        self.git(tree, "init", "-q")
        self.git(tree, "add", "-A")
        self.git(tree, "commit", "-q", "-m", "first")
        head = subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        done = self.run_check(source=tree)
        self.assertEqual(done.code, 0, done.err)
        self.assertEqual(done.one("release_id"), f"forgecommand-{head[:7]}")
        self.assertEqual(done.values("marker"), ["mode=source", f"release_id=forgecommand-{head[:7]}", f"source_commit={head}", "tree=clean"])

    @unittest.skipIf(shutil.which("git") is None, "git is not installed")
    def test_a_dirty_git_tree_is_marked_and_cannot_be_reused(self) -> None:
        tree = self.make_source()
        self.git(tree, "init", "-q")
        self.git(tree, "add", "-A")
        self.git(tree, "commit", "-q", "-m", "first")
        (tree / "LICENSE").write_text("changed\n")
        done = self.run_check(source=tree)
        self.assertEqual(done.code, 0, done.err)
        self.assertEqual(done.values("marker")[3], "tree=unknown-or-modified")
        release = done.one("release_id")
        folder = self.data / "forgecommand" / release
        (folder / "venv/bin").mkdir(parents=True)
        (folder / "venv/bin/forgecommand").write_text("#!/bin/sh\n")
        (folder / "venv/bin/forgecommand").chmod(0o755)
        (folder / "INSTALLED").write_text("\n".join(done.values("marker")) + "\n")
        again = self.run_check(source=tree)
        self.assertEqual(again.code, 1)
        self.assertIn("the source tree has uncommitted changes, so it cannot be proven to match the commit the folder is named after", again.err)

    def test_a_source_reuses_only_its_own_record(self) -> None:
        tree = self.make_source()
        done = self.run_check(source=tree)
        folder = self.data / "forgecommand" / done.one("release_id")
        (folder / "venv/bin").mkdir(parents=True)
        (folder / "venv/bin/forgecommand").write_text("#!/bin/sh\n")
        (folder / "venv/bin/forgecommand").chmod(0o755)
        (folder / "INSTALLED").write_text("\n".join(done.values("marker")) + "\n")
        self.assertEqual(self.run_check(source=tree).one("action"), "reuse")
        (folder / "INSTALLED").write_text("mode=source\nrelease_id=x\nsource_commit=none\ntree=" + "0" * 64 + "\n")
        different = self.run_check(source=tree)
        self.assertIn(f"the record says '{'0' * 64}'; this source is '{done.values('marker')[3][5:]}'", different.err)
        (folder / "venv/bin/forgecommand").unlink()
        (folder / "INSTALLED").write_text("\n".join(done.values("marker")) + "\n")
        self.assertIn("it has no working forgecommand program", self.run_check(source=tree).err)


class OutputTests(CheckerCase):
    def test_a_value_with_a_line_break_is_refused_not_printed(self) -> None:
        done = self.run_check(bundle=self.bundle, data=f"{self.data}/with\nbreak")
        self.assertEqual(done.code, 1)
        self.assertEqual(done.out.count("action="), 0)
        self.assertIn("ERROR: Internal check failed: the value for release_dir holds a line break or NUL byte", done.err)
        bad = self.run_check(bundle=self.bundle, pythons=("/x/py\nthon",))
        self.assertEqual(bad.code, 1)
        self.assertEqual(bad.out.count("action="), 0)

    def test_a_nul_in_a_value_is_refused(self) -> None:
        done = self.run_check(bundle=self.bundle, data=f"{self.data}/a\0b")
        self.assertEqual(done.code, 1)
        self.assertIn("holds a line break or NUL byte", done.err)

    def test_control_characters_in_a_shown_path_are_escaped(self) -> None:
        odd = self.tmp / "odd\x1b[31mname"
        odd.mkdir()
        done = self.run_check(bundle=odd)
        self.assertEqual(done.code, 1)
        self.assertNotIn("\x1b", done.err)
        self.assertIn("\\x1b[31m", done.err)
        self.assertNotIn("\x1b", done.out)

    def test_usage_errors_exit_2_and_print_no_result(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stopped:
            check.main(["--source-dir", "x"], out, err)
        self.assertEqual(stopped.exception.code, 2)
        self.assertEqual(out.getvalue(), "")


class MovedFromInstallScriptTests(CheckerCase):
    """FC-INST-PY-b: the check-logic cases that ``tests/test_install_script.py`` used to run through bash, one case each, in this process."""

    def assert_refused_clean(self, done: Run, words: str) -> None:
        self.refused(done, words)
        self.assertEqual(self.written(), self.before)

    def setUp(self) -> None:
        super().setUp()
        self.before = self.written()

    def test_changed_wheel_byte_is_refused(self) -> None:
        wheel = self.bundle / "wheelhouse" / WHEEL_NAME
        data = bytearray(wheel.read_bytes())
        data[-1] ^= 0x01
        wheel.write_bytes(bytes(data))
        self.assertEqual(self.run_check(bundle=self.bundle).code, 1)
        self.assertIn("does not match its recorded checksum", self.run_check(bundle=self.bundle).err)
        self.assertEqual(self.written(), self.before)

    def test_extra_file_is_refused(self) -> None:
        (self.bundle / "wheelhouse" / "extra.txt").write_text("not listed\n")
        self.before = self.written()
        done = self.run_check(bundle=self.bundle)
        self.assertEqual(done.code, 1)
        self.assertIn("that SHA256SUMS does not list", done.err)
        self.assertEqual(self.written(), self.before)

    def test_symbolic_link_is_refused(self) -> None:
        (self.bundle / "link").symlink_to(self.bundle / "RELEASE")
        self.before = self.written()
        done = self.run_check(bundle=self.bundle)
        self.assertEqual(done.code, 1)
        self.assertIn("symbolic links", done.err)
        self.assertEqual(self.written(), self.before)

    def test_wrong_expected_digest_is_refused(self) -> None:
        self.assert_refused_clean(self.run_check(bundle=self.bundle, expected="0" * 64), "SHA256SUMS does not match the digest you supplied.")

    def test_missing_listed_file_is_refused(self) -> None:
        (self.bundle / "wheelhouse" / WHEEL_NAME).unlink()
        self.before = self.written()
        done = self.run_check(bundle=self.bundle)
        self.assertEqual(done.code, 1)
        self.assertIn("does not contain", done.err)
        self.assertEqual(self.written(), self.before)

    def test_not_a_bundle_is_refused(self) -> None:
        empty = self.tmp / "not-a-bundle"
        empty.mkdir()
        self.before = self.written()
        self.assert_refused_clean(self.run_check(bundle=empty), f"{empty} is not a release bundle")

    def test_release_id_that_disagrees_with_the_commit_is_refused(self) -> None:
        bundle = write_bundle(self.tmp / "bad-release", release_text(release_id="forgecommand-fedcba9"))
        self.before = self.written()
        self.assert_refused_clean(self.run_check(bundle=bundle), "RELEASE release_id does not match source_commit.")

    def test_bundle_naming_several_pythons_lists_them(self) -> None:
        only = fake_python(self.tmp / "p314", "cp314")
        bundle = write_bundle(self.tmp / "two-pythons", release_text("cp398,cp399"))
        self.before = self.written()
        done = self.run_check(bundle=bundle, pythons=(only,))
        self.assertEqual(done.code, 1)
        self.assertIn("needs Python 3.98 or 3.99", done.err)
        self.assertEqual(self.written(), self.before)

    def test_bundle_for_this_python_or_for_any_python_is_accepted(self) -> None:
        mine = fake_python(self.tmp / "p312", "cp312")
        for name, tags in (("this", "cp399,cp312"), ("any", "py3")):
            with self.subTest(name):
                done = self.run_check(bundle=write_bundle(self.tmp / name, release_text(tags)), pythons=(mine,))
                self.assertEqual(done.code, 0, done.err)
                self.assertEqual(done.one("python"), mine)

    def test_old_bundle_without_python_tags_and_only_pure_wheels_is_not_refused_on_3_13(self) -> None:
        only = fake_python(self.tmp / "p313", "cp313")
        bundle = write_bundle(self.tmp / "old-pure", release_text(), extra_wheels=("six-1.0-py2.py3-none-any.whl",))
        done = self.run_check(bundle=bundle, pythons=(only,))
        self.assertEqual(done.code, 0, done.err)
        self.assertNotIn("needs Python", done.err)

    def test_malformed_python_tags_are_refused_and_nothing_is_written(self) -> None:
        for tags in ("", "CP312", "cp312;rm", "cp312,,cp313"):
            with self.subTest(tags):
                bundle = write_bundle(self.tmp / f"bad-{abs(hash(tags))}", release_text(tags))
                before = self.written()
                done = self.run_check(bundle=bundle)
                self.assertEqual(done.code, 1)
                self.assertIn("python_tags", done.err)
                self.assertEqual(self.written(), before)

    def test_existing_folder_that_is_not_provably_the_same_is_refused_and_left_alone(self) -> None:
        folder = self.data / "forgecommand" / RELEASE_ID
        folder.mkdir(parents=True)
        (folder / "keep.txt").write_text("mine\n")
        done = self.run_check(bundle=self.bundle)
        self.assertEqual(done.code, 1)
        self.assertIn("never overwrites or deletes", done.err)
        self.assertEqual((folder / "keep.txt").read_text(), "mine\n")
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["keep.txt"])

    def test_install_record_that_differs_is_refused(self) -> None:
        marker = "\n".join(self.run_check(bundle=self.bundle).values("marker")) + "\n"
        folder = self.data / "forgecommand" / RELEASE_ID
        (folder / "venv/bin").mkdir(parents=True)
        (folder / "venv/bin/forgecommand").write_text("#!/bin/sh\n")
        (folder / "venv/bin/forgecommand").chmod(0o755)
        (folder / "INSTALLED").write_text(marker.replace("wheel_sha256=", "wheel_sha256=0"))
        done = self.run_check(bundle=self.bundle)
        self.assertEqual(done.code, 1)
        self.assertIn("not provably the same", done.err)

    def test_source_refusals_name_the_failing_test_and_the_move_command(self) -> None:
        tree = SourceTests.make_source(self, "source")
        done = self.run_check(source=tree)
        folder = self.data / "forgecommand" / done.one("release_id")
        marker = "\n".join(done.values("marker")) + "\n"
        folder.mkdir(parents=True)
        (folder / "INSTALLED").write_text(marker)
        missing = self.run_check(source=tree)
        self.assertIn(str(folder), missing.err)
        self.assertIn("no working forgecommand program", missing.err)
        self.assertIn(f"mv {folder} {folder.parent.parent}/forgecommand-set-aside-{folder.name}-", missing.err)
        (folder / "INSTALLED").write_text("mode=source\nrelease_id=x\nsource_commit=none\ntree=" + "0" * 64 + "\n")
        self.assertIn("different source", self.run_check(source=tree).err)
        (folder / "INSTALLED").unlink()
        self.assertIn("no install record", self.run_check(source=tree).err)
        self.assertTrue(folder.is_dir())


class ImageIndexDigestModeTests(CheckerCase):
    """``--image-index-digest FILE``: the standalone read install.sh and the Kubernetes setup use on a staged or saved archive."""

    def archive(self, digest: str = "sha256:" + "ab" * 32, name: str = "index.json") -> Path:
        path = self.tmp / "saved.tar"
        data = json.dumps({"manifests": [{"digest": digest}]}).encode()
        with tarfile.open(path, "w") as handle:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            handle.addfile(info, io.BytesIO(data))
        return path

    def read(self, *words: str) -> Run:
        out, err = io.StringIO(), io.StringIO()
        return Run(check.main(["--image-index-digest", *words], out, err), out.getvalue(), err.getvalue())

    def test_it_prints_the_one_digest_the_archive_records(self) -> None:
        done = self.read(str(self.archive()))
        self.assertEqual((0, "image_digest=sha256:" + "ab" * 32 + "\n", ""), (done.code, done.out, done.err))

    def test_a_refusal_is_worded_for_a_standalone_archive_not_a_bundle(self) -> None:
        done = self.read(str(self.archive(name="manifest.json")))
        self.assertEqual((1, ""), (done.code, done.out))
        self.assertTrue(done.err.startswith("ERROR: The image archive saved.tar must hold exactly one top-level index.json"), done.err)
        self.assertNotIn("bundle", done.err)

    def test_it_needs_exactly_one_file(self) -> None:
        for words in ((), ("a", "b")):
            done = self.read(*words)
            self.assertEqual(1, done.code)
            self.assertIn("exactly one image archive file", done.err)

    def test_a_linked_archive_is_refused(self) -> None:
        link = self.tmp / "link.tar"
        link.symlink_to(self.archive())
        done = self.read(str(link))
        self.assertEqual(1, done.code)
        self.assertIn("cannot be opened as a plain file", done.err)


class CommandLineTests(CheckerCase):
    def test_ctrl_c_stops_with_130_and_no_traceback(self) -> None:
        def interrupted(*_args: object, **_kwargs: object) -> None:
            raise KeyboardInterrupt

        with mock.patch.object(check, "check", interrupted):
            done = self.run_check()
        self.assertEqual(done.code, 130, done.out + done.err)
        self.assertEqual(done.err, "")

    def test_it_runs_isolated_the_way_install_sh_runs_it(self) -> None:
        done = subprocess.run([sys.executable, "-I", str(CHECKER), "--source-dir", str(self.tmp), "--data-dir", str(self.data), "--product-dir", "forgecommand",
                               "--product-cmd", "forgecommand", "--python", sys.executable, "--bundle", str(self.bundle), "--no-expected-sha256"],
                              capture_output=True, text=True, check=False, cwd=self.tmp, stdin=subprocess.DEVNULL)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(f"release_id={RELEASE_ID}\n", done.stdout)
        self.assertIn("warn=--no-expected-sha256 given", done.stdout)
        self.assertEqual(done.stderr, "")
        (self.bundle / "extra").write_text("x")
        refused = subprocess.run([sys.executable, "-I", str(CHECKER), "--source-dir", str(self.tmp), "--data-dir", str(self.data), "--product-dir", "forgecommand",
                                  "--product-cmd", "forgecommand", "--python", sys.executable, "--bundle", str(self.bundle), "--no-expected-sha256"],
                                 capture_output=True, text=True, check=False, cwd=self.tmp, stdin=subprocess.DEVNULL)
        self.assertEqual(refused.returncode, 1)
        self.assertNotIn("action=", refused.stdout)
        self.assertTrue(refused.stderr.startswith("ERROR: The bundle contains files that SHA256SUMS does not list: extra"))

    def test_the_checker_imports_only_the_standard_library(self) -> None:
        text = CHECKER.read_text()
        for line in text.splitlines():
            if line.startswith(("import ", "from ")):
                self.assertNotIn("forgecommand", line)
        self.assertTrue(stat.S_ISREG(CHECKER.stat().st_mode))


if __name__ == "__main__":
    unittest.main()
