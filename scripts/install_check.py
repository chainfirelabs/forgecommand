#!/usr/bin/env python3
"""The release and bundle checks of ``install.sh`` (FC-INST-PY).

``install.sh`` runs this file once per install, with the Python it has already proven to be 3.12 or newer, as

    python -I scripts/install_check.py --source-dir DIR --data-dir DIR --product-dir NAME --product-cmd NAME
        --python PATH [--python PATH ...] [--bundle DIR (--expected-sha256 HEX | --no-expected-sha256)]

A bundle needs one of the two: without a digest it is refused (SEC-07), and --no-expected-sha256 checks only its internal consistency.

and reads its standard output line by line.  Standard library only; nothing is imported from ``forgecommand`` or from a virtual
environment, and nothing is written to disk, ever.  In one run, in this order, it does what ``install.sh`` used to do in shell:

1. identify the release: verify the bundle (``--bundle``) or identify the source tree (``--source-dir``);
2. for a bundle, choose the Python it serves out of the ``--python`` candidates (the first one that is served wins; each is
   listed in the order ``install.sh`` found it);
3. decide whether ``<data-dir>/<product-dir>/<release id>`` already holds provably the same install (reuse), is an unfinished install of the same source (resume) or is free (create),
   and refuse in every other case.

Standard output holds only ``key=value`` lines (a value never holds a line break or NUL; the checker refuses rather than print one):

    info=TEXT      a line for the person, in the order install.sh used to print it on its standard output
    warn=TEXT      a line for the person that install.sh prints as ``WARNING: TEXT`` on its standard error
    action=create|reuse|resume
    release_id=    release_dir=    python=    wheel= (bundle only)
    marker=LINE    one line per line of the INSTALLED record, in order

A refusal prints ``ERROR: TEXT`` on standard error, exits 1 and prints no result lines.  Nothing is ever deleted or created.

The bundle contract (what ``scripts/build_install_bundle.py`` builds): ``RELEASE``, ``SHA256SUMS`` and ``wheelhouse/``; every line of
``SHA256SUMS`` is ``<64 lowercase hex digits>``, two spaces and a path that is ``RELEASE`` or ``wheelhouse/<name>.whl``; the listed
files are exactly the bundle's files; no symbolic link anywhere; ``RELEASE`` has ``KEY=value`` lines, one per key, never executed.

A bundle may also carry the controller image and Helm chart (``--container-bundle`` of the builder): ``images/<name>.tar`` (a
``docker save`` archive in OCI layout) and ``charts/<name>.tgz``, with ``image_reference`` and ``image_digest`` (``sha256:`` and 64
lowercase hex digits) in ``RELEASE``.  If either file or either key is present then exactly one image archive, exactly one chart and
both keys must be present, and the digest the archive itself records (the single entry of the ``manifests`` list in its top-level
``index.json``, read in memory from a plain tar: one regular member of that name, at most 1 MiB, nothing extracted) must equal
``image_digest``; anything else is refused.  A bundle with none of these is as it always was.  The checker then adds four result lines:
``image_archive=``, ``image_digest=``, ``image_reference=`` and ``chart=`` (paths relative to the bundle).

``python -I scripts/install_check.py --image-index-digest FILE`` is a separate, read-only mode: it prints the one line
``image_digest=sha256:...`` that FILE (an OCI-layout image archive) records, or ``ERROR: TEXT`` on standard error and exit 1.  ``install.sh
--kubernetes`` uses it to re-check its staged copy of the bundle's image, and ``forgecommand setup kubernetes`` uses it on an archive before
it loads it into a cluster.
"""
from __future__ import annotations

import argparse
import errno
import fnmatch
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import tomllib
from collections import Counter
from typing import IO

CHUNK = 1 << 20
MAX_RELEASE = 64 * 1024
MAX_SUMS = 1024 * 1024
MAX_INSTALLED = 4096
MAX_TEXT = 1024 * 1024
SUMS_NAME = "SHA256SUMS"
MAX_IMAGE_INDEX = 1024 * 1024
MAX_TAR_MEMBERS = 100_000
ENTRY_PATTERN = re.compile(r"RELEASE|wheelhouse/[A-Za-z0-9._+-]+\.whl|images/[A-Za-z0-9._+-]+\.tar|charts/[A-Za-z0-9._+-]+\.tgz")
IMAGE_DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
IMAGE_REFERENCE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,254}")
SUMS_LINE = re.compile(r"([0-9a-f]{64})  (.+)")
RELEASE_ID_PATTERN = re.compile(r"forgecommand-[0-9a-f]{7,40}")
COMMIT_PATTERN = re.compile(r"[0-9a-f]{40}")
WHEEL_PATTERN = re.compile(r"wheelhouse/forgecommand-[A-Za-z0-9._+-]+\.whl")
TAGS_PATTERN = re.compile(r"[a-z][a-z0-9]*(,[a-z][a-z0-9]*)*")
PURE_TAG = re.compile(r"py[23][0-9]*")
CP_TAG = re.compile(r"cp3([0-9]+)")
VERSION_LINE = re.compile(r'__version__ = "([0-9A-Za-z.+-]*)"')
DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}")
SYMLINKS_REFUSED = "The bundle contains symbolic links; refusing."


class Refusal(Exception):
    """A refusal with the words the person sees after ``ERROR: ``."""


class UnsafeFile(Exception):
    """A file that may not be read: ``kind`` is ``link``, ``not-regular``, ``unreadable`` or ``too-big``."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


def plain(text: str) -> str:
    """Text for a message: control characters (a terminal escape, a line break) are shown as ``\\xNN``."""
    return "".join(f"\\x{ord(ch):02x}" if ord(ch) < 32 or ord(ch) == 127 else ch for ch in text)


def shown(text: str, limit: int = 200) -> str:
    text = plain(text)
    return text if len(text) <= limit else text[:limit] + "..."


def sha256_text(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_regular(path: str, keep_limit: int | None = None) -> tuple[str, bytes | None, int]:
    """Open a regular file without following a link, hash it in chunks and return (digest, content, size).

    ``content`` is the file's bytes when it is no larger than ``keep_limit`` (None when no limit was asked for or it is larger).
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise UnsafeFile("link") from error
        raise UnsafeFile("unreadable") from error
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise UnsafeFile("not-regular")
        digest = hashlib.sha256()
        kept: list[bytes] = []
        size = 0
        while True:
            try:
                chunk = os.read(fd, CHUNK)
            except OSError as error:
                raise UnsafeFile("unreadable") from error
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
            if keep_limit is not None and size <= keep_limit:
                kept.append(chunk)
        content = b"".join(kept) if keep_limit is not None and size <= keep_limit else None
        return digest.hexdigest(), content, size
    finally:
        os.close(fd)


def read_small(path: str, limit: int) -> bytes:
    """The bytes of a regular, unlinked file no larger than ``limit`` (UnsafeFile otherwise)."""
    _digest, content, _size = read_regular(path, limit)
    if content is None:
        raise UnsafeFile("too-big")
    return content


class Console:
    """The checker's two streams.  Result lines go to ``out`` and are flushed at once, so ``install.sh`` can print them in order."""

    def __init__(self, out: IO[str], err: IO[str]) -> None:
        self.out = out
        self.err = err

    def line(self, key: str, value: str) -> None:
        if "\n" in value or "\0" in value:
            raise Refusal(f"Internal check failed: the value for {key} holds a line break or NUL byte, which is not allowed. Nothing was changed.")
        self.out.write(f"{key}={value}\n")
        self.out.flush()

    def info(self, text: str) -> None:
        self.line("info", plain(text))

    def warn(self, text: str) -> None:
        self.line("warn", plain(text))


# ---------------------------------------------------------------- the bundle
def bundle_entries(sums: bytes) -> list[tuple[str, str]]:
    """The (digest, path) lines of SHA256SUMS, each exactly ``<64 lowercase hex>  <path>``."""
    try:
        text = sums.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Refusal("SHA256SUMS is not plain text (it is not valid UTF-8).") from error
    if "\0" in text:
        raise Refusal("SHA256SUMS is not plain text (it holds a NUL byte).")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    entries: list[tuple[str, str]] = []
    for line in lines:
        found = SUMS_LINE.fullmatch(line)
        if found is None:
            raise Refusal(f"SHA256SUMS has a line that is not '<64 lowercase hex digits>, two spaces, a path': {shown(line)}")
        entries.append((found.group(1), found.group(2)))
    return entries


def walk_bundle(bundle: str) -> list[str]:
    """Relative paths of every regular file in the bundle (hidden files included, the top-level SHA256SUMS left out); a link refuses."""

    def failed(error: OSError) -> None:
        raise Refusal(f"The bundle cannot be read: {shown(str(error))}. Nothing was changed.") from error

    present: list[str] = []
    for top, dirnames, filenames in os.walk(bundle, followlinks=False, onerror=failed):
        for name in [*dirnames, *filenames]:
            if os.path.islink(os.path.join(top, name)):
                raise Refusal(SYMLINKS_REFUSED)
        for name in filenames:
            path = os.path.join(top, name)
            if not stat.S_ISREG(os.lstat(path).st_mode):
                raise Refusal(f"The bundle holds {shown(os.path.relpath(path, bundle))}, which is not a regular file; refusing.")
            relative = os.path.relpath(path, bundle)
            if relative != SUMS_NAME:
                present.append(relative)
    return present


def release_value(lines: list[str], key: str) -> str:
    matching = [line for line in lines if line.startswith(f"{key}=")]
    if len(matching) != 1:
        raise Refusal(f"RELEASE must contain exactly one {key}= line (found {len(matching)}).")
    return matching[0][len(key) + 1:]


def derive_python_tags(entries: list[str]) -> str:
    """A bundle without python_tags: the same rule as scripts/build_offline_bundle.py, from the verified wheel names."""
    tags: set[str] = set()
    for entry in sorted(entries, key=os.fsencode):
        if not entry.startswith("wheelhouse/"):
            continue
        name = entry[len("wheelhouse/"):]
        fields = name[:-len(".whl")].split("-")
        if len(fields) < 5:
            raise Refusal(f"{name} in the bundle is not a wheel file name.")
        for tag in fields[-3].split("."):
            if PURE_TAG.fullmatch(tag) is None:
                tags.add(tag)
    return ",".join(sorted(tags)) if tags else "py3"


def image_index_digest(path: str, standalone: bool = False) -> str:
    """The digest an OCI-layout image archive records for its one image: the single ``manifests`` entry of its top-level index.json.

    Read in memory from a plain (uncompressed) tar, opened without following a link; the member must be one regular file named
    ``index.json`` of at most MAX_IMAGE_INDEX bytes.  Nothing is extracted.  Anything else raises Refusal.  ``standalone`` words the
    refusals for an archive that is not part of a bundle (the one ``--image-index-digest`` reads: a staged copy or a ``docker save``).
    """
    if standalone:
        where = f"The image archive {shown(os.path.basename(path))}"
        rebuild = "Nothing was installed."
    else:
        where = f"The image archive {shown(os.path.basename(path))} in the bundle"
        rebuild = "Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as error:
        raise Refusal(f"{where} cannot be opened as a plain file. {rebuild}") from error
    try:
        handle = os.fdopen(fd, "rb")
    except OSError as error:
        os.close(fd)
        raise Refusal(f"{where} cannot be opened as a plain file. {rebuild}") from error
    with handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise Refusal(f"{where} is not a regular file. {rebuild}")
        try:
            with tarfile.open(fileobj=handle, mode="r:") as archive:
                found: list[tarfile.TarInfo] = []
                for count, member in enumerate(archive, 1):
                    if count > MAX_TAR_MEMBERS:
                        raise Refusal(f"{where} holds more than {MAX_TAR_MEMBERS} entries. {rebuild}")
                    if member.name.removeprefix("./") == "index.json":
                        found.append(member)
                if len(found) != 1:
                    raise Refusal(f"{where} must hold exactly one top-level index.json (an OCI-layout docker save); it holds {len(found)}. {rebuild}")
                if not found[0].isreg():
                    raise Refusal(f"{where} has an index.json that is not a regular file. {rebuild}")
                if found[0].size > MAX_IMAGE_INDEX:
                    raise Refusal(f"{where} has an index.json larger than 1 MiB. {rebuild}")
                reader = archive.extractfile(found[0])
                data = reader.read(MAX_IMAGE_INDEX + 1) if reader is not None else b""
        except (tarfile.TarError, OSError, EOFError) as error:
            raise Refusal(f"{where} is not a readable tar archive. {rebuild}") from error
    if len(data) > MAX_IMAGE_INDEX:
        raise Refusal(f"{where} has an index.json larger than 1 MiB. {rebuild}")
    try:
        index = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        raise Refusal(f"{where} has an index.json that is not valid JSON. {rebuild}") from error
    manifests = index.get("manifests") if isinstance(index, dict) else None
    if not isinstance(manifests, list) or len(manifests) != 1 or not isinstance(manifests[0], dict):
        raise Refusal(f"{where} must record exactly one image in its index.json. {rebuild}")
    digest = manifests[0].get("digest")
    if not isinstance(digest, str) or IMAGE_DIGEST_PATTERN.fullmatch(digest) is None:
        raise Refusal(f"{where} records an image digest that is not sha256: and 64 lowercase hex digits. {rebuild}")
    return digest


class Container:
    """The verified image archive and chart of a bundle that carries them."""

    def __init__(self, image_archive: str, image_digest: str, image_reference: str, chart: str) -> None:
        self.image_archive = image_archive
        self.image_digest = image_digest
        self.image_reference = image_reference
        self.chart = chart


def verify_container(bundle: str, paths: list[str], lines: list[str]) -> Container | None:
    """None for a bundle with no image, chart or image key; otherwise the checked image archive and chart, or a Refusal."""
    images = [path for path in paths if path.startswith("images/")]
    charts = [path for path in paths if path.startswith("charts/")]
    keyed = any(line.startswith(("image_reference=", "image_digest=")) for line in lines)
    if not (images or charts or keyed):
        return None
    if len(images) != 1 or len(charts) != 1:
        raise Refusal(f"The bundle must carry exactly one image archive and exactly one chart together (it has {len(images)} and {len(charts)}). "
                      "Do not install it; rebuild or re-transfer the bundle. Nothing was installed.")
    reference = release_value(lines, "image_reference")
    digest = release_value(lines, "image_digest")
    if IMAGE_REFERENCE_PATTERN.fullmatch(reference) is None:
        raise Refusal("RELEASE image_reference is not a plain image reference such as name:tag.")
    if IMAGE_DIGEST_PATTERN.fullmatch(digest) is None:
        raise Refusal("RELEASE image_digest is not sha256: followed by 64 lowercase hex digits.")
    if image_index_digest(os.path.join(bundle, images[0])) != digest:
        raise Refusal("The image archive does not match the image digest in RELEASE. Do not install it; rebuild or re-transfer the bundle. "
                      "Nothing was installed.")
    return Container(images[0], digest, reference, charts[0])


class Bundle:
    """A verified bundle: what its RELEASE says and the digests that were checked."""

    def __init__(self, release_id: str, wheel: str, wheel_sha256: str, sums_sha256: str, python_tags: str, files: int, source_commit: str,
                 container: Container | None = None) -> None:
        self.container = container
        self.release_id = release_id
        self.wheel = wheel
        self.wheel_sha256 = wheel_sha256
        self.sums_sha256 = sums_sha256
        self.python_tags = python_tags
        self.files = files
        self.source_commit = source_commit

    def marker(self) -> list[str]:
        return ["mode=bundle", f"release_id={self.release_id}", f"sums_sha256={self.sums_sha256}", f"wheel_sha256={self.wheel_sha256}"]


NO_DIGEST_WARNING = ("--no-expected-sha256 given: the bundle is checked only against its own SHA256SUMS, which shows its files are internally consistent "
                     "but cannot show it is the bundle that was built.")
BOTH_DIGEST_OPTIONS = ("--expected-sha256 and --no-expected-sha256 cannot be used together. Give the digest to check the bundle against, "
                       "or --no-expected-sha256 to skip that check. Nothing was changed.")
# The product folder install.sh passes for each of its routes, and the option that chooses that route, so the refusal names the command that was run.
ROUTE_OPTIONS = {"forgecommand-worker": "--worker ", "forgecommand-kubernetes": "--kubernetes "}


def no_digest_refusal(bundle: str, route: str = "") -> str:
    """The refusal for a bundle given with neither --expected-sha256 nor --no-expected-sha256 (SEC-07)."""
    start = f'./install.sh {route}--bundle "{plain(bundle)}"'
    return ("No --expected-sha256 was given, so this bundle cannot be checked against the one that was built, and nothing was changed. "
            "The bundle's SHA256SUMS travels with it, so anyone who could replace the bundle could replace that list too. "
            'The digest is on the line starting "SHA256SUMS SHA-256:" that scripts/build_install_bundle.py printed when it built the bundle. '
            "Run the installer again with that digest:\n"
            f'  {start} --expected-sha256 "<digest>"\n'
            "To install with only the bundle's own checksums checked instead:\n"
            f"  {start} --no-expected-sha256")


def verify_bundle(console: Console, bundle: str, expected: str, no_expected: bool = False, route: str = "") -> Bundle:
    if expected and no_expected:
        raise Refusal(BOTH_DIGEST_OPTIONS)
    if not expected and not no_expected:
        raise Refusal(no_digest_refusal(bundle, route))
    console.info(f"== Verify the bundle {bundle}")
    shown_bundle = plain(bundle)
    if not (os.path.isfile(os.path.join(bundle, "RELEASE")) and os.path.isfile(os.path.join(bundle, SUMS_NAME))
            and os.path.isdir(os.path.join(bundle, "wheelhouse"))):
        raise Refusal(f"{shown_bundle} is not a release bundle: it needs RELEASE, SHA256SUMS and wheelhouse/.")
    try:
        sums = read_small(os.path.join(bundle, SUMS_NAME), MAX_SUMS)
    except UnsafeFile as error:
        if error.kind == "link":
            raise Refusal(SYMLINKS_REFUSED) from error
        if error.kind == "too-big":
            raise Refusal("SHA256SUMS is larger than 1 MiB; refusing.") from error
        raise Refusal("SHA256SUMS cannot be read as a plain file; refusing.") from error
    sums_sha256 = sha256_text(sums)
    if expected:
        if sums_sha256 != expected.lower():
            raise Refusal("SHA256SUMS does not match the digest you supplied. This is not the bundle you meant, or it was changed.")
    else:
        console.warn(NO_DIGEST_WARNING)
    present = walk_bundle(bundle)
    entries = bundle_entries(sums)
    paths = [path for _digest, path in entries]
    for path, times in Counter(paths).items():
        if times > 1:
            raise Refusal(f"SHA256SUMS lists {shown(path)} more than once.")
    for path in sorted(paths, key=os.fsencode):
        if ENTRY_PATTERN.fullmatch(path) is None:
            raise Refusal(f"SHA256SUMS lists an unexpected entry: {shown(path)}")
    extra = sorted(set(present) - set(paths), key=os.fsencode)
    missing = sorted(set(paths) - set(present), key=os.fsencode)
    if extra:
        raise Refusal("The bundle contains files that SHA256SUMS does not list: " + "".join(f"{shown(item)} " for item in extra))
    if missing:
        raise Refusal("SHA256SUMS lists files the bundle does not contain: " + "".join(f"{shown(item)} " for item in missing))
    verified: dict[str, str] = {}
    release_bytes: bytes | None = None
    for recorded, path in entries:
        try:
            digest, content, _size = read_regular(os.path.join(bundle, path), MAX_RELEASE if path == "RELEASE" else None)
        except UnsafeFile as error:
            if error.kind == "link":
                raise Refusal(SYMLINKS_REFUSED) from error
            raise Refusal(f"A bundle file cannot be read as a plain file: {shown(path)}. Do not install it; rebuild or re-transfer the bundle.") from error
        if digest != recorded:
            raise Refusal("A bundle file does not match its recorded checksum. Do not install it; rebuild or re-transfer the bundle.")
        verified[path] = digest
        if path == "RELEASE":
            release_bytes = content
    if release_bytes is None:
        raise Refusal("RELEASE is larger than 64 KiB; refusing.")
    try:
        release_text = release_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Refusal("RELEASE is not plain text (it is not valid UTF-8).") from error
    if "\0" in release_text:
        raise Refusal("RELEASE is not plain text (it holds a NUL byte).")
    lines = release_text.split("\n")
    if release_value(lines, "bundle_schema") != "1":
        raise Refusal("Unsupported bundle_schema in RELEASE.")
    release_id = release_value(lines, "release_id")
    source_commit = release_value(lines, "source_commit")
    wheel = release_value(lines, "wheel")
    wheel_sha256 = release_value(lines, "wheel_sha256")
    if RELEASE_ID_PATTERN.fullmatch(release_id) is None:
        raise Refusal("RELEASE release_id is not of the form forgecommand-<commit>.")
    if COMMIT_PATTERN.fullmatch(source_commit) is None:
        raise Refusal("RELEASE source_commit is not a full commit id.")
    if release_id != f"forgecommand-{source_commit[:7]}":
        raise Refusal("RELEASE release_id does not match source_commit.")
    if WHEEL_PATTERN.fullmatch(wheel) is None or wheel not in verified:
        raise Refusal("RELEASE names a wheel that is not in the bundle.")
    if verified[wheel] != wheel_sha256:
        raise Refusal("The forgecommand wheel does not match the digest in RELEASE.")
    if any(line.startswith("python_tags=") for line in lines):
        python_tags = release_value(lines, "python_tags")
        if TAGS_PATTERN.fullmatch(python_tags) is None:
            raise Refusal("RELEASE python_tags is not a comma-separated list of Python tags such as py3 or cp312,cp313.")
    else:
        python_tags = derive_python_tags(paths)
    container = verify_container(bundle, paths, lines)
    console.info(f"bundle verified: {release_id}, source {source_commit}, {len(entries)} files")
    return Bundle(release_id, wheel, wheel_sha256, sums_sha256, python_tags, len(entries), source_commit, container)


def python_version_tag(python: str, code: str) -> str | None:
    try:
        done = subprocess.run([python, "-I", "-c", code], stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    return done.stdout.decode("utf-8", "replace").strip()


def describe_python_tags(python_tags: str) -> str:
    out = []
    for listed in python_tags.split(","):
        found = CP_TAG.fullmatch(listed)
        out.append(f"3.{found.group(1)}" if found else listed)
    return " or ".join(out)


def choose_python(pythons: list[str], python_tags: str) -> str:
    """The first Python the bundle serves; none is today's refusal.  ``py3`` serves any of them."""
    listed = python_tags.split(",")
    for python in pythons:
        if "py3" in listed:
            return python
        tag = python_version_tag(python, 'import sys; print("cp%d%d" % sys.version_info[:2])')
        if tag is not None and tag in listed:
            return python
    found = python_version_tag(pythons[0], 'import sys; print("%d.%d" % sys.version_info[:2])') or "unknown"
    raise Refusal(f"This bundle needs Python {describe_python_tags(python_tags)}, but the Python found is {plain(found)} ({plain(pythons[0])}); "
                  f"nothing was changed. Install Python {describe_python_tags(python_tags)} beside it and run this installer again, "
                  f"or ask for a bundle built for Python {plain(found)}.")


# ---------------------------------------------------------------- the source tree
class Source:
    def __init__(self, release_id: str, commit: str, clean: bool, digest: str) -> None:
        self.release_id = release_id
        self.commit = commit
        self.clean = clean
        self.digest = digest

    def marker(self) -> list[str]:
        field = self.digest or ("clean" if self.clean else "unknown-or-modified")
        return ["mode=source", f"release_id={self.release_id}", f"source_commit={self.commit or 'none'}", f"tree={field}"]


def run_git(source_dir: str, *args: str) -> subprocess.CompletedProcess[bytes] | None:
    if shutil.which("git") is None:
        return None
    try:
        return subprocess.run(["git", "-C", source_dir, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def source_files(source_dir: str) -> list[str]:
    """The files that make up the product, relative to ``source_dir``, in byte order."""
    found: list[str] = []
    for name in ("pyproject.toml", "install.sh", "LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md", "scripts/install_check.py"):
        if os.path.isfile(os.path.join(source_dir, name)):
            found.append(name)
    lock_dir = os.path.join(source_dir, "deploy", "wheelhouse")
    if os.path.isdir(lock_dir) and not os.path.islink(lock_dir):
        with os.scandir(lock_dir) as listing:
            for entry in listing:
                if fnmatch.fnmatchcase(entry.name, "*.lock") and entry.is_file(follow_symlinks=False):
                    found.append(f"deploy/wheelhouse/{entry.name}")
    src = os.path.join(source_dir, "src")
    if os.path.isdir(src) and not os.path.islink(src):
        for top, dirnames, filenames in os.walk(src, followlinks=False):
            dirnames[:] = [name for name in dirnames if name != "__pycache__" and not name.endswith(".egg-info")]
            for name in filenames:
                if name == "__pycache__" or name.endswith(".egg-info") or name.endswith(".pyc"):
                    continue
                path = os.path.join(top, name)
                if stat.S_ISREG(os.lstat(path).st_mode):
                    found.append(os.path.relpath(path, source_dir))
    return sorted(found, key=os.fsencode)


def source_tree_digest(source_dir: str) -> str:
    """sha256 over sorted "relative-path  sha256" lines of the files that make up the product."""
    lines = []
    for relative in source_files(source_dir):
        digest = hash_plain(os.path.join(source_dir, relative))
        lines.append(os.fsencode(f"{relative}  {digest}\n"))
    return sha256_text(b"".join(lines))


def hash_plain(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def refuse_in_tree_backend(source_dir: str) -> None:
    """A tree with no git history is identified by pyproject.toml and src/ only, so a build backend loaded from the tree itself
    (``backend-path``) would run code that the identity does not cover.  Refuse that before anything is built."""
    try:
        text = read_small(os.path.join(source_dir, "pyproject.toml"), MAX_TEXT)
        build_system = tomllib.loads(text.decode("utf-8")).get("build-system", {})
    except (UnsafeFile, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise Refusal("pyproject.toml cannot be read as a plain TOML file, so this script cannot tell how the source would be built. "
                      "Nothing was changed. Install from a clean copy of the source, or install a release bundle with "
                      './install.sh --bundle "<path-to-bundle>" --expected-sha256 "<digest>".') from error
    if isinstance(build_system, dict) and "backend-path" in build_system:
        raise Refusal("pyproject.toml asks to build with a program that lives inside this source folder (backend-path), and this copy has no git "
                      "history to prove that program is the one that was released. Nothing was changed. Install from a copy of the source that "
                      "has its git history, or install a release bundle with "
                      './install.sh --bundle "<path-to-bundle>" --expected-sha256 "<digest>".')


def identify_source(source_dir: str) -> Source:
    if not (os.path.isfile(os.path.join(source_dir, "pyproject.toml")) and os.path.isdir(os.path.join(source_dir, "src", "forgecommand"))):
        raise Refusal("This script is not inside a ForgeCommand source tree (no pyproject.toml and src/forgecommand next to it). "
                      'To install a release bundle, run ./install.sh --bundle "<path-to-bundle>" --expected-sha256 "<digest>".')
    head = run_git(source_dir, "rev-parse", "HEAD")
    commit = head.stdout.decode("utf-8", "replace").rstrip("\n") if head is not None and head.returncode == 0 else ""
    if COMMIT_PATTERN.fullmatch(commit):
        status = run_git(source_dir, "status", "--porcelain")
        # A status that cannot be read is not a clean tree (the shell version read an empty answer as clean).
        clean = status is not None and status.returncode == 0 and not status.stdout.strip()
        return Source(f"forgecommand-{commit[:7]}", commit, clean, "")
    version = ""
    try:
        text = read_small(os.path.join(source_dir, "src", "forgecommand", "__init__.py"), MAX_TEXT).decode("utf-8", "replace")
    except UnsafeFile:
        text = ""
    for line in text.split("\n"):
        found = VERSION_LINE.fullmatch(line)
        if found:
            version = found.group(1)
            break
    if not version:
        raise Refusal("Could not read the package version from src/forgecommand/__init__.py.")
    try:
        digest = source_tree_digest(source_dir)
    except OSError as error:
        raise Refusal("Could not compute a digest of the source tree.") from error
    if DIGEST_PATTERN.fullmatch(digest) is None:
        raise Refusal("Could not compute a digest of the source tree.")
    refuse_in_tree_backend(source_dir)
    # No git history: the release is named after the version and a digest of the source files, so an edited tree gets its own folder.
    return Source(f"forgecommand-{version}-{digest[:12]}", "", True, digest)


# ---------------------------------------------------------------- the existing folder
def bash_quote(text: str) -> str:
    """The text as ``printf %q`` writes it, so the move command below is the one the shell script used to print."""
    if text == "":
        return "''"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        out = []
        for ch in text.encode("utf-8", "surrogateescape"):
            if ch == 10:
                out.append("\\n")
            elif ch == 9:
                out.append("\\t")
            elif ch < 32 or ch >= 127:
                out.append(f"\\{ch:03o}")
            elif chr(ch) in "'\\":
                out.append("\\" + chr(ch))
            else:
                out.append(chr(ch))
        return "$'" + "".join(out) + "'"
    safe = set("%+-./:=@_")
    out = []
    for index, ch in enumerate(text):
        if ch.isascii() and not (ch.isalnum() or ch in safe):
            out.append("\\" + ch)
        elif ch == "~" and (index == 0 or text[index - 1] == ":"):
            out.append("\\~")
        else:
            out.append(ch)
    return "".join(out)


def record_value(text: str) -> str:
    """The value that identifies the source in an install record."""
    for line in text.split("\n"):
        if line.startswith("tree="):
            return line[len("tree="):]
        if line.startswith("sums_sha256="):
            return "bundle files digest " + line[len("sums_sha256="):]
    return ""


def refusal_for_existing(release_dir: str, why: str) -> Refusal:
    quoted = bash_quote(release_dir)
    # The folder goes beside the product folder, not into it: a second folder among the releases would be counted by the setup wizard as an earlier install.
    data_dir, name = os.path.dirname(os.path.dirname(release_dir)), os.path.basename(release_dir)
    aside = bash_quote(f"{data_dir}/forgecommand-set-aside-{name}-{time.strftime('%Y%m%d-%H%M%S')}")
    return Refusal(f"{plain(release_dir)} already exists and is not provably the same install: {why}. This script never overwrites or deletes it. "
                   f"To keep it and install again, move it aside with:\n  mv {quoted} {aside}\n"
                   "then run this installer again. Or install a different release.")


def in_progress_note(release_dir: str) -> str:
    """Where the installer notes that it began this release folder (beside it, so the folder itself holds only what the install made)."""
    return os.path.join(os.path.dirname(release_dir), ".installing-" + os.path.basename(release_dir))


def is_own_stopped_install(release_dir: str, marker: list[str]) -> bool:
    """True when the folder is one this same source began and left unfinished: its note holds this source's record, and the folder holds nothing but the environment."""
    if os.path.islink(release_dir) or not os.path.isdir(release_dir):
        return False
    try:
        if sorted(os.listdir(release_dir)) not in ([], ["venv"]):
            return False
        venv = os.path.join(release_dir, "venv")
        if os.path.lexists(venv) and (os.path.islink(venv) or not os.path.isdir(venv)):
            return False
        note = read_small(in_progress_note(release_dir), MAX_INSTALLED)
    except (OSError, UnsafeFile):
        return False
    return note.rstrip(b"\n") == "\n".join(marker).encode("utf-8")


def decide_action(release_dir: str, product_cmd: str, marker: list[str], is_bundle: bool, tree_clean: bool, tree_digest: str) -> str:
    """``create`` when the folder is free, ``reuse`` when it is provably the same install, ``resume`` when it is an unfinished install of this same source, else a refusal that says which test failed."""
    if not os.path.lexists(release_dir):
        return "create"
    program = f"{release_dir}/venv/bin/{product_cmd}"
    record_path = os.path.join(release_dir, "INSTALLED")
    record: bytes | None = None
    problem = ""
    if os.path.islink(release_dir):
        problem = "it is a symbolic link, so this script will not look inside it"
    elif not os.path.lexists(record_path) or (os.path.isdir(record_path) and not os.path.islink(record_path)):
        problem = "it has no install record (INSTALLED), so this script cannot tell what is in it"
    else:
        try:
            record = read_small(record_path, MAX_INSTALLED)
        except UnsafeFile as error:
            problem = ("its install record (INSTALLED) is a symbolic link, so this script will not trust it" if error.kind == "link" else
                       "its install record (INSTALLED) is not a plain file of a sensible size (at most 4 KiB), so this script cannot tell what is in it")
    if problem and (is_bundle or tree_digest or tree_clean) and is_own_stopped_install(release_dir, marker):
        return "resume"
    if problem:
        raise refusal_for_existing(release_dir, problem)
    if record is None:
        raise refusal_for_existing(release_dir, "it has no install record (INSTALLED), so this script cannot tell what is in it")
    if not is_bundle and not tree_digest and not tree_clean:
        raise refusal_for_existing(release_dir, "the source tree has uncommitted changes, so it cannot be proven to match the commit the folder is named after")
    expected = "\n".join(marker)
    if record.rstrip(b"\n") != expected.encode("utf-8"):
        recorded = record.decode("utf-8", "replace").rstrip("\n")
        raise refusal_for_existing(
            release_dir, f"its install record is for a different source (the record says '{plain(record_value(recorded))}'; this source is '{plain(record_value(expected))}')")
    if not (os.path.isfile(program) and os.access(program, os.X_OK)):
        raise refusal_for_existing(release_dir, f"it has no working {product_cmd} program ({plain(program)} is missing or not runnable)")
    return "reuse"


# ---------------------------------------------------------------- the run
def parse_arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="install_check.py", allow_abbrev=False, description="The release and bundle checks of install.sh.")
    parser.add_argument("--source-dir", required=True)
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--product-dir", required=True)
    parser.add_argument("--product-cmd", required=True)
    parser.add_argument("--python", action="append", default=[], required=True)
    parser.add_argument("--bundle", default="")
    parser.add_argument("--expected-sha256", default="")
    parser.add_argument("--no-expected-sha256", action="store_true")
    arguments = parser.parse_args(argv)
    if arguments.expected_sha256 and not arguments.bundle:
        parser.error("--expected-sha256 only applies with --bundle")
    if arguments.no_expected_sha256 and not arguments.bundle:
        parser.error("--no-expected-sha256 only applies with --bundle")
    if arguments.expected_sha256 and arguments.no_expected_sha256:
        raise Refusal(BOTH_DIGEST_OPTIONS)
    return arguments


def check(console: Console, arguments: argparse.Namespace) -> None:
    pythons = list(dict.fromkeys(arguments.python))
    bundle: Bundle | None = None
    source: Source | None = None
    if arguments.bundle:
        bundle = verify_bundle(console, arguments.bundle, arguments.expected_sha256, arguments.no_expected_sha256,
                               ROUTE_OPTIONS.get(arguments.product_dir, ""))
        python = choose_python(pythons, bundle.python_tags)
        release_id = bundle.release_id
        marker = bundle.marker()
    else:
        source = identify_source(arguments.source_dir)
        python = pythons[0]
        release_id = source.release_id
        marker = source.marker()
    release_dir = f"{arguments.data_dir}/{arguments.product_dir}/{release_id}"
    action = decide_action(release_dir, arguments.product_cmd, marker, bundle is not None,
                           source.clean if source else False, source.digest if source else "")
    if source is not None and source.commit and not source.clean:
        console.warn(f"this source folder has uncommitted changes, so what is installed is not exactly commit {source.commit[:7]}, although the install folder is named after it. "
                     "Install from a clean copy of the source if you need the released commit.")
    results = [("action", action), ("release_id", release_id), ("release_dir", release_dir), ("python", python)]
    if bundle is not None:
        results.append(("wheel", bundle.wheel))
        if bundle.container is not None:
            results.extend([("image_archive", bundle.container.image_archive), ("image_digest", bundle.container.image_digest),
                            ("image_reference", bundle.container.image_reference), ("chart", bundle.container.chart)])
    results.extend(("marker", line) for line in marker)
    for key, value in results:
        if "\n" in value or "\0" in value:
            raise Refusal(f"Internal check failed: the value for {key} holds a line break or NUL byte, which is not allowed. Nothing was changed.")
    for key, value in results:
        console.line(key, value)


def main(argv: list[str] | None = None, out: IO[str] | None = None, err: IO[str] | None = None) -> int:
    console = Console(out or sys.stdout, err or sys.stderr)
    words = sys.argv[1:] if argv is None else argv
    if words[:1] == ["--image-index-digest"]:
        # Standalone: the digest one image archive records, as one ``image_digest=`` line.  The installer re-reads its staged copy with this, and so does
        # the Kubernetes setup for an archive it is about to load; both rely on this one reader.
        try:
            if len(words) != 2:
                raise Refusal("--image-index-digest takes exactly one image archive file.")
            console.line("image_digest", image_index_digest(words[1], standalone=True))
        except Refusal as refusal:
            console.out.flush()
            console.err.write(f"ERROR: {refusal}\n")
            console.err.flush()
            return 1
        return 0
    try:
        arguments = parse_arguments(words)
        check(console, arguments)
    except Refusal as refusal:
        console.out.flush()
        console.err.write(f"ERROR: {refusal}\n")
        console.err.flush()
        return 1
    except KeyboardInterrupt:
        return 130
    except OSError as error:
        console.out.flush()
        console.err.write(f"ERROR: scripts/install_check.py could not read what it needs: {shown(str(error))}. Nothing was changed.\n")
        console.err.flush()
        return 1
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="surrogateescape")  # type: ignore[attr-defined]
    sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")  # type: ignore[attr-defined]
    sys.exit(main())
