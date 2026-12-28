"""The release manifest (FC-44d1r1): what the installer wrote under one release folder, as a record of the install. Since FC-44d3 ``setup reset`` no longer reads it: reset never deletes a folder.

``install.sh`` runs ``python -I -m forgecommand.release_manifest write RELEASE_DIR`` after the packages are installed (and compiled), then writes
``INSTALLED``.  The manifest lists every entry under the release folder except itself and ``INSTALLED``: a relative path, a type (``f`` file,
``d`` folder, ``l`` link), the sha256 of a file or the target of a link.  The text is canonical JSON, so the same tree gives the same bytes.

Standard library only: it runs in the new environment before anything else of the product is relied on.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from typing import Any

MANIFEST_NAME = "MANIFEST.json"
INSTALLED_NAME = "INSTALLED"
VERSION = "1"
_TYPES = ("f", "d", "l")


def file_sha256(fd: int) -> str:
    digest = hashlib.sha256()
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            return digest.hexdigest()
        digest.update(chunk)


def _hash_path(path: str) -> str:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        return file_sha256(fd)
    finally:
        os.close(fd)


def build_manifest(release: str) -> bytes:
    """The canonical manifest bytes for the tree under ``release`` (links are recorded, never followed)."""
    entries: list[dict[str, str]] = []

    def walk(directory: str, prefix: str) -> None:
        for name in sorted(os.listdir(directory)):
            if not prefix and name in (MANIFEST_NAME, INSTALLED_NAME):
                continue
            path = os.path.join(directory, name)
            relative = prefix + name
            mode = os.lstat(path).st_mode
            if stat.S_ISLNK(mode):
                entries.append({"path": relative, "type": "l", "target": os.readlink(path)})
            elif stat.S_ISDIR(mode):
                entries.append({"path": relative, "type": "d"})
                walk(path, relative + "/")
            elif stat.S_ISREG(mode):
                entries.append({"path": relative, "type": "f", "sha256": _hash_path(path)})
            # Anything else (a socket, a pipe) is not recorded, so the record does not list it.

    walk(release, "")
    return canonical({"version": VERSION, "entries": entries})


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def write_manifest(release: str) -> str:
    """Write ``MANIFEST.json`` under ``release`` atomically and return its sha256."""
    data = build_manifest(release)
    temporary = os.path.join(release, MANIFEST_NAME + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, os.path.join(release, MANIFEST_NAME))
    return hashlib.sha256(data).hexdigest()


def parse_manifest(data: bytes) -> dict[str, dict[str, str]]:
    """``relative path -> entry``.  Raises ``ValueError`` for anything that is not a well-formed manifest."""
    try:
        body = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("the manifest is not valid JSON") from exc
    if not isinstance(body, dict) or body.get("version") != VERSION or not isinstance(body.get("entries"), list) or set(body) != {"version", "entries"}:
        raise ValueError("the manifest has an unknown shape")
    found: dict[str, dict[str, str]] = {}
    for item in body["entries"]:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str) or item.get("type") not in _TYPES:
            raise ValueError("a manifest entry is malformed")
        path = item["path"]
        if not path or path.startswith("/") or any(part in ("", ".", "..") for part in path.split("/")) or path in found:
            raise ValueError("a manifest path is not a plain relative path")
        if item["type"] == "f" and not (isinstance(item.get("sha256"), str) and len(item["sha256"]) == 64 and set(item) == {"path", "type", "sha256"}):
            raise ValueError("a manifest file entry has no digest")
        if item["type"] == "l" and not (isinstance(item.get("target"), str) and set(item) == {"path", "type", "target"}):
            raise ValueError("a manifest link entry has no target")
        if item["type"] == "d" and set(item) != {"path", "type"}:
            raise ValueError("a manifest folder entry has extra fields")
        found[path] = item
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "write" or not os.path.isdir(argv[1]):
        sys.stderr.write("Run as: python -I -m forgecommand.release_manifest write RELEASE_DIR\n")
        return 2
    sys.stdout.write(write_manifest(argv[1]) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
