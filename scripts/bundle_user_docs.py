#!/usr/bin/env python3
"""Write (or check) the shipped copy of the user documents (FC-40.1b1): ``src/forgecommand/docs_shipped/``.

The copy holds every file listed in ``docs/USER-DOCS.txt`` at its repository-relative path, a copy of the list as ``USER-DOCS.txt`` and a generated ``index.json`` (per document: path, id,
title, sha256 digest of the file, the lint version and the number of lint findings).  Each image in ``docs/images`` is copied to ``docs/images/`` and listed under ``images`` in the
index with its digest; any other file there stops the script.  The output is deterministic: sorted keys, no timestamps, a trailing newline.

    python3 scripts/bundle_user_docs.py           write the copy and remove stale files it owns
    python3 scripts/bundle_user_docs.py --check   change nothing; name each missing, different or extra file and exit 1 if any
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from forgecommand import user_docs  # noqa: E402

OUT = ROOT / "src" / "forgecommand" / "docs_shipped"
COMMAND = "python3 scripts/bundle_user_docs.py"
MANIFEST_COPY = "USER-DOCS.txt"
INDEX = "index.json"


def expected(root: Path = ROOT) -> dict[str, bytes]:
    """The files of the copy, by path relative to ``docs_shipped``."""
    manifest = (root / user_docs.MANIFEST_PATH).read_bytes()
    listed = user_docs.read_manifest(manifest.decode("utf-8"))
    documents, findings = user_docs.lint_manifest(root, listed)
    files: dict[str, bytes] = {MANIFEST_COPY: manifest}
    record = (root / user_docs.ALIASES_PATH)
    if record.is_file() and not record.is_symlink():
        files[user_docs.ALIASES_NAME] = record.read_bytes()      # the old heading ids and what they became
    entries = []
    for path in listed:
        data = (root / path).read_bytes()
        files[path] = data
        document = documents[path]
        entries.append({"path": path, "id": user_docs.document_id(path), "title": (document or {}).get("title", ""), "sha256": hashlib.sha256(data).hexdigest(),
                        "lint_version": user_docs.LINT_VERSION, "findings": len(findings[path])})
    index: dict[str, object] = {"lint_version": user_docs.LINT_VERSION, "documents": entries}
    images = []
    folder = user_docs.image_folder(root)
    if folder.is_dir() and not folder.is_symlink():
        for full in sorted(folder.iterdir()):
            if not (user_docs.is_image_name(full.name) and full.is_file() and not full.is_symlink()):
                raise ValueError(f"docs/images/{full.name} is not an image the Docs page can show. Use a png, jpg, jpeg or webp file whose name has only "
                                 "lowercase letters, digits and hyphens, or remove it from docs/images.")
            data = full.read_bytes()
            files[f"docs/images/{full.name}"] = data
            images.append({"path": f"docs/images/{full.name}", "sha256": hashlib.sha256(data).hexdigest()})
    if images:
        index["images"] = images        # left out when there are none, so the index of a set without images is unchanged
    files[INDEX] = (json.dumps(index, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return files


def present(out: Path) -> set[str]:
    return {p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()} if out.is_dir() else set()


def problems(root: Path = ROOT, out: Path = OUT) -> list[str]:
    """One plain sentence per missing, different or extra file; empty when the copy is fresh."""
    want, have = expected(root), present(out)
    found = [f"{name} is missing from the shipped copy" for name in sorted(set(want) - have)]
    found += [f"{name} differs from its source" for name in sorted(set(want) & have) if (out / name).read_bytes() != want[name]]
    found += [f"{name} is extra in the shipped copy" for name in sorted(have - set(want))]
    return found


def write(root: Path = ROOT, out: Path = OUT) -> None:
    want = expected(root)
    for name in sorted(present(out) - set(want)):
        (out / name).unlink()
    for name, data in want.items():
        target = out / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.is_file() or target.read_bytes() != data:
            target.write_bytes(data)
    for directory in sorted((p for p in out.rglob("*") if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
        if not any(directory.iterdir()):
            directory.rmdir()


def main(argv: list[str]) -> int:
    try:
        return _run(argv)
    except ValueError as error:
        print(error)
        return 1


def _run(argv: list[str]) -> int:
    if argv == ["--check"]:
        found = problems()
        for line in found:
            print(line)
        if found:
            print(f"The shipped copy of the user documents is stale. Run: {COMMAND}")
            return 1
        return 0
    if argv:
        print(f"Usage: {COMMAND} [--check]")
        return 2
    write()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
