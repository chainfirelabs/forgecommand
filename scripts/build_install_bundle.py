#!/usr/bin/env python3
"""Build the release bundle that ``install.sh --bundle DIR`` installs completely offline.

    build_install_bundle.py OUTPUT [--wheel-source DIR] [--platform TAG] [--no-build-isolation] [--container-bundle DIR]

The bundle (the contract is the checker ``scripts/install_check.py``, which ``install.sh`` runs) holds:

    RELEASE       bundle_schema, release_id (forgecommand-<first 7 of the commit>), source_commit, wheel, wheel_sha256,
                  python_tags (``py3`` when every wheel is pure Python and so serves any CPython 3.12 or newer, else the
                  compiled wheels' tags such as ``cp312,cp313``; ``install.sh --bundle`` refuses a Python not listed)
    SHA256SUMS    ``HEX  path`` for RELEASE and every file below, sorted, nothing else
    wheelhouse/   the forgecommand wheel built from HEAD, and the hash-pinned wheels named by deploy/wheelhouse

This is the install bundle.  ``build_offline_bundle.py`` builds the container bundle (image and chart); the two are separate.
With ``--container-bundle DIR`` (a container bundle made by that script) the install bundle also carries its one image archive
(``images/<name>.tar``) and its one chart (``charts/<name>.tgz``), after DIR verifies with that script's own check, and RELEASE gains
``image_reference`` (the container bundle's image_tag) and ``image_digest`` (``sha256:`` plus the digest the archive's own OCI
``index.json`` records), which the installer's checker compares with the archive.  Without the option the bundle is as it always was.

The script refuses to run unless the git working tree is clean (no modified, staged or untracked files), because the bundle is
named after HEAD and must hold exactly HEAD.  OUTPUT must not exist or must be an empty directory; the script writes only
inside it and deletes nothing.  Everything is assembled in a scratch folder first, so a failed build leaves OUTPUT as it was.

The forgecommand wheel is built from ``git archive HEAD`` with no dependencies, with SOURCE_DATE_EPOCH set to the commit time.
By default the build backend (setuptools) is installed by pip from the hash-pinned wheelhouse, with no network; with
``--no-build-isolation`` it uses the setuptools already installed in this Python.  The other wheels come from ``--wheel-source DIR``
or are fetched by pip (pyrsistent is built from its hash-locked source archive as a pure wheel; see deploy/wheelhouse/sdist.lock), and are checked against deploy/wheelhouse/MANIFEST.sha256 either way (hash-pinned; only ``*.whl``, no symlinks).

``SHA256SUMS`` proves the bundle is consistent, not who made it.  The script prints its SHA-256 as the exact
``./install.sh --bundle OUTPUT --expected-sha256 HEX`` command; keep that digest where the bundle's transport cannot change it.

Reproducibility.  Fixed for one commit: RELEASE, the file list, the pinned wheels (their hashes are pinned), the names inside the
forgecommand wheel, its file contents (taken from HEAD) and its zip timestamps (SOURCE_DATE_EPOCH).  Can still differ between two
builds of one commit, and then SHA256SUMS differs too: a different Python or setuptools version (they write their own name and
version into the wheel's WHEEL and METADATA files and can order or compress entries differently), and the tag of the wheel.
Pinned wheels cannot change: a fetched file that is not the pinned one fails the hash check.  Build twice with the same Python
and setuptools and the digest is the same.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_offline_bundle as offline  # noqa: E402  (a sibling script, found through the path line above)
import install_check as checker  # noqa: E402  (the installer's checker: the builder reads the image digest by the same rules)

REPO = offline.REPO
RELEASE_NAME = "RELEASE"
SUMS_NAME = offline.SUMS_NAME
WHEEL_NAME_PATTERN = re.compile(r"forgecommand-[A-Za-z0-9._+-]+\.whl")
BundleError = offline.BundleError


def git(repo: Path, *args: str) -> str:
    return offline.run(["git", "-C", str(repo), *args])


def require_clean_tree(repo: Path) -> None:
    if git(repo, "status", "--porcelain").strip():
        raise BundleError("The git working tree has changes (modified, staged or untracked files). The bundle is named after the last "
                          "commit and must hold exactly that commit. Commit or remove the changes, then run this again. Nothing was written.")


def check_output(output: Path) -> None:
    if output.exists() and (not output.is_dir() or output.is_symlink() or any(output.iterdir())):
        raise BundleError(f"{output} already exists and is not an empty directory. Choose a new or empty folder so a bundle never mixes "
                          "builds. Nothing was written.")


def read_container_bundle(container: Path) -> tuple[Path, Path, str, str]:
    """Verify a container bundle with ``build_offline_bundle``'s check; return (image archive, chart, image_tag, image digest)."""
    if container.is_symlink() or not container.is_dir():
        raise BundleError(f"{container} is not a container bundle folder. Build one with build_offline_bundle.py, then run this again.")
    problems = offline.verify_directory(container)
    if problems:
        raise BundleError(f"the container bundle {container} does not verify: " + "; ".join(problems))
    found: dict[str, list[Path]] = {}
    for folder, suffix in (("images", ".tar"), ("charts", ".tgz")):
        listing = container / folder
        entries = sorted(listing.iterdir()) if listing.is_dir() and not listing.is_symlink() else []
        found[folder] = [entry for entry in entries if entry.suffix == suffix]
        if len(entries) != 1 or len(found[folder]) != 1 or entry_unsafe(entries[0]):
            raise BundleError(f"the container bundle must hold exactly one plain {folder}/*{suffix} file and nothing else in {folder}/.")
    image, chart = found["images"][0], found["charts"][0]
    try:
        manifest = json.loads((container / "MANIFEST.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BundleError(f"the container bundle's MANIFEST.json cannot be read: {exc}") from exc
    tag = manifest.get("image_tag") if isinstance(manifest, dict) else None
    if not isinstance(tag, str) or checker.IMAGE_REFERENCE_PATTERN.fullmatch(tag) is None:
        raise BundleError("the container bundle's MANIFEST.json has no usable image_tag.")
    try:
        digest = checker.image_index_digest(str(image))
    except checker.Refusal as exc:
        raise BundleError(str(exc)) from exc
    return image, chart, tag, digest


def entry_unsafe(path: Path) -> bool:
    return path.is_symlink() or not path.is_file() or checker.ENTRY_PATTERN.fullmatch(f"{path.parent.name}/{path.name}") is None


def build_forgecommand_wheel(repo: Path, scratch: Path, wheelhouse: Path, epoch: str, *, isolated: bool) -> Path:
    """Build the forgecommand wheel (no dependencies) from ``git archive HEAD`` into ``scratch/wheel``."""
    source = scratch / "source"
    target = scratch / "wheel"
    source.mkdir()
    target.mkdir()
    archive = subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", "HEAD"], capture_output=True, check=False)
    if archive.returncode != 0:
        raise BundleError(f"git archive failed: {archive.stderr.decode(errors='replace')[-500:]}")
    unpacked = subprocess.run(["tar", "-x", "-C", str(source)], input=archive.stdout, capture_output=True, check=False)
    if unpacked.returncode != 0:
        raise BundleError(f"could not unpack the source: {unpacked.stderr.decode(errors='replace')[-500:]}")
    command = [sys.executable, "-m", "pip", "--disable-pip-version-check", "wheel", "--no-deps", "--no-index", "--wheel-dir", str(target)]
    command += ["--find-links", str(wheelhouse)] if isolated else ["--no-build-isolation"]
    command.append(str(source))
    environment = {"SOURCE_DATE_EPOCH": epoch}
    try:
        completed = subprocess.run(command, capture_output=True, text=True, check=False, env={**_base_environment(), **environment})
    except OSError as exc:
        raise BundleError(f"cannot run pip: {exc}") from exc
    if completed.returncode != 0:
        raise BundleError(f"building the forgecommand wheel failed: {(completed.stderr or completed.stdout)[-1500:]}")
    wheels = sorted(target.glob("*.whl"))
    if len(wheels) != 1 or not WHEEL_NAME_PATTERN.fullmatch(wheels[0].name):
        raise BundleError(f"expected exactly one forgecommand-*.whl from the build, found {[w.name for w in wheels]}")
    return wheels[0]


def _base_environment() -> dict[str, str]:
    keep = ("PATH", "HOME", "LANG", "TMPDIR", "PIP_CONFIG_FILE")
    return {name: os.environ[name] for name in keep if name in os.environ}


def collect_pinned_wheels(destination: Path, wheel_source: Path | None, manifest: Path, platform: str) -> None:
    destination.mkdir()
    if wheel_source is not None:
        for entry in sorted(wheel_source.iterdir()):
            if entry.suffix != ".whl":
                continue
            if entry.is_symlink() or not entry.is_file():
                raise BundleError(f"{entry} is a symbolic link or not a regular file; a bundle holds plain wheel files only.")
            shutil.copy2(entry, destination / entry.name)
    else:
        offline.fetch_wheels(destination, platform)
    problems = offline.verify_wheelhouse(destination, manifest)
    if problems:
        raise BundleError("the wheels do not match deploy/wheelhouse/MANIFEST.sha256: " + "; ".join(problems))


def build(output: Path, *, repo: Path = REPO, wheel_source: Path | None = None, platform: str = "manylinux2014_x86_64",
          isolated: bool = True, manifest: Path | None = None, container_bundle: Path | None = None) -> str:
    """Build the bundle in ``output`` and return the SHA-256 of its SHA256SUMS."""
    manifest = manifest or offline.WHEELHOUSE / "MANIFEST.sha256"
    require_clean_tree(repo)
    check_output(output)
    container = read_container_bundle(container_bundle.resolve()) if container_bundle is not None else None
    commit = git(repo, "rev-parse", "HEAD").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise BundleError("could not read the full commit id of HEAD")
    epoch = git(repo, "log", "-1", "--format=%ct", "HEAD").strip()
    with tempfile.TemporaryDirectory(prefix="forgecommand-install-bundle-") as scratch_name:
        scratch = Path(scratch_name)
        pinned = scratch / "pinned"
        collect_pinned_wheels(pinned, wheel_source.resolve() if wheel_source else None, manifest, platform)
        wheel = build_forgecommand_wheel(repo, scratch, pinned, epoch, isolated=isolated)
        stage = scratch / "bundle"
        (stage / "wheelhouse").mkdir(parents=True)
        for item in (*sorted(pinned.glob("*.whl")), wheel):
            shutil.copy2(item, stage / "wheelhouse" / item.name)
        wheel_rel = f"wheelhouse/{wheel.name}"
        python_tags = offline.wheel_python_tags([p.name for p in (*sorted(pinned.glob("*.whl")), wheel)])
        release = (f"bundle_schema=1\nrelease_id=forgecommand-{commit[:7]}\nsource_commit={commit}\n"
                   f"wheel={wheel_rel}\nwheel_sha256={offline.sha256_file(wheel)}\npython_tags={python_tags}\n")
        extra: list[str] = []
        if container is not None:
            image, chart, tag, image_digest = container
            for source, folder in ((image, "images"), (chart, "charts")):
                (stage / folder).mkdir()
                shutil.copy2(source, stage / folder / source.name)
                extra.append(f"{folder}/{source.name}")
            release += f"image_reference={tag}\nimage_digest={image_digest}\n"
        (stage / RELEASE_NAME).write_text(release, encoding="utf-8")
        names = [RELEASE_NAME, *(f"wheelhouse/{p.name}" for p in (stage / "wheelhouse").glob("*.whl")), *extra]
        sums = "".join(f"{offline.sha256_file(stage / name)}  {name}\n" for name in sorted(names))
        (stage / SUMS_NAME).write_text(sums, encoding="utf-8")
        problems = offline.verify_directory(stage)
        if problems:
            raise BundleError("the bundle did not verify after build: " + "; ".join(problems))
        output.mkdir(parents=True, exist_ok=True)
        shutil.copytree(stage, output, dirs_exist_ok=True)
    return offline.sha256_file(output / SUMS_NAME)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("output", help="a new or empty folder")
    parser.add_argument("--wheel-source", help="folder of already-downloaded pinned wheels (skips pip)")
    parser.add_argument("--platform", default="manylinux2014_x86_64", help="wheel platform for the pip fetch")
    parser.add_argument("--no-build-isolation", action="store_true",
                        help="build with the setuptools already installed instead of the pinned one from the wheelhouse")
    parser.add_argument("--container-bundle", help="a container bundle folder (build_offline_bundle.py): its image and chart are carried too")
    args = parser.parse_args(argv)
    output = Path(args.output).resolve()
    try:
        digest = build(output, wheel_source=Path(args.wheel_source) if args.wheel_source else None, platform=args.platform,
                       isolated=not args.no_build_isolation,
                       container_bundle=Path(args.container_bundle) if args.container_bundle else None)
    except BundleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"bundle written and verified: {output}")
    print(f"{SUMS_NAME} SHA-256: {digest}")
    print("Install it with (keep the digest where the bundle's transport cannot change it):")
    print(f"./install.sh --bundle {output} --expected-sha256 {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
