#!/usr/bin/env python3
"""Build and verify the ForgeCommand offline bundle.

    build_offline_bundle.py build OUTPUT_DIR [--image-tag TAG] [--wheel-source DIR] [--remove-image]
    build_offline_bundle.py verify BUNDLE_DIR [--expected-sha256 HEX]
    build_offline_bundle.py wheels OUTPUT_DIR [--platform TAG]

``SHA256SUMS`` lists the bundle's files, so it proves the bundle is internally consistent, not who made it: whoever can
rewrite the bundle can rewrite the list.  ``build`` prints the SHA-256 of ``SHA256SUMS``; record it somewhere the bundle's
transport cannot change (a signed release note, a separate channel) and pass it to ``verify --expected-sha256``.

The bundle contains, with no runtime internet dependency:

    wheelhouse/   the hash-pinned wheels (deploy/wheelhouse locks), fetched with
                  pip only if --wheel-source is not given
    images/       the controller image as a ``docker save`` tarball
    charts/       the packaged Helm chart
    MANIFEST.json image id, base image id, installed apt package versions, sources
    SHA256SUMS    SHA-256 of every file above, ``sha256sum --check`` compatible

``build`` uses the local Docker daemon (never pulls: ``--pull=false``), builds
from a staged copy of the source so the checkout is untouched, and needs
network only for pip (wheel fetch, when no --wheel-source is given) and for
apt inside the image build.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WHEELHOUSE = REPO / "deploy" / "wheelhouse"
CHART = REPO / "deploy" / "helm" / "forgecommand"


def dockerfile_base_image() -> str:
    """The base image the Dockerfile pins (``ARG PYTHON_IMAGE=<name>@sha256:<digest>``), so the bundle builds from the same bytes."""
    for line in (REPO / "Dockerfile").read_text(encoding="utf-8").splitlines():
        if line.startswith("ARG PYTHON_IMAGE="):
            return line.split("=", 1)[1].strip()
    raise SystemExit("the Dockerfile does not declare ARG PYTHON_IMAGE")
STAGED = ("Dockerfile", ".dockerignore", "pyproject.toml", "LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md", "bin", "src", "config", "deploy/docker")
LOCKS = ("build.lock", "runtime.lock")
SDIST_LOCK = "sdist.lock"
SUMS_NAME = "SHA256SUMS"
# The one timestamp pure-built wheels carry: 1980-01-01, the earliest a zip file can record.
PURE_BUILD_EPOCH = "315532800"


class BundleError(Exception):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_sums(text: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = re.fullmatch(r"([0-9a-f]{64})  (\S.*)", line)
        if not match:
            raise BundleError(f"{SUMS_NAME} line {number} is malformed")
        if match.group(2) in entries:
            raise BundleError(f"{SUMS_NAME} lists {match.group(2)} twice")
        entries[match.group(2)] = match.group(1)
    return entries


def verify_directory(directory: Path, sums_name: str = SUMS_NAME, *, require_complete: bool = True, expected_sha256: str | None = None) -> list[str]:
    """Return a list of problems (empty means verified).

    Every listed file must exist with the recorded digest; with ``require_complete``
    no file may exist that the sums file does not list.  With ``expected_sha256`` the sums file
    itself must hash to the operator-supplied value, which is what makes the check tamper-evident (FR-15).
    """
    problems: list[str] = []
    sums_path = directory / sums_name
    if not sums_path.is_file():
        return [f"{sums_name} is missing"]
    if expected_sha256 is not None:
        wanted = expected_sha256.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", wanted):
            return ["--expected-sha256 must be 64 hexadecimal characters"]
        if sha256_file(sums_path) != wanted:
            return [f"{sums_name} does not match the SHA-256 you supplied; this is not the bundle you meant, or it was changed"]
    try:
        entries = parse_sums(sums_path.read_text(encoding="utf-8"))
    except BundleError as exc:
        return [str(exc)]
    if not entries:
        problems.append(f"{sums_name} lists no files")
    for relative, expected in sorted(entries.items()):
        target = (directory / relative).resolve()
        if not target.is_relative_to(directory.resolve()):
            problems.append(f"{relative}: path escapes the bundle")
        elif not target.is_file():
            problems.append(f"{relative}: missing")
        elif sha256_file(target) != expected:
            problems.append(f"{relative}: SHA-256 mismatch")
    if require_complete:
        present = {str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()} - {sums_name}
        for extra in sorted(present - set(entries)):
            problems.append(f"{extra}: present but not listed in {sums_name}")
    return problems


def verify_wheelhouse(wheel_dir: Path, manifest: Path = WHEELHOUSE / "MANIFEST.sha256") -> list[str]:
    """Check a wheelhouse against the committed manifest and that the manifest matches the lock hashes."""
    problems: list[str] = []
    entries = parse_sums(manifest.read_text(encoding="utf-8"))
    lock_hashes = set()
    for name in LOCKS:
        lock_hashes.update(re.findall(r"--hash=sha256:([0-9a-f]{64})", (manifest.parent / name).read_text(encoding="utf-8")))
    if not set(entries.values()) <= lock_hashes:
        problems.append("MANIFEST.sha256 lists a wheel that the lock files do not pin")
    for name, expected in sorted(entries.items()):
        path = wheel_dir / name
        if not path.is_file():
            problems.append(f"{name}: missing from the wheelhouse")
        elif sha256_file(path) != expected:
            problems.append(f"{name}: SHA-256 mismatch")
    for extra in sorted({p.name for p in wheel_dir.glob("*.whl")} - set(entries)):
        problems.append(f"{extra}: not pinned by the manifest")
    return problems


def run(argv: list[str], *, cwd: Path | None = None) -> str:
    try:
        completed = subprocess.run(argv, cwd=cwd, text=True, capture_output=True, check=False)
    except OSError as exc:
        raise BundleError(f"cannot run {argv[0]}: {exc}") from exc
    if completed.returncode != 0:
        raise BundleError(f"{' '.join(argv[:3])} failed ({completed.returncode}): {(completed.stderr or completed.stdout)[-1500:]}")
    return completed.stdout


def source_date_epoch(repo: Path = REPO) -> int:
    """The commit time of the built commit (``git log -1 --format=%ct``), so the chart archive's times belong to the commit, not to the build.

    An exported ``SOURCE_DATE_EPOCH`` wins (the reproducible-builds convention); with neither it and a git checkout the build stops.
    """
    given = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if given:
        if not given.isdigit():
            raise BundleError(f"SOURCE_DATE_EPOCH must be whole seconds, not {given!r}")
        return int(given)
    text = run(["git", "log", "-1", "--format=%ct"], cwd=repo).strip()
    if not text.isdigit():
        raise BundleError("cannot read the commit time for SOURCE_DATE_EPOCH; build from a git checkout or export SOURCE_DATE_EPOCH")
    return int(text)


def normalise_chart_archive(archive: Path, epoch: int) -> None:
    """Rewrite a ``helm package`` .tgz so every tar header mtime and the gzip header carry ``epoch`` (member data and order are unchanged)."""
    with tarfile.open(archive, "r:gz") as source:
        members = [(member, source.extractfile(member).read() if member.isfile() else None) for member in source.getmembers()]
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as packed:
        for member, data in members:
            member.mtime = epoch
            member.pax_headers = {key: value for key, value in member.pax_headers.items() if key not in {"mtime", "atime", "ctime"}}
            packed.addfile(member, io.BytesIO(data) if data is not None else None)
    with open(archive, "wb") as handle, gzip.GzipFile(filename="", mode="wb", fileobj=handle, mtime=epoch, compresslevel=9) as compressed:
        compressed.write(raw.getvalue())


def normalise_context_times(context: Path, epoch: int) -> None:
    """Set every staged build-context file and directory mtime to ``epoch``, so COPY layers carry the commit time, not the checkout or build time."""
    for path in [context, *context.rglob("*")]:
        if not path.is_symlink():
            os.utime(path, (epoch, epoch))


def build_failure_hint(build_network: str | None) -> str:
    if build_network:
        return f"The image build failed on build network {build_network!r}; check the error above."
    return ("The image build failed. It may not be able to reach the package mirror from Docker's default build network. "
            "Next step: run the same command again with --build-network host.")


def repository_name(name: str) -> str:
    """``docker.io/library/python`` and ``python`` name the same repository; a tag after the last slash is not part of the name."""
    slash = name.rfind("/")
    colon = name.rfind(":")
    if colon > slash:
        name = name[:colon]
    for prefix in ("docker.io/", "index.docker.io/"):
        if name.startswith(prefix):
            name = name[len(prefix):]
    if name.startswith("library/") and name.count("/") == 1:
        name = name[len("library/"):]
    return name


def resolve_base_image_id(base_image: str, runner=None) -> str:
    """The local image id of ``base_image``, verified against its pinned digest.

    Some image stores (Docker's containerd store) cannot inspect a ``name:tag@sha256:...`` reference although
    the build resolves it. Then the image is looked up as ``name@sha256:...`` and as ``name:tag``, and is used
    only when its id or one of its repository digests is the pinned digest, so the manifest never records an
    image other than the one the Dockerfile pins.
    """
    runner = runner or run
    try:
        return runner(["docker", "image", "inspect", base_image, "--format", "{{.Id}}"]).strip()
    except BundleError:
        if "@" not in base_image:
            raise
    named, _, digest = base_image.partition("@")
    repository = repository_name(named)
    tagged = named.rfind(":") > named.rfind("/")
    candidates = [f"{named.rsplit(':', 1)[0] if tagged else named}@{digest}", *([named] if tagged else [])]
    seen: list[str] = []
    for candidate in candidates:
        try:
            output = runner(["docker", "image", "inspect", candidate, "--format", "{{.Id}}\n{{json .RepoDigests}}"])
        except BundleError:
            continue
        image_id, _, digests_json = output.strip().partition("\n")
        try:
            digests = json.loads(digests_json or "[]") or []
        except ValueError:
            digests = []
        matches = image_id.strip() == digest or any(
            isinstance(entry, str) and entry.partition("@")[2] == digest and repository_name(entry.partition("@")[0]) == repository
            for entry in digests)
        if matches:
            return image_id.strip()
        seen.append(f"{candidate} is {image_id.strip() or 'unknown'} ({', '.join(str(d) for d in digests) or 'no repository digests'})")
    found = "; ".join(seen) if seen else "no local image answers to that name"
    raise BundleError(
        f"the base image {base_image} cannot be confirmed locally by its pinned digest: {found}. "
        f"The bundle records only the pinned base image, so it stops here. Pull it with: docker pull {base_image}, then build again.")


def lock_entries(text: str) -> list[tuple[str, str, list[str]]]:
    """``(name, version, hashes)`` for each ``name==version --hash=sha256:...`` requirement of a lock file."""
    entries = []
    for block in re.split(r"(?m)^(?=[A-Za-z0-9_.-]+==)", text):
        head = re.match(r"([A-Za-z0-9_.-]+)==([^\s\\]+)", block)
        if head:
            entries.append((head.group(1), head.group(2), re.findall(r"--hash=sha256:([0-9a-f]{64})", block)))
    return entries


def sdist_pins(lock: Path = WHEELHOUSE / SDIST_LOCK) -> dict[str, tuple[str, str, str]]:
    """``{name: (version, sha256, url)}`` for the packages built from a hash-locked source archive, not fetched as wheels."""
    text = lock.read_text(encoding="utf-8")
    urls = dict(re.findall(r"(?m)^#\s*url\s+([A-Za-z0-9_.-]+)\s+(https://\S+)$", text))
    pins = {}
    for name, version, hashes in lock_entries(text):
        if len(hashes) != 1 or name not in urls:
            raise BundleError(f"{lock.name}: {name} needs exactly one --hash and one '# url {name} https://...' line")
        pins[name] = (version, hashes[0], urls[name])
    return pins


def fetch_sdist(name: str, pin: tuple[str, str, str], target: Path, backend: Path | None = None) -> Path:
    """Download the locked source archive of ``name`` with ``pip download`` and check its SHA-256; a different file is never kept.

    pip does the download, so the person's own pip settings (``pip.conf``, ``PIP_INDEX_URL``, a proxy, a mirror) apply as they do for the wheels.
    pip must read the archive's metadata, which needs a build backend: ``backend`` is the folder the hash-locked setuptools wheel was unpacked into,
    used with no build isolation, so nothing is fetched unchecked.  The ``# url`` line of ``sdist.lock`` is kept as the archive's published address for people to read.
    """
    version, wanted, url = pin
    archive = target / f"{name}-{version}.tar.gz"
    with tempfile.TemporaryDirectory(prefix="forgecommand-sdist-lock-") as scratch_name:
        requirement = Path(scratch_name) / "sdist.txt"
        requirement.write_text(f"{name}=={version} --hash=sha256:{wanted}\n", encoding="utf-8")
        environment = dict(os.environ, PYRSISTENT_SKIP_EXTENSION="1")
        command = [sys.executable, "-m", "pip", "--disable-pip-version-check", "download", "--no-deps", "--no-binary=:all:", "--require-hashes", "-r", str(requirement), "-d", str(target)]
        if backend is not None:
            environment["PYTHONPATH"] = str(backend)
            command.insert(command.index("download") + 1, "--no-build-isolation")
        try:
            done = subprocess.run(command, text=True, capture_output=True, check=False, env=environment)
        except OSError as exc:
            raise BundleError(f"cannot run pip: {exc}") from exc
    if done.returncode != 0:
        raise BundleError(f"the download of {name} {version} (the source archive, {url}) by pip failed, so this is a network or package-index problem, not a build problem; "
                          f"pip used your own pip settings: {(done.stderr or done.stdout)[-1200:]}")
    if not archive.is_file() or sha256_file(archive) != wanted:
        archive.unlink(missing_ok=True)
        raise BundleError(f"the file pip downloaded for {name} {version} does not match the SHA-256 in {SDIST_LOCK}; refusing it")
    return archive


def normalise_wheel(wheel: Path) -> None:
    """Rewrite ``wheel`` in place so its bytes depend only on its files, not on the host or the build tool's version.

    The zip is written again with members sorted (``RECORD`` last), fixed times, mode 0644 and no compression, so neither the host's zlib
    nor the umask nor the file order reaches the bytes.  The ``Generator:`` line of ``WHEEL`` loses the build tool's version, so moving the
    locked setuptools does not move the wheel's hash; ``RECORD`` is recomputed to match, so the result is still a valid wheel.
    """
    with zipfile.ZipFile(wheel) as source:
        members = {info.filename: source.read(info.filename) for info in source.infolist() if not info.is_dir()}
    records = [name for name in members if name.endswith(".dist-info/RECORD")]
    if len(records) != 1:
        raise BundleError(f"{wheel.name} must hold exactly one RECORD file, found {len(records)}")
    record = records[0]
    marker = record.removesuffix("RECORD") + "WHEEL"
    if marker in members:
        members[marker] = re.sub(rb"(?m)^Generator: ([^\s(]+)( \([^)]*\))?\r?$", rb"Generator: \1", members[marker])
    lines = []
    for name in sorted(members):
        if name != record:
            digest = base64.urlsafe_b64encode(hashlib.sha256(members[name]).digest()).rstrip(b"=").decode()
            lines.append(f"{name},sha256={digest},{len(members[name])}\n")
    members[record] = ("".join(lines) + f"{record},,\n").encode("utf-8")
    scratch = wheel.with_name(wheel.name + ".normalising")
    with zipfile.ZipFile(scratch, "w", zipfile.ZIP_STORED) as target:
        for name in [*sorted(n for n in members if n != record), record]:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0o100644 << 16
            info.create_system = 3
            target.writestr(info, members[name])
    scratch.replace(wheel)


def build_pure_wheel(archive: Path, setuptools_wheel: Path, target: Path) -> Path:
    """Build ``archive`` into a pure-Python wheel (no C extension) that is byte-identical on every build, on every host.

    No network: the build backend is the hash-locked setuptools wheel, put on ``PYTHONPATH`` for pip's ``--no-build-isolation``.
    ``PYRSISTENT_SKIP_EXTENSION`` is the package's own switch for skipping its optional C module; ``SOURCE_DATE_EPOCH`` fixes the zip times,
    and ``normalise_wheel`` then removes what is left that depends on the host (compression, order, modes) or on the setuptools version.
    """
    with tempfile.TemporaryDirectory(prefix="forgecommand-pure-build-") as scratch_name:
        scratch = Path(scratch_name)
        backend = scratch / "backend"
        with zipfile.ZipFile(setuptools_wheel) as archive_zip:
            archive_zip.extractall(backend)
        environment = {name: os.environ[name] for name in ("PATH", "HOME", "LANG", "TMPDIR") if name in os.environ}
        environment.update(PYTHONPATH=str(backend), SOURCE_DATE_EPOCH=PURE_BUILD_EPOCH, PYRSISTENT_SKIP_EXTENSION="1",
                           PIP_CONFIG_FILE=os.devnull, PIP_NO_INDEX="1")
        built = scratch / "built"
        built.mkdir()
        previous_umask = os.umask(0o022)  # file modes end up in the wheel, so the caller's umask must not
        try:
            done = subprocess.run([sys.executable, "-m", "pip", "--disable-pip-version-check", "wheel", "--no-deps", "--no-index",
                                   "--no-build-isolation", "--wheel-dir", str(built), str(archive)],
                                  text=True, capture_output=True, check=False, env=environment)
        except OSError as exc:
            raise BundleError(f"cannot run pip: {exc}") from exc
        finally:
            os.umask(previous_umask)
        if done.returncode != 0:
            raise BundleError(f"building {archive.name} as a pure wheel failed: {(done.stderr or done.stdout)[-1500:]}")
        wheels = sorted(built.glob("*.whl"))
        if len(wheels) != 1 or not wheels[0].name.endswith("-py3-none-any.whl"):
            raise BundleError(f"expected one py3-none-any wheel from {archive.name}, found {[w.name for w in wheels]}")
        destination = target / wheels[0].name
        shutil.copy2(wheels[0], destination)
        normalise_wheel(destination)
        return destination


def wheel_python_tags(names: list[str]) -> str:
    """The Pythons a set of wheels serves, from their file names, as RELEASE ``python_tags``.

    ``py3`` when every wheel is pure Python (any CPython 3); otherwise the sorted interpreter tags of the compiled wheels
    (``cp312,cp313``).  A compiled wheel serves only its own tag here, even an ``abi3`` one, so the answer errs towards refusing.
    """
    interpreter: set[str] = set()
    for name in names:
        fields = name.removesuffix(".whl").split("-")
        if len(fields) < 5:
            raise BundleError(f"{name} is not a wheel file name")
        for tag in fields[-3].split("."):
            if not re.fullmatch(r"py[23]\d*", tag):
                interpreter.add(tag)
    return ",".join(sorted(interpreter)) or "py3"


def fetch_wheels(target: Path, platform: str) -> None:
    """Download the pinned wheels into ``target`` and build the packages that are only hash-locked as source (``sdist.lock``).

    Every wheel here is pure Python (``py3-none-any``), so the wheelhouse serves any CPython 3.12 or newer.  The platform
    and Python flags only keep pip from choosing a different wheel should a lock ever name a compiled one.
    """
    built = sdist_pins()
    for lock in LOCKS:
        text = (WHEELHOUSE / lock).read_text(encoding="utf-8")
        wanted = "".join(block for block in re.split(r"(?m)^(?=[A-Za-z0-9_.-]+==)", text)
                         if not any(block.startswith(f"{name}==") for name in built))
        with tempfile.TemporaryDirectory(prefix="forgecommand-lock-") as scratch:
            filtered = Path(scratch) / lock
            filtered.write_text(wanted, encoding="utf-8")
            run([sys.executable, "-m", "pip", "download", "--no-deps", "--only-binary=:all:", "--require-hashes",
                 "--python-version", "3.12", "--implementation", "cp", "--abi", "cp312", "--platform", platform,
                 "-r", str(filtered), "-d", str(target)])
    if not built:
        return
    setuptools = sorted(target.glob("setuptools-*.whl"))
    if len(setuptools) != 1:
        raise BundleError("the wheelhouse needs exactly one setuptools wheel (build.lock) to build the source-locked packages")
    with tempfile.TemporaryDirectory(prefix="forgecommand-sdist-") as scratch_name:
        backend = Path(scratch_name) / "backend"
        with zipfile.ZipFile(setuptools[0]) as backend_zip:
            backend_zip.extractall(backend)
        for name, pin in sorted(built.items()):
            build_pure_wheel(fetch_sdist(name, pin, Path(scratch_name), backend), setuptools[0], target)


def stage_context(context: Path, wheels: Path) -> None:
    for item in STAGED:
        source = REPO / item
        destination = context / item
        destination.parent.mkdir(parents=True, exist_ok=True)
        if source.is_dir():
            shutil.copytree(source, destination, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".runtime", "*.egg-info"))
        else:
            shutil.copy2(source, destination)
    wheelhouse = context / "deploy" / "wheelhouse"
    wheelhouse.mkdir(parents=True, exist_ok=True)
    for name in (*LOCKS, "MANIFEST.sha256"):
        shutil.copy2(WHEELHOUSE / name, wheelhouse / name)
    for wheel in wheels.glob("*.whl"):
        shutil.copy2(wheel, wheelhouse / wheel.name)


def check_prerequisites(base_image: str) -> str:
    """Before any work: every program and image the container bundle needs is there.  Returns the local id of the pinned base image.

    All that is missing is named together, so one run tells a person everything to put right (Docker with buildx, helm, the pinned base image already pulled).
    """
    missing: list[str] = []
    for argv, what in ((["docker", "buildx", "version"], "Docker with the buildx plugin (`docker buildx version` fails)"),
                       (["helm", "version"], "helm (`helm version` fails)")):
        try:
            run(argv)
        except BundleError as exc:
            missing.append(f"{what}: {str(exc)[:300]}")
    base_id = ""
    try:
        base_id = resolve_base_image_id(base_image)
    except BundleError as exc:
        missing.append(f"the pinned base image is not on this machine: {str(exc)[:300]}")
    if missing:
        raise BundleError("the container bundle cannot be built yet; nothing was fetched or written. Needed: " + " | ".join(missing)
                          + " See docs/guides/offline-bundle.md, Build the container bundle, for what to install and the `docker pull` of the pinned base image.")
    return base_id


def build(output: Path, *, image_tag: str, wheel_source: Path | None, platform: str, remove_image: bool, base_image: str, build_network: str | None = None, no_cache: bool = False) -> None:
    """Build the bundle in a scratch folder beside ``output`` and move it into place only when it is complete and verified; a failed build leaves nothing."""
    if output.exists() and any(output.iterdir()):
        raise BundleError(f"{output} is not empty; choose a new directory so a bundle never mixes builds")
    base_id = check_prerequisites(base_image)
    output.parent.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix=f".{output.name}.building-", dir=output.parent))
    try:
        _build_into(scratch, image_tag=image_tag, wheel_source=wheel_source, platform=platform, remove_image=remove_image, base_image=base_image,
                    base_id=base_id, build_network=build_network, no_cache=no_cache)
        mask = os.umask(0)
        os.umask(mask)
        scratch.chmod(0o777 & ~mask)
        if output.exists():
            output.rmdir()  # an empty folder the person made
        scratch.rename(output)
    except BaseException:
        shutil.rmtree(scratch, ignore_errors=True)
        raise


def _build_into(output: Path, *, image_tag: str, wheel_source: Path | None, platform: str, remove_image: bool, base_image: str, base_id: str,
                build_network: str | None = None, no_cache: bool = False) -> None:
    wheels = output / "wheelhouse"
    wheels.mkdir()
    if wheel_source is not None:
        for wheel in wheel_source.glob("*.whl"):
            shutil.copy2(wheel, wheels / wheel.name)
    else:
        fetch_wheels(wheels, platform)
    problems = verify_wheelhouse(wheels)
    if problems:
        raise BundleError("wheelhouse verification failed: " + "; ".join(problems))
    epoch = source_date_epoch()
    (output / "images").mkdir()
    (output / "charts").mkdir()
    with tempfile.TemporaryDirectory(prefix="forgecommand-bundle-") as scratch:
        context = Path(scratch)
        stage_context(context, wheels)
        normalise_context_times(context, epoch)
        network = ["--network", build_network] if build_network else []
        if no_cache:
            network.append("--no-cache")
        try:
            # SOURCE_DATE_EPOCH + rewrite-timestamp clamp layer file times and the image "created" time to the commit time; the image still loads as a plain docker image.
            run(["docker", "buildx", "build", "--pull=false", "--provenance=false", "--sbom=false", *network, "--build-arg", f"PYTHON_IMAGE={base_image}",
                 "--build-arg", f"SOURCE_DATE_EPOCH={epoch}", "--output", f"type=docker,name={image_tag},rewrite-timestamp=true", str(context)])
        except BundleError as exc:
            raise BundleError(f"{exc}\n{build_failure_hint(build_network)}") from exc
    try:
        image_id = run(["docker", "image", "inspect", image_tag, "--format", "{{.Id}}"]).strip()
        packages = {}
        listing = run(["docker", "run", "--rm", "--pull=never", "--entrypoint", "dpkg-query", image_tag,
                       "-W", "-f", "${Package} ${Version}\n", "git", "bubblewrap", "ca-certificates", "openssh-client", "openssl"])
        for line in listing.splitlines():
            name, _, version = line.partition(" ")
            packages[name] = version
        archive = output / "images" / (re.sub(r"[^A-Za-z0-9_.-]", "_", image_tag) + ".tar")
        run(["docker", "save", "--output", str(archive), image_tag])
    finally:
        if remove_image:
            subprocess.run(["docker", "rmi", image_tag], capture_output=True, text=True, check=False)
    run(["helm", "package", str(CHART), "--destination", str(output / "charts")])
    for chart in sorted((output / "charts").glob("*.tgz")):
        normalise_chart_archive(chart, epoch)
    manifest = {
        "schema_version": "1.0",
        "created_at": datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "image_tag": image_tag, "image_id": image_id,
        "base_image": base_image, "base_image_id": base_id,
        "apt_packages": packages,
        "wheelhouse_locks": {name: sha256_file(WHEELHOUSE / name) for name in LOCKS},
        "wheel_platform": platform,
    }
    (output / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = [f"{sha256_file(path)}  {path.relative_to(output)}" for path in sorted(output.rglob("*")) if path.is_file()]
    (output / SUMS_NAME).write_text("\n".join(lines) + "\n", encoding="utf-8")
    problems = verify_directory(output)
    if problems:
        raise BundleError("the bundle did not verify after build: " + "; ".join(problems))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    builder = sub.add_parser("build")
    builder.add_argument("output")
    builder.add_argument("--image-tag", default="forgecommand:1.0.0")
    builder.add_argument("--wheel-source", help="directory of already-downloaded wheels (skips pip)")
    builder.add_argument("--platform", default="manylinux2014_x86_64")
    builder.add_argument("--base-image", default=dockerfile_base_image(), help="defaults to the digest-pinned image named by the Dockerfile")
    builder.add_argument("--build-network", help="docker build --network value (for example host) when the default build network cannot resolve the apt mirror")
    builder.add_argument("--no-cache", action="store_true", help="docker build --no-cache: rebuild every layer (reproducibility proof); the shared cache is not pruned")
    builder.add_argument("--remove-image", action="store_true", help="remove the built image from the local daemon after saving it")
    fetcher = sub.add_parser("wheels", help="fetch the pinned wheels, build the source-locked ones, and check them against MANIFEST.sha256")
    fetcher.add_argument("output")
    fetcher.add_argument("--platform", default="manylinux2014_x86_64")
    checker = sub.add_parser("verify")
    checker.add_argument("bundle")
    checker.add_argument("--expected-sha256", help="SHA-256 of the bundle's SHA256SUMS file, recorded when the bundle was built (makes the check tamper-evident)")
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            build(Path(args.output).resolve(), image_tag=args.image_tag, wheel_source=Path(args.wheel_source).resolve() if args.wheel_source else None,
                  platform=args.platform, remove_image=args.remove_image, base_image=args.base_image, build_network=args.build_network, no_cache=args.no_cache)
            print(f"bundle written and verified: {args.output}")
            print(f"{SUMS_NAME} SHA-256 (record this out of band; verify --expected-sha256 checks it): {sha256_file(Path(args.output).resolve() / SUMS_NAME)}")
            return 0
        if args.command == "wheels":
            target = Path(args.output).resolve()
            target.mkdir(parents=True, exist_ok=True)
            fetch_wheels(target, args.platform)
            problems = verify_wheelhouse(target)
            if problems:
                raise BundleError("wheelhouse verification failed: " + "; ".join(problems))
            print(f"wheelhouse written and verified: {target}")
            return 0
        problems = verify_directory(Path(args.bundle).resolve(), expected_sha256=args.expected_sha256)
        if args.expected_sha256 is None:
            print(f"note: without --expected-sha256 this proves the bundle is consistent, not that it is the one that was built; "
                  f"{SUMS_NAME} is part of the bundle.", file=sys.stderr)
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        print("bundle verified" if not problems else "bundle did NOT verify")
        return 1 if problems else 0
    except BundleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
