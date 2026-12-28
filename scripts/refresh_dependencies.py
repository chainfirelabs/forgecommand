#!/usr/bin/env python3
"""Refresh every pinned dependency in one reviewed step (ECO-D-197, design D4).

    refresh_dependencies.py plan  [--repo DIR] [--output FILE]
    refresh_dependencies.py apply --confirm DIGEST [--repo DIR]

A maintainer runs this on a machine with network access, never at install time.  ``plan`` changes nothing: it prints, and writes as
JSON, what would move and a digest of that plan:

  * each Python package hash-locked in ``deploy/wheelhouse`` (``runtime.lock``, ``build.lock``, ``sdist.lock``): the current version and the
    newest final release inside the declared bounds (``pyproject.toml`` and the requirements of the other locked packages), keeping the
    wheelhouse rule that every wheel is pure Python (``py3-none-any``) and that a refresh never adds a package.  A package built from a
    locked source archive (``sdist.lock``) is built again as a pure wheel.  Releases it will not take are listed with the reason;
  * the ``python:3.12-slim`` base image digest the ``Dockerfile`` pins and the image's Python patch level;
  * the Debian snapshot date to adopt and the git, bubblewrap, openssh-client and ca-certificates versions it gives;
  * every tool in ``scripts/ci/tool-pins.json`` (helm, the vulnerability scanner): the newest release, its SHA-256 from the release's
    published checksums file, and its OpenPGP signature where one is published.

``apply --confirm DIGEST`` makes the plan again, refuses unless the digest is the same, rewrites the lock files, ``MANIFEST.sha256``, the two
``Dockerfile`` pins with their comments and ``tool-pins.json``, checks the result with ``build_offline_bundle.verify_wheelhouse`` and refuses,
changing nothing, if anything fails.  It never commits; it prints what moved, for the commit message.  The full gate then runs on the commit.

Every hash is computed from downloaded bytes and compared with the hash the index, the registry or the release's checksums file
publishes; a difference refuses the refresh.  Every file is written to a temporary file and renamed into place.  Network use goes
through one fetch function (proxies from ``HTTP_PROXY``/``HTTPS_PROXY``); a failed fetch names its address and changes nothing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, date, datetime
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
import build_offline_bundle as offline  # noqa: E402

REPO = SCRIPTS.parent
PYPI = "https://pypi.org/pypi"
DOCKER_AUTH = "https://auth.docker.io/token"
DOCKER_REGISTRY = "https://registry-1.docker.io/v2"
SNAPSHOT = "https://snapshot.debian.org/archive"
GITHUB_API = "https://api.github.com/repos"
# Where a tool whose download host is not GitHub publishes its releases (the pin file names the download host only).
RELEASE_REPOS = {"get.helm.sh": "helm/helm"}
DEBIAN_KEYRING = Path("/usr/share/keyrings/debian-archive-keyring.gpg")
TARGET_PYTHON = (3, 12, 0)
WHEELHOUSE = "deploy/wheelhouse"
TOOL_PINS = "scripts/ci/tool-pins.json"
WORKER_DOCKERFILE = "deploy/docker/Dockerfile.worker"
BASE_LIST_TIMEOUT = 300
INPUTS = ("pyproject.toml", f"{WHEELHOUSE}/runtime.lock", f"{WHEELHOUSE}/build.lock", f"{WHEELHOUSE}/sdist.lock", f"{WHEELHOUSE}/MANIFEST.sha256",
          "Dockerfile", WORKER_DOCKERFILE, TOOL_PINS)
MANIFEST_MEDIA = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
                  "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
PATCH_SENTENCE = re.compile(r"The Python patch level of the digest below was not recorded when it was pinned; read it that way at the next refresh\."
                            r"|The digest below is Python (\S+) \(pinned \d{4}-\d{2}-\d{2} by scripts/refresh_dependencies\.py\)\.")
PACKAGE_COMMENT = re.compile(r"once \((\d{4}-\d{2}-\d{2}), with ([^)]*)\)")
HEX64 = re.compile(r"[0-9a-f]{64}")

Fetch = Callable[..., bytes]


class RefreshError(Exception):
    pass


class FetchError(RefreshError):
    def __init__(self, url: str, reason: str, status: int | None = None) -> None:
        super().__init__(f"could not fetch {url}: {reason}; nothing was changed")
        self.url = url
        self.status = status


# ---------------------------------------------------------------- network

class _DropAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    """A registry sends blobs from another host; the registry's token is not passed on to it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.remove_header("Authorization")
        return new


def default_fetch(url: str, headers: dict[str, str] | None = None) -> bytes:
    """GET ``url``; proxies come from the environment (``HTTP_PROXY``/``HTTPS_PROXY``/``NO_PROXY``)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(), _DropAuthOnRedirect())
    request = urllib.request.Request(url, headers={"User-Agent": "forgecommand-refresh-dependencies", **(headers or {})})
    try:
        with opener.open(request, timeout=120) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        raise FetchError(url, f"HTTP {exc.code}", status=exc.code) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FetchError(url, str(getattr(exc, "reason", exc))) from exc


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch_json(fetch: Fetch, url: str, headers: dict[str, str] | None = None) -> dict:
    body = fetch(url, headers)
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise RefreshError(f"{url} did not return JSON ({exc}); nothing was changed") from exc


def download_checked(fetch: Fetch, url: str, wanted: str, source: str, headers: dict[str, str] | None = None) -> bytes:
    """Download ``url`` and refuse unless the SHA-256 of the bytes is ``wanted`` (the hash ``source`` publishes)."""
    data = fetch(url, headers)
    got = sha256(data)
    if got != wanted.lower():
        raise RefreshError(f"{url}: the downloaded file's SHA-256 is {got}, not {wanted} as {source} says; refused, nothing was changed")
    return data


# ---------------------------------------------------------------- versions, requirements and markers

def parse_version(text: str) -> tuple[int, ...] | None:
    """A final release's number as a tuple; ``None`` for a pre-, post-, dev- or local release (never a candidate)."""
    return tuple(int(part) for part in text.split(".")) if re.fullmatch(r"\d+(?:\.\d+)*", text) else None


def compare(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    width = max(len(a), len(b))
    a, b = a + (0,) * (width - len(a)), b + (0,) * (width - len(b))
    return (a > b) - (a < b)


def spec_allows(spec: str, version: tuple[int, ...]) -> bool:
    """Whether ``version`` satisfies a PEP 440 specifier set such as ``>=4.10,<5`` or ``!=3.0.*,>=2.7``."""
    for clause in (part.strip() for part in spec.split(",")):
        if not clause:
            continue
        match = re.fullmatch(r"(~=|===|==|!=|<=|>=|<|>)\s*(\d[0-9A-Za-z.*+!-]*)", clause)
        if not match:
            raise RefreshError(f"cannot read the version rule {clause!r}")
        operator, text = match.groups()
        if text.endswith(".*"):
            prefix = parse_version(text[:-2]) or ()
            hit = (version + (0,) * len(prefix))[:len(prefix)] == prefix
            if (operator == "==" and not hit) or (operator == "!=" and hit):
                return False
            continue
        other = tuple(int(part) for part in re.match(r"\d+(?:\.\d+)*", text).group(0).split("."))
        order = compare(version, other)
        if operator == "~=":
            ok = order >= 0 and (version + (0,) * len(other))[:len(other) - 1] == other[:-1]
        else:
            ok = {"==": order == 0, "===": order == 0, "!=": order != 0, "<=": order <= 0, ">=": order >= 0, "<": order < 0, ">": order > 0}[operator]
        if not ok:
            return False
    return True


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirement(text: str) -> tuple[str, str, str]:
    """``(name, specifier, marker)`` of a requirement line such as ``pyrsistent!=0.17.0,>=0.14.0; python_version < "3.9"``."""
    match = re.fullmatch(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*\(?\s*([^;()]*?)\s*\)?\s*(?:;\s*(.*))?", text.strip())
    if not match:
        raise RefreshError(f"cannot read the requirement {text!r}")
    return match.group(1), match.group(2).replace(" ", ""), (match.group(3) or "").strip()


# The one environment a locked package must serve: CPython 3.12 on Linux x86_64, no extras.
MARKER_ENV = {"python_version": "3.12", "python_full_version": "3.12.0", "sys_platform": "linux", "platform_system": "Linux", "os_name": "posix",
              "platform_machine": "x86_64", "platform_python_implementation": "CPython", "implementation_name": "cpython", "extra": ""}
_ATOM = re.compile(r"""\s*(?:(\w+)|(['"])(.*?)\2)\s*(===|==|!=|<=|>=|~=|<|>|not\s+in|in)\s*(?:(\w+)|(['"])(.*?)\6)""")


def _marker_atom(match: re.Match) -> bool:
    left_var, _, left_text, operator, right_var, _, right_text = match.groups()
    if (left_var and left_var not in MARKER_ENV) or (right_var and right_var not in MARKER_ENV):
        return True  # an unknown variable: assume the requirement applies (errs towards refusing a new package)
    left = MARKER_ENV[left_var] if left_var else left_text
    right = MARKER_ENV[right_var] if right_var else right_text
    operator = re.sub(r"\s+", " ", operator)
    version_variable = left_var in {"python_version", "python_full_version"} and operator not in {"in", "not in"}
    if version_variable and parse_version(left):
        return spec_allows(f"{operator}{right}", parse_version(left))
    return {"==": left == right, "===": left == right, "!=": left != right, "in": left in right, "not in": left not in right}.get(operator, True)


def marker_applies(marker: str) -> bool:
    """Evaluate an environment marker for :data:`MARKER_ENV` (``and``/``or``/parentheses); an empty marker always applies."""
    if not marker:
        return True
    tokens: list[object] = []
    position = 0
    while position < len(marker):
        if marker[position].isspace():
            position += 1
        elif marker[position] in "()":
            tokens.append(marker[position])
            position += 1
        elif re.match(r"(and|or)\b", marker[position:]):
            word = re.match(r"(and|or)\b", marker[position:]).group(1)
            tokens.append(word)
            position += len(word)
        else:
            atom = _ATOM.match(marker, position)
            if not atom:
                raise RefreshError(f"cannot read the environment marker {marker!r}")
            tokens.append(_marker_atom(atom))
            position = atom.end()

    def expression(index: int) -> tuple[bool, int]:
        value, index = term(index)
        while index < len(tokens) and tokens[index] == "or":
            right, index = term(index + 1)
            value = value or right
        return value, index

    def term(index: int) -> tuple[bool, int]:
        value, index = factor(index)
        while index < len(tokens) and tokens[index] == "and":
            right, index = factor(index + 1)
            value = value and right
        return value, index

    def factor(index: int) -> tuple[bool, int]:
        if index >= len(tokens):
            raise RefreshError(f"cannot read the environment marker {marker!r}")
        if tokens[index] == "(":
            value, index = expression(index + 1)
            if index >= len(tokens) or tokens[index] != ")":
                raise RefreshError(f"cannot read the environment marker {marker!r}")
            return value, index + 1
        if isinstance(tokens[index], bool):
            return tokens[index], index + 1
        raise RefreshError(f"cannot read the environment marker {marker!r}")

    value, end = expression(0)
    if end != len(tokens):
        raise RefreshError(f"cannot read the environment marker {marker!r}")
    return value


def wheel_tags(filename: str) -> tuple[str, str, str]:
    fields = filename.removesuffix(".whl").split("-")
    return (fields[-3], fields[-2], fields[-1]) if len(fields) >= 5 else ("", "", "")


def wheel_is_pure(filename: str) -> bool:
    python, abi, platform = wheel_tags(filename)
    return platform == "any" and abi == "none" and any(re.fullmatch(r"py3\d*", tag) for tag in python.split("."))


def wheel_is_cp312_linux(filename: str) -> bool:
    python, _, platform = wheel_tags(filename)
    return "cp312" in python.split(".") and "manylinux" in platform and "x86_64" in platform


# ---------------------------------------------------------------- Debian version order (dpkg)

def _dpkg_order(char: str) -> int:
    if not char or char.isdigit():
        return 0
    if char == "~":
        return -1
    return ord(char) if char.isalpha() else ord(char) + 256


def _dpkg_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            left, right = _dpkg_order(a[i] if i < len(a) else ""), _dpkg_order(b[j] if j < len(b) else "")
            if left != right:
                return left - right
            i, j = i + 1, j + 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first = 0
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            first = first or (ord(a[i]) - ord(b[j]))
            i, j = i + 1, j + 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first:
            return first
    return 0


def dpkg_compare(a: str, b: str) -> int:
    """Debian's version order: epoch, then upstream version, then revision, with ``~`` sorting before everything."""
    def split(version: str) -> tuple[int, str, str]:
        epoch, _, rest = version.rpartition(":") if ":" in version else ("0", "", version)
        upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
        return int(epoch or 0), upstream, revision
    (ea, ua, ra), (eb, ub, rb) = split(a), split(b)
    if ea != eb:
        return ea - eb
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


# ---------------------------------------------------------------- signatures

def default_verify_signature(kind: str, data: bytes, signature: bytes | None) -> str:
    """Check an OpenPGP signature with the local ``gpgv``/``gpg``.  A bad signature refuses; a key or program that is not here is reported, not hidden.

    ``kind`` ``debian``: ``data`` is a clearsigned ``InRelease`` checked against the Debian archive keyring.  ``tool``: ``signature`` is the
    detached ``.asc`` of the checksums file ``data``, checked against the person's own keyring (import the project's published key first).
    """
    with tempfile.TemporaryDirectory(prefix="forgecommand-refresh-sig-") as scratch_name:
        scratch = Path(scratch_name)
        signed = scratch / "signed"
        signed.write_bytes(data)
        if kind == "debian":
            program = shutil.which("gpgv")
            if not DEBIAN_KEYRING.is_file() or program is None:
                return "not checked here: needs gpgv and the Debian archive keyring (apt checks it again in the image build)"
            argv = [program, "--status-fd", "1", "--keyring", str(DEBIAN_KEYRING), str(signed)]
        else:
            program = shutil.which("gpg")
            if program is None:
                return "not checked here: gpg is not installed"
            detached = scratch / "signed.asc"
            detached.write_bytes(signature or b"")
            argv = [program, "--batch", "--status-fd", "1", "--verify", str(detached), str(signed)]
        try:
            done = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"not checked here: {argv[0]} could not run ({exc})"
    status = done.stdout
    if "[GNUPG:] BADSIG" in status:
        raise RefreshError(f"a BAD OpenPGP signature ({kind}); refused, nothing was changed")
    valid = re.search(r"\[GNUPG:\] VALIDSIG ([0-9A-F]+)", status)
    if valid and done.returncode == 0:
        return f"verified (OpenPGP key {valid.group(1)})"
    if "NO_PUBKEY" in status:
        return "not checked here: the signing key is not in the keyring"
    return f"not checked here: {(done.stderr or status).strip()[-200:]}"


def default_build_wheel(name: str, version: str, archive: bytes, setuptools_wheel: bytes) -> tuple[str, bytes]:
    """Build the downloaded, hash-checked source archive as a pure wheel exactly as the bundle builder does (no network)."""
    with tempfile.TemporaryDirectory(prefix="forgecommand-refresh-build-") as scratch_name:
        scratch = Path(scratch_name)
        source = scratch / f"{name}-{version}.tar.gz"
        source.write_bytes(archive)
        backend = scratch / "setuptools-py3-none-any.whl"
        backend.write_bytes(setuptools_wheel)
        output = scratch / "out"
        output.mkdir()
        try:
            wheel = offline.build_pure_wheel(source, backend, output)
        except offline.BundleError as exc:
            raise RefreshError(f"building {name} {version} as a pure wheel failed: {exc}") from exc
        return wheel.name, wheel.read_bytes()


# ---------------------------------------------------------------- Python packages

def choose_release(fetch: Fetch, name: str, current: str, spec: str, allowed: set[str], lock_label: str, from_source: bool) -> dict:
    """The newest final release at or above ``current`` that fits ``spec`` and the wheelhouse rules, and every newer release refused, with why."""
    releases = fetch_json(fetch, f"{PYPI}/{name}/json").get("releases", {})
    floor = parse_version(current)
    if floor is None:
        raise RefreshError(f"the locked {name} {current} is not a final release number")
    held: list[dict] = []
    for key, text in sorted(((parse_version(v), v) for v in releases if parse_version(v) is not None), reverse=True):
        if compare(key, floor) < 0:
            break
        files = [item for item in releases[text] if not item.get("yanked")]
        if not spec_allows(spec, key):
            held.append({"version": text, "reason": f"outside {name}{spec}"})
            continue
        if not files:
            held.append({"version": text, "reason": "no files published (or every file yanked)"})
            continue
        python_rule = next((item["requires_python"] for item in files if item.get("requires_python")), "")
        if python_rule and not spec_allows(python_rule.replace(" ", ""), TARGET_PYTHON):
            held.append({"version": text, "reason": f"needs Python {python_rule}, the image runs 3.12"})
            continue
        if from_source:
            if not any(item.get("packagetype") == "sdist" and item["filename"].endswith(".tar.gz") for item in files):
                held.append({"version": text, "reason": "no source archive (.tar.gz) to build a pure-Python wheel from"})
                continue
        elif not any(wheel_is_pure(item["filename"]) for item in files if item["filename"].endswith(".whl")):
            compiled = any(item["filename"].endswith(".whl") for item in files)
            held.append({"version": text, "reason": ("publishes only compiled wheels" if compiled else "publishes no wheel")
                         + "; every wheel in the wheelhouse must be pure-Python (py3-none-any), so this release is refused"})
            continue
        info = fetch_json(fetch, f"{PYPI}/{name}/{text}/json").get("info", {})
        requires = [parse_requirement(line) for line in info.get("requires_dist") or []]
        requires = [(normalise(req), req_spec) for req, req_spec, marker in requires if marker_applies(marker)]
        new = sorted({req for req, _ in requires} - allowed)
        if new:
            held.append({"version": text, "reason": f"needs {', '.join(new)}, not in {lock_label}; adding a package is a design change, not a refresh"})
            continue
        return {"version": text, "files": files, "requires": requires, "held": held}
    raise RefreshError(f"no release of {name} at or above the locked {current} fits {spec or 'any version'} and the wheelhouse rules; "
                       f"refused: {held[:3]}; nothing was changed")


def _read_locks(repo: Path) -> dict:
    wheelhouse = repo / WHEELHOUSE
    locks = {}
    for name in ("runtime.lock", "build.lock"):
        locks[name] = {entry[0]: (entry[1], entry[2]) for entry in offline.lock_entries((wheelhouse / name).read_text(encoding="utf-8"))}
    try:
        sdist = offline.sdist_pins(wheelhouse / "sdist.lock")
    except offline.BundleError as exc:
        raise RefreshError(str(exc)) from exc
    manifest = offline.parse_sums((wheelhouse / "MANIFEST.sha256").read_text(encoding="utf-8"))
    return {"locks": locks, "sdist": sdist, "manifest": manifest}


def plan_python(repo: Path, fetch: Fetch, build_wheel: Callable, blobs: dict[str, bytes]) -> list[dict]:
    project = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
    state = _read_locks(repo)
    by_hash = {digest: filename for filename, digest in state["manifest"].items()}
    declared: dict[str, list[str]] = {}
    for line in [*project.get("build-system", {}).get("requires", []), *project.get("project", {}).get("dependencies", [])]:
        req, spec, marker = parse_requirement(line)
        if marker_applies(marker):
            declared.setdefault(normalise(req), []).append(spec)
    order: list[tuple[str, str]] = []
    for lock in ("build.lock", "runtime.lock"):
        names = list(state["locks"][lock])
        direct = [n for n in names if normalise(n) in declared]
        order += [(lock, n) for n in direct] + [(lock, n) for n in names if n not in direct]
    bounds: dict[str, list[str]] = {name: list(specs) for name, specs in declared.items()}
    entries: list[dict] = []
    setuptools_wheel: bytes | None = None
    for lock, name in order:
        current, hashes = state["locks"][lock][name]
        allowed = {normalise(n) for n in state["locks"][lock]}
        spec = ",".join(s for s in bounds.get(normalise(name), []) if s)
        from_source = name in state["sdist"]
        choice = choose_release(fetch, name, current, spec, allowed, lock, from_source)
        for req, req_spec in choice["requires"]:
            bounds.setdefault(req, []).append(req_spec)
        target = choice["version"]
        entry = {"package": name, "locks": [lock] + (["sdist.lock"] if from_source else []), "current": current, "target": target,
                 "bound": spec or "any version", "held": choice["held"], "notes": []}
        if from_source and target == current:
            version, archive_hash, url = state["sdist"][name]
            entry.update(lock_hashes=hashes, wheel={"filename": by_hash.get(hashes[0], ""), "sha256": hashes[0]}, sdist={"url": url, "sha256": archive_hash})
        elif from_source:
            archive = next(item for item in choice["files"] if item.get("packagetype") == "sdist" and item["filename"].endswith(".tar.gz"))
            data = download_checked(fetch, archive["url"], archive["digests"]["sha256"], "the package index")
            if setuptools_wheel is None:
                raise RefreshError(f"building {name} needs the setuptools wheel locked in build.lock; nothing was changed")
            wheel_name, wheel_bytes = build_wheel(name, target, data, setuptools_wheel)
            if not wheel_is_pure(wheel_name):
                raise RefreshError(f"building {name} {target} gave {wheel_name}, not a pure-Python wheel; refused, nothing was changed")
            blobs[wheel_name] = wheel_bytes
            lock_hashes = [sha256(wheel_bytes)]
            if len(hashes) > 1:
                compiled = sorted((item for item in choice["files"] if item["filename"].endswith(".whl") and wheel_is_cp312_linux(item["filename"])),
                                  key=lambda item: item["filename"])
                if compiled:
                    lock_hashes.append(sha256(download_checked(fetch, compiled[0]["url"], compiled[0]["digests"]["sha256"], "the package index")))
                else:
                    entry["notes"].append(f"{target} publishes no CPython 3.12 Linux x86_64 wheel, so runtime.lock keeps only the pure wheel's hash")
            entry.update(lock_hashes=lock_hashes, wheel={"filename": wheel_name, "sha256": lock_hashes[0]}, sdist={"url": archive["url"], "sha256": sha256(data)})
        else:
            wheel = sorted((item for item in choice["files"] if item["filename"].endswith(".whl") and wheel_is_pure(item["filename"])),
                           key=lambda item: item["filename"])[0]
            data = download_checked(fetch, wheel["url"], wheel["digests"]["sha256"], "the package index")
            if target == current and sha256(data) not in hashes:
                raise RefreshError(f"{lock} pins {name} {current} with a hash the index's file {wheel['filename']} does not have; refused, nothing was changed")
            blobs[wheel["filename"]] = data
            entry.update(lock_hashes=[sha256(data)], wheel={"filename": wheel["filename"], "sha256": sha256(data)}, sdist=None)
            if normalise(name) == "setuptools":
                setuptools_wheel = data
        entries.append(entry)
    return entries


# ---------------------------------------------------------------- base image

def plan_base_image(fetch: Fetch, dockerfile: str) -> dict:
    match = re.search(r"(?m)^ARG PYTHON_IMAGE=(\S+)@(sha256:[0-9a-f]{64})$", dockerfile)
    if not match:
        raise RefreshError("the Dockerfile has no 'ARG PYTHON_IMAGE=<name>:<tag>@sha256:<digest>' line")
    reference, current = match.groups()
    named, _, tag = reference.rpartition(":")
    first = named.split("/")[0]
    if not tag or ("/" in named and ("." in first or ":" in first) and first not in {"docker.io", "index.docker.io"}):
        raise RefreshError(f"only a Docker Hub base image with a tag can be refreshed, not {reference}")
    repository = offline.repository_name(named)
    repository = repository if "/" in repository else f"library/{repository}"
    token = fetch_json(fetch, f"{DOCKER_AUTH}?service=registry.docker.io&scope=repository:{repository}:pull").get("token", "")
    headers = {"Authorization": f"Bearer {token}", "Accept": ", ".join(MANIFEST_MEDIA)}
    top = fetch(f"{DOCKER_REGISTRY}/{repository}/manifests/{tag}", headers)
    digest = f"sha256:{sha256(top)}"
    try:
        manifest = json.loads(top)
        if "manifests" in manifest:
            wanted = next(item["digest"] for item in manifest["manifests"]
                          if item.get("platform", {}).get("os") == "linux" and item.get("platform", {}).get("architecture") == "amd64")
            url = f"{DOCKER_REGISTRY}/{repository}/manifests/{wanted}"
            manifest = json.loads(download_checked(fetch, url, wanted.removeprefix("sha256:"), "the image index", headers))
        config_digest = manifest["config"]["digest"]
        url = f"{DOCKER_REGISTRY}/{repository}/blobs/{config_digest}"
        config = json.loads(download_checked(fetch, url, config_digest.removeprefix("sha256:"), "the image manifest", headers))
        environment = dict(item.split("=", 1) for item in config["config"]["Env"] if "=" in item)
    except (ValueError, KeyError, TypeError, StopIteration) as exc:
        raise RefreshError(f"the registry's answer for {reference} is not an image index with a linux/amd64 image ({exc!r}); nothing was changed") from exc
    python = environment.get("PYTHON_VERSION")
    if not python:
        raise RefreshError(f"the image config of {reference} names no PYTHON_VERSION; nothing was changed")
    recorded = PATCH_SENTENCE.search(dockerfile)
    return {"reference": reference, "current": current, "target": digest, "python_version": python,
            "current_python_version": recorded.group(1) if recorded and recorded.group(1) else None}


# ---------------------------------------------------------------- Debian snapshot

def default_list_base_packages(reference: str) -> dict[str, str] | None:
    """The Debian packages installed in the image ``reference`` as ``{name: version}``, or ``None`` when docker is absent or the run fails."""
    docker = shutil.which("docker")
    if not docker:
        return None
    command = [docker, "run", "--rm", "--entrypoint", "dpkg-query", reference, "-W", "-f", "${Package} ${Version}\\n"]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=BASE_LIST_TIMEOUT, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    installed = {}
    for line in done.stdout.splitlines():
        parts = line.split()
        if len(parts) == 2:
            installed[parts[0]] = parts[1]
    return installed or None


def plan_base_packages(base: dict, index: dict[str, str], list_packages: Callable) -> dict:
    """Installed base packages whose version in the snapshot's indexes is newer; or why the comparison was skipped."""
    reference = f"{base['reference']}@{base['current']}"
    installed = list_packages(reference)
    if installed is None:
        return {"status": "skipped", "reference": reference,
                "reason": "docker is not available, or it could not list the packages installed in the pinned base image"}
    updates = [{"package": name, "installed": version, "target": index[name]} for name, version in sorted(installed.items())
               if name in index and dpkg_compare(index[name], version) > 0]
    return {"status": "compared", "reference": reference, "installed_count": len(installed), "updates": updates}


def plan_debian(fetch: Fetch, dockerfile: str, today: date, verify_signature: Callable, index: dict[str, str] | None = None) -> dict:
    """Plan the snapshot date; when ``index`` is a dict, fill it with the newest version of every package in the three suites."""
    current = re.search(r"(?m)^ARG DEBIAN_SNAPSHOT=(\d{8}T\d{6}Z)$", dockerfile)
    codename = re.search(r"on Debian (\w+)", dockerfile)
    recorded = PACKAGE_COMMENT.search(dockerfile)
    if not (current and codename and recorded):
        raise RefreshError("the Dockerfile needs 'ARG DEBIAN_SNAPSHOT=...', 'on Debian <codename>' and the 'once (DATE, with git ...)' package comment")
    names = [pair.strip().split(" ", 1)[0] for pair in recorded.group(2).split(",")]
    target = max(current.group(1), today.strftime("%Y%m%dT000000Z"))
    found: dict[str, str] = {}
    signatures: dict[str, str] = {}
    for archive, suite in (("debian", codename.group(1)), ("debian", f"{codename.group(1)}-updates"), ("debian-security", f"{codename.group(1)}-security")):
        base = f"{SNAPSHOT}/{archive}/{target}/dists/{suite}"
        release = fetch(f"{base}/InRelease")
        signatures[suite] = verify_signature("debian", release, None)
        listed = re.search(r"(?m)^ ([0-9a-f]{64})\s+\d+\s+main/binary-amd64/Packages\.xz$", release.decode("utf-8", "replace").split("SHA256:", 1)[-1])
        if not listed:
            raise RefreshError(f"{base}/InRelease lists no SHA-256 for main/binary-amd64/Packages.xz; nothing was changed")
        packed = download_checked(fetch, f"{base}/main/binary-amd64/Packages.xz", listed.group(1), f"{suite}'s InRelease")
        try:
            text = lzma.decompress(packed).decode("utf-8", "replace")
        except lzma.LZMAError as exc:
            raise RefreshError(f"{base}/main/binary-amd64/Packages.xz is not an xz file ({exc}); nothing was changed") from exc
        for stanza in text.split("\n\n"):
            fields = dict(re.findall(r"(?m)^(Package|Version): (\S+)$", stanza))
            name, version = fields.get("Package"), fields.get("Version")
            if index is not None and name and version and (name not in index or dpkg_compare(version, index[name]) > 0):
                index[name] = version
            if name in names and version and (name not in found or dpkg_compare(version, found[name]) > 0):
                found[name] = version
    missing = [name for name in names if name not in found]
    if missing:
        raise RefreshError(f"the snapshot {target} has no {', '.join(missing)} for amd64; nothing was changed")
    return {"codename": codename.group(1), "current": current.group(1), "target": target, "packages": {name: found[name] for name in names},
            "signatures": signatures}


# ---------------------------------------------------------------- tools

def release_source(pin: dict) -> str:
    for url in (pin.get("url", ""), pin.get("checksums_url", "")):
        match = re.match(r"https://github\.com/([^/]+)/([^/]+)/releases/", url)
        if match:
            return f"{GITHUB_API}/{match.group(1)}/{match.group(2)}/releases/latest"
    host = urllib.parse.urlsplit(pin.get("url", "")).netloc
    if host in RELEASE_REPOS:
        return f"{GITHUB_API}/{RELEASE_REPOS[host]}/releases/latest"
    raise RefreshError(f"cannot tell where {pin.get('url')} publishes its releases; nothing was changed")


def checksum_for(data: bytes, filename: str, url: str) -> str:
    lines = [line.split() for line in data.decode("utf-8", "replace").splitlines() if line.strip()]
    for parts in lines:
        if len(parts) == 2 and HEX64.fullmatch(parts[0].lower()) and parts[1].lstrip("*").rsplit("/", 1)[-1] == filename:
            return parts[0].lower()
    if len(lines) == 1 and len(lines[0]) == 1 and HEX64.fullmatch(lines[0][0].lower()):
        return lines[0][0].lower()
    raise RefreshError(f"the checksums file {url} lists no SHA-256 for {filename}; refused, nothing was changed")


def plan_tools(repo: Path, fetch: Fetch, verify_signature: Callable) -> dict | str:
    path = repo / TOOL_PINS
    if not path.is_file():
        return "no tool pins"
    try:
        pins = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise RefreshError(f"{TOOL_PINS} is not JSON: {exc}") from exc
    if pins.get("schema") != 1 or not isinstance(pins.get("tools"), dict):
        raise RefreshError(f"{TOOL_PINS} must be {{\"schema\": 1, \"tools\": {{...}}}}")
    planned = {}
    for name, pin in sorted(pins["tools"].items()):
        missing = [key for key in ("version", "url", "sha256", "checksums_url", "released", "max_age_days") if key not in pin]
        if missing:
            raise RefreshError(f"{TOOL_PINS}: {name} lacks {', '.join(missing)}")
        source = release_source(pin)
        latest = fetch_json(fetch, source)
        tag, published = str(latest.get("tag_name", "")), str(latest.get("published_at", ""))[:10]
        old_bare, new_bare = pin["version"].removeprefix("v"), tag.removeprefix("v")
        if not new_bare or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", published):
            raise RefreshError(f"{source} names no release tag and date; nothing was changed")
        if not re.fullmatch(r"\d+(?:\.\d+){1,3}", new_bare):
            # The tag becomes part of the download address, so only a plain version number may (no path, no query).
            raise RefreshError(f"{source} names the release tag {tag[:80]!r}, which is not a version number; refused, nothing was changed")
        older = parse_version(new_bare) and parse_version(old_bare) and compare(parse_version(new_bare), parse_version(old_bare)) < 0
        if older or new_bare == old_bare:
            new_bare, published = old_bare, pin["released"]
        version = ("v" if pin["version"].startswith("v") else "") + new_bare
        url, checksums_url = pin["url"].replace(old_bare, new_bare), pin["checksums_url"].replace(old_bare, new_bare)
        if new_bare != old_bare and (url == pin["url"] or checksums_url == pin["checksums_url"]):
            raise RefreshError(f"{TOOL_PINS}: {name}'s url or checksums_url does not contain its version {old_bare}, so the new address cannot be made")
        checksums = fetch(checksums_url)
        filename = urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1]
        wanted = checksum_for(checksums, filename, checksums_url)
        data = download_checked(fetch, url, wanted, f"the published checksums file {checksums_url}")
        signature_status = "no OpenPGP signature published beside the checksums file or the download; the hash is checked against the checksums file"
        for signed_url, signed in ((checksums_url, checksums), (url, data)):
            try:
                signature = fetch(f"{signed_url}.asc")
            except FetchError as exc:
                if exc.status != 404:
                    raise
                continue
            signature_status = f"{signed_url.rsplit('/', 1)[-1]}.asc: " + verify_signature("tool", signed, signature)
            break
        if new_bare == old_bare and sha256(data) != pin["sha256"].lower():
            raise RefreshError(f"{TOOL_PINS} pins {name} {pin['version']} with a hash its published checksums do not have; refused, nothing was changed")
        target = {**pin, "version": version, "url": url, "sha256": sha256(data), "checksums_url": checksums_url, "released": published}
        planned[name] = {"current": pin, "target": target, "signature": signature_status, "release_source": source}
    return planned


# ---------------------------------------------------------------- plan

def _today(value: str | date | None) -> date:
    if value is None:
        return datetime.now(UTC).date()
    return value if isinstance(value, date) else date.fromisoformat(value)


def plan_digest(plan: dict) -> str:
    body = {key: value for key, value in plan.items() if key != "digest"}
    return sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())


def _build(repo: Path, fetch: Fetch | None, today: str | date | None, build_wheel: Callable | None, verify_signature: Callable | None,
           list_packages: Callable | None = None) -> tuple[dict, dict]:
    fetch = fetch or default_fetch
    build_wheel = build_wheel or default_build_wheel
    verify_signature = verify_signature or default_verify_signature
    list_packages = list_packages or default_list_base_packages
    when = _today(today)
    repo = Path(repo).resolve()
    inputs = {name: (sha256((repo / name).read_bytes()) if (repo / name).is_file() else None) for name in INPUTS}
    dockerfile = (repo / "Dockerfile").read_text(encoding="utf-8")
    blobs: dict[str, bytes] = {}
    index: dict[str, str] = {}
    python = plan_python(repo, fetch, build_wheel, blobs)
    base_image = plan_base_image(fetch, dockerfile)
    debian = plan_debian(fetch, dockerfile, when, verify_signature, index)
    plan = {"schema": 1, "date": when.isoformat(), "inputs": inputs, "python": python, "base_image": base_image, "debian_snapshot": debian,
            "base_packages": plan_base_packages(base_image, index, list_packages),
            "tools": plan_tools(repo, fetch, verify_signature)}
    plan["digest"] = plan_digest(plan)
    return plan, blobs


def make_plan(repo: Path = REPO, *, fetch: Fetch | None = None, today: str | date | None = None, build_wheel: Callable | None = None,
              verify_signature: Callable | None = None, list_packages: Callable | None = None) -> dict:
    """What a refresh would move, with its digest.  Writes nothing."""
    return _build(repo, fetch, today, build_wheel, verify_signature, list_packages)[0]


def summary(plan: dict) -> str:
    """What moved, for the commit message."""
    lines = [f"Refresh the dependencies (plan {plan['digest'][:12]}, {plan['date']})", "", "Python packages (deploy/wheelhouse):"]
    for entry in plan["python"]:
        where = ", ".join(entry["locks"])
        line = f"  {entry['package']} {entry['current']} -> {entry['target']} ({where})" if entry["current"] != entry["target"] else \
               f"  {entry['package']} {entry['current']} unchanged ({where})"
        groups: list[list[dict]] = []
        for item in entry["held"]:
            if groups and groups[-1][0]["reason"] == item["reason"]:
                groups[-1].append(item)
            else:
                groups.append([item])
        if groups:
            line += "; held back: " + "; ".join(
                (f"{group[0]['version']}: " if len(group) == 1 else f"{group[-1]['version']} to {group[0]['version']} ({len(group)} releases): ") + group[0]["reason"]
                for group in groups)
        lines.append(line)
        lines += [f"    note: {note}" for note in entry["notes"]]
    base = plan["base_image"]
    moved = "unchanged" if base["current"] == base["target"] else f"{base['current'][:19]} -> {base['target'][:19]}"
    lines += ["", f"Base image {base['reference']}: {moved} (Python {base['python_version']})"]
    debian = plan["debian_snapshot"]
    packages = ", ".join(f"{name} {version}" for name, version in debian["packages"].items())
    moved = "unchanged" if debian["current"] == debian["target"] else f"{debian['current']} -> {debian['target']}"
    lines.append(f"Debian snapshot ({debian['codename']}): {moved} ({packages}; signatures: {sorted(set(debian['signatures'].values()))})")
    found = plan["base_packages"]
    if found["status"] == "compared":
        lines.append(f"{len(found['updates'])} base packages have updates (of {found['installed_count']} installed in the pinned base image)")
        lines += [f"  {item['package']} {item['installed']} -> {item['target']}" for item in found["updates"]]
    else:
        lines.append(f"Base package comparison skipped: {found['reason']}")
    if isinstance(plan["tools"], str):
        lines.append(f"Tools: {plan['tools']}")
    else:
        lines.append("Tools (scripts/ci/tool-pins.json):")
        for name, tool in plan["tools"].items():
            old, new = tool["current"], tool["target"]
            moved = f"{old['version']} -> {new['version']}" if old["version"] != new["version"] else f"{old['version']} unchanged"
            lines.append(f"  {name} {moved} (released {new['released']}; sha256 {new['sha256'][:16]}...; signature: {tool['signature']})")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- apply

def _render_lock(text: str, versions: dict[str, tuple[str, str, list[str]]]) -> str:
    """Rewrite each ``name==version`` block named in ``versions`` (``name: (old, new, hashes)``) in the lock's own layout; comments stay."""
    out = []
    for block in re.split(r"(?m)^(?=[A-Za-z0-9_.-]+==)", text):
        head = re.match(r"([A-Za-z0-9_.-]+)==\S+?(?:\s*\\\n\s*--hash=sha256:[0-9a-f]{64})+[ \t]*\n?", block)
        if head and head.group(1) in versions:
            _, new, hashes = versions[head.group(1)]
            out.append(f"{head.group(1)}=={new} \\\n" + " \\\n".join(f"    --hash=sha256:{h}" for h in hashes) + "\n" + block[head.end():])
        else:
            out.append(block)
    rendered = "".join(out)
    for name, (old, new, _) in versions.items():
        if old != new:
            rendered = re.sub(rf"(?m)^(#.*?\b){re.escape(name)} {re.escape(old)}\b", lambda m, n=name, v=new: f"{m.group(1)}{n} {v}", rendered)
    return rendered


def render(repo: Path, plan: dict) -> dict[str, str]:
    """The new text of every file the plan changes (only files whose text differs)."""
    old_text = {name: (repo / name).read_text(encoding="utf-8") for name in INPUTS if (repo / name).is_file()}
    new_text = dict(old_text)
    for lock in ("runtime.lock", "build.lock"):
        versions = {e["package"]: (e["current"], e["target"], e["lock_hashes"]) for e in plan["python"] if lock in e["locks"]}
        new_text[f"{WHEELHOUSE}/{lock}"] = _render_lock(old_text[f"{WHEELHOUSE}/{lock}"], versions)
    sdist_text = old_text[f"{WHEELHOUSE}/sdist.lock"]
    for entry in plan["python"]:
        if entry["sdist"] and entry["current"] != entry["target"]:
            name = entry["package"]
            sdist_text = _render_lock(sdist_text, {name: (entry["current"], entry["target"], [entry["sdist"]["sha256"]])})
            sdist_text = re.sub(rf"(?m)^(#\s*url\s+{re.escape(name)}\s+)\S+$", lambda m, u=entry["sdist"]["url"]: m.group(1) + u, sdist_text)
    new_text[f"{WHEELHOUSE}/sdist.lock"] = sdist_text
    manifest = offline.parse_sums(old_text[f"{WHEELHOUSE}/MANIFEST.sha256"])
    by_hash = {digest: filename for filename, digest in manifest.items()}
    state = _read_locks(repo)
    for entry in plan["python"]:
        lock = entry["locks"][0]
        old_hashes = state["locks"][lock][entry["package"]][1]
        old_file = next((by_hash[h] for h in old_hashes if h in by_hash), None)
        if old_file:
            manifest.pop(old_file)
        manifest[entry["wheel"]["filename"]] = entry["wheel"]["sha256"]
    new_text[f"{WHEELHOUSE}/MANIFEST.sha256"] = "".join(f"{digest}  {filename}\n" for filename, digest in sorted(manifest.items()))
    new_text["Dockerfile"] = render_dockerfile(old_text["Dockerfile"], plan)
    if WORKER_DOCKERFILE in old_text:
        new_text[WORKER_DOCKERFILE] = render_dockerfile(old_text[WORKER_DOCKERFILE], plan, controller=False)
    if not isinstance(plan["tools"], str):
        pins = json.loads(old_text[TOOL_PINS])
        for name, tool in plan["tools"].items():
            pins["tools"][name].update({key: tool["target"][key] for key in ("version", "url", "sha256", "checksums_url", "released")})
        new_text[TOOL_PINS] = json.dumps(pins, indent=2) + "\n"
    return {name: text for name, text in new_text.items() if text != old_text.get(name)}


def render_dockerfile(text: str, plan: dict, controller: bool = True) -> str:
    """Rewrite the base digest and snapshot date; the controller's Dockerfile also carries the patch-level sentence and the package comment."""
    base, debian = plan["base_image"], plan["debian_snapshot"]
    sentence = f"The digest below is Python {base['python_version']} (pinned {plan['date']} by scripts/refresh_dependencies.py)."
    steps = [(r"(?m)^(ARG PYTHON_IMAGE=\S+@)sha256:[0-9a-f]{64}$", lambda m: m.group(1) + base["target"]),
             (r"(?m)^(ARG DEBIAN_SNAPSHOT=)\d{8}T\d{6}Z$", lambda m: m.group(1) + debian["target"])]
    if controller:
        steps += [(PATCH_SENTENCE.pattern, lambda _m: sentence),
                  (PACKAGE_COMMENT.pattern, lambda _m: "once ({}-{}-{}, with {})".format(
                      debian["target"][:4], debian["target"][4:6], debian["target"][6:8], ", ".join(f"{n} {v}" for n, v in debian["packages"].items())))]
    for pattern, replacement in steps:
        text, count = re.subn(pattern, replacement, text, count=1)
        if count != 1:
            raise RefreshError(f"the Dockerfile no longer has the line this script rewrites ({pattern[:60]}...); nothing was changed")
    return text


def verify_rendered(repo: Path, files: dict[str, str], blobs: dict[str, bytes], plan: dict) -> list[str]:
    """Run the bundle builder's own lock checks on the new files in a scratch folder before anything is written."""
    problems: list[str] = []
    with tempfile.TemporaryDirectory(prefix="forgecommand-refresh-verify-") as scratch_name:
        scratch = Path(scratch_name)
        stage, wheels = scratch / "wheelhouse", scratch / "wheels"
        stage.mkdir()
        wheels.mkdir()
        for name in ("runtime.lock", "build.lock", "sdist.lock", "MANIFEST.sha256"):
            relative = f"{WHEELHOUSE}/{name}"
            (stage / name).write_text(files.get(relative, (repo / relative).read_text(encoding="utf-8")), encoding="utf-8")
        try:
            manifest = offline.parse_sums((stage / "MANIFEST.sha256").read_text(encoding="utf-8"))
            offline.sdist_pins(stage / "sdist.lock")
        except offline.BundleError as exc:
            return [str(exc)]
        old_manifest = offline.parse_sums((repo / WHEELHOUSE / "MANIFEST.sha256").read_text(encoding="utf-8"))
        for filename in manifest:
            if filename in blobs:
                (wheels / filename).write_bytes(blobs[filename])
        untouched = {f for f, digest in manifest.items() if f not in blobs and old_manifest.get(f) == digest}
        problems += [p for p in offline.verify_wheelhouse(wheels, stage / "MANIFEST.sha256")
                     if not any(p == f"{f}: missing from the wheelhouse" for f in untouched)]
        for entry in plan["python"]:
            for lock in entry["locks"]:
                pins = {name: version for name, version, _ in offline.lock_entries((stage / lock).read_text(encoding="utf-8"))}
                if pins.get(entry["package"]) != entry["target"]:
                    problems.append(f"{lock} does not pin {entry['package']} {entry['target']}")
    for name in ("Dockerfile", WORKER_DOCKERFILE):
        if name not in files and not (repo / name).is_file():
            continue
        dockerfile = files.get(name, (repo / name).read_text(encoding="utf-8") if (repo / name).is_file() else "")
        if f"@{plan['base_image']['target']}\n" not in dockerfile or f"ARG DEBIAN_SNAPSHOT={plan['debian_snapshot']['target']}\n" not in dockerfile:
            problems.append(f"{name} does not carry the planned base image digest and snapshot date")
    if TOOL_PINS in files:
        for name, pin in json.loads(files[TOOL_PINS])["tools"].items():
            if not HEX64.fullmatch(str(pin.get("sha256", ""))):
                problems.append(f"{TOOL_PINS}: {name} has no 64-hex sha256")
    return problems


def write_all(repo: Path, files: dict[str, str]) -> None:
    """Write every file to a temporary sibling, then rename each into place; if a rename fails, put every replaced file back."""
    staged: list[tuple[Path, Path]] = []
    try:
        for relative, text in files.items():
            target = repo / relative
            handle, temporary = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".refresh-tmp", dir=target.parent)
            staged.append((target, Path(temporary)))
            with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
                stream.write(text)
                stream.flush()
                os.fsync(stream.fileno())
            if target.exists():
                os.chmod(temporary, target.stat().st_mode & 0o7777)
    except OSError as exc:
        for _, temporary in staged:
            temporary.unlink(missing_ok=True)
        raise RefreshError(f"could not write the new files ({exc}); nothing was changed") from exc
    originals = {target: target.read_bytes() for target, _ in staged if target.exists()}
    replaced: list[Path] = []
    try:
        for target, temporary in staged:
            os.replace(temporary, target)
            replaced.append(target)
    except OSError as exc:
        for target, temporary in staged:
            temporary.unlink(missing_ok=True)
        for target in replaced:
            handle, temporary = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".refresh-tmp", dir=target.parent)
            with os.fdopen(handle, "wb") as stream:
                stream.write(originals[target])
            os.replace(temporary, target)
        raise RefreshError(f"could not put a new file in place ({exc}); every file was put back as it was") from exc


def apply_plan(repo: Path = REPO, confirm: str = "", *, fetch: Fetch | None = None, today: str | date | None = None, build_wheel: Callable | None = None,
               verify_signature: Callable | None = None, list_packages: Callable | None = None) -> str:
    """Make the plan again; if its digest is ``confirm``, write it, check it with the lock verification and return what moved."""
    if not HEX64.fullmatch(confirm or ""):
        raise RefreshError("--confirm needs the 64-character digest that `plan` printed; nothing was changed")
    repo = Path(repo).resolve()
    plan, blobs = _build(repo, fetch, today, build_wheel, verify_signature, list_packages)
    if plan["digest"] != confirm:
        raise RefreshError("that digest is not this plan's digest: a lock file, the Dockerfile, the pin file, an index, the registry or a release "
                           "changed since the plan was made (or the date did).  Run `plan` again and read it; nothing was changed")
    files = render(repo, plan)
    problems = verify_rendered(repo, files, blobs, plan)
    if problems:
        raise RefreshError("the lock verification failed, so nothing was changed: " + "; ".join(problems))
    write_all(repo, files)
    return summary(plan) + "\nChanged: " + (", ".join(sorted(files)) or "nothing") + "\n"


# ---------------------------------------------------------------- command line

def main(argv: list[str] | None = None, *, fetch: Fetch | None = None, today: str | date | None = None, build_wheel: Callable | None = None,
         verify_signature: Callable | None = None, list_packages: Callable | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    planner = sub.add_parser("plan", help="show what would move and its digest; changes nothing")
    planner.add_argument("--repo", default=str(REPO))
    planner.add_argument("--output", default=str(Path(tempfile.gettempdir()) / "forgecommand-refresh-plan.json"), help="where to write the plan as JSON")
    applier = sub.add_parser("apply", help="make the change the plan showed")
    applier.add_argument("--repo", default=str(REPO))
    applier.add_argument("--confirm", required=True, metavar="DIGEST", help="the digest `plan` printed")
    args = parser.parse_args(argv)
    options = {"fetch": fetch, "today": today, "build_wheel": build_wheel, "verify_signature": verify_signature,
               "list_packages": list_packages}
    try:
        if args.command == "plan":
            plan = make_plan(Path(args.repo), **options)
            output = Path(args.output)
            output.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            sys.stdout.write(summary(plan))
            sys.stdout.write(f"\nPlan written to {output}.  Nothing was changed.  To make these changes run:\n"
                             f"  python3 scripts/refresh_dependencies.py apply --confirm {plan['digest']}\n")
            return 0
        sys.stdout.write(apply_plan(Path(args.repo), args.confirm, **options))
        sys.stdout.write("Not committed.  Review the diff, run the full gate (scripts/ci/gate.sh), and commit it as a normal release change.\n")
        return 0
    except RefreshError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {exc}; nothing was changed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
