"""Seed a packaged install's ``<root>/config`` from the image's seed directory, atomically (ECO-D-113 point 6).

Called by the CLI (``cli._bootstrap_config_seed``) in a packaged install (FORGECOMMAND_PACKAGED_INSTALL exactly "1", set by the image entrypoint), AFTER the whole
command line has been parsed, and only for the commands that need a configuration: ``serve``, ``upgrade apply`` and ``migrate-with-backup`` (ECO-D-115 S1).
Restore, ``--help``, an unknown command and every other maintenance command never seed.  Also runnable as
``python -P -m forgecommand.config_seed --root ROOT --seed SEED``.

Rules:

* A seed item (file or directory) is copied only when its name is absent from ``<root>/config``; an existing name of any kind, an operator's edit
  included, is never overwritten.  Each item is published with no-replace semantics (``link`` for a file, ``renameat2(RENAME_NOREPLACE)`` for a
  directory), so a name that appears between the check and the publication wins and the seed copy is discarded.
* ``<root>/config`` is examined with ``lstat``: a symlink or a non-directory is refused and left untouched.  Every operation goes through an
  ``O_DIRECTORY | O_NOFOLLOW`` descriptor of that directory.
* Seeders exclude each other with ``flock`` on that descriptor (an advisory lock on the directory itself, so no lock file is left behind).  A
  temporary item is named ``.seed-tmp-<pid>-<32 lowercase hex>`` (exactly ``TEMP_NAME``; the one name, TLS-DEFAULT-CONTRACT item 10 as amended by
  ECO-D-115) and exists only while its seeder holds the lock, so any name of EXACTLY that form found under the lock is a leftover of a seeder that
  died: it is removed before seeding (a link itself, never its target).  Any other name, ``.seed-tmp-notes`` or a malformed near-match included, is
  never touched.
* Qualified storage only (ECO-D-115 item 2): the state volume must provide reliable cross-process locking and atomic no-replace publication.  Only
  an allowlisted filesystem (QUALIFIED_FILESYSTEMS: ext4, XFS, Btrfs) is accepted; every other one, NFS and SMB/CIFS included, and an unreadable statfs
  are refused by name (the hex magic when unnamed); on a qualified one a ``flock`` that is not supported or a ``renameat2(RENAME_NOREPLACE)`` that is
  missing or not supported (probed under the lock, before anything is published) is refused by naming the primitive.  Either refusal is exit 78
  with one stderr line saying the controller state volume must use local or block storage; nothing is changed and there is no fallback.
* A temporary file (every file inside a temporary directory too) and its directory are flushed with ``fsync`` before publication; the config directory
  is flushed after each publication.
* In the Kubernetes pod (``FORGECOMMAND_KUBERNETES`` exactly "1") a freshly seeded ``controller.json`` that still carries the image's default
  ``omp_executable`` is pointed at ``<root>/agent-program/agent`` before it is published (FC-41.4 AP1).  A stored file is never rewritten.
* A seed directory that is missing or cannot be read fails the start (exit 78) with a message naming it.

No secret is read, written or logged.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import fcntl
import json
import os
import re
import shutil
import stat
import sys
import uuid
from collections.abc import Mapping
from pathlib import Path
from .runtime.omp import CONTAINER_IMAGE_AGENT_PROGRAM as IMAGE_AGENT_PROGRAM, CONTROLLER_AGENT_PROGRAM_KEY    # make_seed.py writes this default into the image's controller.json

EXIT_CONFIG = 78                                     # EX_CONFIG, as the entrypoint's own state-volume check
TEMP_PREFIX = ".seed-tmp-"
TEMP_NAME = re.compile(r"\.seed-tmp-[1-9][0-9]{0,9}-[0-9a-f]{32}")    # the complete generated name (new_temp_name); cleanup matches only this, with fullmatch
DEFAULT_SEED = "/opt/forgecommand-seed/config"     # the image's seed directory (FORGECOMMAND_SEED overrides)
# ECO-D-115 item 2 (R2 S2): an ALLOWLIST.  The statfs f_type of the qualified local or block filesystems (docs/guides/install-kubernetes.md "What you need": a block-backed
# volume formatted ext4 or XFS, or a Docker Compose local named volume on the host's own disk, which is ext4, XFS or Btrfs).  Every other filesystem is refused by name.
QUALIFIED_FILESYSTEMS = {0xEF53: "ext4", 0x58465342: "XFS", 0x9123683E: "Btrfs"}
# Names for the refusal only (never a reason to accept): the network filesystems, then other well-known ones; anything else is named by its hex magic.
NETWORK_FILESYSTEMS = {0x6969: "NFS", 0x517B: "SMB", 0xFF534D42: "CIFS", 0xFE534D42: "SMB2", 0x00C36400: "CephFS", 0x01021997: "9p", 0x65735546: "FUSE",
                       0x47504653: "GPFS", 0x0BD00BD0: "Lustre", 0x013111A8: "IBRIX"}
OTHER_FILESYSTEMS = {0x01021994: "tmpfs", 0x794C7630: "overlayfs", 0x858458F6: "ramfs", 0x2FC12FC1: "ZFS", 0x5346544E: "NTFS", 0x4D44: "FAT", 0x2011BAB0: "exFAT",
                     0x73717368: "squashfs", 0x9FA0: "procfs", 0x62656572: "sysfs"}
_LOCK_UNSUPPORTED = {errno.ENOLCK, errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL, errno.ENOTSUP}
_RENAME_UNSUPPORTED = {errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP, errno.ENOTSUP}
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_AT_FDCWD = -100
_RENAME_NOREPLACE = 1


class SeedError(Exception):
    """The configuration cannot be seeded; the message says what to fix.  Nothing that already existed was changed."""


class UnsupportedStorage(SeedError):
    """ECO-D-115 item 2: the state volume lacks reliable cross-process locking or atomic no-replace publication.  ``filesystem`` is named when statfs identifies it,
    otherwise ``primitive`` names what is missing.  No fallback exists."""

    def __init__(self, *, filesystem: str | None = None, primitive: str | None = None) -> None:
        self.filesystem, self.primitive = filesystem, primitive
        super().__init__(filesystem or primitive or "unsupported storage")

    def describe(self, root: Path | str, *, packaged: bool = True) -> str:
        """The one-line refusal.  ``packaged`` (the image entrypoint's marker) names the container volume fixes; a native install is told to move the state to a
        local disk with --root (ECO-D-128: the rule is universal, the advice is per install type)."""
        if self.filesystem in NETWORK_FILESYSTEMS.values():
            what = f"is on {self.filesystem}, a network filesystem"
        elif self.filesystem:
            what = (f"is on {self.filesystem}, which is not a qualified local or block filesystem (qualified: {', '.join(QUALIFIED_FILESYSTEMS.values())})")
        else:
            what = f"does not support {self.primitive}"
        fix = ("(Kubernetes: a ReadWriteOnce volume from a local or block-backed storage class; Docker Compose: a local named volume)" if packaged else
               "(native install: put the controller state on a local disk with ext4, XFS or Btrfs and pass that folder to --root, or set FORGECOMMAND_ROOT to it, which the setup wizard and ./install.sh also read)")
        return (f"forgecommand: unsupported storage: the controller state volume {root} {what}. Controller state storage must provide reliable cross-process locking "
                "and atomic no-replace publication (renameat2 RENAME_NOREPLACE); NFS-backed and other network-filesystem state volumes are not supported in this release, "
                f"and there is no fallback. The controller state volume must use local or block storage {fix}. Nothing was changed.")


def filesystem_magic(descriptor: int) -> int | None:
    """The statfs ``f_type`` of the filesystem ``descriptor`` is on, or None when it cannot be read (check_filesystem then refuses: it fails closed)."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        function = libc.fstatfs
    except (OSError, AttributeError):
        return None
    buffer = ctypes.create_string_buffer(256)       # struct statfs is smaller; f_type (a C long) is its first field on Linux
    if function(descriptor, buffer) != 0:
        return None
    return ctypes.c_ulong.from_buffer(buffer).value & 0xFFFFFFFF


def filesystem_name(magic: int) -> str:
    """The refusal's name for statfs ``magic``: a known name, else the hex magic."""
    return NETWORK_FILESYSTEMS.get(magic) or OTHER_FILESYSTEMS.get(magic) or f"an unrecognized filesystem (statfs type {magic:#x})"


def check_filesystem(descriptor: int) -> None:
    """Fail closed: accept only a filesystem statfs identifies as qualified (QUALIFIED_FILESYSTEMS); any other one, and an unreadable statfs, is UnsupportedStorage naming it."""
    magic = filesystem_magic(descriptor)
    if magic is None:
        raise UnsupportedStorage(filesystem="a filesystem that cannot be identified (statfs failed)")
    if magic not in QUALIFIED_FILESYSTEMS:
        raise UnsupportedStorage(filesystem=filesystem_name(magic))


def probe_noreplace(directory: int) -> None:
    """Prove ``renameat2(RENAME_NOREPLACE)`` works in ``directory``: renaming one fresh temporary onto another must fail with EEXIST, else UnsupportedStorage.
    Both are generated temporaries (new_temp_name), removed again whatever happens; a crash in between leaves only names the seeder's cleanup recognizes."""
    first, second = new_temp_name(), new_temp_name()
    try:
        for name in (first, second):
            os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory))
        try:
            rename_noreplace(directory, first, second)
        except FileExistsError:
            return
        raise UnsupportedStorage(primitive="atomic no-replace publication (renameat2 RENAME_NOREPLACE replaced an existing name)")
    finally:
        for name in (first, second):
            if _exists(name, directory):
                os.unlink(name, dir_fd=directory)


_PROBE_NOT_PERMITTED = {errno.EACCES, errno.EPERM, errno.EROFS}


def check_storage(path: str | Path, *, write_probe: bool = True) -> None:
    """ECO-D-115 item 2 / ECO-D-128, for every install type: the filesystem of ``path`` (or of its nearest existing ancestor when it does not exist yet, as a fresh restore
    root) must be qualified, give cross-process locking and (``write_probe``, every state-writing command: ECO-D-129 S6) atomic no-replace publication, proved by
    probe_noreplace with two temporaries it removes again.  ``write_probe=False`` (the read-only commands) creates and changes nothing: one statfs and one shared,
    non-blocking flock that is released.  A directory this process may not write in gets no verdict from the probe: the command itself then fails to write there."""
    target = Path(path).absolute()
    while not target.is_dir() and target != target.parent:
        target = target.parent
    try:
        descriptor = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return                                                 # the command itself reports a root it cannot open, as it does without the check
    try:
        check_filesystem(descriptor)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            pass                                               # someone holds it exclusively: locking works
        except OSError as exc:
            if exc.errno in _LOCK_UNSUPPORTED:
                raise UnsupportedStorage(primitive=f"reliable cross-process locking (flock: {os.strerror(exc.errno)})") from exc
            raise
        else:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        if write_probe:
            try:
                probe_noreplace(descriptor)
            except OSError as exc:
                if exc.errno not in _PROBE_NOT_PERMITTED:
                    raise
    finally:
        os.close(descriptor)


def lock_exclusive(descriptor: int) -> None:
    """``flock(LOCK_EX)``; a filesystem without cross-process locking is UnsupportedStorage, never an unlocked run."""
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
    except OSError as exc:
        if exc.errno in _LOCK_UNSUPPORTED:
            raise UnsupportedStorage(primitive=f"reliable cross-process locking (flock: {os.strerror(exc.errno)})") from exc
        raise


def _renameat2_noreplace(directory: int, source: str, target: str) -> int | None:
    """One ``renameat2(..., RENAME_NOREPLACE)`` call: 0 on success, else its errno; None when the C library has no renameat2."""
    libc = ctypes.CDLL(None, use_errno=True)
    function = getattr(libc, "renameat2", None)
    if function is None:
        return None
    function.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    if function(directory, os.fsencode(source), directory, os.fsencode(target), _RENAME_NOREPLACE) == 0:
        return 0
    return ctypes.get_errno()


def rename_noreplace(directory: int, source: str, target: str) -> None:
    """``renameat2(directory, source, directory, target, RENAME_NOREPLACE)``: FileExistsError when ``target`` exists, never a replacement."""
    code = _renameat2_noreplace(directory, source, target)
    if code == 0:
        return
    if code is None:
        raise UnsupportedStorage(primitive="atomic no-replace publication (this system's C library has no renameat2)")
    if code == errno.EEXIST:
        raise FileExistsError(code, os.strerror(code), target)
    if code in _RENAME_UNSUPPORTED:
        raise UnsupportedStorage(primitive=f"atomic no-replace publication (renameat2 RENAME_NOREPLACE: {os.strerror(code)})")
    raise OSError(code, os.strerror(code), target)


def kubernetes_agent_program(root: Path) -> str:
    """The one fixed file the pod's agent-program step receives into (agent_program_receive.program_path)."""
    return str(root / "agent-program" / "agent")


def _controller_text(data: bytes, root: Path) -> bytes:
    """The image default ``"omp_executable": "/usr/local/bin/omp"`` pointed at the pod's agent program; any other value is left as it is."""
    old = f'"{CONTROLLER_AGENT_PROGRAM_KEY}": {json.dumps(IMAGE_AGENT_PROGRAM)}'.encode()
    new = f'"{CONTROLLER_AGENT_PROGRAM_KEY}": {json.dumps(kubernetes_agent_program(root))}'.encode()
    return data.replace(old, new)


def new_temp_name() -> str:
    return f"{TEMP_PREFIX}{os.getpid()}-{uuid.uuid4().hex}"


def _exists(name: str, directory: int) -> bool:
    try:
        os.lstat(name, dir_fd=directory)
    except FileNotFoundError:
        return False
    return True


def _remove(name: str, directory: int) -> None:
    """Remove ``name`` (file or directory tree) under ``directory`` without following a symlink anywhere."""
    info = os.lstat(name, dir_fd=directory)
    if stat.S_ISDIR(info.st_mode):
        shutil.rmtree(name, dir_fd=directory)
    else:
        os.unlink(name, dir_fd=directory)


def _write_file(source: Path, name: str, directory: int, *, transform=None) -> None:
    """Create ``name`` (must not exist) under ``directory`` with ``source``'s bytes, then flush it."""
    data = source.read_bytes()
    if transform is not None:
        data = transform(data)
    mode = stat.S_IMODE(os.stat(source).st_mode)
    descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=directory)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(descriptor, view):]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _copy_tree(source: Path, directory: int) -> None:
    """Copy the contents of ``source`` into the (new, empty) directory ``directory``; every file and directory is flushed."""
    for entry in sorted(os.scandir(source), key=lambda item: item.name):
        path = Path(entry.path)
        if entry.is_dir(follow_symlinks=False):
            os.mkdir(entry.name, stat.S_IMODE(entry.stat(follow_symlinks=False).st_mode), dir_fd=directory)
            child = os.open(entry.name, _DIRECTORY_FLAGS, dir_fd=directory)
            try:
                _copy_tree(path, child)                         # flushes the child directory itself as its last step
            finally:
                os.close(child)
        elif entry.is_file(follow_symlinks=False):
            _write_file(path, entry.name, directory)
        else:
            raise SeedError(f"the seed item {path} is neither a regular file nor a directory; the image's seed is damaged")
    os.fsync(directory)


class Seeder:
    """One seeding run over an already opened, locked config directory descriptor."""

    def __init__(self, root: Path, seed: Path, config: int, *, kubernetes: bool) -> None:
        self.root, self.seed, self.config, self.kubernetes = root, seed, config, kubernetes
        self.seeded: list[str] = []

    def clean_leftovers(self) -> list[str]:
        """Remove every item whose name is EXACTLY a generated temporary name (``TEMP_NAME``).  Called under the lock: a temporary item exists only while its seeder
        holds it, so these are dead seeders'.  A near-match (``.seed-tmp-notes``, ``.seed-tmp-``, a wrong pid or uuid shape) is someone else's and survives."""
        removed = []
        for name in sorted(os.listdir(self.config)):
            if TEMP_NAME.fullmatch(name):
                _remove(name, self.config)
                removed.append(name)
        if removed:
            os.fsync(self.config)
        return removed

    def items(self) -> list[Path]:
        try:
            names = sorted(name for name in os.listdir(self.seed) if not name.startswith("."))
            for name in names:
                os.lstat(self.seed / name)
        except OSError as exc:
            raise SeedError(f"the image's seed configuration {self.seed} cannot be read ({exc.strerror or exc}); the image is damaged or FORGECOMMAND_SEED is wrong") from exc
        return [self.seed / name for name in names]

    def publish(self, temp: str, name: str, *, is_directory: bool) -> bool:
        """Publish ``temp`` as ``name`` unless ``name`` exists by now; True when published.  ``temp`` is gone afterwards either way."""
        try:
            if is_directory:
                rename_noreplace(self.config, temp, name)
                return True
            os.link(temp, name, src_dir_fd=self.config, dst_dir_fd=self.config, follow_symlinks=False)
        except FileExistsError:
            _remove(temp, self.config)
            return False
        os.unlink(temp, dir_fd=self.config)
        return True

    def seed_item(self, source: Path) -> bool:
        name = source.name
        if _exists(name, self.config):
            return False
        info = os.lstat(source)
        temp = new_temp_name()
        try:
            if stat.S_ISREG(info.st_mode):
                transform = (lambda data: _controller_text(data, self.root)) if self.kubernetes and name == "controller.json" else None
                _write_file(source, temp, self.config, transform=transform)
                published = self.publish(temp, name, is_directory=False)
            elif stat.S_ISDIR(info.st_mode):
                os.mkdir(temp, 0o700, dir_fd=self.config)
                descriptor = os.open(temp, _DIRECTORY_FLAGS, dir_fd=self.config)
                try:
                    os.chmod(descriptor, stat.S_IMODE(info.st_mode) & ~_umask())
                    _copy_tree(source, descriptor)
                finally:
                    os.close(descriptor)
                published = self.publish(temp, name, is_directory=True)
            else:
                raise SeedError(f"the seed item {source} is neither a regular file nor a directory; the image's seed is damaged")
        except BaseException:
            if _exists(temp, self.config):          # this seeder's own leftover; a crash instead leaves it for the next run's cleanup
                _remove(temp, self.config)
            raise
        os.fsync(self.config)
        if published:
            self.seeded.append(name)
        return published

    def probe_rename(self) -> None:
        """Prove ``renameat2(RENAME_NOREPLACE)`` works here before anything is published (probe_noreplace in the config directory; its temporaries are this
        seeder's own TEMP_NAME, so a crash in between leaves only names the next run's cleanup removes)."""
        probe_noreplace(self.config)

    def run(self) -> list[str]:
        self.clean_leftovers()
        self.probe_rename()
        for source in self.items():
            self.seed_item(source)
        return self.seeded


def _umask() -> int:
    current = os.umask(0)
    os.umask(current)
    return current


def open_config_directory(root: Path) -> int:
    """An ``O_DIRECTORY | O_NOFOLLOW`` descriptor of ``<root>/config``, created (0700) when absent; a symlink or non-directory is refused untouched."""
    try:
        root_descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as exc:
        raise SeedError(f"the state root {root} cannot be opened as a directory ({exc.strerror or exc})") from exc
    try:
        try:
            info = os.lstat("config", dir_fd=root_descriptor)
        except FileNotFoundError:
            try:
                os.mkdir("config", 0o700, dir_fd=root_descriptor)
                os.fsync(root_descriptor)
            except FileExistsError:
                pass                                            # another seeder made it first; examined below like any existing one
            info = os.lstat("config", dir_fd=root_descriptor)
        if stat.S_ISLNK(info.st_mode):
            raise SeedError(f"{root / 'config'} is a symbolic link; the configuration directory must be a real directory on the state volume. "
                            "Nothing was changed: replace the link with a directory (or remove it to have the image's configuration seeded).")
        if not stat.S_ISDIR(info.st_mode):
            raise SeedError(f"{root / 'config'} is not a directory. Nothing was changed: move it aside to have the image's configuration seeded.")
        try:
            descriptor = os.open("config", _DIRECTORY_FLAGS, dir_fd=root_descriptor)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise SeedError(f"{root / 'config'} changed into something other than a directory while it was being opened. Nothing was changed.") from exc
            raise
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            os.close(descriptor)
            raise SeedError(f"{root / 'config'} was replaced while it was being opened. Nothing was changed; start again.")
        return descriptor
    finally:
        os.close(root_descriptor)


def seed_config(root: str | Path, seed: str | Path, *, kubernetes: bool = False) -> list[str]:
    """Seed ``<root>/config`` from ``seed`` under the seeding lock; returns the names this run published."""
    root_path = Path(root).absolute()
    seed_path = Path(seed)
    try:
        if not stat.S_ISDIR(os.stat(seed_path).st_mode):
            raise SeedError(f"the image's seed configuration {seed_path} is not a directory; the image is damaged or FORGECOMMAND_SEED is wrong")
    except OSError as exc:
        raise SeedError(f"the image's seed configuration {seed_path} is missing or cannot be read ({exc.strerror or exc}); "
                        "the image is damaged or FORGECOMMAND_SEED is wrong") from exc
    try:
        root_descriptor = os.open(root_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as exc:
        raise SeedError(f"the state root {root_path} cannot be opened as a directory ({exc.strerror or exc})") from exc
    try:
        check_filesystem(root_descriptor)                     # before anything is created on the volume
    finally:
        os.close(root_descriptor)
    descriptor = open_config_directory(root_path)
    try:
        check_filesystem(descriptor)
        lock_exclusive(descriptor)
        return Seeder(root_path, seed_path, descriptor, kubernetes=kubernetes).run()
    finally:
        os.close(descriptor)                                   # releases the lock


def main(argv: list[str] | None = None, environ: Mapping[str, str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="forgecommand.config_seed", description=__doc__.splitlines()[0])
    parser.add_argument("--root", required=True)
    parser.add_argument("--seed", required=True)
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    try:
        seed_config(args.root, args.seed, kubernetes=environ.get("FORGECOMMAND_KUBERNETES") == "1")
    except UnsupportedStorage as exc:
        print(exc.describe(Path(args.root)), file=sys.stderr, flush=True)     # one line, every start: the Kubernetes init container's log on each retry
        return EXIT_CONFIG
    except SeedError as exc:
        print(f"forgecommand: cannot seed the configuration: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except OSError as exc:
        print(f"forgecommand: cannot seed the configuration under {Path(args.root) / 'config'}: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    return 0


if __name__ == "__main__":
    sys.exit(main())
