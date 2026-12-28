"""RC-F2h: whether this machine's swap is encrypted, for a folder copy kept in memory.

A copy kept in memory can still reach the disk if the kernel writes its pages to swap.  The report says ``swap_encrypted``:

* ``yes``: there is no active swap, or every swap device is a dm-crypt target, a device-mapper device that sits only on dm-crypt targets (LVM on LUKS), or zram (compressed memory) with no writeback device;
* ``no``: at least one swap device is a plain partition, so a page written there is readable on the disk;
* ``unknown``: anything that cannot be read or does not look as expected.

A swap file is answered as the block device its filesystem sits on: the file's device number gives ``<sys>/dev/block/MAJ:MIN``, and that device is answered like a partition.  A file that cannot be stat'ed, or a filesystem with no block device (tmpfs, a btrfs over several devices, a network filesystem), reads ``unknown``.  A zram device with a writeback device (``backing_dev`` other than ``none``) is answered as that device; one that cannot be resolved reads ``unknown``.

The answer comes from ``<proc>/swaps`` and ``<sys>`` only: small bounded reads, no subprocess, no privileged call, one stat of each swap file path ``/proc/swaps`` names and of nothing else, and a path whose real location leaves the given proc or sys
folder is not read.  Both folders are parameters so tests can use a fake tree.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

YES, NO, UNKNOWN = "yes", "no", "unknown"
VALUES = (UNKNOWN, YES, NO)

MAX_SWAPS_BYTES = 64 * 1024      # (/proc/swaps is one short line per swap device)
MAX_SYS_BYTES = 4096
MAX_FILENAME = 4096
MAX_SWAP_DEVICES = 32
MAX_DM_DEVICES = 256             # (a /dev/mapper name is looked up among at most this many dm-N folders)
MAX_DEPTH = 4                    # (dm devices stacked on dm devices: LVM on LUKS is two levels)
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}")
_DM = re.compile(r"dm-[0-9]{1,6}")
_ZRAM = re.compile(r"zram[0-9]{1,4}")


class _Odd(Exception):
    """Something could not be read or did not look as expected: the answer is ``unknown``."""


def swap_encrypted(proc_root: Path | str = "/proc", sys_root: Path | str = "/sys") -> str:
    """``yes``, ``no`` or ``unknown`` for this machine's active swap (see the module notes).  Never raises."""
    try:
        proc = Path(os.path.realpath(proc_root))
        sys_dir = Path(os.path.realpath(sys_root))
        lines = _read(proc, proc / "swaps", MAX_SWAPS_BYTES).splitlines()
        if not lines or not lines[0].startswith("Filename"):
            return UNKNOWN
        entries = [line.split() for line in lines[1:] if line.strip()]
        if not entries:
            # No active swap: no page of a memory copy can be written to a swap device.  The worker reports again later, so swap turned on afterwards shows in a later report.
            return YES
        if len(entries) > MAX_SWAP_DEVICES:
            return UNKNOWN
        answers = [_device_answer(sys_dir, entry) for entry in entries]
    except (_Odd, OSError, ValueError, UnicodeDecodeError):
        return UNKNOWN
    if NO in answers:
        return NO
    return YES if all(answer == YES for answer in answers) else UNKNOWN


def _device_answer(sys_dir: Path, entry: list[str]) -> str:
    if len(entry) < 2:
        return UNKNOWN
    filename, kind = entry[0].replace("\\040", " "), entry[1]
    if kind == "file":
        return _file_answer(sys_dir, filename)
    if kind != "partition" or not filename.startswith("/dev/"):
        return UNKNOWN
    return _named_answer(sys_dir, filename[len("/dev/"):], False)


def _named_answer(sys_dir: Path, name: str, as_backing: bool) -> str:
    """The answer for the device called ``name`` (the part after ``/dev/``).  ``as_backing``: it is a zram writeback device, which may not be zram itself."""
    if name.startswith("mapper/"):
        found = _dm_by_name(sys_dir, name[len("mapper/"):])
        return UNKNOWN if found is None else _dm_answer(sys_dir, found, 0)
    if not _NAME.fullmatch(name):
        return UNKNOWN
    if _ZRAM.fullmatch(name):
        if as_backing:
            return UNKNOWN
        return _zram_answer(sys_dir, name)
    if _DM.fullmatch(name):
        return _dm_answer(sys_dir, name, 0)
    return NO      # (a plain disk partition: sda2, nvme0n1p3, vdb1, ...)


def _zram_answer(sys_dir: Path, name: str) -> str:
    """zram keeps pages in memory unless it has a writeback device (``backing_dev`` other than ``none``): then that device is the answer."""
    if not _is_dir(sys_dir, sys_dir / "block" / name):
        return UNKNOWN
    try:
        backing = _read(sys_dir, sys_dir / "block" / name / "backing_dev", MAX_SYS_BYTES).strip()
    except FileNotFoundError:
        return YES      # (a kernel without writeback has no such file)
    except (_Odd, OSError, UnicodeDecodeError):
        return UNKNOWN
    if backing == "none":
        return YES
    if not backing.startswith("/dev/"):
        return UNKNOWN
    return _named_answer(sys_dir, backing[len("/dev/"):], True)


def _file_answer(sys_dir: Path, filename: str) -> str:
    """A swap file is answered as the block device its filesystem sits on, found through ``<sys>/dev/block/MAJ:MIN``.

    Only the path ``/proc/swaps`` gave is stat'ed.  A path that cannot be stat'ed, a device sysfs does not know (tmpfs, a btrfs over several devices, a network filesystem) or a link that leaves the sys folder reads ``unknown``, never ``yes``.
    """
    if not filename.startswith("/") or "\0" in filename or len(filename) > MAX_FILENAME:
        return UNKNOWN
    try:
        device = os.stat(filename).st_dev
        link = sys_dir / "dev" / "block" / f"{os.major(device)}:{os.minor(device)}"
        real = _inside(sys_dir, link)
        if real == link or not real.is_dir():
            return UNKNOWN
        return _named_answer(sys_dir, real.name, False)
    except (_Odd, OSError, ValueError, UnicodeDecodeError):
        return UNKNOWN


def _dm_answer(sys_dir: Path, name: str, depth: int) -> str:
    if depth > MAX_DEPTH or not _DM.fullmatch(name):
        return UNKNOWN
    uuid = _read(sys_dir, sys_dir / "block" / name / "dm" / "uuid", MAX_SYS_BYTES).strip()
    if uuid.startswith("CRYPT-"):
        return YES
    slaves = _list(sys_dir, sys_dir / "block" / name / "slaves")
    if not slaves:
        return UNKNOWN
    answers = [_dm_answer(sys_dir, slave, depth + 1) if _DM.fullmatch(slave) else (NO if _NAME.fullmatch(slave) else UNKNOWN) for slave in slaves[:MAX_SWAP_DEVICES]]
    if NO in answers:
        return NO
    return YES if all(answer == YES for answer in answers) else UNKNOWN


def _dm_by_name(sys_dir: Path, wanted: str) -> str | None:
    """The dm-N whose ``dm/name`` is ``wanted``, read through sysfs only (a /dev/mapper link is never followed)."""
    if not _NAME.fullmatch(wanted):
        return None
    for name in _list(sys_dir, sys_dir / "block")[:MAX_DM_DEVICES * 4]:
        if _DM.fullmatch(name):
            try:
                if _read(sys_dir, sys_dir / "block" / name / "dm" / "name", MAX_SYS_BYTES).strip() == wanted:
                    return name
            except (_Odd, OSError, UnicodeDecodeError):
                continue
    return None


def _inside(root: Path, path: Path) -> Path:
    real = Path(os.path.realpath(path))
    if real != root and root not in real.parents:
        raise _Odd(str(path))
    return real


def _read(root: Path, path: Path, limit: int) -> str:
    real = _inside(root, path)
    with open(real, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise _Odd(str(path))
    return data.decode("utf-8")


def _list(root: Path, path: Path) -> list[str]:
    real = _inside(root, path)
    return sorted(os.listdir(real))


def _is_dir(root: Path, path: Path) -> bool:
    try:
        return _inside(root, path).is_dir()
    except _Odd:
        return False
