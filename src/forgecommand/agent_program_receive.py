"""``forgecommand setup receive-agent-program``: the pod's half of the agent-program host action (FC-41.4b3a, contract D10).

The person's own agent program is streamed on standard input from their machine.  This command writes it to ``<root>/agent-program/agent`` and nothing else: it never runs the
program, reads no secret and starts no process.  The folder is private (0700) and is never followed through a symbolic link; the bytes go to a temporary file in that folder, are
counted and compared with the size and SHA-256 the host stated, flushed to disk, and only then renamed over ``agent`` (mode 0700).  Any mismatch removes the temporary file and
leaves an existing ``agent`` exactly as it was.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
from pathlib import Path
from typing import BinaryIO

FOLDER_NAME = "agent-program"
PROGRAM_NAME = "agent"
MAX_PROGRAM_BYTES = 512 * 1024 ** 2          # the largest program either half accepts; one named limit for both
_TEMP_PREFIX = ".agent-"
_TEMP_SUFFIX = ".tmp"
_SHA256 = re.compile(r"[0-9a-f]{64}")
_CHUNK = 1024 * 1024


class Refused(Exception):
    """A plain-language refusal; the message says what failed, why it matters and what to do next."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def program_path(root: Path) -> Path:
    return root / FOLDER_NAME / PROGRAM_NAME


def _open_folder(root: Path) -> int:
    """The private folder as a directory descriptor.  A link or a non-folder at that name is refused; a missing folder is created 0700; a looser mode is tightened."""
    folder = root / FOLDER_NAME
    try:
        os.mkdir(folder, 0o700)
    except FileExistsError:
        pass
    except OSError:
        raise Refused("AGENT_FOLDER", f"The folder {folder} could not be created, so no program was written. Check that the controller's storage is writable, then run the resume command again.") from None
    try:
        descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise Refused("AGENT_FOLDER", f"{folder} is not a plain folder (it may be a link to somewhere else), so no program was written. "
                                      "Remove it from the controller's storage, then run the resume command again.") from None
    try:
        if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise Refused("AGENT_FOLDER", f"{folder} is not a folder, so no program was written.")
        os.fchmod(descriptor, 0o700)
    except Refused:
        os.close(descriptor)
        raise
    except OSError:
        os.close(descriptor)
        raise Refused("AGENT_FOLDER", f"The folder {folder} could not be made private, so no program was written. Check the controller's storage, then run the resume command again.") from None
    return descriptor


def _sweep_old_temporaries(folder_fd: int) -> None:
    for name in os.listdir(folder_fd):
        if name.startswith(_TEMP_PREFIX) and name.endswith(_TEMP_SUFFIX):
            try:
                if stat.S_ISREG(os.lstat(name, dir_fd=folder_fd).st_mode):
                    os.unlink(name, dir_fd=folder_fd)
            except OSError:
                pass


def receive(root: Path, stream: BinaryIO, *, expected_sha256: str, expected_size: int) -> Path:
    """Write the stream to ``<root>/agent-program/agent`` after every check; return that path, or raise ``Refused`` having changed nothing."""
    if not _SHA256.fullmatch(expected_sha256):
        raise Refused("AGENT_DIGEST", "The SHA-256 given is not 64 lowercase hexadecimal characters, so nothing was written. Run the resume command again.")
    if isinstance(expected_size, bool) or not 1 <= expected_size <= MAX_PROGRAM_BYTES:
        raise Refused("AGENT_SIZE", f"The size given is not between 1 and {MAX_PROGRAM_BYTES} bytes, so nothing was written. Run the resume command again.")
    folder_fd = _open_folder(root)
    temp = f"{_TEMP_PREFIX}{secrets.token_hex(8)}{_TEMP_SUFFIX}"
    made = False
    try:
        try:
            existing = os.lstat(PROGRAM_NAME, dir_fd=folder_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise Refused("AGENT_DESTINATION", f"{program_path(root)} exists but is not a plain file (it may be a link or a folder), so nothing was written and it was left alone. "
                                               "Remove it from the controller's storage, then run the resume command again.")
        _sweep_old_temporaries(folder_fd)
        descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o700, dir_fd=folder_fd)
        made = True
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(descriptor, "wb") as handle:
            while total <= expected_size:
                chunk = stream.read(min(_CHUNK, expected_size + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > expected_size:
                    break
                digest.update(chunk)
                handle.write(chunk)
            if total > expected_size:
                raise Refused("AGENT_TOO_LONG", f"More than the {expected_size} bytes the host said would arrive were sent, so nothing was written and any program already there is unchanged. "
                                                "Run the resume command again.")
            if total < expected_size:
                raise Refused("AGENT_TOO_SHORT", f"Only {total} of the {expected_size} bytes the host said would arrive were received, so nothing was written and any program already there is unchanged. "
                                                 "Check the connection to the cluster, then run the resume command again.")
            if digest.hexdigest() != expected_sha256:
                raise Refused("AGENT_DIGEST_MISMATCH", "The bytes received do not match the SHA-256 the host showed you, so nothing was written and any program already there is unchanged. "
                                                       "Check that the file on your machine did not change, then run the resume command again.")
            handle.flush()
            os.fchmod(handle.fileno(), 0o700)
            os.fsync(handle.fileno())
        os.rename(temp, PROGRAM_NAME, src_dir_fd=folder_fd, dst_dir_fd=folder_fd)
        made = False
        os.fsync(folder_fd)
        return program_path(root)
    except Refused:
        raise
    except OSError:
        raise Refused("AGENT_WRITE", "The program could not be written to the controller's storage, so nothing was changed. Check that the storage has room and is writable, then run the resume command again.") from None
    finally:
        if made:
            try:
                os.unlink(temp, dir_fd=folder_fd)
            except OSError:
                pass
        os.close(folder_fd)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--sha256", required=True, metavar="HEX", help="the program's SHA-256, as the host showed it")
    parser.add_argument("--size", required=True, type=int, metavar="N", help="the program's size in bytes; more or fewer bytes on standard input are refused")


def run(args: argparse.Namespace, stream: BinaryIO | None = None) -> int:
    import sys

    from . import cli
    try:
        root = cli._root(args.root)
        written = receive(root, sys.stdin.buffer if stream is None else stream, expected_sha256=args.sha256.strip().lower(), expected_size=args.size)
    except Refused as exc:
        return cli._refuse(exc.code, str(exc))
    except (OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))
    print(json.dumps({"status": "RECEIVED", "path": str(written), "size": args.size, "sha256": args.sha256.strip().lower()}, sort_keys=True))     # one JSON line
    return 0
