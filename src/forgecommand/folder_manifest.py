"""The folder manifest codec (RC-F1a): the one list of rules both ends use to describe a shared folder copied to another machine.

The controller's snapshot builder encodes with it and the worker's placement decodes with it, so both sides run the same checks and the worker trusts nothing the
controller says about names.  Everything here is a pure function on bytes and text: it opens no file, walks no folder and sends nothing.

* **Names.**  A name is accepted only if it is valid UTF-8, equals its own NFC form, holds no C0 control, DEL or C1 control (U+0000 to U+001F, U+007F to U+009F) and
  no bidirectional control (U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) and no line or paragraph separator (U+2028, U+2029), holds no ``/`` or backslash, is not ``.`` or ``..``, and is 1 to 255 bytes.
* **Paths.**  A relative path joins names with ``/``; it is at most 32 names deep and 1,024 bytes.  Within one directory no two names may match after ``casefold()`` of
  their NFC form; the builder leaves both out and counts them as ``case``.
* **Kinds.**  ``f`` (a regular file, with its size ``s`` and sha256 ``h``) and ``d`` (a directory, empty or not) are entries.  Anything else is left out and counted by
  kind in ``omitted``.  Entries are taken as given: two names for the same file (a hard link) are two entries and their bytes travel twice.
* **Canonical JSON.**  ``{"entries":[...],"omitted":{...},"v":1}`` with sorted keys, separators ``,`` and ``:``, ``ensure_ascii``, entries sorted by the UTF-8 bytes of
  ``p`` with no duplicates and every parent directory before its children, at most 2 MiB.  The digest is the sha256 of those exact bytes.
* **Framing.**  8 bytes big-endian manifest length, the manifest, then each file's bytes in manifest order, exactly ``s`` bytes each, and nothing after the last.

The decoder refuses anything the encoder would not produce.  Every refusal raises ``FolderManifestError`` with one short reason code from ``REASON_CODES``, and its
message is the fixed sentence for that code, so a hostile name never reaches a message.  ``escape_name`` and ``shown_names`` give the escaped form for words.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Iterable, Mapping, Sequence

from .errors import ConductorError

VERSION = 1
KIND_FILE = "f"
KIND_DIRECTORY = "d"
KINDS = (KIND_DIRECTORY, KIND_FILE)
OMITTED_KINDS = ("case", "device", "fifo", "link", "mount", "name", "socket")
MAX_NAME_BYTES = 255
MAX_PATH_BYTES = 1024
MAX_DEPTH = 32
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
LENGTH_BYTES = 8
MAX_SHOWN_NAMES = 3
MAX_ESCAPED_BYTES = 64
BIDI_CONTROLS = frozenset((0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069))

NAME_NOT_UTF8 = "name-not-utf8"
NAME_NOT_NFC = "name-not-nfc"
NAME_CONTROL = "name-control"
NAME_BIDI = "name-bidi"
NAME_SEPARATOR = "name-separator"
NAME_DOT = "name-dot"
NAME_LENGTH = "name-length"
PATH_LENGTH = "path-length"
PATH_DEPTH = "path-depth"
CASE_COLLISION = "case-collision"
MANIFEST_SIZE = "manifest-size"
NOT_JSON = "not-json"
NOT_CANONICAL = "not-canonical"
BAD_SHAPE = "bad-shape"
BAD_VERSION = "bad-version"
UNKNOWN_KIND = "unknown-kind"
DUPLICATE = "duplicate-entry"
UNSORTED = "unsorted-entries"
NO_PARENT = "no-parent"
DIGEST_MISMATCH = "digest-mismatch"
OVER_LIMIT = "over-limit"
FILE_COUNT = "file-count"
FILE_LENGTH = "file-length"
FILE_HASH = "file-hash"
TRUNCATED = "truncated"
TRAILING = "trailing-bytes"
NAME_LINE_SEPARATOR = "name-line-separator"
LINE_SEPARATORS = frozenset((0x2028, 0x2029))      # (RC-F1: refused; other format characters such as U+200D, which emoji names use, stay allowed and are escaped when shown)

REASON_WORDS = {
    NAME_NOT_UTF8: "A name in the folder is not valid UTF-8.",
    NAME_NOT_NFC: "A name in the folder is not in Unicode NFC form.",
    NAME_CONTROL: "A name in the folder holds a control character.",
    NAME_BIDI: "A name in the folder holds a bidirectional control character.",
    NAME_SEPARATOR: "A name in the folder holds a slash or a backslash.",
    NAME_DOT: "A name in the folder is . or ..",
    NAME_LENGTH: "A name in the folder is empty or longer than 255 bytes.",
    PATH_LENGTH: "A path in the folder is longer than 1024 bytes.",
    PATH_DEPTH: "A path in the folder is more than 32 levels deep.",
    CASE_COLLISION: "Two names in one directory differ only by letter case.",
    MANIFEST_SIZE: "The folder manifest is larger than 2 MiB.",
    NOT_JSON: "The folder manifest is not valid JSON.",
    NOT_CANONICAL: "The folder manifest is not in its canonical form.",
    BAD_SHAPE: "The folder manifest has a missing, extra or wrongly typed field.",
    BAD_VERSION: "The folder manifest has a version this machine does not know.",
    UNKNOWN_KIND: "The folder manifest has an entry of an unknown kind.",
    DUPLICATE: "The folder manifest lists the same path twice.",
    UNSORTED: "The folder manifest lists its entries out of order.",
    NO_PARENT: "The folder manifest lists an entry before its parent directory.",
    DIGEST_MISMATCH: "The folder manifest does not match the digest in the step.",
    OVER_LIMIT: "The folder holds more entries or bytes than the step allows.",
    FILE_COUNT: "The number of files sent does not match the folder manifest.",
    FILE_LENGTH: "A file's length does not match the folder manifest.",
    FILE_HASH: "A file's content does not match the folder manifest.",
    TRUNCATED: "The folder data ended early.",
    TRAILING: "The folder data has bytes after the last file.",
    NAME_LINE_SEPARATOR: "A name in the folder holds a line or paragraph separator (U+2028 or U+2029).",
}
REASON_CODES = tuple(REASON_WORDS)

_HEX_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_FILE_KEYS = frozenset(("h", "p", "s", "t"))
_DIRECTORY_KEYS = frozenset(("p", "t"))
_TOP_KEYS = frozenset(("entries", "omitted", "v"))


class FolderManifestError(ConductorError):
    """A refusal with one fixed reason code; the message is the fixed sentence for that code and never holds a name."""

    def __init__(self, code: str) -> None:
        super().__init__(REASON_WORDS[code])
        self.code = code


@dataclass(frozen=True)
class FolderEntry:
    """One entry: ``path`` relative to the folder, ``kind`` ``f`` or ``d``, and for a file its size in bytes and lowercase hex sha256."""

    path: str
    kind: str
    size: int | None = None
    sha256: str | None = None


@dataclass(frozen=True)
class FrameLimits:
    """Upper bounds from the step's packet; ``None`` leaves that bound to the manifest size alone."""

    max_entries: int | None = None
    max_total_bytes: int | None = None
    max_file_bytes: int | None = None


@dataclass(frozen=True)
class Manifest:
    entries: tuple[FolderEntry, ...]
    omitted: Mapping[str, int]
    raw: bytes = field(repr=False)
    digest: str


@dataclass(frozen=True)
class Frame:
    manifest: Manifest
    files: tuple[tuple[FolderEntry, bytes], ...]


@dataclass(frozen=True)
class ScreenedNames:
    """What one directory's names come to: accepted names, names that break a rule (counted as ``name``), and case collisions (counted as ``case``)."""

    accepted: tuple[str, ...]
    refused: tuple[bytes | str, ...]
    collided: tuple[str, ...]


def check_name(raw: bytes | str) -> str:
    """Return the name as text if it keeps every name rule, else refuse with the first rule it breaks."""
    if isinstance(raw, bytes):
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise FolderManifestError(NAME_NOT_UTF8) from None
        encoded = raw
    elif isinstance(raw, str):
        try:
            encoded = raw.encode("utf-8")
        except UnicodeEncodeError:
            raise FolderManifestError(NAME_NOT_UTF8) from None
        name = raw
    else:
        raise FolderManifestError(BAD_SHAPE)
    if not 1 <= len(encoded) <= MAX_NAME_BYTES:
        raise FolderManifestError(NAME_LENGTH)
    if name in (".", ".."):
        raise FolderManifestError(NAME_DOT)
    if "/" in name or "\\" in name:
        raise FolderManifestError(NAME_SEPARATOR)
    if any(ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F for char in name):
        raise FolderManifestError(NAME_CONTROL)
    if any(ord(char) in BIDI_CONTROLS for char in name):
        raise FolderManifestError(NAME_BIDI)
    if any(ord(char) in LINE_SEPARATORS for char in name):
        raise FolderManifestError(NAME_LINE_SEPARATOR)
    if unicodedata.normalize("NFC", name) != name:
        raise FolderManifestError(NAME_NOT_NFC)
    return name


def check_path(path: str) -> tuple[str, ...]:
    """Split a relative path into its names, refusing a path that breaks a name rule, is over 1,024 bytes or is more than 32 names deep."""
    if not isinstance(path, str):
        raise FolderManifestError(BAD_SHAPE)
    names = path.split("/")
    if len(names) > MAX_DEPTH:
        raise FolderManifestError(PATH_DEPTH)
    checked = tuple(check_name(name) for name in names)
    if len(path.encode("utf-8")) > MAX_PATH_BYTES:
        raise FolderManifestError(PATH_LENGTH)
    return checked


def fold_name(name: str) -> str:
    """The form two names in one directory are compared in: NFC, then ``casefold()``, then NFC again so the folded forms compare as text."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


def screen_names(names: Iterable[bytes | str]) -> ScreenedNames:
    """Sort one directory's raw names into accepted, refused (a broken rule) and collided (a case pair, both left out), each in UTF-8 byte order."""
    good: list[str] = []
    refused: list[bytes | str] = []
    for raw in names:
        try:
            good.append(check_name(raw))
        except FolderManifestError:
            refused.append(raw)
    groups: dict[str, list[str]] = {}
    for name in good:
        groups.setdefault(fold_name(name), []).append(name)
    accepted = sorted((group[0] for group in groups.values() if len(group) == 1), key=_sort_key)
    collided = sorted((name for group in groups.values() if len(group) > 1 for name in group), key=_sort_key)
    return ScreenedNames(tuple(accepted), tuple(refused), tuple(collided))


def dir_entry(path: str) -> FolderEntry:
    return FolderEntry(path, KIND_DIRECTORY)


def file_entry(path: str, content: bytes) -> FolderEntry:
    return FolderEntry(path, KIND_FILE, len(content), hashlib.sha256(content).hexdigest())


def manifest_digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def encode_manifest(entries: Iterable[FolderEntry], omitted: Mapping[str, int] | None = None) -> bytes:
    """Sort the entries, check every rule and return the canonical manifest bytes."""
    given = list(entries)
    for entry in given:
        if not isinstance(entry, FolderEntry) or not isinstance(entry.path, str):
            raise FolderManifestError(BAD_SHAPE)
    ordered = sorted(given, key=lambda entry: entry.path.encode("utf-8", "surrogatepass"))
    _check_entries(ordered, None)
    counts = _check_omitted(omitted or {}, exact=False)
    raw = _canonical(ordered, counts)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise FolderManifestError(MANIFEST_SIZE)
    return raw


def decode_manifest(raw: bytes, *, expected_digest: str | None = None, limits: FrameLimits | None = None) -> Manifest:
    """Parse manifest bytes and refuse anything ``encode_manifest`` would not have produced, a digest other than ``expected_digest``, or more than ``limits``."""
    if not isinstance(raw, bytes):
        raise FolderManifestError(BAD_SHAPE)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise FolderManifestError(MANIFEST_SIZE)
    if not raw.isascii():
        raise FolderManifestError(NOT_CANONICAL)
    try:
        parsed = json.loads(raw.decode("ascii"), object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise FolderManifestError(NOT_JSON) from None
    if not isinstance(parsed, dict) or set(parsed) != _TOP_KEYS:
        raise FolderManifestError(BAD_SHAPE)
    if type(parsed["v"]) is not int:
        raise FolderManifestError(BAD_SHAPE)
    if parsed["v"] != VERSION:
        raise FolderManifestError(BAD_VERSION)
    if not isinstance(parsed["entries"], list):
        raise FolderManifestError(BAD_SHAPE)
    entries = [_entry_from_json(item) for item in parsed["entries"]]
    _check_entries(entries, limits)
    counts = _check_omitted(parsed["omitted"], exact=True)
    if _canonical(entries, counts) != raw:
        raise FolderManifestError(NOT_CANONICAL)
    digest = manifest_digest(raw)
    if expected_digest is not None and digest != expected_digest:
        raise FolderManifestError(DIGEST_MISMATCH)
    return Manifest(tuple(entries), counts, raw, digest)


def read_manifest_length(header: bytes) -> int:
    """Read the 8-byte big-endian manifest length at the start of a frame, refusing a short header or a length over 2 MiB."""
    if len(header) < LENGTH_BYTES:
        raise FolderManifestError(TRUNCATED)
    length = int.from_bytes(header[:LENGTH_BYTES], "big")
    if length > MAX_MANIFEST_BYTES:
        raise FolderManifestError(MANIFEST_SIZE)
    return length


def encode_frame(raw: bytes, contents: Sequence[bytes]) -> bytes:
    """Frame canonical manifest bytes with each file's bytes, given in manifest order, after checking every length and sha256."""
    manifest = decode_manifest(raw)
    files = [entry for entry in manifest.entries if entry.kind == KIND_FILE]
    if len(files) != len(contents):
        raise FolderManifestError(FILE_COUNT)
    for entry, content in zip(files, contents):
        if len(content) != entry.size:
            raise FolderManifestError(FILE_LENGTH)
        if hashlib.sha256(content).hexdigest() != entry.sha256:
            raise FolderManifestError(FILE_HASH)
    return len(raw).to_bytes(LENGTH_BYTES, "big") + raw + b"".join(contents)


def decode_frame(data: bytes, *, expected_digest: str | None = None, limits: FrameLimits | None = None) -> Frame:
    """Split a frame into its manifest and each file's bytes, refusing a short or tampered frame and any byte after the last file."""
    length = read_manifest_length(data)
    end = LENGTH_BYTES + length
    if len(data) < end:
        raise FolderManifestError(TRUNCATED)
    manifest = decode_manifest(data[LENGTH_BYTES:end], expected_digest=expected_digest, limits=limits)
    offset = end
    files: list[tuple[FolderEntry, bytes]] = []
    for entry in manifest.entries:
        if entry.kind != KIND_FILE:
            continue
        stop = offset + (entry.size or 0)
        if stop > len(data):
            raise FolderManifestError(TRUNCATED)
        content = data[offset:stop]
        if hashlib.sha256(content).hexdigest() != entry.sha256:
            raise FolderManifestError(FILE_HASH)
        files.append((entry, content))
        offset = stop
    if offset != len(data):
        raise FolderManifestError(TRAILING)
    return Frame(manifest, tuple(files))


def allows_sending(omitted: Mapping[str, int], *, partial_ok: bool = False) -> bool:
    """True when the folder may go to another machine: nothing was left out, or the grant's approval set ``partial_ok`` to exactly ``True``."""
    counts = _check_omitted(omitted, exact=False)
    if not any(counts.values()):
        return True
    return partial_ok is True


def escape_name(raw: bytes | str) -> str:
    """Show a name in words with every byte outside printable ASCII, a space or a backslash written as ``\\xNN``; a long name is cut after 64 bytes."""
    if isinstance(raw, str):
        try:
            raw = raw.encode("utf-8", "surrogateescape")
        except UnicodeEncodeError:
            raw = raw.encode("utf-8", "surrogatepass")
    shown = "".join(chr(byte) if 0x21 <= byte <= 0x7E and byte != 0x5C else f"\\x{byte:02x}" for byte in raw[:MAX_ESCAPED_BYTES])
    return shown + "..." if len(raw) > MAX_ESCAPED_BYTES else shown


def shown_names(names: Iterable[bytes | str]) -> tuple[str, ...]:
    """The first three names, escaped, for words that say which names were left out."""
    shown: list[str] = []
    for raw in names:
        if len(shown) == MAX_SHOWN_NAMES:
            break
        shown.append(escape_name(raw))
    return tuple(shown)


def _sort_key(name: str) -> bytes:
    return name.encode("utf-8")


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise FolderManifestError(BAD_SHAPE)
    return result


def _no_constant(word: str) -> object:
    raise ValueError(word)


def _entry_from_json(item: object) -> FolderEntry:
    if not isinstance(item, dict) or not isinstance(item.get("t"), str):
        raise FolderManifestError(BAD_SHAPE)
    kind = item["t"]
    if kind not in KINDS:
        raise FolderManifestError(UNKNOWN_KIND)
    if set(item) != (_FILE_KEYS if kind == KIND_FILE else _DIRECTORY_KEYS):
        raise FolderManifestError(BAD_SHAPE)
    if not isinstance(item["p"], str):
        raise FolderManifestError(BAD_SHAPE)
    return FolderEntry(item["p"], kind, item.get("s"), item.get("h"))


def _check_entries(entries: Sequence[FolderEntry], limits: FrameLimits | None) -> None:
    previous: bytes | None = None
    directories: set[str] = set()
    folded: dict[str, set[str]] = {}
    total = 0
    for entry in entries:
        if entry.kind not in KINDS:
            raise FolderManifestError(UNKNOWN_KIND)
        names = check_path(entry.path)
        key = entry.path.encode("utf-8")
        if previous is not None and key == previous:
            raise FolderManifestError(DUPLICATE)
        if previous is not None and key < previous:
            raise FolderManifestError(UNSORTED)
        previous = key
        parent = "/".join(names[:-1])
        if parent and parent not in directories:
            raise FolderManifestError(NO_PARENT)
        siblings = folded.setdefault(parent, set())
        fold = fold_name(names[-1])
        if fold in siblings:
            raise FolderManifestError(CASE_COLLISION)
        siblings.add(fold)
        if entry.kind == KIND_DIRECTORY:
            if entry.size is not None or entry.sha256 is not None:
                raise FolderManifestError(BAD_SHAPE)
            directories.add(entry.path)
            continue
        if type(entry.size) is not int or entry.size < 0:
            raise FolderManifestError(BAD_SHAPE)
        if not isinstance(entry.sha256, str) or not _HEX_DIGEST.fullmatch(entry.sha256):
            raise FolderManifestError(BAD_SHAPE)
        total += entry.size
        if limits is not None and limits.max_file_bytes is not None and entry.size > limits.max_file_bytes:
            raise FolderManifestError(OVER_LIMIT)
    if limits is None:
        return
    if limits.max_entries is not None and len(entries) > limits.max_entries:
        raise FolderManifestError(OVER_LIMIT)
    if limits.max_total_bytes is not None and total > limits.max_total_bytes:
        raise FolderManifestError(OVER_LIMIT)


def _check_omitted(omitted: object, *, exact: bool) -> dict[str, int]:
    if not isinstance(omitted, Mapping):
        raise FolderManifestError(BAD_SHAPE)
    unknown = set(omitted) - set(OMITTED_KINDS)
    missing = set(OMITTED_KINDS) - set(omitted)
    if unknown or (exact and missing):
        raise FolderManifestError(BAD_SHAPE)
    counts = {kind: omitted.get(kind, 0) for kind in OMITTED_KINDS}
    for count in counts.values():
        if type(count) is not int or count < 0:
            raise FolderManifestError(BAD_SHAPE)
    return counts


def _canonical(entries: Sequence[FolderEntry], omitted: Mapping[str, int]) -> bytes:
    listed: list[dict[str, object]] = []
    for entry in entries:
        if entry.kind == KIND_FILE:
            listed.append({"h": entry.sha256, "p": entry.path, "s": entry.size, "t": KIND_FILE})
        else:
            listed.append({"p": entry.path, "t": KIND_DIRECTORY})
    document = {"entries": listed, "omitted": dict(omitted), "v": VERSION}
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
