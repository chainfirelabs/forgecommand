"""The text of a word-processor file (.docx), read in a throw-away sandbox (FC-32.3).

A ``.docx`` is a ZIP archive of XML files, which makes it the one attachment that can be both hostile and compressed: a few kilobytes can claim gigabytes (a zip bomb), an archive can hold millions of
entries, an entry can be named like a path outside its folder, and an XML part can carry a document-type declaration whose entities expand into gigabytes (the "billion laughs").  The controller
therefore **never opens a .docx itself**.  ``extract_docx_text`` writes the bytes into a private temporary file and runs a small standard-library program (``SCRIPT``, below) as
``python3 -I -S`` inside the same kind of sandbox the PDF reader uses (``documents.extract_pdf_text``): no network, a read-only system, its own empty temporary folder, no capabilities, a
CPU limit, a memory limit, a file-size limit and a 20-second clock.  The only things that come back are an exit code and at most 2 MB of bytes.

What the program refuses (exit code 3, with a short code on standard output that is looked up in ``REFUSALS``; the program's own words are never shown):

* more than 2,000 archive entries, or entries that together claim more than 100 MB when unpacked (``too_many_entries``, ``too_large``);
* an entry that claims more than 150 times its stored size once it is over 1 MB (``bomb_ratio``);
* an entry name that is empty, absolute, has a drive letter, a backslash, a NUL, a ``..`` part, is longer than 255 characters, or appears twice (``unsafe_name``);
* an encrypted entry (``encrypted``) or a macro part, ``vbaProject.bin`` (``macros``);
* a main document part (``word/document.xml``) that is larger than 32 MB unpacked, is not UTF-8 text, nests deeper than 200 levels, or contains any ``<!DOCTYPE``, ``<!ENTITY``, ``<!ELEMENT`` or
  ``<!ATTLIST`` (``too_large``, ``encoding``, ``too_deep``, ``markup_declaration``).

A file that is not a word-processor package at all (no ``[Content_Types].xml`` and ``word/document.xml``, or not a ZIP) exits with code 4 (``not_docx``), and one with no text in it with code 5.  Only
``word/document.xml`` is read, and only its paragraphs, runs of text, tabs and line breaks: pictures, comments, headers, footnotes, fields and embedded files are not read.  The text is cut at 2 MB (the
cut is reported to the person) and control characters are removed.

Nothing here knows a product, vendor or model.  If the sandbox or ``python3`` is missing the file is still accepted, listed by name, and the reason is kept (``unavailable``).
"""
from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import tempfile
import threading

from .errors import ConductorError

DOCX_TEXT_TIMEOUT_SECONDS = 20
DOCX_TEXT_MAX_BYTES = 2 * 1024 * 1024
PYTHON = "/usr/bin/python3"
BWRAP, PRLIMIT = "/usr/bin/bwrap", "/usr/bin/prlimit"

# What each refusal code means, in words the person can act on (the sandbox program only ever names a code).
REFUSALS = {
    "too_many_entries": "it holds far more parts than a real document does",
    "too_large": "it would unpack to far more data than a real document does",
    "bomb_ratio": "one of its parts is packed to an extreme degree, which is how a decompression bomb is built",
    "unsafe_name": "one of its parts has a name that points outside the document",
    "encrypted": "it is password-protected or encrypted",
    "macros": "it contains macros",
    "markup_declaration": "its text part declares its own markup rules, which a real document does not",
    "encoding": "its text part is not plain UTF-8",
    "too_deep": "its text part is nested far deeper than a real document is",
    "not_docx": "it is not a word-processor (.docx) document",
}
UNKNOWN_REFUSAL = "it could not be checked safely"


class DocxRefused(ConductorError):
    """The file is a hostile or invalid package and was not accepted.  The message says what was wrong and what to do."""


# The program that runs inside the sandbox.  Standard library only; it reads /input.docx and writes the text to standard output.
SCRIPT = r'''
import io, re, sys, zipfile
from xml.etree import ElementTree as ET

MAX_ENTRIES = 2000
MAX_TOTAL = 100 * 1024 * 1024
MAX_XML = 32 * 1024 * 1024
MAX_RATIO = 150
RATIO_FLOOR = 1024 * 1024
MAX_DEPTH = 200
MAX_TEXT = 2 * 1024 * 1024
NAMESPACES = ("http://schemas.openxmlformats.org/wordprocessingml/2006/main", "http://purl.oclc.org/ooxml/wordprocessingml/main")


def stop(code, name):
    sys.stdout.write(name)
    sys.stdout.flush()
    sys.exit(code)


def refuse(name):
    stop(3, name)


try:
    archive = zipfile.ZipFile("/input.docx")
except Exception:
    stop(4, "not_docx")
infos = archive.infolist()
if len(infos) > MAX_ENTRIES:
    refuse("too_many_entries")
names = set()
total = 0
for info in infos:
    name = info.filename
    if (not name or len(name) > 255 or name.startswith("/") or "\\" in name or "\x00" in name or re.match(r"^[A-Za-z]:", name)
            or any(part == ".." for part in name.split("/")) or name in names):
        refuse("unsafe_name")
    names.add(name)
    if info.flag_bits & 0x1:
        refuse("encrypted")
    if name.lower().endswith("vbaproject.bin"):
        refuse("macros")
    total += info.file_size
    if total > MAX_TOTAL:
        refuse("too_large")
    if info.file_size > RATIO_FLOOR and info.file_size > MAX_RATIO * max(info.compress_size, 1):
        refuse("bomb_ratio")
if "[Content_Types].xml" not in names or "word/document.xml" not in names:
    stop(4, "not_docx")
part = archive.getinfo("word/document.xml")
if part.file_size > MAX_XML:
    refuse("too_large")
try:
    with archive.open(part) as handle:
        raw = handle.read(MAX_XML + 1)
except Exception:
    stop(5, "unreadable")
if len(raw) > MAX_XML:
    refuse("too_large")
if raw.startswith(b"\xef\xbb\xbf"):
    raw = raw[3:]
if b"\x00" in raw:
    refuse("encoding")
declaration = re.match(rb"<\?xml[^>]*\?>", raw[:512])
if declaration is not None:
    found = re.search(rb"encoding\s*=\s*[\"']([^\"']+)[\"']", declaration.group(0))
    if found is not None and found.group(1).lower() not in (b"utf-8", b"utf8", b"us-ascii", b"ascii"):
        refuse("encoding")
lowered = raw.lower()
if b"<!doctype" in lowered or b"<!entity" in lowered or b"<!element" in lowered or b"<!attlist" in lowered:
    refuse("markup_declaration")
pieces = []
size = 0
depth = 0
cut = False
try:
    for event, element in ET.iterparse(io.BytesIO(raw), events=("start", "end")):
        if event == "start":
            depth += 1
            if depth > MAX_DEPTH:
                refuse("too_deep")
            continue
        depth -= 1
        namespace, _, local = element.tag.rpartition("}")
        if namespace[1:] in NAMESPACES:
            if local == "t":
                piece = element.text or ""
            elif local == "tab":
                piece = "\t"
            elif local in ("br", "cr", "p"):
                piece = "\n"
            else:
                piece = ""
            if piece:
                pieces.append(piece)
                size += len(piece)
                if size > MAX_TEXT:
                    cut = True
                    break
        element.clear()
except ET.ParseError:
    stop(5, "unreadable")
text = "".join(ch for ch in "".join(pieces) if ch >= " " or ch in "\t\n")
text = re.sub(r"\n{3,}", "\n\n", text).strip()
if not text:
    stop(5, "no_text")
data = text.encode("utf-8")[:MAX_TEXT]
sys.stdout.buffer.write(data.decode("utf-8", errors="ignore").encode("utf-8"))
sys.stdout.flush()
sys.exit(0)
'''


def sandbox_available() -> bool:
    """True when the program and the sandbox it runs in are installed (the capability registry asks this without starting anything)."""
    return os.path.isfile(PYTHON) and os.path.isfile(BWRAP) and os.path.isfile(PRLIMIT)


def refusal_words(code: str) -> str:
    return REFUSALS.get(code, UNKNOWN_REFUSAL)


def extract_docx_text(data: bytes) -> tuple[str, bytes | None, str]:
    """(status, text, reason) for a .docx.  ``status`` is ``extracted``, ``failed`` or ``unavailable``; a hostile or invalid package raises ``DocxRefused``.

    The text part is read by ``SCRIPT`` in a throw-away sandbox (see the module text); the controller process never opens the archive."""
    if not sandbox_available():
        return "unavailable", None, "the sandbox the program must run in is not installed"
    directory = tempfile.mkdtemp(prefix="forgecommand-docx-")
    try:
        os.chmod(directory, 0o700)
        source = os.path.join(directory, "input.docx")
        descriptor = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        argv = [PRLIMIT, "--cpu=30", "--data=1073741824", f"--fsize={DOCX_TEXT_MAX_BYTES + 65536}", "--core=0", "--nofile=64", "--",
                BWRAP, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup", "--unshare-net",
                "--cap-drop", "ALL", "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "LC_ALL", "C.UTF-8",
                "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin",
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", source, "/input.docx", "--chdir", "/tmp",
                "--", PYTHON, "-I", "-S", "-c", SCRIPT]
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=directory, env={"PATH": "/usr/bin:/bin"},
                                   start_new_session=True)
        expired = threading.Event()

        def stop() -> None:
            expired.set()
            with contextlib.suppress(OSError):
                os.killpg(process.pid, signal.SIGKILL)
        timer = threading.Timer(DOCX_TEXT_TIMEOUT_SECONDS, stop)
        timer.start()
        try:
            output = process.stdout.read(DOCX_TEXT_MAX_BYTES + 1) if process.stdout else b""
            overflow = len(output) > DOCX_TEXT_MAX_BYTES
            if overflow:
                stop()
            process.wait()
        finally:
            timer.cancel()
            with contextlib.suppress(OSError):
                os.killpg(process.pid, signal.SIGKILL)
            if process.stdout:
                process.stdout.close()
        if expired.is_set() and not overflow:
            return "failed", None, "reading it took longer than 20 seconds"
        if overflow:      # (the program stops at 2 MB itself; more than that is a program that misbehaved)
            return "failed", None, "its text is larger than 2 MB"
        code = process.returncode
        if code == 3:
            raise DocxRefused(refusal_words(output[:40].decode("ascii", errors="ignore")))
        if code == 4:
            raise DocxRefused(refusal_words("not_docx"))
        if code == 5:
            named = output[:40].decode("ascii", errors="ignore")
            return "failed", None, ("it has no text in it (it may be made of pictures)" if named == "no_text" else "its text part could not be read (the file may be damaged)")
        if code != 0:
            return "failed", None, "the program could not read it (the file may be damaged)"
        text = output.decode("utf-8", errors="replace")
        text = "".join(ch for ch in text if ch >= " " or ch in "\t\n\r\f")
        if not text.strip():
            return "failed", None, "it has no text in it (it may be made of pictures)"
        reason = "only the first 2 MB of its text is kept" if len(output) >= DOCX_TEXT_MAX_BYTES - 4 else ""
        return "extracted", text.encode("utf-8"), reason
    except OSError:
        return "failed", None, "the program could not be run"
    finally:
        shutil.rmtree(directory, ignore_errors=True)
