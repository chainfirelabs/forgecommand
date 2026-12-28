"""FC-REPO-ADD-LIVE S3 and S7: judge a checkout's ``.git`` layout and ``.git/config`` WITHOUT running Git, and fingerprint it.

``repo add`` (the command line's ``build`` and the running controller's ``build_live``) runs Git inside a folder an operator names.  A hostile checkout can make that Git
run its own programs (a ``core.fsmonitor``, a ``filter`` or ``merge`` driver, an ``include`` that pulls in another file, a gitfile that points at metadata elsewhere).  So the
layout and the configuration are read here, in Python, before any Git call, and anything this reader does not fully understand is refused (it fails closed).

The configuration syntax follows Git's own reader (``config.c``): sections ``[a]``, ``[a "Sub"]`` and the older ``[a.sub]``, case-insensitive section and key names, quoted
values, the escapes ``\\n \\t \\b \\\\ \\"``, a trailing ``\\`` that continues the line, and ``;``/``#`` comments.  Only the key names are used; values are never run or followed.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from . import model_change as mc
from .config_refusals import REFUSED_KEYS, REFUSED_LAST_PARTS, REFUSED_SECTIONS, refused_config_names, refused_key  # noqa: F401 - the one matcher, shared with gitops

MAX_CONFIG_BYTES = 1024 * 1024
CODE = "CHECKOUT_LAYOUT"
SCHEME_CODE = "REMOTE_SCHEME"
CHANGED_CODE = "CHECKOUT_CHANGED"

def _no(what: str, why: str, nxt: str, code: str = CODE) -> mc.ModelChangeRefusal:
    return mc.refuse(code, what, why, nxt)


class ConfigSyntax(ValueError):
    """The configuration has a line this reader cannot fully parse (the refusal says which line).  ``line`` and ``category`` (one of ``SYNTAX_CATEGORIES``) are all a refusal may show: never the text of the line or a value."""

    def __init__(self, message: str, line: int | None = None, category: str = "a line this reader does not understand") -> None:
        super().__init__(message)
        self.line = line
        self.category = category


SYNTAX_CATEGORIES = ("a section header", "a setting", "a quoted value", "a character or escape that is not allowed", "a line this reader does not understand")


def syntax_where(exc: BaseException) -> str:
    """F7r15: where a configuration failed to parse, as the line number and the category only (no parser text, no value)."""
    line = getattr(exc, "line", None)
    category = getattr(exc, "category", None)
    if category not in SYNTAX_CATEGORIES:
        category = SYNTAX_CATEGORIES[-1]
    return f"{category} on line {line}" if isinstance(line, int) and not isinstance(line, bool) and line > 0 else str(category)


def _category(message: str) -> str:
    if "header" in message or "subsection" in message:
        return SYNTAX_CATEGORIES[0]
    if "before any section" in message:
        return SYNTAX_CATEGORIES[1]
    if "quoted" in message:
        return SYNTAX_CATEGORIES[2]
    if "backslash" in message or "character" in message or "carriage" in message:
        return SYNTAX_CATEGORIES[3]
    return SYNTAX_CATEGORIES[4]


def parse_config_keys(text: str) -> list[str]:
    """The lower-cased key names (``section.subsection.name``) of a Git configuration, in order.  Raises ``ConfigSyntax`` for anything it cannot parse."""
    return [key for key, _value in _parse_config(text)]


def parse_config_values(text: str) -> dict[str, str]:
    """The last value of each key (a name alone is ``"true"``), keyed by the lower-cased name.  Raises ``ConfigSyntax`` as ``parse_config_keys`` does."""
    return {key: value for key, value in _parse_config(text)}


def _parse_config(text: str) -> list[tuple[str, str]]:
    if "\0" in text:
        raise ConfigSyntax("line 1: a NUL character", 1, SYNTAX_CATEGORIES[3])
    if "\r" in text.replace("\r\n", ""):
        raise ConfigSyntax("a carriage return that is not part of a line ending", None, SYNTAX_CATEGORIES[3])
    text = text.replace("\r\n", "\n")
    if not text.endswith("\n"):
        text += "\n"
    position = 0
    line = 1
    keys: list[tuple[str, str]] = []
    base: str | None = None

    def fail(message: str) -> ConfigSyntax:
        return ConfigSyntax(f"line {line}: {message}", line, _category(message))

    def keychar(char: str) -> bool:
        return char.isascii() and (char.isalnum() or char == "-")

    while position < len(text):
        char = text[position]
        if char == "\n":
            line += 1
            position += 1
        elif char in " \t":
            position += 1
        elif char in ";#":
            while text[position] != "\n":
                position += 1
        elif char == "[":
            position += 1
            name = ""
            while True:
                char = text[position] if position < len(text) else ""
                if char == "":
                    raise fail("a section header that is not closed")
                position += 1
                if char == "]":
                    break
                if char in " \t":
                    while position < len(text) and text[position] in " \t":
                        position += 1
                    if position >= len(text) or text[position] != '"':
                        raise fail("a section header that is not [name] or [name \"subsection\"]")
                    position += 1
                    sub = ""
                    while True:
                        if position >= len(text) or text[position] == "\n":
                            raise fail("a subsection name that is not closed")
                        char = text[position]
                        position += 1
                        if char == '"':
                            break
                        if char == "\\":
                            if position >= len(text) or text[position] == "\n":
                                raise fail("a subsection name that is not closed")
                            char = text[position]
                            position += 1
                        sub += char
                    if position >= len(text) or text[position] != "]":
                        raise fail("a section header that is not closed after the subsection")
                    position += 1
                    name += "." + sub
                    break
                if not (keychar(char) or char == "."):
                    raise fail("a character that is not allowed in a section name")
                name += char.lower()
            if not name or name.startswith("."):
                raise fail("a section header with no name")
            base = name.lower()
        elif char.isascii() and char.isalpha():
            if base is None:
                raise fail("a setting before any section header")
            start = position
            while position < len(text) and keychar(text[position]):
                position += 1
            key = text[start:position].lower()
            while position < len(text) and text[position] in " \t":
                position += 1
            value = "true"
            if text[position] == "\n":
                pass                                  # a name alone: the value true
            elif text[position] == "=":
                position += 1
                quoted = commented = False
                value = ""
                while True:
                    char = text[position]
                    position += 1
                    if char == "\n":
                        value = value if quoted else value.rstrip(" \t")
                        if quoted:
                            raise fail("a quoted value that is not closed")
                        line += 1
                        break
                    if commented:
                        continue
                    if char in " \t" and not quoted and not value:
                        continue
                    if char in ";#" and not quoted:
                        commented = True
                        continue
                    if char == "\\":
                        escaped = text[position]
                        position += 1
                        if escaped == "\n":
                            line += 1
                        elif escaped not in "tbn\\\"":
                            raise fail("a backslash that is not one of the escapes Git knows")
                        else:
                            value += {"t": "\t", "b": "\b", "n": "\n"}.get(escaped, escaped)
                    elif char == '"':
                        quoted = not quoted
                    else:
                        value += char
            else:
                raise fail("a line that is not a section header, a setting or a comment")
            keys.append((f"{base}.{key}", value))
        else:
            raise fail("a line that is not a section header, a setting or a comment")
    return keys


@dataclass(frozen=True)
class Layout:
    """What was read about one checkout: the folder's and the ``.git`` folder's identity and the sha256 of the configuration's bytes (the bytes the check judged)."""
    checkout: tuple[int, int]
    git_dir: tuple[int, int]
    config_sha256: str

    def binding(self) -> dict[str, object]:
        return {"checkout_dev_ino": list(self.checkout), "git_dir_dev_ino": list(self.git_dir), "git_config_sha256": self.config_sha256}


def _config_bytes(git_dir: Path) -> bytes:
    path = git_dir / "config"
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise _no(f"{path} could not be opened as a plain file ({exc.strerror or type(exc).__name__}).", "Git's settings can name programs to run, so they are read and judged before Git is used.",
                  "check that the checkout is a normal clone with a real .git/config file.") from None
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise _no(f"{path} is not a regular file.", "Git's settings can name programs to run, so they are read and judged before Git is used.", "use a normal clone with a real .git/config file.")
        data = b""
        while len(data) <= MAX_CONFIG_BYTES:
            chunk = os.read(descriptor, MAX_CONFIG_BYTES + 1 - len(data))
            if not chunk:
                break
            data += chunk
    finally:
        os.close(descriptor)
    if len(data) > MAX_CONFIG_BYTES:
        raise _no(f"{path} is larger than {MAX_CONFIG_BYTES // 1024} KiB.", "A settings file that large is not a normal clone's, and it is read before Git is used.", "inspect it, remove what does not belong, then run this again.")
    return data


def check_remote_urls(checkout: Path) -> None:
    """Judge every ``remote.*.url`` and ``remote.*.pushurl`` in ``.git/config`` with ``check_remote_scheme``, reading the file in Python so no Git runs first.

    A remote that is not an https://, ssh:// or user@host:path address (``ext::`` runs a program; a promisor remote is fetched from on demand) is refused before Git touches the checkout."""
    if not (checkout / ".git" / "config").is_file():
        return                                        # not a plain clone: the layout check (registration) or Git itself says so
    data = _config_bytes(checkout / ".git")
    try:
        entries = _parse_config(data.decode("utf-8"))
    except (ConfigSyntax, UnicodeDecodeError):
        return                                        # check_checkout reports an unreadable configuration in its own words
    for key, value in entries:
        parts = key.split(".")
        if parts[0] == "remote" and len(parts) > 2 and parts[-1] in ("url", "pushurl"):
            check_remote_scheme(value)


def check_checkout(checkout: Path) -> Layout:
    """Judge ``checkout`` (an absolute path) without running Git.  Raises a plain-words ``CHECKOUT_LAYOUT`` refusal; returns the identity read."""
    try:
        top = checkout.lstat()
    except OSError as exc:
        raise _no(f"{checkout} could not be read ({exc.strerror or type(exc).__name__}).", "Only an existing folder can be registered.", "check the path.") from None
    git_dir = checkout / ".git"
    try:
        inner = git_dir.lstat()
    except FileNotFoundError:
        raise _no(f"{git_dir} does not exist.", "The folder is not the top of a Git clone, so ForgeCommand cannot tell what work there would change.", "give the folder that holds the .git directory.") from None
    except OSError as exc:
        raise _no(f"{git_dir} could not be read ({exc.strerror or type(exc).__name__}).", "The layout of the clone must be checked before Git is used.", "check the folder's permissions.") from None
    if stat.S_ISLNK(inner.st_mode):
        raise _no(f"{git_dir} is a symbolic link.", "A link can be pointed at another folder after it was checked.", "give a checkout whose .git is a real directory.")
    if not stat.S_ISDIR(inner.st_mode):
        raise _no(f"{git_dir} is a file (a linked work tree or a separate Git directory).", "Its real metadata lives elsewhere and cannot be judged here; work trees are not supported yet.", "register a normal clone whose .git is a directory.")
    for relative, what in (("commondir", "shares its metadata with another clone"), ("objects/info/alternates", "borrows objects from another folder"), ("config.worktree", "keeps a second settings file that Git can read")):
        if os.path.lexists(git_dir / relative):
            raise _no(f"{git_dir / relative} exists, so this checkout {what}.", "Its history and settings would depend on a folder that is not the one being registered.", "register a self-contained clone (git clone without --shared or --reference).")
    data = _config_bytes(git_dir)
    try:
        keys = parse_config_keys(data.decode("utf-8"))
    except (ConfigSyntax, UnicodeDecodeError) as exc:
        raise _no(f"{git_dir / 'config'} could not be read safely ({syntax_where(exc)}).", "ForgeCommand reads it without running Git and registers nothing it does not fully understand.", "inspect the file and remove or fix the line, then run this again.") from None
    for key in refused_config_names(keys)[:1]:
        reason = refused_key(key)
        if reason is not None:
            raise _no(f"{git_dir / 'config'} is refused: {reason}.", "Git would run that program, or read that file, with the controller's own rights.", "remove the setting from .git/config (git config --unset), or register a clean clone.")
    return Layout((top.st_dev, top.st_ino), (inner.st_dev, inner.st_ino), hashlib.sha256(data).hexdigest())


def confirm_unchanged(checkout: Path, layout: Layout) -> None:
    """After Git ran: the folder, ``.git`` and the settings are still what ``check_checkout`` judged (closes the gap while Git ran)."""
    try:
        again = check_checkout(checkout)
    except mc.ModelChangeRefusal:
        again = None
    if again != layout:
        raise _no(f"{checkout} changed while it was being read.", "What was judged is no longer what Git read.", "run this again once nothing is changing the checkout.", CHANGED_CODE)


_SCP = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9._-]*:(?!//)(?!-)\S+")
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def redact_remote(text: str) -> str:
    """The remote address with everything before its last ``@`` hidden (the sign-in part of ``https://user:secret@host/...``), so a refusal never prints a secret."""
    match = re.match(r"([A-Za-z][A-Za-z0-9+.-]*://)?(.*)@", text, re.DOTALL)
    if match is None:
        return text
    return (match.group(1) or "") + "***@" + text[match.end():]


def _sign_in_in(text: str) -> bool:
    """True when an https:// or ssh:// address carries a password or any https sign-in part (read as strictly as can be: a stray ``@`` anywhere counts)."""
    https = text.startswith("https://")
    if "@" not in text:
        return False
    if https:
        return True                                   # a token or a name:password in the address is never registered: it would be stored in the registry and shown in listings
    netloc = text[len("ssh://"):].split("/", 1)[0]
    if text.count("@") != 1 or "@" not in netloc:
        return True                                   # an "@" outside the host part (or a second one) hides what is in front of it
    return ":" in netloc.rsplit("@", 1)[0]            # ssh://user@host is a login name; ssh://user:secret@host is a password


def check_remote_scheme(remote_url: str) -> None:
    """Only ``https://``, ``ssh://`` and scp-like ``user@host:path`` addresses are registered (``file://``, a local path, ``ext::``, ``git://`` and ``http://`` are not).

    An https address with any sign-in part (``https://user@host``, ``https://user:secret@host``) and an ssh address with a password are refused too, and the refusal shows the address with that part hidden."""
    text = remote_url.strip()
    ok = False
    if text == remote_url and text and text.isprintable() and " " not in text:
        if text.startswith(("https://", "ssh://")):
            try:
                parsed = urlparse(text)
                host = parsed.hostname or ""
                parsed.port                          # noqa: B018 - an address whose port part is not a number is not understood
            except ValueError:
                host = ""
            ok = bool(_HOST.fullmatch(host))
        else:
            ok = bool(_SCP.fullmatch(text))
    if ok and text.startswith(("https://", "ssh://")) and _sign_in_in(text):
        raise _no(f"The remote address {redact_remote(text)[:200]!r} carries a password or sign-in part (shown here with it hidden).",
                  "It would be stored in the registry and shown in listings and records, and a secret kept there is not protected.",
                  "remove the secret from the remote (git remote set-url origin https://host/path), use an ssh key or a credential profile instead, then run this again.", SCHEME_CODE)
    if not ok:
        raise _no(f"The remote address {redact_remote(remote_url)[:200]!r} is not an https://, ssh:// or user@host:path address.", "Other kinds (a local path, file://, ext::, git://, http://) can read local files, run programs or send work unprotected.",
                  "point the remote at its https:// or ssh address (git remote set-url origin ...), then run this again.", SCHEME_CODE)
