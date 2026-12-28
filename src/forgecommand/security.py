from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Finding:
    path: str
    rule: str
    line: int


PATTERNS = {
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "github-token": re.compile(r"\b(?:ghp|github_pat)_[A-Za-z0-9_]{20,}\b"),
    "gitlab-token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    "aws-access-key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
}


# Value patterns redacted anywhere inside display strings.  Order matters: the
# multi-line and header forms run before the bare-token forms.  ``\1`` keeps a
# URL scheme so the shape of the reference stays readable.
REDACTION_MARKER = "[redacted]"
_AWS_SECRET = r"(?<![A-Za-z0-9/+=])(?![0-9a-f]{40}(?![A-Za-z0-9/+=]))[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])"
_VALUE_REDACTIONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.DOTALL), REDACTION_MARKER),
    (re.compile(r"(?i)\bauthorization\b[\"']?\s*[:=]\s*[\"']?(?:(?:bearer|basic|token)\s+)?[^\s\"',;]+"), REDACTION_MARKER),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"), REDACTION_MARKER),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"), REDACTION_MARKER),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), REDACTION_MARKER),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), REDACTION_MARKER),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"), REDACTION_MARKER),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{8,}"), REDACTION_MARKER),
    # A bare AWS secret access key (40 base64 characters) is redacted only beside its key id, before or after it (a CSV row, a pasted pair):
    # a bare 40-character rule would hide every commit SHA, so an all-lower-case hexadecimal value never counts.
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b(?P<gap>[\s\S]{1,120}?)" + _AWS_SECRET), REDACTION_MARKER + r"\g<gap>" + REDACTION_MARKER),
    (re.compile(_AWS_SECRET + r"(?P<gap>[\s\S]{1,120}?)\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTION_MARKER + r"\g<gap>" + REDACTION_MARKER),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTION_MARKER),
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"), REDACTION_MARKER),
    (re.compile(r"\bfct1\.[0-9a-fA-F]{16}\.[0-9a-fA-F]+"), REDACTION_MARKER),
    (re.compile(r"\bfcs1\.[0-9a-fA-F]{16}\.[0-9a-fA-F]+"), REDACTION_MARKER),
    (re.compile(r"\bfcw1\.[A-Za-z0-9]{6}\.[A-Za-z0-9_-]{16,}\.[0-9a-fA-F]{64}"), REDACTION_MARKER),
    (re.compile(r"(?i)\botpauth://\S+"), REDACTION_MARKER),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"), REDACTION_MARKER),
    (re.compile(r"\bhf_[A-Za-z0-9]{20,}"), REDACTION_MARKER),
    (re.compile(r"\bnpm_[A-Za-z0-9]{30,}"), REDACTION_MARKER),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"), REDACTION_MARKER),
    (re.compile(r"\bya29\.[A-Za-z0-9._-]{20,}"), REDACTION_MARKER),
    (re.compile(r"\bgl(?:rt|dt|ptt|soat|cbt)-[A-Za-z0-9_-]{20,}"), REDACTION_MARKER),
    (re.compile(r"\bhv[sbr]\.[A-Za-z0-9_-]{20,}"), REDACTION_MARKER),
    (re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"), REDACTION_MARKER),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}"), REDACTION_MARKER),
    (re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{20,}"), REDACTION_MARKER),
    (re.compile(r"(?i)\bhttps://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]+"), REDACTION_MARKER),
    (re.compile(r"(?i)\bhttps://(?:discord|discordapp)\.com/api/webhooks/[0-9]+/[A-Za-z0-9._-]+"), REDACTION_MARKER),
    # The scheme must start at the beginning of its run of scheme characters.  Without that lookbehind every interior boundary of a long
    # ``a.b-a.b-`` run restarts the scan, which is quadratic on adversarial text; with it each run is scanned once.
    (re.compile(r"(?i)(?<![a-z0-9+.-])([0-9+.-]*[a-z][a-z0-9+.-]*://)[^/\s@:]*:[^/\s]*@"), r"\1" + REDACTION_MARKER + "@"),
    # A URL whose user part is a long token with no password (``https://TOKEN@host``); a short user name such as ``git@`` stays.
    (re.compile(r"(?i)(?<![a-z0-9+.-])([0-9+.-]*[a-z][a-z0-9+.-]*://)[A-Za-z0-9._~%-]{16,}@"), r"\1" + REDACTION_MARKER + "@"),
)

# Every value-shaped secret form, for callers that must decide "does this file look like it holds a secret" (backups).
SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(pattern for pattern, _ in _VALUE_REDACTIONS)

# --- sensitive key vocabulary (shared by dict-key redaction and ``key=value`` text redaction) -------------------------
# Fragments matched anywhere in the lower-cased alphanumeric key.
SENSITIVE_KEY_FRAGMENTS = (
    "apikey", "accesskey", "secret", "password", "passwd", "authorization",
    "cookie", "bearer", "privatekey", "credential", "environment",
    "passphrase", "signingkey", "sshkey", "hmackey", "encryptionkey",
    "setupcode", "authenticatorkey", "authenticatoruri", "totp", "accountkey", "requirepass", "masterauth",
)
# Ambiguous words match only as a whole word (``author`` and ``authority`` are
# not ``auth``; ``tokens_input`` is a count, not a token; ``footprint`` is not ``otp``).
_SENSITIVE_WORDS = frozenset({"token", "auth", "oauth", "session", "dsn", "otp"})
# Short words that name a secret only when they hold a text value (``{"pass": true}`` is a test result, ``pass=hunter2`` a password).
SHORT_SECRET_WORDS = frozenset({"pass", "pwd", "pin", "sig", "signature"})
# A trailing word that marks an identifier, hash or count rather than the
# secret itself (``token_digest``, ``session_id``); password keys are
# handled before this exemption.
_IDENTIFIER_SUFFIXES = frozenset({"digest", "sha256", "hash", "fingerprint", "id", "count", "length", "limit"})
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")


def sensitive_key(value: Any, *, in_text: bool = False) -> bool:
    """Does this key name hold a secret?  ``in_text`` drops block names (``environment``) that are only secret as a dict."""
    words = [word.lower() for word in _WORD.findall(str(value))]
    normalized = "".join(character for character in str(value).lower() if character.isalnum())
    if any(fragment in normalized for fragment in ("password", "passwd", "secretid", "clientsecret")):
        return True      # (a client secret, and the secret id some providers pair with it, are secrets even though the key ends in "id")
    if (words and words[-1] in _IDENTIFIER_SUFFIXES) or normalized.endswith("sha256"):
        return False
    if any(fragment in normalized for fragment in SENSITIVE_KEY_FRAGMENTS if not (in_text and fragment == "environment")):
        return True
    if any(word in _SENSITIVE_WORDS for word in words):
        return True
    # Run-together forms such as ``authtoken`` or ``sessiontoken``.
    return normalized.endswith(("token", "session"))


def short_secret_key(value: Any) -> bool:
    """A key ending in a short secret word (``DB_PASS``, ``MYSQL_PWD``, ``pin``, ``sig``); judged only together with a text value."""
    words = [word.lower() for word in _WORD.findall(str(value))]
    return bool(words) and words[-1] in SHORT_SECRET_WORDS


_SECRET_SHAPE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")


def secret_shaped(value: str) -> bool:
    """Does a value look like key material (long hex, or long base64 with mixed letters and digits, or padded base64)?"""
    text = value.strip("\"'")
    text = text[len("base64:"):] if text.lower().startswith("base64:") else text
    if not _SECRET_SHAPE.fullmatch(text):
        return False
    if re.fullmatch(r"[0-9a-fA-F]{32,}", text):
        return True
    return text.endswith("=") or (any(c.isupper() for c in text) and any(c.islower() for c in text) and any(c.isdigit() for c in text))


def key_material_key(value: Any) -> bool:
    """A key named ``..._KEY`` or ``...-key-data``: a secret when its value is key-shaped (``primary_key=True``, ``sort key=name`` are not)."""
    words = [word.lower() for word in _WORD.findall(str(value))]
    return bool(words) and (words[-1] == "key" or words[-2:] == ["key", "data"])


def value_is_secret(key: Any, value: str, *, in_text: bool = False) -> bool:
    """Does ``key`` with this text ``value`` hold a secret?  The key vocabulary, plus the short words and key-material names that need the value.
    In running text a short word needs a value with a digit or symbol that is not an upper-case placeholder (``DB_PASS=hunter2``), so prose such
    as ``pin: a file`` and ``pin:SHA256`` is kept."""
    if sensitive_key(key, in_text=True):
        return True
    bare = value.strip("\"'")
    if short_secret_key(key):
        if in_text and (bare.isalpha() or (re.fullmatch(r"[A-Z0-9_]+", bare) is not None and not bare.isdigit())):
            return False    # (prose, or an upper-case placeholder such as ``pin:SHA256``)
        return bool(bare) and bare.lower() not in ("true", "false", "null", "none")
    return key_material_key(key) and secret_shaped(value)


# Command-line flags whose next word is the secret (``--password VALUE``), and ``-u user:password`` (curl and friends).
_FLAG_SECRET_WORDS = frozenset({"password", "passwd", "pass", "pwd", "token", "secret", "passphrase"})


def secret_flag(flag: str) -> bool:
    """Is ``flag`` (``--password``, ``--api-key``, ``--auth-token``) one whose following argument is a secret?  ``--token-file PATH`` is not."""
    if not flag.startswith("-") or "=" in flag:
        return False
    words = [word.lower() for word in _WORD.findall(flag)]
    normalized = "".join(words)
    return bool(words) and (words[-1] in _FLAG_SECRET_WORDS or normalized.endswith(("apikey", "accesskey", "authtoken", "clientsecret")))


_FLAG_SPACE = re.compile(r"""(?<![\w-])(?P<flag>--?[A-Za-z][A-Za-z0-9_-]*)(?P<space>[ \t]+)(?P<value>"[^"\n]*"|'[^'\n]*'|(?!-)[^\s"']+)""")
# netrc (``machine HOST login USER password VALUE``, or ``password VALUE`` on a line of its own) and redis (``requirepass VALUE``).
_NETRC_LINE = re.compile(r"(?im)^(?P<pre>[ \t]*(?:machine|default)\b[^\n]*?\b(?:password|passwd)[ \t]+)(?P<value>\S+)")
_LONE_SECRET_LINE = re.compile(r"(?im)^(?P<pre>[ \t]*(?:password|passwd|requirepass|masterauth)[ \t]+)(?P<value>\S+)(?P<post>[ \t]*)$")


_REFERENCE_PREFIXES = ("<", "$", "{", "file:", "env:")
# ``-p`` takes a password only for the tools that use it so: ``sshpass -p VALUE`` (or ``-pVALUE``) and the MySQL/MariaDB clients' attached
# ``-pVALUE`` (their ``-p NAME`` with a space is a database name).  ``-p`` is not a secret flag in general: ``ssh -p 22``, ``mkdir -p``, ``docker -p 8080:80``.
_P_VALUE = r"""(?P<value>"[^"\n]*"|'[^'\n]*'|[^\s"']+)"""
_P_PASSWORD = re.compile(r"(?<![\w-])(?P<pre>(?:sshpass\b[^\n|;&]{0,300}?(?<![\w-])-p[ \t]*|(?:mysql(?:dump|admin|import|show|check)?|mariadb(?:-dump|-admin)?)\b[^\n|;&]{0,300}?(?<![\w-])-p))" + _P_VALUE)


def _redact_flag_forms(value: str) -> str:
    def flag(match: re.Match[str]) -> str:
        name, given = match.group("flag"), match.group("value")
        if given.strip("\"'").startswith(_REFERENCE_PREFIXES):
            return match.group(0)      # a reference to where the secret is (``--secret "file:/run/x"``, ``--password "$DB_PASS"``), not the secret
        if secret_flag(name):
            return f"{name}{match.group('space')}{REDACTION_MARKER}"
        if name in ("-u", "--user") and ":" in given and "://" not in given:
            return f"{name}{match.group('space')}{given.split(':', 1)[0]}:{REDACTION_MARKER}"
        return match.group(0)
    value = _FLAG_SPACE.sub(flag, value)
    value = _P_PASSWORD.sub(lambda match: match.group(0) if match.group("value").strip("\"'").startswith(_REFERENCE_PREFIXES) else match.group("pre") + REDACTION_MARKER, value)
    value = _NETRC_LINE.sub(lambda match: match.group("pre") + REDACTION_MARKER, value)
    return _LONE_SECRET_LINE.sub(lambda match: match.group("pre") + REDACTION_MARKER + match.group("post"), value)


# ``key=value``, ``key: value``, ``"key": "value"`` and ``?key=value&...``: the key is judged by the vocabulary above, the
# value is replaced.  Cookie-like keys consume the rest of the line because their values contain ``;`` and ``=``.
# A key may start with ``-``/``--`` (a command-line flag) or ``_`` (``_authToken`` in an npm configuration).
_KEY_SEP = re.compile(r"""(?<![A-Za-z0-9_.-])(?P<key>["']?(?:--?|_)?[A-Za-z][A-Za-z0-9_.-]*["']?)(?P<sep>\s*[:=]\s*)""")
_VALUE = re.compile(r"""\"[^"\n]*"|'[^'\n]*'|[^\s,;&"'<>\[\]{}]+""")
_COOKIE_VALUE = re.compile(r"""(?i)(?<![A-Za-z0-9_.-])(?P<key>["']?[A-Za-z0-9_.-]*cookie[A-Za-z0-9_.-]*["']?)(?P<sep>\s*:\s*)(?P<value>[^\n]+)""")


def _redact_key_values(value: str, accept: Any = None) -> str:
    """Replace the value of every secret-naming key.  ``accept(value_text)``, when given, decides whether a found value counts (the scans skip code references)."""
    value = _COOKIE_VALUE.sub(lambda match: f"{match.group('key')}{match.group('sep')}{REDACTION_MARKER}", value)
    out: list[str] = []
    position = 0
    cursor = 0
    while True:
        match = _KEY_SEP.search(value, position)
        if match is None:
            break
        # Resume right after the separator, never after a non-sensitive value, so ``url=http://h/?token=x`` still
        # reaches the nested ``token=`` key.
        position = match.end()
        key = match.group("key").strip("\"'")
        if not (sensitive_key(key, in_text=True) or short_secret_key(key) or key_material_key(key)):
            continue    # (judge the key before reading its value: reading every value first is quadratic on a long run of ``u:u:u:``)
        found = _VALUE.match(value, match.end())
        if found is None or found.group(0).startswith("//"):
            continue
        if not value_is_secret(key, found.group(0), in_text=True) or (accept is not None and not accept(found.group(0))):
            continue
        out.append(value[cursor:match.end()])
        out.append(REDACTION_MARKER)
        cursor = position = found.end()
    out.append(value[cursor:])
    return "".join(out)


def _redact_value_forms(value: str) -> str:
    for pattern, replacement in _VALUE_REDACTIONS:
        value = pattern.sub(replacement, value)
    for pattern in PATTERNS.values():
        value = pattern.sub(REDACTION_MARKER, value)
    return _redact_flag_forms(value)


def redact_text(value: str) -> str:
    """Redact every known secret form in ``value``; never truncates.  Best effort: a secret in a form no rule knows is kept."""
    return _redact_key_values(_redact_value_forms(value))


# A key-scoped hex rule: a long hex value is a secret only when a key word names it.  A bare hex rule would flag every commit SHA and digest, so there is none.
_HEX_SECRET = re.compile(r"(?i)\b[a-z0-9_-]*(?:key|token|secret|password|passwd)[\"']?\s*[:=]\s*[\"']?[0-9a-f]{32,}")
# Forms with a distinctive prefix, matched with no leading word boundary, on a copy of the text with all whitespace removed: a token split across lines or spaces is whole again there.
# (Deliberately few and prefix-led: with the spaces gone, loose patterns such as ``sk-`` would match ordinary prose.)
_SPLIT_TOLERANT = (
    *(re.compile(known.pattern.removeprefix(r"\b")) for known in SECRET_VALUE_PATTERNS if "_pat_" in known.pattern), re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"), re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"), re.compile(r"xox[abposr]-[A-Za-z0-9-]{8,}"),
    re.compile(r"-----BEGIN[A-Z0-9]*PRIVATEKEY-----"),
)


def _normalised(text: str) -> str:
    """NFKC (fullwidth and other compatibility forms become plain letters) with the invisible format characters (Unicode category Cf: zero-width spaces and joiners, soft hyphens,
    direction marks) removed.  Limit: NFKC does not map a lookalike letter from another alphabet (a Cyrillic ``a`` for a Latin one) to the Latin letter, so such a spelling of a key
    word is not recognised; a token with a distinctive prefix, which is what usually matters, is matched on its own characters."""
    return "".join(character for character in unicodedata.normalize("NFKC", text) if unicodedata.category(character) != "Cf")


def _looks_secret_as_is(text: str) -> bool:
    return any(pattern.search(text) for pattern in PATTERNS.values()) or _HEX_SECRET.search(text) is not None or redact_text(text) != text


def looks_secret(text: str) -> bool:
    """Does this string look like a secret (a private key, a token, a password or a ``key=value`` credential)?  The same patterns the document scan uses, applied to the text as given,
    to a normalised copy (compatibility forms folded, invisible characters removed), and, for the few prefix-led token forms, to a copy with all whitespace removed."""
    if _looks_secret_as_is(text):
        return True
    normal = _normalised(text)
    if normal != text and _looks_secret_as_is(normal):
        return True
    squeezed = "".join(normal.split())
    return any(pattern.search(squeezed) for pattern in _SPLIT_TOLERANT)


# --- the public-safety hostname rule ---------------------------------------------------------------------------------
# A host name under the reserved ``.internal`` suffix (``db.corp.internal``) leaks a private network's layout when published.  Code that merely says
# ``internal`` (``from pkg.internal import x``, ``self.internal = 1``, ``obj.internal.value``) is not a host name, and the well-known names a container
# runtime or cloud provides are public knowledge.  The rule is a public-safety check, not a secret rule: it never rewrites displayed text.
_INTERNAL_HOST = re.compile(r"(?<![\w.-])(?P<host>(?:[a-z0-9-]+\.)+internal)(?![\w-])(?!\.\w)")
WELL_KNOWN_INTERNAL_HOSTS = frozenset({
    "host.docker.internal", "gateway.docker.internal", "kubernetes.docker.internal", "host.containers.internal", "host.lima.internal",
    "metadata.google.internal",
})
_CODE_LINE = re.compile(r"^[+\- ]?\s*(?:import|from|package|using|use|require|export)\b")
_SINGLE_LABEL_CONTEXT = re.compile(r"""(?:["'/@]|[:=]\s*)$""")


def internal_hostname(line: str) -> bool:
    """Does this line name a private ``.internal`` host?  A one-label name (``build.internal``) counts only in a value position (quoted, after ``//``, ``@``, ``:`` or ``=``)."""
    if _CODE_LINE.match(line):
        return False
    for match in _INTERNAL_HOST.finditer(line):
        host = match.group("host")
        if host in WELL_KNOWN_INTERNAL_HOSTS or re.match(r"\s*(?:=(?!=)|\()", line[match.end():]):
            continue
        if host.count(".") == 1 and not _SINGLE_LABEL_CONTEXT.search(line[:match.start()]):
            continue
        return True
    return False


# --- candidate and publication scans --------------------------------------------------------------------------------
_KEY_FILE_NAMES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"})
_KEY_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
_CODE_REFERENCE = re.compile(r"[A-Za-z_][A-Za-z_.]*(?:\(.*)?")


def _forbidden_file(relative: str) -> str | None:
    name = relative.replace("\\", "/").rsplit("/", 1)[-1]
    if name == ".env" or name.startswith(".env."):
        return "forbidden-env-file"
    if name in _KEY_FILE_NAMES or name.lower().endswith(_KEY_FILE_SUFFIXES):
        return "forbidden-key-file"
    return None


def _literal_value(text: str) -> bool:
    """Is an assigned value a literal (a candidate secret) rather than a reference in code (``getpass()``, ``os.environ``, ``${VAR}``, ``None``)?"""
    if text[:1] in ("'", '"'):
        inner = text[1:-1]
        return bool(inner) and not inner.startswith(("$", "{", "<", "%"))
    return not text.startswith(("$", "<", "%", "{")) and _CODE_REFERENCE.fullmatch(text) is None


def _line_rules(line: str, *, hostnames: bool) -> list[str]:
    """The rules a line of added text breaks: the token patterns, then any secret form the display redaction knows (as the document scan does),
    with assignments counted only when the value is a literal."""
    rules = [name for name, pattern in PATTERNS.items() if pattern.search(line)]
    if not rules:
        if _redact_value_forms(line) != line:
            rules.append("secret-value")
        elif _redact_key_values(line, accept=_literal_value) != line:
            rules.append("secret-assignment")
    if hostnames and internal_hostname(line):
        rules.append("internal-hostname")
    return rules


def scan_candidate_diff(changed_files: list[str], diff_text: str, *, hostnames: bool = False) -> list[Finding]:
    """Find secrets (and, with ``hostnames``, private ``.internal`` host names) in controller-generated diff evidence.

    The caller supplies text produced from exact controller-owned commit IDs;
    this helper never reads a mutable worktree or any file outside the diff.
    The token patterns apply to every line; the wider rules apply to added lines only, so removing a secret is never refused.
    """
    findings: list[Finding] = []
    for relative in changed_files:
        rule = _forbidden_file(relative)
        if rule:
            findings.append(Finding(relative, rule, 1))
    for number, line in enumerate(diff_text.splitlines(), 1):
        if line.startswith("+") and not line.startswith("+++ "):
            rules = _line_rules(line[1:], hostnames=hostnames)
        else:
            rules = [name for name, pattern in PATTERNS.items() if pattern.search(line)]
        findings.extend(Finding("candidate-diff", name, number) for name in rules)
    return findings


def scan_publication(root: Path, changed_files: list[str]) -> list[Finding]:
    """The public-safety scan of changed files' full text: secrets, private ``.internal`` host names, forbidden files and path escapes."""
    findings: list[Finding] = []
    for relative in changed_files:
        rule = _forbidden_file(relative)
        if rule:
            findings.append(Finding(relative, rule, 1))
            continue
        path = (root / relative).resolve()
        try:
            path.relative_to(root.resolve())
        except ValueError:
            findings.append(Finding(relative, "path-escape", 1))
            continue
        if not path.is_file() or path.stat().st_size > 2_000_000:
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            continue
        for number, line in enumerate(lines, 1):
            findings.extend(Finding(relative, name, number) for name in _line_rules(line, hostnames=True))
    return findings
