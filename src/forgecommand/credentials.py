"""Passwords, setup codes, sign-in sessions and authenticator codes (Stage 17a.4, D-035).

What lives here

* **Passwords.**  12 to 256 characters, not the account name, not on the bundled list of common passwords.  Stored only as a salted ``scrypt`` hash with the
  parameters of that row (so the cost can grow without breaking old rows); compared in constant time.  Nobody, administrators included, can read or set another
  person's password: an administrator issues a one-time *setup code* and the person chooses the password.
* **Setup codes.**  One pending code per account (a new one replaces it), 24 hours, single use, stored only as a SHA-256 digest.  Shown once, as text and as a
  QR code of ``<dashboard address>/sign-in#setup=<code>``.
* **Sessions.**  A successful sign-in returns a session credential ``fcs1.<16 hex>.<64 hex>`` (hashed at rest, sent in the ``Authorization`` header exactly like a
  device token, never a cookie).  A session is a durable human *device* of the account, so ownership, project levels, the read-only restriction and Block
  apply to it as to any device.  12 hours absolute and 2 hours idle, or, when remembered, 30 days absolute and 7 days idle.
* **Authenticator codes** (TOTP, RFC 6238: HMAC-SHA1, 6 digits, 30 seconds, one step either side).  The seed is encrypted at rest with a controller key kept in a
  0600 file next to the database (never in the database, a log or a backup's data).  The construction uses only the standard library: two subkeys are derived
  from the 32-byte key with HMAC-SHA256 (labels ``forgecommand-totp-enc`` and ``forgecommand-totp-mac``); the seed is XORed with a keystream of
  ``HMAC-SHA256(enc_key, nonce || counter_be32)`` blocks under a fresh 16-byte random nonce, and the stored tag is
  ``HMAC-SHA256(mac_key, b"v1" || nonce || ciphertext)``, verified in constant time before anything is decrypted.  Any failure fails closed.

Nothing here writes a password, a setup code, a session credential or an authenticator seed to an audit row, a log or an outcome record; the only place a new
secret leaves this module is the single return value of the call that created it (under ``once``).
"""
from __future__ import annotations

import base64
import errno
import hashlib
import hmac
import os
import re
import secrets
import stat
import struct
import threading
import unicodedata
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import quote

from . import __version__
from . import accounts as acc
from . import qr
from .errors import ConductorError

POLICY = "credentials-1"
PASSWORD_MIN, PASSWORD_MAX = 12, 256
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
SCRYPT_LIMITS = (2 ** 17, 16, 4)            # a stored row asking for more than this is treated as unreadable (a damaged row must not exhaust memory)
SCRYPT_SLOTS = 4                            # password checks that may run at once; more wait a moment, then are told the controller is busy
SETUP_CODE_HOURS = 24
SESSION_HOURS, SESSION_IDLE_HOURS = 12, 2
REMEMBER_DAYS = 30                          # a remembered sign-in ends 30 days after it began ...
REMEMBER_NOT_OFFERED = ("Remember this device is not offered on this controller, so nothing was signed in. Sign in without it. An administrator chooses how long a remembered sign-in "
                        "lasts with: forgecommand setup setting remembered_sign_in_days")
REMEMBER_IDLE_DAYS = 7                      # ... or after a week without use, whichever comes first
MAX_ACTIVE_SESSIONS = 10                    # per account; the oldest ends when an eleventh signs in
TOUCH_SECONDS = 30                          # a session's "last seen" is written at most this often
TOTP_STEP_SECONDS, TOTP_DIGITS, TOTP_WINDOW = 30, 6, 1
SEED_BYTES = 20                             # 160 bits
KEY_FILE_NAME = "credential-key"
SESSION_PREFIX = "session:"
SESSION_TOKEN_PREFIX = "ps-"                # the id a session answers to in the intent pipeline (never a device token id)
METHODS = ("password", "password+authenticator", "oidc")   # "oidc": the person signed in through the identity provider (Stage 17a.5)
# What a person on the network is told when the controller key cannot be used: no path, no command (S2); the log and the workstation keep the detail.
KEY_PUBLIC_WORDS = "Authenticator codes are unavailable on this controller right now; ask an administrator."
# a wrong or reused code from a signed-in person on the step-up sheet (the sign-in page keeps ``refusal_words``)
CODE_CLOCK_HINT = "Check that your authenticator shows the code for ForgeCommand and that this device's clock is right"      # (the clock hint every refusal of a signed-in person's code carries)
STEP_UP_CODE_REFUSAL = f"That code was not accepted. {CODE_CLOCK_HINT}, then try the next code."
SESSION_ID = re.compile(r"^[0-9a-f]{16}$")
SESSION_CREDENTIAL = re.compile(r"^fcs1\.([0-9a-f]{16})\.([0-9a-f]{64})$")
_SETUP_CODE_CHARS = re.compile(r"[^A-Za-z2-7]")
_ACCOUNT_ID = re.compile(r"^ac-[0-9a-f]{16}$")


class CredentialError(ConductorError):
    """A plain refusal about a password, setup code, session or authenticator; nothing was changed."""


class WrongCredentials(CredentialError):
    """The sign-in was not accepted.  The message never says which part was wrong.  ``account`` is the account's name when it exists (for the audit trail), else ``None``."""

    def __init__(self, message: str, *, account: str | None = None, account_id: str | None = None) -> None:
        super().__init__(message)
        self.account = account
        self.account_id = account_id


class CodeNeeded(CredentialError):
    """The password was right and the account has an authenticator: the sign-in needs its current code."""


class SignInUnavailable(CredentialError):
    """The sign-in cannot be completed right now (a disabled account, a missing key file, a busy controller)."""

    def __init__(self, message: str, *, status: str = "unavailable", detail: str = "") -> None:
        super().__init__(message)
        self.kind = status
        self.detail = detail or message   # what the log and the workstation may know; ``message`` is what a person on the network is told


class KeyUnavailable(CredentialError):
    """The controller key that protects authenticator seeds is missing or unsafe, so no authenticator code can be checked or enrolled."""


class SessionInvalid(CredentialError):
    """A session credential that is not (or no longer) accepted.  ``kind`` is ``unknown`` (never issued / wrong secret), ``ended``, ``expired``, ``idle`` or ``disabled``."""

    def __init__(self, message: str, kind: str) -> None:
        super().__init__(message)
        self.kind = kind


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def _parse(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value)).astimezone(UTC)
    except (TypeError, ValueError):
        return None


# ===================================================================================================== password rules
_COMMON: frozenset[str] | None = None


def common_passwords() -> frozenset[str]:
    """The bundled list of passwords attackers try first (lower case, one per line).  Read once; a missing file fails closed (every password is refused)."""
    global _COMMON
    if _COMMON is None:
        try:
            text = files("forgecommand").joinpath("data", "common-passwords.txt").read_text(encoding="utf-8")
        except (OSError, ValueError) as exc:
            raise CredentialError("The list of common passwords that comes with ForgeCommand could not be read, so no password can be accepted until the installation is repaired.") from exc
        _COMMON = frozenset(line.strip() for line in text.splitlines() if line.strip())
    return _COMMON


def normalise_password(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def _plain(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def password_problem(password: Any, account_name: str | None) -> str | None:
    """Why this password is refused, in plain words, or ``None`` when it is acceptable."""
    if not isinstance(password, str):
        return "Send the password as text."
    password = normalise_password(password)
    if len(password) < PASSWORD_MIN:
        return (f"The password has {len(password)} character{'s' if len(password) != 1 else ''}, and it needs at least {PASSWORD_MIN}, so a guess takes far longer. "
                "Three or four unrelated words joined together are easy to remember and hard to guess.")
    if len(password) > PASSWORD_MAX:
        return f"The password is longer than {PASSWORD_MAX} characters. Choose a shorter one."
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in password):
        return "The password cannot contain control characters (such as a tab or a line break). Choose a different one."
    if account_name and _plain(password) == _plain(account_name):
        return "The password cannot be your account name, because that is the first thing anyone tries. Choose a different one."
    lowered = password.casefold()
    compact = _plain(password)
    letters = re.sub(r"[^a-z]", "", lowered)
    if len(set(password)) < 5:
        return "The password repeats the same few characters, which is quick to guess. Choose a different one."
    if compact.isdigit() and (len(set(compact)) <= 3 or all((int(b) - int(a)) % 10 == 1 for a, b in zip(compact, compact[1:])) or all((int(a) - int(b)) % 10 == 1 for a, b in zip(compact, compact[1:]))):
        return "The password is only a simple run of digits, which is quick to guess. Choose a different one."
    common = common_passwords()
    repeated = False
    for size in range(3, len(letters) // 2 + 1):
        if len(letters) % size == 0 and letters[:size] in common and letters == letters[:size] * (len(letters) // size):
            repeated = True
            break
    if lowered in common or compact in common or (len(letters) >= 4 and letters in common) or repeated:
        return "That password is on the list of passwords attackers try first. Choose something longer or less usual, for example a few unrelated words joined together."
    return None


def check_password(password: Any, account_name: str | None) -> str:
    """The password, normalised, or a plain refusal that says what to change."""
    problem = password_problem(password, account_name)
    if problem:
        raise CredentialError(problem + " Nothing was changed.")
    return normalise_password(str(password))


# ===================================================================================================== hashing
def scrypt_hash(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(normalise_password(password).encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=256 * r * n + (1 << 20))


def _params_ok(n: int, r: int, p: int) -> bool:
    return (isinstance(n, int) and isinstance(r, int) and isinstance(p, int) and n >= 16 and (n & (n - 1)) == 0 and 1 <= r and 1 <= p
            and n <= SCRYPT_LIMITS[0] and r <= SCRYPT_LIMITS[1] and p <= SCRYPT_LIMITS[2])


def device_label_from_agent(agent: Any) -> str:
    """"Firefox on Linux" from a User-Agent header: a label for a person to recognise a device by, never an identifier and never authority."""
    text = agent if isinstance(agent, str) else ""
    system = ("Android" if "Android" in text else "iOS" if re.search(r"iPhone|iPad|iPod", text) else "Windows" if "Windows" in text else
              "macOS" if "Macintosh" in text or "Mac OS X" in text else "Linux" if "Linux" in text or "X11" in text else "")
    browser = ("Edge" if "Edg/" in text or "Edge/" in text else "Opera" if "OPR/" in text else "Firefox" if "Firefox/" in text or "FxiOS/" in text else
               "Chrome" if "Chrome/" in text or "CriOS/" in text else "Safari" if "Safari/" in text else "")
    if browser and system:
        return f"{browser} on {system}"
    return browser or (f"A browser on {system}" if system else "A browser")


# ===================================================================================================== the controller key and the seed
class ControllerKey:
    """The 32-byte controller key, in a 0600 file in the controller's state directory.  Created on first need; a symlink, a wrong owner or wrong permissions are refused."""

    def __init__(self, state_dir: str | Path) -> None:
        self.path = Path(state_dir) / KEY_FILE_NAME

    def exists(self) -> bool:
        try:
            os.lstat(self.path)
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return True

    def _unsafe(self) -> KeyUnavailable:
        return KeyUnavailable(f"The controller key file {self.path} must be a regular file owned by the controller's user with mode 0600 (not a link, not readable by others), "
                              "so authenticator codes cannot be used. Fix its permissions; nothing was changed.")

    def _open(self) -> int | None:
        """The key file opened without following a link (and without blocking on a pipe), or ``None`` when it does not exist."""
        try:
            return os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise self._unsafe() from None
            raise KeyUnavailable(f"The controller key file {self.path} cannot be opened ({exc.strerror}), so authenticator codes cannot be used. Check the state directory.") from exc

    def load(self, *, create: bool = False) -> bytes:
        descriptor = self._open()
        if descriptor is None:
            if not create:
                raise KeyUnavailable(
                    f"The controller key file {self.path} is missing, so authenticator codes cannot be checked. Restore the file from your own copy of the controller's state directory, "
                    "or an administrator can clear the person's authenticator (for example: forgecommand account reset-password Alex --clear-authenticator) so they can set it up again.") from None
            self._create()
            descriptor = self._open()
            if descriptor is None:
                raise KeyUnavailable(f"The controller key file {self.path} disappeared while it was being created, so an authenticator cannot be set up. Try again.")
        try:   # the checks are made on the file that was opened, so a file swapped in between a check and the open cannot be trusted by mistake (N2)
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or not 0 < info.st_size <= 256:
                raise self._unsafe()
            raw = os.read(descriptor, 512)
        except OSError as exc:
            raise KeyUnavailable(f"The controller key file {self.path} cannot be read ({exc.strerror}), so authenticator codes cannot be used.") from exc
        finally:
            os.close(descriptor)
        try:
            key = bytes.fromhex(raw.decode("ascii").strip())
        except (ValueError, UnicodeDecodeError):
            raise KeyUnavailable(f"The controller key file {self.path} is damaged, so authenticator codes cannot be used. Restore it from your own copy of the controller's state directory.") from None
        if len(key) != 32:
            raise KeyUnavailable(f"The controller key file {self.path} is damaged (it is not 32 bytes), so authenticator codes cannot be used. Restore it from your own copy of the controller's state directory.")
        return key

    def _create(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = self.path.with_name(f".{self.path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.write(descriptor, secrets.token_hex(32).encode("ascii") + b"\n")
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            try:
                os.link(temporary, self.path)   # atomic and create-only: a racing creator wins, and both read the same key
            except FileExistsError:
                pass
        except OSError as exc:
            raise KeyUnavailable(f"The controller key file {self.path} cannot be created ({exc.strerror}), so an authenticator cannot be set up. Check the state directory.") from exc
        finally:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def _subkeys(key: bytes) -> tuple[bytes, bytes]:
    return hmac.new(key, b"forgecommand-totp-enc", hashlib.sha256).digest(), hmac.new(key, b"forgecommand-totp-mac", hashlib.sha256).digest()


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        blocks += hmac.new(enc_key, nonce + struct.pack(">I", counter), hashlib.sha256).digest()
        counter += 1
    return bytes(blocks[:length])


def _tag(mac_key: bytes, account_id: str, nonce: bytes, ciphertext: bytes) -> bytes:
    """The tag covers the account the seed belongs to (version 2), so a stored seed cannot be moved from one account to another (N1)."""
    return hmac.new(mac_key, b"v2" + str(account_id).encode("utf-8") + b"\0" + nonce + ciphertext, hashlib.sha256).digest()


def encrypt_seed(key: bytes, seed: bytes, account_id: str, *, nonce: bytes | None = None) -> dict[str, Any]:
    """The seed, encrypted and authenticated under the controller key and bound to its account: ``{version, nonce, ciphertext, tag}`` (hex)."""
    enc_key, mac_key = _subkeys(key)
    nonce = nonce if nonce is not None else secrets.token_bytes(16)
    ciphertext = bytes(a ^ b for a, b in zip(seed, _keystream(enc_key, nonce, len(seed))))
    return {"version": 2, "nonce_hex": nonce.hex(), "ciphertext_hex": ciphertext.hex(), "tag_hex": _tag(mac_key, account_id, nonce, ciphertext).hex()}


def decrypt_seed(key: bytes, record: Mapping[str, Any], account_id: str | None = None) -> bytes:
    """The seed, after the tag has been verified in constant time.  Any problem (an unknown version, a bad length, a wrong key, a record of another account, a changed byte) fails closed.
    ``account_id`` is the account the caller is acting for; without it the record's own account column is used."""
    try:
        if int(record["version"] if "version" in record else record["enc_version"]) != 2:
            raise ValueError("version")
        account_id = str(account_id if account_id is not None else record["account_id"])
        nonce, ciphertext, tag = bytes.fromhex(record["nonce_hex"]), bytes.fromhex(record["ciphertext_hex"]), bytes.fromhex(record["tag_hex"])
        if len(nonce) != 16 or len(ciphertext) != SEED_BYTES or len(tag) != 32:
            raise ValueError("shape")
    except (KeyError, TypeError, ValueError):
        raise KeyUnavailable("The stored authenticator is unreadable, so its codes cannot be checked. An administrator can clear it so the person can set it up again.") from None
    enc_key, mac_key = _subkeys(key)
    expected = _tag(mac_key, account_id, nonce, ciphertext)
    if not hmac.compare_digest(expected, tag):
        raise KeyUnavailable("The stored authenticator does not match this controller's key (the key file may have been replaced or the record changed), so its codes cannot be checked. "
                             "Restore the original key file, or an administrator can clear the authenticator so the person can set it up again.")
    return bytes(a ^ b for a, b in zip(ciphertext, _keystream(enc_key, nonce, len(ciphertext))))


# ===================================================================================================== TOTP (RFC 6238)
def totp_code(seed: bytes, step: int) -> str:
    digest = hmac.new(seed, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** TOTP_DIGITS)
    return f"{number:0{TOTP_DIGITS}d}"


def totp_step(moment: datetime) -> int:
    return int(moment.timestamp() // TOTP_STEP_SECONDS)


def matching_step(seed: bytes, code: Any, moment: datetime, last_step: int) -> int | None:
    """The time step ``code`` is valid for (one step either side of now), or ``None``.  A step that is not newer than ``last_step`` was already used and does not count."""
    text = re.sub(r"[\s-]", "", str(code or ""))
    if not re.fullmatch(r"[0-9]{6}", text):
        return None
    current, matched = totp_step(moment), None
    for step in range(current - TOTP_WINDOW, current + TOTP_WINDOW + 1):
        same = hmac.compare_digest(totp_code(seed, step), text)   # every step is compared, so the time taken does not show which one matched
        if same and step > last_step and (matched is None or step > matched):
            matched = step
    return matched


def seed_text(seed: bytes) -> str:
    """The seed as an authenticator app takes it: base32 in groups of four."""
    text = base64.b32encode(seed).decode("ascii").rstrip("=")
    return " ".join(text[index:index + 4] for index in range(0, len(text), 4))


def provisioning_uri(account_name: str, seed: bytes) -> str:
    return f"otpauth://totp/ForgeCommand:{quote(account_name, safe='')}?secret={base64.b32encode(seed).decode('ascii').rstrip('=')}&issuer=ForgeCommand"


def provisioning_qr(account_name: str, seed: bytes) -> qr.QrCode:
    """The QR code of the standard ``otpauth://`` link.  A plain error when the link is too long for the largest code the encoder draws."""
    uri = provisioning_uri(account_name, seed)
    try:
        return qr.encode(uri)
    except qr.QrTooLong:
        raise CredentialError("The authenticator link for this account name is too long to draw as a QR code. Type the key shown beside it into your authenticator app instead, "
                              "or ask an administrator to rename the account to something shorter.") from None


# ===================================================================================================== setup codes
def new_setup_code() -> str:
    """A fresh one-time code of 100 bits, as five groups of four letters and digits (RFC 4648 base32), for example ``ABCD-EFGH-JKLM-NPQR-STUV``."""
    text = base64.b32encode(secrets.token_bytes(13)).decode("ascii")[:20]
    return "-".join(text[index:index + 4] for index in range(0, 20, 4))


def normalise_setup_code(value: Any) -> str:
    return _SETUP_CODE_CHARS.sub("", str(value or "")).upper()


def setup_code_digest(value: Any) -> str:
    return hashlib.sha256(("forgecommand-setup-code:" + normalise_setup_code(value)).encode("ascii")).hexdigest()


def setup_link(origin: str | None, code: str) -> str | None:
    return f"{origin}/sign-in#setup={code}" if origin else None


# ===================================================================================================== the store
class Credentials:
    """Everything durable about how a person proves who they are.  Every change is one transaction with one audit row; no secret is ever audited."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None, state_dir: str | Path | None = None, scrypt_n: int = SCRYPT_N) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))
        self.remember_days_source: Callable[[], int] = lambda: REMEMBER_DAYS   # AUTH-12: serve points this at the remembered_sign_in_days setting
        self._n = scrypt_n
        self._key = ControllerKey(state_dir if state_dir is not None else Path(database.path).parent)
        self._slots = threading.BoundedSemaphore(SCRYPT_SLOTS)
        self._dummy_salt = secrets.token_bytes(16)
        self.session_ended: list[Callable[[str], None]] = []      # called with the session id after one session ends (FC-UPLOAD-INTENT: its staged uploads are removed); a hook that raises changes nothing

    @property
    def key_file(self) -> ControllerKey:
        return self._key

    def now(self) -> datetime:
        return self._clock()

    # ---- helpers
    def _audit(self, connection: Any, actor: str, event_type: str, reason: str, **details: Any) -> None:
        self.db.audit(connection, actor=actor, event_type=event_type, reason=reason[:300], controller_version=__version__, policy_version=POLICY,
                      details=details, correlation={"outcome_class": "SUCCEEDED"})

    @staticmethod
    def _find(connection: Any, reference: Any) -> Any:
        value = str(reference or "").strip()
        row = (connection.execute("SELECT * FROM accounts WHERE account_id=?", (value,)).fetchone() if _ACCOUNT_ID.fullmatch(value) else
               connection.execute("SELECT * FROM accounts WHERE name=?", (value,)).fetchone())
        if row is None:
            raise CredentialError(f"There is no account called {value[:60]!r}. See the accounts with `forgecommand account list`. Nothing was changed.")
        return row

    @staticmethod
    def _usable(connection: Any, row: Any) -> None:
        """An account that was removed or is disabled gets no setup code, no password and no session."""
        if connection.execute("SELECT 1 FROM account_removals WHERE account_id=?", (row["account_id"],)).fetchone() is not None:
            raise CredentialError(f"The account {row['name']} was removed, so it can no longer be used. Create a new account instead. Nothing was changed.")
        if row["state"] != "active":
            raise CredentialError(f"The account {row['name']} is disabled. Enable it first (forgecommand account enable {acc.oc._q(str(row['name']))}). Nothing was changed.")
        if connection.execute("SELECT 1 FROM oidc_identities WHERE account_id=?", (row["account_id"],)).fetchone() is not None:
            raise CredentialError(f"{row['name']} signs in through the identity provider, which decides who the person is, so the account has no password and no setup code. "
                                  "To stop the person signing in, block the account; to change their access, change their groups at the provider. Nothing was changed.")

    def _slot(self) -> Any:
        class Held:
            def __init__(inner, outer: "Credentials") -> None:
                inner.outer = outer

            def __enter__(inner) -> None:
                if not inner.outer._slots.acquire(timeout=5.0):
                    raise SignInUnavailable("Many sign-ins are being checked at once, so this one was not. Wait a few seconds and try again.", status="busy")

            def __exit__(inner, *exc: object) -> None:
                inner.outer._slots.release()
        return Held(self)

    def _hash_new(self, password: str) -> dict[str, Any]:
        salt = secrets.token_bytes(16)
        return {"hash_hex": scrypt_hash(password, salt, self._n, SCRYPT_R, SCRYPT_P).hex(), "salt_hex": salt.hex(), "n": self._n, "r": SCRYPT_R, "p": SCRYPT_P}

    def _check_stored(self, password: str, row: Any | None) -> bool:
        """Constant-time check of ``password`` against a stored row.  Without a row one scrypt of the same cost still runs, so an unknown account takes as long as a wrong password."""
        with self._slot():
            if row is None or not _params_ok(row["scrypt_n"], row["scrypt_r"], row["scrypt_p"]):
                scrypt_hash(password, self._dummy_salt, self._n, SCRYPT_R, SCRYPT_P)   # the same work, for an account that does not exist
                return False
            try:
                expected, salt = bytes.fromhex(row["hash_hex"]), bytes.fromhex(row["salt_hex"])
            except ValueError:
                return False
            return hmac.compare_digest(expected, scrypt_hash(password, salt, row["scrypt_n"], row["scrypt_r"], row["scrypt_p"]))

    # ---- reads (secret-free)
    def lookup(self, reference: Any) -> dict[str, Any]:
        """An account by name or id: ``{account_id, name, state, removed}``, or a plain refusal."""
        value = str(reference or "").strip()
        rows = (self.db.query("SELECT account_id,name,state FROM accounts WHERE account_id=?", (value,)) if _ACCOUNT_ID.fullmatch(value) else
                self.db.query("SELECT account_id,name,state FROM accounts WHERE name=?", (value,)))
        if not rows:
            raise CredentialError(f"There is no account called {value[:60]!r}. See the accounts with `forgecommand account list`. Nothing was changed.")
        return {**dict(rows[0]), "removed": bool(self.db.query("SELECT 1 FROM account_removals WHERE account_id=?", (rows[0]["account_id"],)))}

    def status_of(self, account_id: str) -> dict[str, Any]:
        """What an administrator may know about how an account signs in.  No hash, no code, no seed."""
        password = self.db.query("SELECT set_at FROM password_credentials WHERE account_id=?", (account_id,))
        auth = self.db.query("SELECT state,created_at,activated_at FROM authenticators WHERE account_id=?", (account_id,))
        code = self.db.query("SELECT issued_at,expires_at FROM setup_codes WHERE account_id=?", (account_id,))
        now = _iso(self._clock())
        pending = None if not code or str(code[0]["expires_at"]) <= now else {"issued_at": code[0]["issued_at"], "expires_at": code[0]["expires_at"]}
        return {"has_password": bool(password), "password_set_at": password[0]["set_at"] if password else None,
                "authenticator": "none" if not auth else auth[0]["state"], "setup_code": pending,
                "setup_code_expired": bool(code) and pending is None, "sessions": len(self.sessions_of(account_id))}

    def sessions_of(self, account_id: str, *, current: str | None = None) -> list[dict[str, Any]]:
        """The live sessions of an account (never the credential)."""
        now = self._clock()
        out = []
        for row in self.db.query("SELECT * FROM password_sessions WHERE account_id=? AND ended_at IS NULL ORDER BY created_at DESC,session_id", (account_id,)):
            why = self.lapsed(row, now)
            if why is not None:
                continue
            out.append(self._session_view(row, current))
        return out

    def _session_view(self, row: Any, current: str | None = None) -> dict[str, Any]:
        idle = self._idle_seconds(row)
        return {"session_id": row["session_id"], "device": row["device_label"], "address": row["address"], "method": row["method"], "remembered": bool(row["remembered"]),
                "signed_in_at": row["created_at"], "last_seen_at": row["last_seen_at"], "expires_at": row["expires_at"], "idle_limit_seconds": idle,
                "principal": row["principal_id"], "this_one": current is not None and row["session_id"] == current}

    def remember_days(self) -> int:
        """How many days a remembered sign-in lasts now (the remembered_sign_in_days setting, 0 to 30; 0: remembering is not offered).  Never raises."""
        try:
            return max(0, min(REMEMBER_DAYS, int(self.remember_days_source())))
        except Exception:  # noqa: BLE001 - an unreadable setting keeps the default
            return REMEMBER_DAYS

    def _remembered_idle_seconds(self) -> int:
        return min(REMEMBER_IDLE_DAYS, self.remember_days()) * 86_400

    def _idle_seconds(self, row: Any) -> int:
        return self._remembered_idle_seconds() if row["remembered"] else SESSION_IDLE_HOURS * 3600

    def lapsed(self, row: Any, now: datetime) -> str | None:
        """``expired`` or ``idle`` when a live row has run out its time, else ``None``."""
        expires, seen = _parse(row["expires_at"]), _parse(row["last_seen_at"])
        if expires is None or seen is None or now >= expires:
            return "expired"
        created = _parse(row["created_at"]) if row["remembered"] else None
        if created is not None and now >= created + timedelta(days=self.remember_days()):   # a lower setting applies to remembered sign-ins that already exist
            return "expired"
        if (now - seen).total_seconds() >= self._idle_seconds(row):
            return "idle"
        return None

    def all_sessions(self) -> list[dict[str, Any]]:
        """Every live session of every account, for the admin page."""
        out = []
        now = self._clock()
        for row in self.db.query("SELECT s.*,a.name account_name FROM password_sessions s JOIN accounts a ON a.account_id=s.account_id WHERE s.ended_at IS NULL ORDER BY s.created_at DESC"):
            if self.lapsed(row, now) is None:
                out.append({**self._session_view(row), "account_id": row["account_id"], "account": row["account_name"]})
        return out

    # ---- setup codes
    def issue_setup_code(self, reference: Any, *, actor: str, reset: bool = False, clear_authenticator: bool = False, origin: str | None = None) -> dict[str, Any]:
        """Issue (or replace) the account's one-time setup code.  With ``reset`` the current password stops working at once, every password session ends, and, with
        ``clear_authenticator``, the authenticator is cleared too.  The code is returned once under ``once``; only its digest is stored."""
        code = new_setup_code()
        now = self._clock()
        issued, expires = _iso(now), _iso(now + timedelta(hours=SETUP_CODE_HOURS))
        with self.db.transaction() as connection:
            row = self._find(connection, reference)
            self._usable(connection, row)
            replaced = connection.execute("DELETE FROM setup_codes WHERE account_id=?", (row["account_id"],)).rowcount
            connection.execute("INSERT INTO setup_codes(account_id,code_sha256,issued_at,issued_by,expires_at) VALUES(?,?,?,?,?)", (row["account_id"], setup_code_digest(code), issued, actor, expires))
            ended = cleared = 0
            had_password = False
            if reset:
                had_password = connection.execute("DELETE FROM password_credentials WHERE account_id=?", (row["account_id"],)).rowcount > 0
                ended = self.end_sessions_in(connection, row["account_id"], actor=actor, reason="the password was reset")
                if clear_authenticator:
                    cleared = connection.execute("DELETE FROM authenticators WHERE account_id=?", (row["account_id"],)).rowcount
            self._audit(connection, actor, "PASSWORD_RESET" if reset else "SETUP_CODE_ISSUED",
                        "an administrator reset the password and issued a setup code" if reset else "an administrator issued a setup code",
                        account_id=row["account_id"], account_name=row["name"], expires_at=expires, replaced_earlier_code=bool(replaced), sessions_ended=ended,
                        authenticator_cleared=bool(cleared), had_password=had_password, authenticator_requested_clear=bool(clear_authenticator and reset))
        link = setup_link(origin, code)
        return {"account_id": row["account_id"], "account": row["name"], "expires_at": expires, "replaced_earlier_code": bool(replaced), "sessions_ended": ended,
                "authenticator_cleared": bool(cleared), "secret_shown_once": True, "once": {"setup_code": code, "setup_code_link": link}}

    # ---- sessions
    def end_sessions_in(self, connection: Any, account_id: str, *, actor: str, reason: str, keep: str | None = None) -> int:
        """End the account's live sessions inside the caller's transaction (``keep`` is a session id to leave alone).  One audit row; returns how many ended."""
        return acc.end_password_sessions(self.db, connection, account_id, actor=actor, reason=reason, now=_iso(self._clock()), keep=keep)

    def end_sessions(self, reference: Any, *, actor: str, reason: str) -> dict[str, Any]:
        with self.db.transaction() as connection:
            row = self._find(connection, reference)
            ended = self.end_sessions_in(connection, row["account_id"], actor=actor, reason=reason)
        return {"account_id": row["account_id"], "account": row["name"], "sessions_ended": ended}

    def end_session(self, session_id: str, *, actor: str, reason: str, account_id: str | None = None) -> dict[str, Any]:
        """End one session.  With ``account_id`` the session must belong to that account (a person ends only their own)."""
        if not SESSION_ID.fullmatch(str(session_id or "")):
            raise CredentialError("A session id is 16 lowercase hex characters (the account page fills it in). Nothing was changed.")
        now = _iso(self._clock())
        with self.db.transaction() as connection:
            row = connection.execute("SELECT * FROM password_sessions WHERE session_id=?", (session_id,)).fetchone()
            if row is None or (account_id is not None and row["account_id"] != account_id):
                raise CredentialError("There is no such sign-in session on this account. The list may be out of date: refresh it. Nothing was changed.")
            if row["ended_at"] is not None:
                return {"session_id": session_id, "ended": False, "account_id": row["account_id"]}
            connection.execute("UPDATE password_sessions SET ended_at=?,ended_reason=? WHERE session_id=? AND ended_at IS NULL", (now, reason[:200], session_id))
            self._audit(connection, actor, "PASSWORD_SESSION_ENDED", f"a password session ended: {reason}"[:300], account_id=row["account_id"], session_id=session_id,
                        device=row["device_label"], ended_because=reason[:200])
        for hook in list(self.session_ended):
            try:
                hook(session_id)
            except Exception:  # noqa: BLE001 - a follower of the session ending never changes that it ended
                pass
        return {"session_id": session_id, "ended": True, "account_id": row["account_id"]}

    def sweep(self) -> int:
        """Mark (and audit once) the sessions that ran out their time, and the ones whose account is no longer usable.  Returns how many ended."""
        now = self._clock()
        ended = 0
        for row in self.db.query("SELECT s.*,a.state account_state,(SELECT 1 FROM account_removals r WHERE r.account_id=s.account_id) removed FROM password_sessions s "
                                 "JOIN accounts a ON a.account_id=s.account_id WHERE s.ended_at IS NULL"):
            why = self.lapsed(row, now)
            if why is None and (row["account_state"] != "active" or row["removed"]):
                why = "account"
            if why is None:
                continue
            words = {"expired": "it reached its time limit", "idle": "it was idle too long", "account": "the account was disabled or removed"}[why]
            try:
                if self.end_session(row["session_id"], actor="controller", reason=words)["ended"]:
                    ended += 1
            except ConductorError:
                continue
        return ended

    def authenticate(self, authorization: str | None) -> dict[str, Any]:
        """``Authorization: Bearer fcs1...`` to the live session it names, touching it.  Every refusal is a ``SessionInvalid``; a wrong secret is ``unknown``."""
        if not isinstance(authorization, str) or not authorization.startswith("Bearer ") or len(authorization) > 200:
            raise SessionInvalid("unknown", "unknown")
        credential = authorization[len("Bearer "):].strip()
        match = SESSION_CREDENTIAL.fullmatch(credential)
        if match is None:
            raise SessionInvalid("unknown", "unknown")
        rows = self.db.query(
            """SELECT s.*,a.name account_name,a.role account_role,a.state account_state,
                      (SELECT 1 FROM account_removals r WHERE r.account_id=s.account_id) removed,
                      EXISTS(SELECT 1 FROM device_restrictions d WHERE d.principal_id=s.principal_id) restricted
               FROM password_sessions s JOIN accounts a ON a.account_id=s.account_id WHERE s.session_id=?""", (match.group(1),))
        stored = rows[0]["secret_sha256"] if rows else "0" * 64
        same = hmac.compare_digest(stored.encode(), hashlib.sha256(credential.encode()).hexdigest().encode())   # always compared, so timing does not show which ids exist
        if not rows or not same:
            raise SessionInvalid("unknown", "unknown")
        row = rows[0]
        now = self._clock()
        if row["removed"] or row["account_state"] != "active":   # said as it is, even when the sign-in was already ended by the change: the person should hear why
            if row["ended_at"] is None:
                self.end_session(row["session_id"], actor="controller", reason="the account was disabled or removed")
            if row["removed"]:
                raise SessionInvalid(f"The account {row['account_name']} was removed, so this sign-in was refused and the account can no longer be used.", "disabled")
            raise SessionInvalid(f"The account {row['account_name']} is disabled, so this sign-in was refused. An administrator can enable it again at the workstation: "
                                 f"forgecommand account enable {acc.oc._q(str(row['account_name']))}", "disabled")
        if row["ended_at"] is not None:
            raise SessionInvalid("This sign-in has ended. Sign in again.", "ended")
        why = self.lapsed(row, now)
        if why is not None:
            self.end_session(row["session_id"], actor="controller", reason="it reached its time limit" if why == "expired" else "it was idle too long")
            raise SessionInvalid("This sign-in ended because it " + ("reached its time limit" if why == "expired" else "was idle too long") + ". Sign in again.", why)
        seen = _parse(row["last_seen_at"])
        if seen is None or (now - seen).total_seconds() >= TOUCH_SECONDS:
            try:
                with self.db.transaction() as connection:
                    connection.execute("UPDATE password_sessions SET last_seen_at=? WHERE session_id=? AND ended_at IS NULL", (_iso(now), row["session_id"]))
            except Exception:  # noqa: BLE001 - a busy or read-only database must not refuse a genuine session
                pass
        return {"session_id": row["session_id"], "principal_id": row["principal_id"], "account_id": row["account_id"], "account": row["account_name"], "role": row["account_role"],
                "restricted": bool(row["restricted"]), "remembered": bool(row["remembered"]), "method": row["method"], "device": row["device_label"], "expires_at": row["expires_at"],
                "idle_limit_seconds": self._idle_seconds(row)}

    @staticmethod
    def new_session_id() -> str:
        """A session id minted before the session itself, so what a sign-in changes first is recorded as the person's own session (``SESSION_PREFIX + id``)."""
        return secrets.token_hex(8)

    def _new_session(self, connection: Any, account: Any, *, method: str, remember: bool, address: str, user_agent: Any, first_password: bool = False,
                     session_id: str | None = None) -> dict[str, Any]:
        now = self._clock()
        session_id, secret = session_id or self.new_session_id(), secrets.token_hex(32)
        credential = f"fcs1.{session_id}.{secret}"
        principal = SESSION_PREFIX + session_id
        label = device_label_from_agent(user_agent)
        remember = bool(remember) and self.remember_days() > 0   # (the sign-in intent refuses remember=true when it is not offered; any other path just does not remember)
        absolute = timedelta(days=self.remember_days()) if remember else timedelta(hours=SESSION_HOURS)
        issued, expires = _iso(now), _iso(now + absolute)
        live = connection.execute("SELECT session_id,created_at FROM password_sessions WHERE account_id=? AND ended_at IS NULL ORDER BY created_at,session_id", (account["account_id"],)).fetchall()
        for old in live[:max(0, len(live) - MAX_ACTIVE_SESSIONS + 1)]:   # the oldest ends, so one account cannot hold unlimited sessions
            connection.execute("UPDATE password_sessions SET ended_at=?,ended_reason=? WHERE session_id=? AND ended_at IS NULL", (issued, "a newer sign-in replaced the oldest one", old["session_id"]))
            self._audit(connection, "controller", "PASSWORD_SESSION_ENDED", "a password session ended: a newer sign-in replaced the oldest one", account_id=account["account_id"],
                        session_id=old["session_id"], ended_because="a newer sign-in replaced the oldest one")
        connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES(?,?,?,?)", (principal, "human", issued, "sign-in"))
        connection.execute("INSERT INTO account_devices(principal_id,account_id,attached_at,attached_by) VALUES(?,?,?,?)", (principal, account["account_id"], issued, "sign-in"))
        connection.execute(
            "INSERT INTO password_sessions(session_id,secret_sha256,account_id,principal_id,remembered,method,device_label,address,created_at,expires_at,last_seen_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (session_id, hashlib.sha256(credential.encode()).hexdigest(), account["account_id"], principal, int(remember), method, label, str(address)[:100], issued, expires, issued))
        self.db.audit(connection, actor=principal, event_type="SIGN_IN", reason="a person signed in through the identity provider" if method == "oidc" else "a person signed in with a password",
                      controller_version=__version__, policy_version=acc.POLICY,
                      details={"account_id": account["account_id"], "account_name": account["name"], "device": principal, "device_label": label, "address": str(address)[:100],
                               "method": method, "remembered": bool(remember), "session_id": session_id, **({"first_password": True} if first_password else {})},
                      correlation={"outcome_class": "SUCCEEDED"})
        return {"session": credential, "session_id": session_id, "principal": principal, "expires_at": expires, "idle_limit_seconds": self._remembered_idle_seconds() if remember else SESSION_IDLE_HOURS * 3600,
                "remembered": bool(remember), "method": method, "device": label,
                "account": {"name": account["name"], "role": account["role"]}}

    # ---- signing in
    def sign_in(self, name: Any, password: Any, code: Any, *, remember: bool, address: str, user_agent: Any = None) -> dict[str, Any]:
        """Check an account name and password (and its authenticator code), and open a session.  One scrypt runs whether or not the account exists."""
        if not isinstance(name, str) or not isinstance(password, str):
            raise WrongCredentials(self.refusal_words())
        password = normalise_password(password)[:PASSWORD_MAX + 1]
        # one query of one shape for every name, so an unknown name and an existing one do the same work until the password is judged (S1)
        rows = self.db.query("SELECT a.*,p.hash_hex,p.salt_hex,p.scrypt_n,p.scrypt_r,p.scrypt_p FROM accounts a LEFT JOIN password_credentials p ON p.account_id=a.account_id WHERE a.name=?",
                             (name.strip()[:80],))
        account = rows[0] if rows else None
        stored = account if account is not None and account["hash_hex"] is not None else None
        good = self._check_stored(password, stored) and len(password) <= PASSWORD_MAX and account is not None
        if not good:
            raise WrongCredentials(self.refusal_words(), account=None if account is None else str(account["name"]), account_id=None if account is None else str(account["account_id"]))
        assert account is not None
        gone = bool(self.db.query("SELECT 1 FROM account_removals WHERE account_id=?", (account["account_id"],)))
        if gone or account["state"] != "active":
            raise SignInUnavailable(f"The account {account['name']} is disabled, so it cannot sign in. An administrator can enable it again at the workstation: forgecommand account enable "
                                    f"{acc.oc._q(str(account['name']))}" if not gone else f"The account {account['name']} was removed, so it can no longer sign in.", status="disabled")
        method = "password"
        auth = self.db.query("SELECT * FROM authenticators WHERE account_id=?", (account["account_id"],))
        if auth and auth[0]["state"] == "active":
            method = "password+authenticator"
            if not str(code or "").strip():
                raise CodeNeeded("Enter the 6-digit code from your authenticator app to finish signing in.")
            self._accept_code(auth[0], code, account)
        with self.db.transaction() as connection:
            return self._new_session(connection, account, method=method, remember=bool(remember), address=address, user_agent=user_agent)

    @staticmethod
    def refusal_words() -> str:
        return ("That name and password were not accepted. Check both, and try again. If you have not chosen a password yet, use the one-time setup code an administrator gave you "
                "(Set up with a code on this page).")

    def _accept_code(self, auth: Any, code: Any, account: Any, *, refusal: str | None = None) -> None:
        """Verify an authenticator code and record its time step so it cannot be used twice.  Any problem with the key or the record fails closed.  ``refusal`` is the sentence a
        wrong or reused code gets (the sign-in page's own refusal when not given)."""
        words = self.refusal_words() if refusal is None else refusal
        try:
            seed = decrypt_seed(self._key.load(), auth, str(account["account_id"]))
        except KeyUnavailable as exc:
            raise SignInUnavailable(KEY_PUBLIC_WORDS, status="key", detail=str(exc)) from None
        step = matching_step(seed, code, self._clock(), int(auth["last_step"]))
        if step is None:
            raise WrongCredentials(words, account=str(account["name"]), account_id=str(account["account_id"]))
        with self.db.transaction() as connection:
            changed = connection.execute("UPDATE authenticators SET last_step=? WHERE account_id=? AND last_step<? AND state='active'", (step, account["account_id"], step)).rowcount
        if changed != 1:   # another sign-in used this code a moment ago
            raise WrongCredentials(words, account=str(account["name"]), account_id=str(account["account_id"]))

    def sign_in_with_setup_code(self, setup_code: Any, password: Any, code: Any, *, remember: bool, address: str, user_agent: Any = None) -> dict[str, Any]:
        """First password (or a new one after a reset): the one-time code from an administrator, and the password the person chooses.  Single use."""
        refusal = WrongCredentials("That setup code was not accepted. It may be mistyped, already used, replaced by a newer one, or older than 24 hours. Ask an administrator for a new one.")
        weak = password_problem(password, None)   # the rules that do not depend on the account come first, so a weak password is refused the same way whether the code is right or wrong
        if weak:
            raise CredentialError(weak + " Nothing was changed.")
        digest = setup_code_digest(setup_code)
        normalised = normalise_setup_code(setup_code)
        if len(normalised) != 20:
            raise refusal
        found = self.db.query("SELECT * FROM setup_codes WHERE code_sha256=?", (digest,))
        if not found or not hmac.compare_digest(found[0]["code_sha256"].encode(), digest.encode()) or str(found[0]["expires_at"]) <= _iso(self._clock()):
            raise refusal
        rows = self.db.query("SELECT * FROM accounts WHERE account_id=?", (found[0]["account_id"],))
        if not rows:
            raise refusal
        account = rows[0]
        if self.db.query("SELECT 1 FROM account_removals WHERE account_id=?", (account["account_id"],)) or account["state"] != "active":
            raise SignInUnavailable(f"The account {account['name']} is not active, so the setup code cannot be used. An administrator can enable it again.", status="disabled")
        clean = check_password(password, str(account["name"]))
        method = "password"
        auth = self.db.query("SELECT * FROM authenticators WHERE account_id=?", (account["account_id"],))
        if auth and auth[0]["state"] == "active":
            method = "password+authenticator"
            if not str(code or "").strip():
                raise CodeNeeded("This account has an authenticator. Enter the 6-digit code from your authenticator app as well, then select Choose the password and sign in. The setup code has not been used up.")
            self._accept_code(auth[0], code, account)
        record = self._hash_new(clean)
        now = _iso(self._clock())
        with self.db.transaction() as connection:
            spent = connection.execute("DELETE FROM setup_codes WHERE account_id=? AND code_sha256=?", (account["account_id"], digest)).rowcount
            if spent != 1:
                raise refusal   # someone used it a moment ago
            session_id = self.new_session_id()
            principal = SESSION_PREFIX + session_id      # (the person holding the code acted: recorded as the session they are about to get, as SIGN_IN records it)
            self._store_password(connection, account, record, now, actor=principal)
            ended = self.end_sessions_in(connection, account["account_id"], actor=principal, reason="the password was set with a setup code")
            self._audit(connection, principal, "SETUP_CODE_USED", "a setup code was used to choose a password", account_id=account["account_id"], account_name=account["name"], sessions_ended=ended,
                        address=str(address)[:100])
            return self._new_session(connection, account, method=method, remember=bool(remember), address=address, user_agent=user_agent, first_password=True, session_id=session_id)

    @staticmethod
    def _store_password(connection: Any, account: Any, record: Mapping[str, Any], now: str, *, actor: str) -> None:
        if connection.execute("SELECT 1 FROM password_credentials WHERE account_id=?", (account["account_id"],)).fetchone() is None:
            connection.execute("INSERT INTO password_credentials(account_id,hash_hex,salt_hex,scrypt_n,scrypt_r,scrypt_p,set_at,set_by) VALUES(?,?,?,?,?,?,?,?)",
                               (account["account_id"], record["hash_hex"], record["salt_hex"], record["n"], record["r"], record["p"], now, actor))
        else:
            connection.execute("UPDATE password_credentials SET hash_hex=?,salt_hex=?,scrypt_n=?,scrypt_r=?,scrypt_p=?,set_at=?,set_by=? WHERE account_id=?",
                               (record["hash_hex"], record["salt_hex"], record["n"], record["r"], record["p"], now, actor, account["account_id"]))

    # ---- a signed-in person's own account
    def _own(self, account_id: str) -> Any:
        rows = self.db.query("SELECT * FROM accounts WHERE account_id=?", (account_id,))
        if not rows:
            raise CredentialError("There is no such account. Nothing was changed.")
        return rows[0]

    def verify_current(self, account_id: str, password: Any) -> Any:
        """The account, after its current password has been checked (constant time).  Raises ``WrongCredentials`` when it is wrong or the account has none."""
        account = self._own(account_id)
        if not isinstance(password, str) or len(password) > PASSWORD_MAX:
            raise WrongCredentials("The current password was not accepted. Check it and try again.", account=str(account["name"]), account_id=account_id)
        found = self.db.query("SELECT * FROM password_credentials WHERE account_id=?", (account_id,))
        if not self._check_stored(password, found[0] if found else None):
            if not found:
                raise WrongCredentials("This account has no password yet, so there is nothing to confirm. Ask an administrator for a setup code.", account=str(account["name"]), account_id=account_id)
            raise WrongCredentials("The current password was not accepted. Check it and try again.", account=str(account["name"]), account_id=account_id)
        return account

    def change_password(self, account_id: str, current: Any, new: Any, *, actor: str, keep_session: str | None) -> dict[str, Any]:
        account = self.verify_current(account_id, current)
        clean = check_password(new, str(account["name"]))
        if isinstance(current, str) and hmac.compare_digest(normalise_password(current).encode(), clean.encode()):
            raise CredentialError("The new password is the same as the current one. Choose a different one. Nothing was changed.")
        record = self._hash_new(clean)
        now = _iso(self._clock())
        with self.db.transaction() as connection:
            self._store_password(connection, account, record, now, actor=actor)
            ended = self.end_sessions_in(connection, account_id, actor=actor, reason="the password was changed", keep=keep_session)
            self._audit(connection, actor, "PASSWORD_CHANGED", "a person changed their own password", account_id=account_id, account_name=account["name"], other_sessions_ended=ended)
        return {"account": account["name"], "other_sessions_ended": ended}

    def authenticator_begin(self, account_id: str, password: Any, *, actor: str) -> dict[str, Any]:
        """Start turning the authenticator on: the current password is checked, a fresh seed is encrypted and kept as *pending*, and shown once (text and QR)."""
        account = self.verify_current(account_id, password)
        existing = self.db.query("SELECT state FROM authenticators WHERE account_id=?", (account_id,))
        if existing and existing[0]["state"] == "active":
            raise CredentialError("This account already has an authenticator. Turn it off first if you want to set up a new one. Nothing was changed.")
        if not self._key.exists() and self.db.query("SELECT 1 FROM authenticators WHERE NOT (account_id=? AND state='pending') LIMIT 1", (account_id,)):
            raise KeyUnavailable(f"The controller key file {self._key.path} is missing while other accounts' authenticators exist, and a new key would leave them unusable for good. "
                                 "Restore the file from your own copy of the controller's state directory, or clear those authenticators first (for example: "
                                 "forgecommand account reset-password Alex --clear-authenticator). Nothing was changed.")   # (N3)
        key = self._key.load(create=True)
        seed = secrets.token_bytes(SEED_BYTES)
        sealed = encrypt_seed(key, seed, account_id)
        picture, note = None, None
        try:
            picture = provisioning_qr(str(account["name"]), seed)
        except CredentialError as exc:
            note = str(exc)
        now = _iso(self._clock())
        with self.db.transaction() as connection:
            connection.execute("DELETE FROM authenticators WHERE account_id=? AND state='pending'", (account_id,))
            connection.execute("INSERT INTO authenticators(account_id,state,enc_version,nonce_hex,ciphertext_hex,tag_hex,last_step,created_at) VALUES(?,?,?,?,?,?,?,?)",
                               (account_id, "pending", sealed["version"], sealed["nonce_hex"], sealed["ciphertext_hex"], sealed["tag_hex"], -1, now))
            self._audit(connection, actor, "AUTHENTICATOR_SETUP_STARTED", "a person started setting up an authenticator", account_id=account_id, account_name=account["name"])
        return {"account": account["name"], "secret_shown_once": True,
                "once": {"authenticator_key": seed_text(seed), "authenticator_uri": provisioning_uri(str(account["name"]), seed),
                         "qr_svg": picture.svg() if picture is not None else None, "qr_note": note}}

    def authenticator_confirm(self, account_id: str, code: Any, *, actor: str) -> dict[str, Any]:
        account = self._own(account_id)
        found = self.db.query("SELECT * FROM authenticators WHERE account_id=?", (account_id,))
        if not found or found[0]["state"] != "pending":
            raise CredentialError("There is no authenticator waiting to be confirmed. Start the setup again. Nothing was changed.")
        seed = decrypt_seed(self._key.load(), found[0], account_id)
        step = matching_step(seed, code, self._clock(), int(found[0]["last_step"]))
        if step is None:
            raise WrongCredentials("That code was not accepted. Check that your authenticator app shows the code for ForgeCommand and that this device's clock is right, then try the next code.",
                                   account=str(account["name"]), account_id=account_id)
        now = _iso(self._clock())
        with self.db.transaction() as connection:
            changed = connection.execute("UPDATE authenticators SET state='active',activated_at=?,last_step=? WHERE account_id=? AND state='pending'", (now, step, account_id)).rowcount
            if changed != 1:
                raise CredentialError("There is no authenticator waiting to be confirmed. Start the setup again. Nothing was changed.")
            self._audit(connection, actor, "AUTHENTICATOR_ENABLED", "a person turned on their authenticator", account_id=account_id, account_name=account["name"])
        return {"account": account["name"], "authenticator": "active"}

    def verify_authenticator_code(self, account_id: str, code: Any) -> None:
        """A fresh proof that the person is present: the account's current authenticator code (a code already used, for a sign-in or anything else, is not accepted again).  Raises
        ``CodeNeeded`` when the account has no active authenticator, ``WrongCredentials`` for a wrong or reused code, ``SignInUnavailable`` when the controller key cannot be read."""
        account = self._own(account_id)
        found = self.db.query("SELECT * FROM authenticators WHERE account_id=? AND state='active'", (account_id,))
        if not found:
            raise CodeNeeded("This account has no authenticator turned on.")
        self._accept_code(found[0], code, account, refusal=STEP_UP_CODE_REFUSAL)

    def authenticator_disable(self, account_id: str, password: Any, *, actor: str) -> dict[str, Any]:
        account = self.verify_current(account_id, password)
        with self.db.transaction() as connection:
            removed = connection.execute("DELETE FROM authenticators WHERE account_id=?", (account_id,)).rowcount
            if removed:
                self._audit(connection, actor, "AUTHENTICATOR_DISABLED", "a person turned off their authenticator", account_id=account_id, account_name=account["name"])
        return {"account": account["name"], "authenticator": "none", "was_set_up": bool(removed)}

    def clear_authenticator(self, reference: Any, *, actor: str) -> dict[str, Any]:
        """An administrator clears a person's authenticator (it was lost).  Their password and sessions are untouched."""
        with self.db.transaction() as connection:
            row = self._find(connection, reference)
            removed = connection.execute("DELETE FROM authenticators WHERE account_id=?", (row["account_id"],)).rowcount
            if removed:
                self._audit(connection, actor, "AUTHENTICATOR_CLEARED", "an administrator cleared a person's authenticator", account_id=row["account_id"], account_name=row["name"])
        return {"account_id": row["account_id"], "account": row["name"], "cleared": bool(removed)}
