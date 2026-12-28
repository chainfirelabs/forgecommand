"""The optional job-completion callback of job contract v1, addendum 1 (FC-28, D-084).

A callback is a signed, pointer-only notice that a job finished or needs a person.  **Polling stays the authority**: the status of a job is still derived on every read, a callback never changes a
job, is never evidence, and is never required.  This module owns:

* the deployment opt-in (``enable``, ``rotate``, ``disable``, ``show``): an administrator, at the controller's own command line, enables callbacks for one automation principal and names the one to
  five hosts the controller may send to.  The signing secret (32 random bytes as lower-case hex) is printed once and stored only sealed under the controller key; it is never logged or audited;
* the check of a ``callback_url`` at ``job.submit`` (``check_url``): an absolute https URL (http only when the deployment setting ``jobs.callback_plain_http`` and the principal's own permission are
  both on) of a host on the principal's list, with no credentials and no fragment, at most 2 KiB.  The URL is stored only to deliver to and is never returned by any read;
* the detection (``sweep``): a bounded pass, at most every 5 seconds, that recomputes the status of the callback jobs that are not finished with the existing derivation (a function the caller
  gives) and queues ``job.finished`` once and ``job.needs_human`` each time the status enters ``NEEDS_HUMAN`` (at most 10).  It reads the job and writes only the outbox;
* the durable outbox and its delivery (``pump``, ``attempt``): up to four attempts (immediately, then 10, 60 and 300 seconds after the one before), at least once, resumed after a restart.  Each
  attempt resolves the host afresh, refuses it when any address is one the controller never contacts, checks it against the principal's list again, connects only to the checked addresses, never
  follows a redirect, stops after 10 seconds and discards the answer.  Network work runs on its own threads, a few at a time, so it can never delay the serving loop.

Nothing here logs or audits a secret, a URL's query string or an answer: audit rows and evidence carry the host and a digest of the URL.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import ssl
import threading
import time
import urllib.parse
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import __version__
from . import credentials as cred
from . import https_client as http
from . import key_store
from .connections import DNS_HOST
from .errors import ConductorError

LOG = logging.getLogger("forgecommand")
POLICY = "job-callbacks-1"
EVENT_FINISHED, EVENT_NEEDS_HUMAN = "job.finished", "job.needs_human"
EVENTS = (EVENT_FINISHED, EVENT_NEEDS_HUMAN)
SCHEMA_VERSION = "1.0"
JOB_READ_PATH = "/api/v1/external-jobs/{job_id}"      # the contract's job read, relative to the controller: the body's result_url
MAX_URL_BYTES = 2048
MAX_HOSTS = 5
MAX_NEEDS_HUMAN = 10
SWEEP_SECONDS = 5.0                    # detection runs at most this often
SWEEP_LIMIT = 25                       # and over at most this many callback jobs that are not finished
SWEEP_BUDGET_SECONDS = 1.0             # (and stops early when it has used this long; each job costs a derivation, about as much as a read of it)
MAX_ATTEMPTS = 4
RETRY_DELAYS = (10, 60, 300)           # seconds after attempt 1, 2 and 3 (so attempts start at about 0, 10, 70 and 370 seconds)
SEND_SECONDS = 10.0
MAX_CONCURRENT = 4                     # deliveries in flight at once
PUMP_LIMIT = 50
OVERLAP_DEFAULT_SECONDS, OVERLAP_MAX_SECONDS = 24 * 3600, 7 * 24 * 3600
MAX_ACTIVE_SECRETS = 3
SECRET_BYTES = 32
OPEN_PORTS = (80, 443)                 # besides these, an explicit port must be 1024 to 65535

# The closed set of reasons a delivery failed or was refused (the same set the migration allows).  Never a response, a header or a value.
ERR_STATUS, ERR_REDIRECT, ERR_TIMEOUT, ERR_UNREACHABLE, ERR_CERTIFICATE, ERR_TOO_LARGE = "http_status", "redirect", "timeout", "unreachable", "certificate", "too_large"
ERR_ADDRESS, ERR_HOST, ERR_HTTP, ERR_RETIRED, ERR_NO_SECRET = "address", "host_not_allowed", "http_not_allowed", "registration_retired", "no_secret"
ERRORS = (ERR_STATUS, ERR_REDIRECT, ERR_TIMEOUT, ERR_UNREACHABLE, ERR_CERTIFICATE, ERR_TOO_LARGE, ERR_ADDRESS, ERR_HOST, ERR_HTTP, ERR_RETIRED, ERR_NO_SECRET)
_FAILURE_CODES = {http.CERTIFICATE: ERR_CERTIFICATE, http.UNREACHABLE: ERR_UNREACHABLE, http.TIMEOUT: ERR_TIMEOUT, http.REDIRECT: ERR_REDIRECT, http.TOO_LARGE: ERR_TOO_LARGE, http.ADDRESS: ERR_ADDRESS}
_REFUSALS = frozenset({ERR_ADDRESS, ERR_HOST, ERR_HTTP, ERR_RETIRED, ERR_NO_SECRET})      # (no further attempt can change these)

HEADER_EVENT, HEADER_DELIVERY, HEADER_TIMESTAMP, HEADER_SIGNATURE = "X-ForgeCommand-Event", "X-ForgeCommand-Delivery", "X-ForgeCommand-Timestamp", "X-ForgeCommand-Signature"
_PRINCIPAL = re.compile(r"^[A-Za-z0-9._:@-]{1,128}$")
_JOB_ID = re.compile(r"^job-[0-9a-f]{16}$")
_SECRET_ID = re.compile(r"^[0-9a-f]{16}$")


class CallbackRefused(ConductorError):
    """A plain refusal about a callback (what failed, why it matters, what to do next).  Nothing was changed.  Never contains a secret or the URL."""


class CallbackUrlInvalid(CallbackRefused):
    """The ``callback_url`` is malformed (a fault in the request itself); the intent layer answers it as an invalid parameter."""


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def url_digest(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def sign(secret: str, timestamp: int, body: bytes) -> str:
    """``sha256=<lower-case hex HMAC-SHA256(secret, timestamp + "." + body)>``.  The key is the secret exactly as it was printed (its 64 lower-case hex characters as ASCII), and the signed bytes are
    the decimal timestamp, a full stop and the body exactly as sent."""
    return "sha256=" + hmac.new(secret.encode("ascii"), str(int(timestamp)).encode("ascii") + b"." + body, hashlib.sha256).hexdigest()


def body_bytes(event: str, job_id: str, status: str, final: bool) -> str:
    """The body of a delivery: compact JSON, keys in a fixed order, a pointer and nothing else (no result, no plan text, no names)."""
    return json.dumps({"event": event, "job_id": job_id, "status": status, "final": bool(final), "result_url": JOB_READ_PATH.format(job_id=job_id), "schema_version": SCHEMA_VERSION},
                      separators=(",", ":"), ensure_ascii=True)


def checked_hosts(value: Any) -> list[str]:
    """One to five lower-case host names (or address literals, for a receiver on this machine or a private network).  No scheme, port, path or wildcard."""
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, (list, tuple)) or not 1 <= len(items) <= MAX_HOSTS:
        raise CallbackRefused(f"Callbacks need the hosts the controller may send to: at least one and at most {MAX_HOSTS} (example: --host receiver.example.test). Nothing was changed.")
    out: list[str] = []
    for item in items:
        text = item.strip().lower() if isinstance(item, str) else ""
        try:
            text = ipaddress.ip_address(text).compressed
        except ValueError:
            if not DNS_HOST.fullmatch(text) or re.fullmatch(r"[0-9.]+", text):
                raise CallbackRefused("One of the hosts given is not a host name or an address (it is not repeated here). Give only the name, such as receiver.example.test "
                                      "(no https://, no port, no path, no wildcard). Nothing was changed.") from None
        if text not in out:
            out.append(text)
    return sorted(out)


def overlap_seconds(value: Any) -> int:
    """The overlap of a rotation: ``90s``, ``15m``, ``12h``, ``7d`` or whole seconds; default 24 hours, at most 7 days."""
    if value in (None, ""):
        return OVERLAP_DEFAULT_SECONDS
    match = re.fullmatch(r"([0-9]{1,9})([smhd]?)", str(value).strip())
    if match is None:
        raise CallbackRefused("Give the overlap as a duration such as 12h or 2d (at most 7d). Nothing was changed.")
    seconds = int(match.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86_400}[match.group(2)]
    if not 0 <= seconds <= OVERLAP_MAX_SECONDS:
        raise CallbackRefused("The overlap is at most 7 days (7d). Choose a shorter one. Nothing was changed.")
    return seconds


def _normal_host(text: str) -> str:
    """A host as it is compared and stored: lower case, and an address literal in its compact form."""
    text = text.strip().lower()
    try:
        return ipaddress.ip_address(text).compressed
    except ValueError:
        return text


def split_url(url: Any) -> urllib.parse.SplitResult:
    """The parts of a ``callback_url`` that is well formed: text of at most 2 KiB, absolute, ``https`` or ``http``, a host, no credentials, no fragment, a valid port.  Raises ``CallbackUrlInvalid``
    (the words never repeat the URL)."""
    if (not isinstance(url, str) or not url or len(url.encode("utf-8")) > MAX_URL_BYTES or any(ord(char) <= 32 or ord(char) == 127 or char == "\\" for char in url) or "#" in url):
        raise CallbackUrlInvalid(f"params.callback_url must be an absolute https address of at most {MAX_URL_BYTES:,} bytes with no spaces, no fragment (#) and no credentials. The address is not repeated here.")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        raise CallbackUrlInvalid("params.callback_url is not a valid address (its port or host cannot be read). The address is not repeated here.") from None
    if parts.scheme not in ("https", "http") or not parts.hostname or not parts.netloc or parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise CallbackUrlInvalid("params.callback_url must be an absolute https address with a host and no user name or password. The address is not repeated here.")
    if port is not None and port == 0:
        raise CallbackUrlInvalid("params.callback_url names port 0, which is not a port. The address is not repeated here.")
    return parts


class JobCallbacks:
    """Registrations, secrets, the outbox and its delivery.  The database is the only state; ``inflight`` (delivery ids being sent now) is the only thing kept in memory, and a restart loses nothing.

    ``plain_http`` is a function that says whether the deployment setting ``jobs.callback_plain_http`` is on (read now, every time).  ``resolver``, ``context`` and ``send`` are seams for tests."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None, state_dir: str | Path | None = None, plain_http: Callable[[], bool] | None = None,
                 resolver: Callable[[str, int, float], Sequence[str]] | None = None, context: Any | None = None, send: Callable[..., http.Response] | None = None,
                 monotonic: Callable[[], float] = time.monotonic) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))
        self._state_dir = Path(state_dir) if state_dir is not None else None
        self._plain_http = plain_http or self._setting_plain_http
        self._resolver = resolver
        self._context = context
        self._send = send or http.request
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._inflight: dict[str, threading.Thread | None] = {}
        self._last_sweep: datetime | None = None
        self._sweeper: threading.Thread | None = None
        self._stopping = False      # set by stop(): no new sweep or delivery is started

    # ---- seams
    def _now(self) -> datetime:
        return self._clock().astimezone(UTC)

    def _setting_plain_http(self) -> bool:
        from .settings_store import SettingsStore
        return SettingsStore(self.db, clock=self._clock).current().callback_plain_http

    def _controller_key(self, *, create: bool) -> bytes:
        directory = self._state_dir if self._state_dir is not None else Path(self.db.path).parent
        return cred.ControllerKey(directory).load(create=create)

    # ================================================================================================ the deployment opt-in
    def registration(self, principal_id: str, connection: Any | None = None) -> dict[str, Any] | None:
        rows = self.db.query("SELECT * FROM job_callback_registrations WHERE principal_id=?", (principal_id,), connection=connection)
        if not rows:
            return None
        row = dict(rows[0])
        row["hosts"] = json.loads(row.pop("hosts_json"))
        row["allow_http"] = bool(row["allow_http"])
        return row

    def _active_secrets(self, principal_id: str, connection: Any | None = None) -> list[dict[str, Any]]:
        """The secrets in force now, newest first."""
        now = _iso(self._now())
        rows = self.db.query("SELECT secret_id,sealed_json,created_at,expires_at FROM job_callback_secrets WHERE principal_id=? AND retired_at IS NULL AND (expires_at IS NULL OR expires_at>?) "
                             "ORDER BY created_at DESC, rowid DESC", (principal_id, now), connection=connection)
        return [dict(row) for row in rows]

    def _new_secret(self, connection: Any, principal_id: str, actor: str) -> tuple[str, str]:
        """Make and store one secret (sealed); returns ``(secret_id, value)``.  The value goes to the caller once and nowhere else."""
        value = secrets.token_bytes(SECRET_BYTES).hex()
        secret_id = secrets.token_hex(8)
        sealed = key_store.seal(self._controller_key(create=True), self._seal_name(principal_id), secret_id, value)
        connection.execute("INSERT INTO job_callback_secrets(secret_id,principal_id,sealed_json,created_at,created_by) VALUES(?,?,?,?,?)",
                           (secret_id, principal_id, json.dumps(sealed, sort_keys=True, separators=(",", ":")), _iso(self._now()), actor[:200]))
        return secret_id, value

    @staticmethod
    def _seal_name(principal_id: str) -> str:
        return f"job-callback:{principal_id}"

    def _principal_kind(self, connection: Any, principal_id: str) -> str:
        if not isinstance(principal_id, str) or not _PRINCIPAL.fullmatch(principal_id):
            raise CallbackRefused("Name an automation principal (forgecommand token issue --kind automation makes one). Nothing was changed.")
        row = connection.execute("SELECT principal_kind FROM operator_principals WHERE principal_id=?", (principal_id,)).fetchone()
        if row is None:
            raise CallbackRefused(f"There is no principal {principal_id[:60]!r}. Callbacks are for an automation principal that exists; see `forgecommand token list`. Nothing was changed.")
        if row["principal_kind"] != "automation":
            raise CallbackRefused(f"Principal {principal_id[:60]!r} is not an automation principal, and callbacks are only for automation principals (a person reads the dashboard). Nothing was changed.")
        return str(row["principal_kind"])

    def _audit(self, connection: Any, actor: str, event_type: str, reason: str, details: Mapping[str, Any]) -> None:
        self.db.audit(connection, actor=actor, event_type=event_type, reason=reason, controller_version=__version__, policy_version=POLICY, details=dict(details))

    def enable(self, principal_id: str, hosts: Any, *, allow_http: bool, actor: str) -> dict[str, Any]:
        """Enable callbacks for one automation principal (the deployment opt-in) and make its first secret.  The secret is in the answer once and is never stored or logged in the clear."""
        listed = checked_hosts(hosts)
        now = _iso(self._now())
        with self.db.transaction() as connection:
            self._principal_kind(connection, principal_id)
            existing = connection.execute("SELECT state FROM job_callback_registrations WHERE principal_id=?", (principal_id,)).fetchone()
            if existing is not None and existing["state"] == "active":
                raise CallbackRefused(f"Callbacks are already enabled for {principal_id[:60]!r}. To change the secret use `forgecommand principal callback rotate`; to change the hosts, disable callbacks and enable them again. "
                                      "Nothing was changed.")
            if existing is None:
                connection.execute("INSERT INTO job_callback_registrations(principal_id,hosts_json,allow_http,state,enabled_at,enabled_by,changed_at,changed_by) VALUES(?,?,?,?,?,?,?,?)",
                                   (principal_id, json.dumps(listed), int(bool(allow_http)), "active", now, actor[:200], now, actor[:200]))
            else:
                connection.execute("UPDATE job_callback_registrations SET hosts_json=?,allow_http=?,state='active',enabled_at=?,enabled_by=?,changed_at=?,changed_by=? WHERE principal_id=?",
                                   (json.dumps(listed), int(bool(allow_http)), now, actor[:200], now, actor[:200], principal_id))
            secret_id, value = self._new_secret(connection, principal_id, actor)
            self._audit(connection, actor, "JOB_CALLBACK_ENABLED", f"callbacks were enabled for automation principal {principal_id}",
                        {"principal_id": principal_id, "hosts": listed, "allow_http": bool(allow_http), "secret_id": secret_id})
        effective = bool(allow_http) and self._plain_http_now()
        return {"principal_id": principal_id, "hosts": listed, "allow_http": bool(allow_http), "plain_http_in_effect": effective, "secret_id": secret_id, "secret": value,
                "note": "This is the only time the signing secret is shown; it is stored only sealed under the controller key. Give it to the receiver now."
                        + ("" if not allow_http or effective else " Plain http is allowed for this principal but is not in effect until an administrator also turns on the deployment setting jobs.callback_plain_http.")}

    def rotate(self, principal_id: str, *, overlap: Any = None, actor: str) -> dict[str, Any]:
        """Make a new secret (printed once).  The secret in force until now stays active for the overlap (default 24 hours, at most 7 days); a delivery in the overlap carries one signature per secret."""
        seconds = overlap_seconds(overlap)
        now = self._now()
        with self.db.transaction() as connection:
            self._principal_kind(connection, principal_id)
            registration = connection.execute("SELECT state FROM job_callback_registrations WHERE principal_id=?", (principal_id,)).fetchone()
            if registration is None or registration["state"] != "active":
                raise CallbackRefused(f"Callbacks are not enabled for {principal_id[:60]!r}, so there is no secret to rotate. Enable them first: forgecommand principal callback enable. Nothing was changed.")
            active = self._active_secrets(principal_id, connection)
            if len(active) >= MAX_ACTIVE_SECRETS:
                raise CallbackRefused(f"{len(active)} secrets are already in force for {principal_id[:60]!r}. Wait until an earlier overlap ends (`forgecommand principal callback show` says when), "
                                      "or disable callbacks and enable them again. Nothing was changed.")
            until = _iso(now + timedelta(seconds=seconds))
            for item in active:
                if item["expires_at"] is None or item["expires_at"] > until:      # (a shorter overlap already running is kept)
                    connection.execute("UPDATE job_callback_secrets SET expires_at=? WHERE secret_id=?", (until, item["secret_id"]))
            secret_id, value = self._new_secret(connection, principal_id, actor)
            connection.execute("UPDATE job_callback_registrations SET changed_at=?,changed_by=? WHERE principal_id=?", (_iso(now), actor[:200], principal_id))
            self._audit(connection, actor, "JOB_CALLBACK_ROTATED", f"the callback secret of automation principal {principal_id} was rotated",
                        {"principal_id": principal_id, "secret_id": secret_id, "overlap_seconds": seconds, "previous_ends_at": until if active else None, "previous_secrets": len(active)})
        return {"principal_id": principal_id, "secret_id": secret_id, "secret": value, "overlap_seconds": seconds, "previous_ends_at": until if active else None,
                "note": "This is the only time the new signing secret is shown. Until the overlap ends each delivery carries a signature for the new secret and one for the previous secret, newest first."}

    def disable(self, principal_id: str, *, actor: str) -> dict[str, Any]:
        """Retire every secret (their sealed values are wiped) and end the principal's callbacks.  Pending deliveries end ``refused``."""
        now = _iso(self._now())
        with self.db.transaction() as connection:
            self._principal_kind(connection, principal_id)
            registration = connection.execute("SELECT state FROM job_callback_registrations WHERE principal_id=?", (principal_id,)).fetchone()
            if registration is None:
                raise CallbackRefused(f"Callbacks were never enabled for {principal_id[:60]!r}, so there is nothing to disable. Nothing was changed.")
            retired = connection.execute("UPDATE job_callback_secrets SET retired_at=?,sealed_json=NULL WHERE principal_id=? AND retired_at IS NULL", (now, principal_id)).rowcount
            ended = connection.execute("UPDATE job_callback_deliveries SET state='refused',next_attempt_at=NULL,last_error=? WHERE state='pending' AND job_id IN "
                                       "(SELECT job_id FROM job_callbacks WHERE principal_id=?)", (ERR_RETIRED, principal_id)).rowcount
            connection.execute("UPDATE job_callback_registrations SET state='disabled',changed_at=?,changed_by=? WHERE principal_id=?", (now, actor[:200], principal_id))
            self._audit(connection, actor, "JOB_CALLBACK_DISABLED", f"callbacks were disabled for automation principal {principal_id}",
                        {"principal_id": principal_id, "secrets_retired": retired, "deliveries_refused": ended})
        return {"principal_id": principal_id, "state": "disabled", "secrets_retired": retired, "deliveries_refused": ended,
                "note": "Callbacks are off for this principal. Jobs it already submitted keep working; they are read by polling."}

    def show(self, principal_id: str, *, actor: str) -> dict[str, Any]:
        """What is set for one principal: its hosts, whether it may use http, and the ids, creation and expiry times of the secrets in force.  Never a secret."""
        with self.db.transaction() as connection:
            self._principal_kind(connection, principal_id)
            registration = self.registration(principal_id, connection)
            view: dict[str, Any] = {"principal_id": principal_id, "enabled": False, "state": "not enabled"}
            if registration is not None:
                view = {"principal_id": principal_id, "enabled": registration["state"] == "active", "state": registration["state"], "hosts": registration["hosts"], "allow_http": registration["allow_http"],
                        "plain_http_in_effect": registration["allow_http"] and self._plain_http_now(), "enabled_at": registration["enabled_at"], "enabled_by": registration["enabled_by"],
                        "secrets": [{"secret_id": item["secret_id"], "created_at": item["created_at"], "expires_at": item["expires_at"]} for item in self._active_secrets(principal_id, connection)]}
            self._audit(connection, actor, "JOB_CALLBACK_SHOWN", f"callbacks of automation principal {principal_id} were shown", {"principal_id": principal_id})
        return view

    def _plain_http_now(self) -> bool:
        try:
            return bool(self._plain_http())
        except Exception:  # noqa: BLE001 - a setting that cannot be read is off
            return False

    # ================================================================================================ a callback_url at job.submit
    def check_url(self, principal_id: str, url: Any, connection: Any | None = None) -> dict[str, Any]:
        """The judgement of a ``callback_url`` for one principal: ``{"host", "transport", "digest"}``, or ``CallbackUrlInvalid`` (the request is malformed) / ``CallbackRefused`` (the deployment or the
        principal does not allow it).  Nothing is resolved here (every attempt resolves afresh) and no message repeats the URL."""
        parts = split_url(url)
        registration = self.registration(principal_id, connection)
        if registration is None or registration["state"] != "active":
            raise CallbackRefused("Callbacks are not enabled for this automation principal, so the job was not accepted and nothing was started. An administrator enables them at the controller's own command line "
                                  "(forgecommand principal callback enable); until then, leave callback_url out and read the job by polling.")
        host, port = _normal_host(str(parts.hostname)), parts.port
        if host not in registration["hosts"]:
            raise CallbackRefused("The host of callback_url is not on the list of hosts an administrator allowed for this automation principal, so the job was not accepted and nothing was started. "
                                  "Use an allowed host (`forgecommand principal callback show` lists them for an administrator) or leave callback_url out.")
        if port is not None and port not in OPEN_PORTS and not 1024 <= port <= 65535:
            raise CallbackRefused("callback_url names a port that callbacks do not use (a port is 80, 443 or 1024 to 65535), so the job was not accepted and nothing was started. Use another port or leave callback_url out.")
        if parts.scheme == "http" and not (registration["allow_http"] and self._plain_http_now()):
            raise CallbackRefused("callback_url uses plain http, which is off for this controller or for this automation principal, so the job was not accepted and nothing was started. Use an https address, "
                                  "or ask an administrator to allow plain http (it needs both the setting jobs.callback_plain_http and --allow-http for the principal), or leave callback_url out.")
        return {"host": host, "transport": parts.scheme, "digest": url_digest(str(url))}

    def record(self, connection: Any, job_id: str, principal_id: str, url: str, checked: Mapping[str, Any]) -> None:
        """Remember a job's callback, inside the transaction that records the job.  The address is stored sealed (never in clear); its digest and host are what audit and evidence carry."""
        sealed = key_store.seal(self._controller_key(create=True), self._url_seal_name(job_id), "url", url)
        connection.execute("INSERT INTO job_callbacks(job_id,principal_id,url_sealed,url_sha256,host,transport,created_at) VALUES(?,?,?,?,?,?,?)",
                           (job_id, principal_id, json.dumps(sealed, sort_keys=True, separators=(",", ":")), checked["digest"], checked["host"], checked["transport"], _iso(self._now())))

    @staticmethod
    def _url_seal_name(job_id: str) -> str:
        return f"job-callback-url:{job_id}"

    def _unseal_url(self, row: Mapping[str, Any]) -> str | None:
        """The address of a delivery, or ``None`` when it cannot be unsealed (a database restored on another machine, a changed row, a missing controller key).  The failure's message is not kept."""
        try:
            return key_store.unseal(self._controller_key(create=False), self._url_seal_name(str(row["job_id"])), "url", json.loads(str(row["url_sealed"])))
        except Exception:  # noqa: BLE001
            return None

    def read_view(self, job_id: str) -> dict[str, Any] | None:
        """What a job read shows of its callback, or ``None`` when none was requested: the transport and each event's delivery state.  Never the URL."""
        rows = self.db.query("SELECT transport FROM job_callbacks WHERE job_id=?", (job_id,))
        if not rows:
            return None
        events = self.db.query("SELECT event,delivery_id,state,attempts,last_error,delivered_at FROM job_callback_deliveries WHERE job_id=? ORDER BY created_at, rowid", (job_id,))
        return {"transport": str(rows[0]["transport"]), "events": [{"event": row["event"], "delivery_id": row["delivery_id"], "state": row["state"], "attempts": int(row["attempts"]),
                                                                  "last_error": row["last_error"], "delivered_at": row["delivered_at"]} for row in events]}

    # ================================================================================================ detection
    def sweep(self, status_of: Callable[[str], tuple[str, bool] | None], *, force: bool = False) -> int:
        """Queue the events that the callback jobs' derived statuses call for.  ``status_of(job_id)`` is the existing derivation: ``(status, final)`` or ``None`` when the job cannot be read now.  At
        most every ``SWEEP_SECONDS``, over at most ``SWEEP_LIMIT`` jobs that are not finished, and for at most ``SWEEP_BUDGET_SECONDS``.  Changes nothing about a job.  Returns how many deliveries were queued."""
        now = self._now()
        if not force and self._last_sweep is not None and (now - self._last_sweep).total_seconds() < SWEEP_SECONDS:
            return 0
        self._last_sweep = now
        queued = 0
        try:
            self._retire_expired(now)
            rows = self.db.query("SELECT c.job_id FROM job_callbacks c JOIN job_callback_registrations r ON r.principal_id=c.principal_id WHERE c.finished=0 AND r.state='active' "
                                 "ORDER BY c.checked_at IS NOT NULL, c.checked_at, c.created_at LIMIT ?", (SWEEP_LIMIT,))
        except Exception:  # noqa: BLE001 - detection never raises into the controller loop
            LOG.warning("jobs with a callback could not be listed")
            return 0
        started = self._monotonic()
        for row in rows:
            if self._monotonic() - started > SWEEP_BUDGET_SECONDS:
                break
            try:
                seen = status_of(str(row["job_id"]))
                if seen is not None:
                    queued += self._observe(str(row["job_id"]), seen[0], bool(seen[1]))
            except Exception:  # noqa: BLE001 - one job that cannot be judged must not stop the others
                LOG.warning("job %s: its callback state could not be updated", row["job_id"])
        return queued

    def start_sweep(self, status_of: Callable[[str], tuple[str, bool] | None], *, wait: bool = False) -> bool:
        """Start a detection pass on its own thread when one is due (at most every ``SWEEP_SECONDS``) and none is running, and return at once: the serving loop never waits for the derivations.
        Returns whether a pass was started.  ``wait`` is for tests."""
        now = self._now()
        with self._lock:
            if self._stopping or (self._sweeper is not None and self._sweeper.is_alive()) or (self._last_sweep is not None and (now - self._last_sweep).total_seconds() < SWEEP_SECONDS):
                return False
            thread = threading.Thread(target=self.sweep, args=(status_of,), kwargs={"force": True}, name="forgecommand-callback-sweep", daemon=True)
            thread.start()      # (started under the lock, then recorded: stop() never sees a recorded thread that is not started; start() waits only for the thread to begin, not for the lock)
            self._sweeper = thread
            self._last_sweep = now
        if wait:
            thread.join()
        return True

    def stop(self, timeout: float = 3.0) -> list[str]:
        """Start nothing further and wait up to ``timeout`` seconds in all for the running sweep and deliveries to end (serve() calls this at shutdown).  Returns the names of the threads still running."""
        with self._lock:
            self._stopping = True
            threads = [self._sweeper, *self._inflight.values()]
        deadline = time.monotonic() + timeout
        late: list[str] = []
        for thread in threads:
            if thread is None or thread is threading.current_thread():
                continue
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
            if thread.is_alive():
                late.append(thread.name)
        return late

    def _retire_expired(self, now: datetime) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE job_callback_secrets SET retired_at=?,sealed_json=NULL WHERE retired_at IS NULL AND expires_at IS NOT NULL AND expires_at<=?", (_iso(now), _iso(now)))

    def _observe(self, job_id: str, status: str, final: bool) -> int:
        """One job's observation: ``job.finished`` once when the result first reads final, ``job.needs_human`` each time the status enters ``NEEDS_HUMAN`` from another (or from none yet seen)."""
        queued = 0
        now = _iso(self._now())
        with self.db.transaction() as connection:
            row = connection.execute("SELECT c.last_status,c.needs_human_count,c.finished,c.transport,r.state FROM job_callbacks c JOIN job_callback_registrations r ON r.principal_id=c.principal_id "
                                     "WHERE c.job_id=?", (job_id,)).fetchone()
            if row is None or row["finished"] or row["state"] != "active":
                return 0
            count, finished = int(row["needs_human_count"]), 0
            if final:
                self._enqueue(connection, job_id, EVENT_FINISHED, 1, status, True, str(row["transport"]))
                finished, queued = 1, 1
            elif status == "NEEDS_HUMAN" and row["last_status"] != "NEEDS_HUMAN" and count < MAX_NEEDS_HUMAN:
                count += 1
                self._enqueue(connection, job_id, EVENT_NEEDS_HUMAN, count, status, False, str(row["transport"]))
                queued = 1
            connection.execute("UPDATE job_callbacks SET last_status=?,needs_human_count=?,finished=?,checked_at=? WHERE job_id=?", (status[:40], count, finished, now, job_id))
        return queued

    def _enqueue(self, connection: Any, job_id: str, event: str, ordinal: int, status: str, final: bool, transport: str) -> str:
        now = _iso(self._now())
        delivery_id = str(uuid.uuid4())
        connection.execute("INSERT INTO job_callback_deliveries(delivery_id,job_id,event,ordinal,body,transport,state,attempts,next_attempt_at,created_at) VALUES(?,?,?,?,?,?,'pending',0,?,?)",
                           (delivery_id, job_id, event, ordinal, body_bytes(event, job_id, status, final), transport, now, now))
        return delivery_id

    # ================================================================================================ delivery
    def pump(self, *, wait: bool = False) -> int:
        """Start the deliveries that are due, at most ``MAX_CONCURRENT`` at once, each on its own thread.  Returns at once (it never waits for the network); ``wait`` is for tests."""
        with self._lock:
            if self._stopping:
                return 0
            for delivery_id in [key for key, thread in self._inflight.items() if thread is not None and not thread.is_alive()]:
                del self._inflight[delivery_id]
            free = MAX_CONCURRENT - len(self._inflight)
            skipped = set(self._inflight)
        if free <= 0:
            return 0
        try:
            rows = self.db.query("SELECT delivery_id FROM job_callback_deliveries WHERE state='pending' AND next_attempt_at<=? ORDER BY next_attempt_at, rowid LIMIT ?", (_iso(self._now()), PUMP_LIMIT))
        except Exception:  # noqa: BLE001
            LOG.warning("the callback deliveries could not be listed")
            return 0
        started: list[threading.Thread] = []
        for row in rows:
            delivery_id = str(row["delivery_id"])
            if len(started) >= free:
                break
            with self._lock:
                if self._stopping:
                    break
                if delivery_id in self._inflight or delivery_id in skipped:
                    continue
                thread = threading.Thread(target=self._run, args=(delivery_id,), name="forgecommand-callback", daemon=True)
                thread.start()      # (under the lock, as in start_sweep)
                self._inflight[delivery_id] = thread
            started.append(thread)
        if wait:
            for thread in started:
                thread.join()
        return len(started)

    def idle(self) -> bool:
        with self._lock:
            return not any(thread is not None and thread.is_alive() for thread in [*self._inflight.values(), self._sweeper])

    def _run(self, delivery_id: str) -> None:
        try:
            self.attempt(delivery_id)
        except Exception:  # noqa: BLE001 - a delivery problem never leaves the thread; the row stays pending and is tried again
            LOG.warning("a callback delivery attempt ended unexpectedly")

    def attempt(self, delivery_id: str) -> str:
        """One attempt at one due delivery (synchronous; ``pump`` runs it on a thread).  Returns the state afterwards: ``pending``, ``delivered``, ``failed`` or ``refused``."""
        now = self._now()
        claimed = self._claim(delivery_id, now)
        if claimed is None:
            return "pending"
        row, attempts = claimed
        if attempts is None:                                                  # (a fourth attempt that never finished: the delivery ends here)
            return self._finish(row, "failed", MAX_ATTEMPTS, ERR_TIMEOUT)
        if row.get("early_error"):
            return self._finish(row, "refused", attempts, str(row["early_error"]))
        url = self._unseal_url(row)
        if url is None:                                                       # (sealed under another controller key: the same code as a secret that cannot be unsealed)
            return self._finish(row, "refused", attempts, ERR_NO_SECRET)
        outcome = self._deliver(row, url)
        if outcome is None:
            return self._finish(row, "delivered", attempts, None)
        if outcome in _REFUSALS:
            return self._finish(row, "refused", attempts, outcome)
        if attempts >= MAX_ATTEMPTS:
            return self._finish(row, "failed", attempts, outcome)
        return self._retry(row, attempts, outcome)

    def _claim(self, delivery_id: str, now: datetime) -> tuple[dict[str, Any], int | None] | None:
        """Count the attempt before it is made (so a crash in the middle cannot make a fifth), and set a retry time in case the process stops."""
        with self.db.transaction() as connection:
            row = connection.execute("SELECT d.delivery_id,d.job_id,d.event,d.body,d.transport,d.attempts,d.state,d.next_attempt_at,c.principal_id,c.url_sealed,c.url_sha256,c.host "
                                     "FROM job_callback_deliveries d JOIN job_callbacks c ON c.job_id=d.job_id WHERE d.delivery_id=?", (delivery_id,)).fetchone()
            if row is None or row["state"] != "pending" or str(row["next_attempt_at"]) > _iso(now):
                return None
            made = int(row["attempts"])
            item = dict(row)
            if made >= MAX_ATTEMPTS:
                return item, None
            attempts = made + 1
            delay = RETRY_DELAYS[min(attempts - 1, len(RETRY_DELAYS) - 1)]
            connection.execute("UPDATE job_callback_deliveries SET attempts=?,next_attempt_at=? WHERE delivery_id=?", (attempts, _iso(now + timedelta(seconds=delay)), delivery_id))
            # the registration and the secrets are read in this same step (one snapshot with the claim), so an attempt is never started for a principal that was switched off before it
            item["early_error"] = self._precheck(item, connection) or (None if self._active_secrets(str(item["principal_id"]), connection) else ERR_NO_SECRET)
            return item, attempts

    def _precheck(self, row: Mapping[str, Any], connection: Any | None = None) -> str | None:
        """The policy checks that need no network, made again on every attempt: the registration is still active, the host is still on its list, and plain http is still allowed on both sides."""
        registration = self.registration(str(row["principal_id"]), connection)
        if registration is None or registration["state"] != "active":
            return ERR_RETIRED
        if str(row["host"]) not in registration["hosts"]:
            return ERR_HOST
        if row["transport"] == "http" and not (registration["allow_http"] and self._plain_http_now()):
            return ERR_HTTP
        return None

    def _secrets(self, principal_id: str) -> list[Any]:
        """The secrets in force, newest first, unsealed for this attempt only (``key_store.Secret`` cannot be printed or logged by accident).  One that cannot be unsealed is left out."""
        out: list[Any] = []
        try:
            key = self._controller_key(create=False)
        except Exception:  # noqa: BLE001 - without the controller key nothing can be signed
            return out
        for item in self._active_secrets(principal_id):
            try:
                out.append(key_store.Secret(key_store.unseal(key, self._seal_name(principal_id), str(item["secret_id"]), json.loads(str(item["sealed_json"])))))
            except Exception:  # noqa: BLE001 - a damaged or foreign row is not used; the message of the error is not kept
                continue
        return out

    def _deliver(self, row: Mapping[str, Any], url: str) -> str | None:
        """Resolve afresh, check, connect to the checked addresses only, send, and judge the status.  ``None`` is success; otherwise the error code."""
        from . import mcp_probe
        try:
            target = mcp_probe.classify(url, resolver=self._resolver)
        except mcp_probe._Stop as stop:      # noqa: SLF001 - the probe's own resolve-and-refuse outcome
            return ERR_ADDRESS if stop.outcome == mcp_probe.ADDRESS_REFUSED else ERR_TIMEOUT if stop.outcome == mcp_probe.TIMED_OUT else ERR_UNREACHABLE
        except Exception:  # noqa: BLE001
            return ERR_UNREACHABLE
        if _normal_host(target.host) != _normal_host(str(row["host"])):      # (the same form as ``check_url`` stores: an address literal in its compact form, a name in lower case)
            return ERR_HOST
        error = self._precheck(row)       # (once more immediately before the send, after the name lookup: a principal switched off, a host taken off its list or http turned off meanwhile ends the delivery here)
        if error is not None:
            return error
        held = self._secrets(str(row["principal_id"]))
        if not held:
            return ERR_NO_SECRET
        body = str(row["body"]).encode("utf-8")
        stamp = int(self._now().timestamp())
        headers = {HEADER_EVENT: str(row["event"]), HEADER_DELIVERY: str(row["delivery_id"]), HEADER_TIMESTAMP: str(stamp),
                   HEADER_SIGNATURE: ",".join(sign(item.reveal(), stamp, body) for item in held), "Content-Type": "application/json"}
        try:
            context = self._context if self._context is not None else (http.tls_context(None) if target.scheme == "https" else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))      # (plain http has no certificate to check)
            response = self._send(url, method="POST", headers=headers, body=body, allowed_host=target.host, context=context, total_seconds=SEND_SECONDS, pinned=list(target.addresses),
                                 plain_http=target.scheme == "http", discard_body=True)
        except http.HttpsFailure as failure:
            return _FAILURE_CODES.get(failure.kind, ERR_UNREACHABLE)
        except Exception:  # noqa: BLE001
            return ERR_UNREACHABLE
        return None if 200 <= int(response.status) < 300 else ERR_STATUS

    def _retry(self, row: Mapping[str, Any], attempts: int, error: str) -> str:
        delay = RETRY_DELAYS[min(attempts - 1, len(RETRY_DELAYS) - 1)]
        with self.db.transaction() as connection:
            connection.execute("UPDATE job_callback_deliveries SET last_error=?,next_attempt_at=? WHERE delivery_id=? AND state='pending'",
                               (error, _iso(self._now() + timedelta(seconds=delay)), row["delivery_id"]))
        return "pending"

    def _finish(self, row: Mapping[str, Any], state: str, attempts: int, error: str | None) -> str:
        now = _iso(self._now())
        with self.db.transaction() as connection:
            changed = connection.execute("UPDATE job_callback_deliveries SET state=?,attempts=?,next_attempt_at=NULL,last_error=?,delivered_at=? WHERE delivery_id=? AND state='pending'",
                                         (state, attempts, error, now if state == "delivered" else None, row["delivery_id"])).rowcount
            if changed:
                self._audit(connection, "controller", {"delivered": "JOB_CALLBACK_DELIVERED", "failed": "JOB_CALLBACK_FAILED", "refused": "JOB_CALLBACK_REFUSED"}[state],
                            f"the {row['event']} callback of job {row['job_id']} ended {state}",
                            {"job_id": row["job_id"], "delivery_id": row["delivery_id"], "callback_event": row["event"], "host": row["host"], "url_sha256": row["url_sha256"],
                             "transport": row["transport"], "attempts": attempts, "last_error": error})
        return state
