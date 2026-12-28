"""A key store that speaks the OpenBao/Vault-compatible HTTP API, reached with AppRole (Stage 17b.2, D-038, D-040).

Nothing is embedded: this is a small HTTP client for four calls of the documented API (AppRole login, token renewal, a KV version 2 read and write), used over HTTPS only.  The address,
the AppRole mount and the optional private certificate authority file come from the setting ``keys.openbao``; the AppRole role ID and secret ID are themselves stored keys (a systemd
credential or an encrypted key), read fresh when the controller needs to log in.

* Transport: ``https_client`` (certificate and host name checking, exactly the configured host, no proxy, no redirect, a 10 second connect limit, a total limit, 1 MiB).
* The controller's token is kept **in memory only**.  Before it expires the controller renews it (when the store says it is renewable) or logs in again.  A 403 is told apart by asking the
  store about the token (``lookup-self``): a token the store no longer accepts is replaced by one new login and the call is repeated once; a token it accepts met a policy denial, which a
  new login would not change.  Each login uses up one use of a limited-use secret ID (``secret_id_num_uses``), so a secret ID that allows a single use cannot support renewals by login: give
  the role a secret ID with enough uses, or none limited.  The token is never written to disk, a log, the audit trail or a message.
* Failures give ``KeyUnavailable`` with fixed words: what failed, why it matters and what to do next.  What the store said is never repeated.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Mapping

from . import https_client as http
from .key_store import KeyUnavailable, Secret

LOGIN_RETRY_SECONDS = 30.0
RENEW_BEFORE_FRACTION = 0.25          # renew when this fraction of the lease (or less) is left
MIN_TOKEN_SECONDS = 15.0
TOTAL_SECONDS = 20.0
_DEFAULT_MOUNT = "approle"


def host_of_address(address: str) -> str:
    return http.host_of(address)


class BaoClient:
    """One key store.  ``credentials`` returns ``(role id, secret id)`` as ``Secret`` objects and is called only when a login is needed."""

    def __init__(self, config: Mapping[str, Any], *, credentials: Callable[[], tuple[Secret, Secret]], context: Any, clock: Callable[[], float] = time.monotonic,
                 total_seconds: float = TOTAL_SECONDS) -> None:
        self.address = str(config["address"]).rstrip("/")
        self.approle_mount = str(config.get("approle_mount") or _DEFAULT_MOUNT)
        self.host = host_of_address(self.address)
        self._credentials = credentials
        self._context = context
        self._clock = clock
        self._total = total_seconds
        self._lock = threading.RLock()
        self._token: Secret | None = None
        self._expires = 0.0
        self._lease = 0.0
        self._renewable = False

    # ---- one request
    def _call(self, method: str, path: str, *, body: Mapping[str, Any] | None = None, token: Secret | None = None, name: str) -> http.Response:
        url = self.address + path
        headers = {"X-Vault-Token": token.reveal()} if token is not None else {}
        data = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
        try:
            return http.request(url, method=method, headers=headers, body=data, allowed_host=self.host, context=self._context, total_seconds=self._total)
        except http.HttpsFailure as exc:
            raise KeyUnavailable(f"The key store at {self.host} could not be used for the stored key `{name}`: {exc.words}. Nothing was sent that it should not have. Check the key store's address and "
                                 f"certificate and that it is running (forgecommand secrets store show), then run: forgecommand secrets test {name}", code="STORE_" + exc.kind.upper()) from None

    @staticmethod
    def _object(response: http.Response) -> dict[str, Any]:
        try:
            value = json.loads(response.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    # ---- the token
    def _login(self, name: str) -> Secret:
        role, secret = self._credentials()
        response = self._call("POST", f"/v1/auth/{urllib.parse.quote(self.approle_mount)}/login", body={"role_id": role.reveal(), "secret_id": secret.reveal()}, name=name)
        if response.status in {400, 403, 404}:
            raise KeyUnavailable(f"The key store at {self.host} did not accept the controller's AppRole login, so the stored key `{name}` could not be read. The role ID or secret ID may have been "
                                 "rotated or revoked in the store. Replace them (forgecommand secrets rotate on the keys named in `forgecommand secrets store show`), then run: "
                                 f"forgecommand secrets test {name}", code="STORE_LOGIN_REFUSED")
        if response.status != 200:
            raise KeyUnavailable(f"The key store at {self.host} could not log the controller in (it answered with an error), so the stored key `{name}` could not be read. Try again in a moment; if it "
                                 f"keeps happening, check the key store, then run: forgecommand secrets test {name}", code="STORE_ERROR")
        auth = self._object(response).get("auth")
        token = auth.get("client_token") if isinstance(auth, dict) else None
        lease = auth.get("lease_duration") if isinstance(auth, dict) else None
        if not isinstance(token, str) or not token or len(token) > 4096 or isinstance(lease, bool) or not isinstance(lease, (int, float)) or lease <= 0:
            raise KeyUnavailable(f"The key store at {self.host} answered the login in a form the controller does not understand, so the stored key `{name}` was not read. Check that the address is "
                                 "an OpenBao or Vault-compatible key store with AppRole turned on.", code="STORE_UNREADABLE")
        self._token, self._lease, self._renewable = Secret(token), float(lease), bool(auth.get("renewable"))
        self._expires = self._clock() + self._lease
        return self._token

    def _renew(self, name: str) -> Secret | None:
        token = self._token
        if token is None or not self._renewable:
            return None
        try:
            response = self._call("POST", "/v1/auth/token/renew-self", body={}, token=token, name=name)
        except KeyUnavailable:
            return None
        auth = self._object(response).get("auth") if response.status == 200 else None
        lease = auth.get("lease_duration") if isinstance(auth, dict) else None
        if isinstance(lease, bool) or not isinstance(lease, (int, float)) or lease <= 0:
            return None
        self._lease, self._renewable = float(lease), bool(auth.get("renewable", True))
        self._expires = self._clock() + self._lease
        return token

    def _token_for(self, name: str) -> Secret:
        """A token with enough life left: the one held, renewed if it is nearly out, or a new login.  Never touches the disk."""
        with self._lock:
            remaining = self._expires - self._clock()
            if self._token is not None and remaining > max(MIN_TOKEN_SECONDS, self._lease * RENEW_BEFORE_FRACTION):
                return self._token
            if self._token is not None and remaining > 0:
                renewed = self._renew(name)
                if renewed is not None:
                    return renewed
            self._token = None
            return self._login(name)

    def forget_token(self) -> None:
        with self._lock:
            self._token, self._expires = None, 0.0

    def _authorised(self, method: str, path: str, *, body: Mapping[str, Any] | None, name: str) -> http.Response:
        """A call with the controller's token; a 403 means the token was revoked or expired early: log in again once and repeat the call once."""
        token = self._token_for(name)
        response = self._call(method, path, body=body, token=token, name=name)
        if response.status == 403:
            # A 403 is either a token the store no longer accepts (revoked, expired early) or a policy that does not allow this call.  Ask the store about the token: only a token it does not
            # accept is replaced by a new login (which uses up a login of a limited-use secret ID); a token it accepts met a policy denial, and logging in again would not change that.
            probe = self._call("GET", "/v1/auth/token/lookup-self", token=token, name=name)
            if probe.status == 200:
                return response
            self.forget_token()
            response = self._call(method, path, body=body, token=self._token_for(name), name=name)
        return response

    # ---- the KV version 2 calls
    def _kv_path(self, kind: str, mount: str, path: str) -> str:
        return f"/v1/{urllib.parse.quote(mount, safe='')}/{kind}/{urllib.parse.quote(path, safe='/')}"

    def _refused(self, response: http.Response, name: str, doing: str) -> KeyUnavailable:
        if response.status == 403:
            return KeyUnavailable(f"The key store at {self.host} does not allow the controller to {doing} the stored key `{name}` (its policy refused). Give the controller's AppRole a policy that "
                                  f"allows it, then run: forgecommand secrets test {name}", code="STORE_POLICY")
        if response.status == 404:
            return KeyUnavailable(f"The key store at {self.host} has no such secret (or version) for the stored key `{name}`. Check the mount, path and field, or put the key there, then run: "
                                  f"forgecommand secrets test {name}", code="STORE_MISSING")
        return KeyUnavailable(f"The key store at {self.host} answered with an error when the controller tried to {doing} the stored key `{name}`. Try again in a moment, then run: "
                              f"forgecommand secrets test {name}", code="STORE_ERROR")

    def _data(self, mount: str, path: str, version: int | None, name: str) -> tuple[dict[str, Any], int]:
        """The fields of one KV version and its number; ``version`` None reads the newest."""
        query = f"?version={int(version)}" if version is not None else ""
        response = self._authorised("GET", self._kv_path("data", mount, path) + query, body=None, name=name)
        if response.status != 200:
            raise self._refused(response, name, "read")
        data = self._object(response).get("data")
        inner = data.get("data") if isinstance(data, dict) else None
        meta = data.get("metadata") if isinstance(data, dict) else None
        number = meta.get("version") if isinstance(meta, dict) else None
        if version is not None and number != version:      # the store answered with another version than the one asked for: the pinned value is not what was read
            raise KeyUnavailable(f"The key store at {self.host} answered with a different version of the secret than the one the stored key `{name}` is pinned to, so it was not used. Check it: "
                                 f"forgecommand secrets test {name}", code="STORE_UNREADABLE")
        if not isinstance(inner, dict) or isinstance(number, bool) or not isinstance(number, int) or (isinstance(meta, dict) and (meta.get("destroyed") or meta.get("deletion_time"))):
            raise KeyUnavailable(f"The key store at {self.host} holds no usable value at that path (it may be deleted or destroyed) for the stored key `{name}`. Put the key there, then run: "
                                 f"forgecommand secrets test {name}", code="STORE_MISSING")
        return inner, number

    def read(self, mount: str, path: str, field: str, version: int | None, *, name: str) -> tuple[str, int]:
        """``(value, KV version)`` of one field; ``version`` None reads the newest."""
        inner, number = self._data(mount, path, version, name)
        value = inner.get(field)
        if not isinstance(value, str):
            raise KeyUnavailable(f"The key store at {self.host} has no field `{field}` at that path for the stored key `{name}`. Put the key there, then run: forgecommand secrets test {name}",
                                 code="STORE_MISSING")
        return value, number

    def latest_version(self, mount: str, path: str, *, name: str) -> int:
        response = self._authorised("GET", self._kv_path("metadata", mount, path), body=None, name=name)
        if response.status != 200:
            raise self._refused(response, name, "look at")
        data = self._object(response).get("data")
        number = data.get("current_version") if isinstance(data, dict) else None
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise KeyUnavailable(f"The key store at {self.host} answered in a form the controller does not understand for the stored key `{name}`.", code="STORE_UNREADABLE")
        return number

    def write(self, mount: str, path: str, field: str, value: str, *, name: str) -> int:
        """Write a new KV version holding the field (the secret's other fields are kept).  Uses check-and-set, so a concurrent change is not overwritten.  ``KeyUnavailable`` when the store's
        policy does not allow writing."""
        kept: dict[str, Any] = {}
        current = 0
        try:
            current = self.latest_version(mount, path, name=name)
            inner, _number = self._data(mount, path, current, name)
            kept = {key: item for key, item in inner.items() if isinstance(key, str) and key != field}
        except KeyUnavailable as exc:
            if exc.code != "STORE_MISSING":
                raise
            current = 0
        response = self._authorised("POST", self._kv_path("data", mount, path), body={"options": {"cas": current}, "data": {**kept, field: value}}, name=name)
        if response.status != 200:
            if response.status == 403:
                raise KeyUnavailable(f"The key store at {self.host} does not let the controller write the stored key `{name}` (its policy allows reading only). Put the new key in the store yourself, "
                                     f"then run: forgecommand secrets rotate {name}", code="STORE_POLICY")
            if response.status == 400:
                raise KeyUnavailable(f"The key store at {self.host} refused the write for the stored key `{name}` (the secret changed meanwhile, or the mount is not a KV version 2 mount). Check it, "
                                     f"then run: forgecommand secrets rotate {name}", code="STORE_CONFLICT")
            raise self._refused(response, name, "write")
        data = self._object(response).get("data")
        number = data.get("version") if isinstance(data, dict) else None
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise KeyUnavailable(f"The key store at {self.host} answered the write in a form the controller does not understand for the stored key `{name}`.", code="STORE_UNREADABLE")
        return number

    def login_test(self, name: str) -> None:
        """Log in now (used to prove a new role ID or secret ID): raises ``KeyUnavailable`` if the store does not accept the login."""
        with self._lock:
            self._token, self._expires = None, 0.0
            self._login(name)


# ---- clients are shared by the keys of one controller so that the token (and its renewal) is reused; a different setting is a different client
_CLIENTS: dict[tuple[Any, ...], BaoClient] = {}
_CLIENTS_LOCK = threading.Lock()
_CONTEXT: dict[str, Any] = {}      # test seam: {"context": ssl context to use instead of the system's}


class _Late:
    """A client for one call: it shares the token state of the cached client but asks the caller's key store for the credentials."""

    def __init__(self, shared: BaoClient, store: Any, config: Mapping[str, Any]) -> None:
        self._shared, self._store, self._config = shared, store, config

    def _ready(self) -> BaoClient:
        store, config, host = self._store, self._config, self._shared.host

        def credentials() -> tuple[Secret, Secret]:
            return (store.resolve(str(config["role_id_key"]), host=host).value, store.resolve(str(config["secret_id_key"]), host=host).value)
        self._shared._credentials = credentials
        return self._shared

    def read(self, *args: Any, **kwargs: Any) -> tuple[str, int]:
        return self._ready().read(*args, **kwargs)

    def latest_version(self, *args: Any, **kwargs: Any) -> int:
        return self._ready().latest_version(*args, **kwargs)

    def write(self, *args: Any, **kwargs: Any) -> int:
        return self._ready().write(*args, **kwargs)

    def login_test(self, *args: Any, **kwargs: Any) -> None:
        return self._ready().login_test(*args, **kwargs)


def context_for(config: Mapping[str, Any], state_dir: Path) -> Any:
    if _CONTEXT.get("context") is not None:
        return _CONTEXT["context"]
    ca = config.get("ca_file")
    cadata = None
    if ca:
        try:
            cadata = http.read_ca_file(str(ca), state_dir / "keys")       # (the text is read from the very file that was checked)
        except ValueError as exc:
            raise KeyUnavailable(f"The key store's certificate authority file cannot be used, so nothing was sent: {exc}. Fix it at the workstation: forgecommand secrets store set --help", code="STORE_CA") from None
    try:
        return http.tls_context(None, cadata=cadata)
    except http.HttpsFailure:
        raise KeyUnavailable("The key store's certificate authority file cannot be loaded, so nothing was sent. Fix it at the workstation: forgecommand secrets store set --help", code="STORE_CA") from None


def shared_client(config: Mapping[str, Any], state_dir: Path, store: Any) -> _Late:
    """The client for this key store setting, with its token kept between calls (in memory)."""
    identity = (str(state_dir), json.dumps(dict(config), sort_keys=True))
    with _CLIENTS_LOCK:
        client = _CLIENTS.get(identity)
        if client is None:
            client = BaoClient(config, credentials=lambda: (_ for _ in ()).throw(KeyUnavailable("no credentials")), context=context_for(config, state_dir))
            if len(_CLIENTS) > 16:
                _CLIENTS.clear()
            _CLIENTS[identity] = client
    return _Late(client, store, config)


def forget_all() -> None:
    """Drop every held token (tests, and a change of the key store setting)."""
    with _CLIENTS_LOCK:
        _CLIENTS.clear()
