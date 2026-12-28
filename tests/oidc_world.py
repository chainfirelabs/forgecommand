"""Shared fixtures for the Stage 17a.5 tests (no tests of its own): an in-process stand-in identity provider over TLS with a test certificate authority, and a world in which the
controller can be pointed at it.

The stand-in implements discovery, a token endpoint that checks the client's credentials, PKCE (S256) and the redirect address, and a userinfo endpoint.  The browser's visit to the
authorization endpoint is not simulated by a server: ``authorize`` reads the address the controller returned, checks it the way a provider would, and registers the code the
provider would have sent back.  The test certificates are made by the ``openssl`` command at test time; without it the tests that need TLS are skipped with that reason.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from tests.password_world import FIREFOX, SIGN_IN, PasswordWorld
from tests.test_intent_transports import call

CLIENT_ID = "forgecommand"
CLIENT_SECRET = "stand-in-client-secret-7f3a91c2"
START = "/api/v1/sign-in/oidc/start"
_CERTS: dict[tuple[str, ...], dict[str, str]] = {}


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def certificates(extra_names: tuple[str, ...] = ()) -> dict[str, str]:
    """A test certificate authority and a server certificate for localhost / 127.0.0.1 (plus ``extra_names``, each ``DNS:...`` or ``IP:...``), made once per process and name set with the ``openssl`` command."""
    if extra_names in _CERTS:
        return _CERTS[extra_names]
    openssl = shutil.which("openssl")
    if openssl is None:
        raise unittest.SkipTest("the openssl command is not installed, so the test certificate authority for the stand-in identity provider cannot be made")
    directory = Path(tempfile.mkdtemp(prefix="fc-oidc-certs-"))
    def run(*args: str) -> None:
        done = subprocess.run([openssl, *args], capture_output=True, text=True, cwd=directory, timeout=60)
        if done.returncode != 0:
            raise unittest.SkipTest(f"openssl could not make the test certificates: {done.stderr[-300:]}")
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=Stand-in Test CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=localhost")
    (directory / "server.ext").write_text("subjectAltName=" + ",".join(("DNS:localhost", "IP:127.0.0.1", *extra_names)) + "\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n")
    run("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.pem", "-days", "2", "-extfile", "server.ext")
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "other.key", "-out", "other-ca.pem", "-days", "2", "-subj", "/CN=Some Other CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    _CERTS[extra_names] = {name: str(directory / name) for name in ("ca.pem", "server.pem", "server.key", "other-ca.pem")}
    return _CERTS[extra_names]


class StandInProvider:
    """A small identity provider that listens on 127.0.0.1 over TLS.  Every request it receives is recorded in ``requests`` (method, path, how the client authenticated)."""

    def __init__(self, *, secret: str = CLIENT_SECRET, client_id: str = CLIENT_ID) -> None:
        self.secret, self.client_id = secret, client_id
        self.codes: dict[str, dict[str, Any]] = {}
        self.requests: list[dict[str, Any]] = []
        self.discovery_changes: dict[str, Any] = {}      # fields of the discovery document to replace (or None to drop)
        self.token_behaviour: dict[str, Any] = {}        # ``status``/``redirect``/``body``: make the token endpoint misbehave
        self.discovery_body: bytes | None = None
        self.discovery_redirect: str | None = None       # answer discovery with a redirect to this address
        self.userinfo_subject: str | None = None         # make the userinfo endpoint speak about somebody else
        self.drip: str | None = None                     # "headers" or "body": answer discovery one byte at a time, far slower than any limit allows
        self.userinfo: dict[str, Any] = {}
        self.access_tokens: dict[str, str] = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:  # noqa: D401 - quiet
                return

            def _send(self, status: int, body: bytes, kind: str = "application/json", headers: dict[str, str] | None = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)

            def _json(self, status: int, value: Any, headers: dict[str, str] | None = None) -> None:
                self._send(status, json.dumps(value).encode(), headers=headers)

            def do_GET(self) -> None:  # noqa: N802
                path = urllib.parse.urlsplit(self.path).path
                outer.requests.append({"method": "GET", "path": path, "host": self.headers.get("Host")})
                if path == "/.well-known/openid-configuration" and outer.drip:
                    self.send_response(200)
                    if outer.drip == "headers":
                        for byte in b"Content-Type: application/json\r\nX-Slow: " + b"y" * 200:
                            self.wfile.write(bytes([byte]))
                            self.wfile.flush()
                            time.sleep(0.4)
                        return
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", "100000")
                    self.end_headers()
                    for _ in range(300):
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        time.sleep(0.4)
                    return
                if path == "/.well-known/openid-configuration":
                    if outer.discovery_redirect:
                        self._send(302, b"", headers={"Location": outer.discovery_redirect})
                        return
                    if outer.discovery_body is not None:
                        self._send(200, outer.discovery_body)
                        return
                    self._json(200, outer.discovery())
                elif path == "/userinfo":
                    token = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
                    if token not in outer.access_tokens:
                        self._json(401, {"error": "invalid_token"})
                        return
                    self._json(200, {**outer.userinfo.get(outer.access_tokens[token], {}), "sub": outer.userinfo_subject or outer.access_tokens[token]})
                else:
                    self._json(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                path = urllib.parse.urlsplit(self.path).path
                length = int(self.headers.get("Content-Length") or 0)
                form = {key: values[0] for key, values in urllib.parse.parse_qs(self.rfile.read(length).decode()).items()}
                how = "basic" if (self.headers.get("Authorization") or "").startswith("Basic ") else ("post" if "client_secret" in form else "none")
                outer.requests.append({"method": "POST", "path": path, "host": self.headers.get("Host"), "auth": how, "form_keys": sorted(form), "code": form.get("code")})
                if path != "/token":
                    self._json(404, {"error": "not_found"})
                    return
                behaviour = outer.token_behaviour
                if behaviour.get("redirect"):
                    self._send(307, b"", headers={"Location": behaviour["redirect"]})
                    return
                if behaviour.get("status"):
                    self._json(int(behaviour["status"]), behaviour.get("body", {"error": "server_error"}))
                    return
                client, secret = form.get("client_id"), form.get("client_secret")
                if how == "basic":
                    pair = base64.b64decode(self.headers["Authorization"][6:]).decode()
                    client, _, secret = pair.partition(":")
                    client, secret = urllib.parse.unquote_plus(client), urllib.parse.unquote_plus(secret)
                if client != outer.client_id or secret != outer.secret:
                    self._json(401, {"error": "invalid_client"}, headers={"WWW-Authenticate": "Basic"})
                    return
                code = outer.codes.get(form.get("code", ""))
                if form.get("grant_type") != "authorization_code" or code is None or code["used"] or code["redirect_uri"] != form.get("redirect_uri"):
                    self._json(400, {"error": "invalid_grant"})
                    return
                code["used"] = True
                verifier = form.get("code_verifier", "")
                if b64(hashlib.sha256(verifier.encode()).digest()) != code["challenge"] or not 43 <= len(verifier) <= 128:
                    self._json(400, {"error": "invalid_grant", "error_description": "PKCE verification failed"})
                    return
                token = "at-" + hashlib.sha256(form["code"].encode()).hexdigest()[:24]
                outer.access_tokens[token] = code["claims"]["sub"]
                self._json(200, {"access_token": token, "token_type": "Bearer", "expires_in": 300, "id_token": outer.id_token(code)})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        certs = certificates()
        context.load_cert_chain(certs["server.pem"], certs["server.key"])
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self) -> int:
        return self.server.server_address[1]

    @property
    def issuer(self) -> str:
        return f"https://localhost:{self.port}"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def discovery(self) -> dict[str, Any]:
        document: dict[str, Any] = {"issuer": self.issuer, "authorization_endpoint": f"{self.issuer}/authorize", "token_endpoint": f"{self.issuer}/token",
                                    "userinfo_endpoint": f"{self.issuer}/userinfo", "jwks_uri": f"{self.issuer}/jwks", "response_types_supported": ["code"],
                                    "grant_types_supported": ["authorization_code"], "code_challenge_methods_supported": ["S256"],
                                    "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"], "scopes_supported": ["openid", "email", "profile", "groups"]}
        for key, value in self.discovery_changes.items():
            if value is None:
                document.pop(key, None)
            else:
                document[key] = value
        return document

    def id_token(self, code: dict[str, Any]) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {"iss": self.issuer, "aud": self.client_id, "exp": now + 300, "iat": now, "nonce": code["nonce"], **code["claims"]}
        for key, value in code["change"].items():
            if value is None:
                claims.pop(key, None)
            else:
                claims[key] = value
        header = b64(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "stand-in"}).encode())
        return f"{header}.{b64(json.dumps(claims).encode())}.{b64(b'not-a-real-signature')}"

    def authorize(self, authorization_url: str, user: dict[str, Any], *, change: dict[str, Any] | None = None, challenge: str | None = None) -> tuple[str, str]:
        """What the browser does at the provider: check the controller's authorization address like a provider would, and return the (code, state) it would be sent back with.

        ``user`` holds the ID token claims for the person (``sub``, ``preferred_username``, ``groups`` ...); ``change`` replaces or (None) removes claims after the standard ones are set;
        ``challenge`` replaces the PKCE challenge the provider remembers (a provider that was given a different one will reject the verifier)."""
        parts = urllib.parse.urlsplit(authorization_url)
        query = {key: values[0] for key, values in urllib.parse.parse_qs(parts.query, strict_parsing=True).items()}
        assert parts.path == "/authorize" and f"{parts.scheme}://{parts.netloc}" == self.issuer, authorization_url
        assert query["response_type"] == "code" and query["client_id"] == self.client_id and query["code_challenge_method"] == "S256", query
        assert "openid" in query["scope"].split() and len(query["state"]) >= 40 and len(query["nonce"]) >= 20, query
        import secrets
        code = secrets.token_urlsafe(24)
        self.codes[code] = {"nonce": query["nonce"], "challenge": challenge or query["code_challenge"], "redirect_uri": query["redirect_uri"], "claims": dict(user), "change": dict(change or {}),
                            "used": False}
        return code, query["state"]


class OidcWorld(PasswordWorld):
    """The administrators and operator of the earlier worlds, a stand-in provider, and a private 0600 file holding its client secret."""

    ADMIN_GROUP, OPERATOR_GROUP = "forge-admins", "forge-operators"
    CLOUD_ALLOWED = False   # a fresh install: no settings version exists until a test makes one

    def setUp(self) -> None:
        super().setUp()
        self.provider = StandInProvider()
        self.addCleanup(self.provider.stop)
        self.secret_dir = self.service.oidc.prepare_directory()          # <state dir>/oidc, mode 0700: the only place a file secret or a private CA file may be
        self.secret_file = self.secret_dir / "client-secret"
        self.secret_file.write_text(CLIENT_SECRET + "\n")
        os.chmod(self.secret_file, 0o600)
        self.ca_file = self.secret_dir / "provider-ca.pem"
        shutil.copyfile(certificates()["ca.pem"], self.ca_file)
        os.chmod(self.ca_file, 0o644)
        self.other_ca_file = self.secret_dir / "other-ca.pem"
        shutil.copyfile(certificates()["other-ca.pem"], self.other_ca_file)
        os.chmod(self.other_ca_file, 0o644)
        self.bindings: dict[str, str] = {}
        self.config: dict[str, Any] = {"issuer": self.provider.issuer, "client_id": CLIENT_ID, "client_secret_source": f"file:{self.secret_file}", "ca_file": str(self.ca_file),
                                       "label": "Example ID", "admin_groups": [self.ADMIN_GROUP], "operator_groups": [self.OPERATOR_GROUP]}

    # ---- the setting
    def settings_version(self) -> int:
        return self.service.admin.settings.current().version

    def turn_on(self, **changes: Any) -> dict[str, Any]:
        """Save the provider setting the way an administrator does: only after the controller's own test against the stand-in passes.  Forgets the test's requests and cache."""
        config = {**self.config, **changes}
        done = self.service.oidc.configure(config, based_on=self.settings_version(), actor="test", reason="test", origin=self.dashboard_origin)
        self.service.oidc._discovery_cache.clear()
        self.provider.requests.clear()
        return done

    def force_setting(self, **changes: Any) -> None:
        """Store a provider setting without the test (to reach states the test would refuse, such as a CA file that does not match)."""
        from forgecommand.settings_store import SIGN_IN_OIDC
        from forgecommand import oidc as oidc_module
        self.service.admin.settings.change({SIGN_IN_OIDC: oidc_module.canonical_config({**self.config, **changes})}, based_on=self.settings_version(), actor="test", reason="test",
                                           may_remove_lock=False)
        self.service.oidc._discovery_cache.clear()

    # ---- the browser's trip, step by step
    def anonymous_get(self, path: str, *, ip: str | None = None) -> tuple[int, dict, Any]:
        headers = {"User-Agent": FIREFOX}
        if ip:
            headers["X-Forwarded-For"] = ip
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path, headers=headers)

    def begin(self, *, ip: str = "192.168.1.70", binding: str | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict]:
        """The sign-in page's first step: it keeps a random value for this tab and sends it, and where it is, with the request.  The value is remembered by state for ``finish``."""
        import secrets
        binding = binding or secrets.token_hex(24)
        status, _headers, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=30), "GET", START,
                                      headers={"User-Agent": FIREFOX, "X-Forwarded-For": ip, "X-ForgeCommand-Sign-In-Binding": binding, "X-ForgeCommand-Dashboard": self.dashboard_origin,
                                               **(headers or {})})
        if status == 200 and "authorization_url" in body:
            self.bindings[urllib.parse.parse_qs(urllib.parse.urlsplit(body["authorization_url"]).query)["state"][0]] = binding
        return status, body

    def finish(self, code: str, state: str, *, ip: str = "192.168.1.70", remember: bool = False, binding: str | None = None, iss: str | None = None) -> tuple[int, dict, Any]:
        sent = {"code": code, "state": state, "binding": binding if binding is not None else self.bindings.get(state, "b" * 48)}
        if iss is not None:
            sent["iss"] = iss
        return self.post_json(SIGN_IN, {"oidc": sent, "remember": remember}, **{"User-Agent": FIREFOX, "X-Forwarded-For": ip})

    def user(self, name: str = "team-sam", groups: list[str] | None = None, **claims: Any) -> dict[str, Any]:
        return {"sub": f"sub-{name}", "preferred_username": name, "email": f"{name}@id.example.test", "groups": [self.OPERATOR_GROUP] if groups is None else groups, **claims}

    def sign_in_with_provider(self, name: str = "team-sam", groups: list[str] | None = None, *, ip: str = "192.168.1.70", remember: bool = False, change: dict[str, Any] | None = None,
                              **claims: Any) -> tuple[int, dict, Any]:
        status, started = self.begin(ip=ip)
        self.assertEqual(200, status, started)
        code, state = self.provider.authorize(started["authorization_url"], self.user(name, groups, **claims), change=change)
        return self.finish(code, state, ip=ip, remember=remember)

    def everything_recorded(self) -> str:
        parts = [super().everything_recorded()]
        for table in ("oidc_identities", "controller_settings_versions", "controller_intents"):
            parts.append(json.dumps([dict(row) for row in self.db.query(f"SELECT * FROM {table}")], default=str))
        return "\n".join(parts)
