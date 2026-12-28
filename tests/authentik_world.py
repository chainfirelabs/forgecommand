"""Helpers for the opt-in sign-in proof against a real Authentik (FC-42; no tests of its own, see ``test_authentik_sign_in`` and ``test_authentik_skip_logic``).

``FORGECOMMAND_AUTHENTIK_TESTS=1`` starts a throwaway Authentik and its PostgreSQL in Docker (``tests/fixtures/authentik``), a scratch ForgeCommand controller as a subprocess, and a small
"browser" that goes through Authentik's own sign-in flow over its flow-executor API.  Nothing here is a product default and nothing here is started unless the variable is set.

Secrets (the client secret, the three people's passwords, the bootstrap token, the database password, Authentik's secret key) are generated for each run, written only to 0600 files in a
private temporary directory and handed to the containers through a compose env file; none is ever put in an argument list, a log line or a test message.
"""
from __future__ import annotations

import http.client
import http.cookiejar
import json
import os
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

SOURCE = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "authentik"
ENABLE_VARIABLE = "FORGECOMMAND_AUTHENTIK_TESTS"
PORT_VARIABLE = "FORGECOMMAND_AUTHENTIK_CONTROLLER_PORT"
SKIP_REASON = ("set FORGECOMMAND_AUTHENTIK_TESTS=1 to start a throwaway Authentik in Docker (needs docker and, the first time, network to pull the pinned images)")
AUTHENTIK_VERSION = "2026.5.8"
NEVER_PORTS = frozenset({8765, 8000})      # the live controller, and an unrelated container on the development machine
PROJECT_PREFIX = "forgecommand-fc42-"
CLIENT_ID = "forgecommand"
SLUG = "forgecommand"
ADMIN_GROUP, OPERATOR_GROUP = "forge-admins", "forge-operators"
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"


def unavailable_reason(environ: Mapping[str, str] | None = None, which: Callable[[str], str | None] = shutil.which, run: Callable[..., Any] = subprocess.run) -> str | None:
    """None when the proof may run; otherwise the one plain reason it is skipped: the variable is not set, or Docker (with its compose plugin) is not there or its daemon does not answer."""
    environ = os.environ if environ is None else environ
    if environ.get(ENABLE_VARIABLE) != "1":
        return SKIP_REASON
    if which("docker") is None:
        return SKIP_REASON
    for command in (["docker", "info", "--format", "{{.ServerVersion}}"], ["docker", "compose", "version"]):
        try:
            done = run(command, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            return SKIP_REASON
        if done.returncode != 0:
            return SKIP_REASON
    return None


BRIDGE_NAME = "host.docker.internal"


def bridge_gateway(run: Callable[..., Any] = subprocess.run) -> str:
    """The gateway address of Docker's default bridge network (what ``host.docker.internal:host-gateway`` resolves to); published ports bind to this address only, never 0.0.0.0."""
    done = run(["docker", "network", "inspect", "bridge", "--format", "{{range .IPAM.Config}}{{.Gateway}} {{end}}"], capture_output=True, text=True, timeout=30)
    for word in done.stdout.split():
        if "." in word:
            return word
    raise RuntimeError("could not read the Docker bridge gateway address (docker network inspect bridge)")


def free_port(avoid: frozenset[int] = NEVER_PORTS) -> int:
    for _ in range(50):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = int(probe.getsockname()[1])
        if port not in avoid:
            return port
    raise RuntimeError("no free loopback port was found")


def controller_port() -> int:
    """The scratch controller's port: ``FORGECOMMAND_AUTHENTIK_CONTROLLER_PORT`` when set, otherwise a free one.  Never the live controller's port or the unrelated container's."""
    wanted = os.environ.get(PORT_VARIABLE)
    if not wanted:
        return free_port()
    if not wanted.isdigit() or not 1024 <= int(wanted) <= 65535 or int(wanted) in NEVER_PORTS:
        raise RuntimeError(f"{PORT_VARIABLE} must be a port from 1024 to 65535 that is not one of {sorted(NEVER_PORTS)}")
    return int(wanted)


def private_file(path: Path, text: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class AuthentikStack:
    """One Authentik, its PostgreSQL and its worker, under the compose project ``forgecommand-fc42-<random>``, removed with ``docker compose down -v`` (also after a failure)."""

    def __init__(self, scratch: Path, controller_origin: str, *, port: int | None = None, project: str | None = None, bridge_address: str | None = None) -> None:
        self.scratch = scratch
        self.project = project or PROJECT_PREFIX + secrets.token_hex(4)
        if port is not None and (port in NEVER_PORTS or not 1024 <= port <= 65535):
            raise RuntimeError(f"the Authentik port must be from 1024 to 65535 and not one of {sorted(NEVER_PORTS)}")
        self.port = port if port is not None else free_port()
        self.origin = controller_origin
        self.bridge_address = bridge_address       # None: published on host loopback only.  Else the Docker bridge gateway address (never 0.0.0.0) so that a bridge-network container can reach it
        self.mount = scratch / "mount"
        self.secrets_dir = scratch / "secrets"
        self.env_file = self.secrets_dir / "authentik.env"
        self.ca_file = self.mount / "certs" / "ca.pem"
        self.passwords = {name: secrets.token_hex(12) for name in ("alice", "bob", "carol")}
        self.client_secret = secrets.token_hex(24)
        self.bootstrap_token = secrets.token_hex(24)
        self.bootstrap_password = secrets.token_hex(12)
        self.database_password = secrets.token_hex(12)
        self.secret_key = secrets.token_hex(32)
        self.started = False

    # ---- what the controller is told
    @property
    def base(self) -> str:
        """Where the HOST reaches Authentik (the gateway address in bridge mode, because the port is not published on loopback then)."""
        return f"https://{self.bridge_address or 'localhost'}:{self.port}"

    @property
    def container_issuer(self) -> str | None:
        """The issuer a bridge-network container uses (``host.docker.internal`` is mapped to the host gateway with ``--add-host host.docker.internal:host-gateway``); None without bridge mode."""
        return None if self.bridge_address is None else f"https://{BRIDGE_NAME}:{self.port}/application/o/{SLUG}/"

    @property
    def issuer(self) -> str:
        return f"{self.base}/application/o/{SLUG}/"

    @property
    def every_secret(self) -> list[str]:
        return [self.client_secret, self.bootstrap_token, self.bootstrap_password, self.database_password, self.secret_key, *self.passwords.values()]

    # ---- one stack driven across separate invocations (``rc-tools/authentik_scratch.py``): the state file holds no secret, only where the stack is
    def save_state(self, path: Path) -> None:
        private_file(path, json.dumps({"project": self.project, "port": self.port, "scratch": str(self.scratch), "origin": self.origin, "bridge_address": self.bridge_address}) + "\n")

    @classmethod
    def load_state(cls, path: Path) -> AuthentikStack:
        """The stack ``save_state`` described, ready for ``stop`` and the readiness probe (its generated secrets stay in the 0600 env file in the scratch directory; they are not read back)."""
        saved = json.loads(path.read_text(encoding="utf-8"))
        stack = cls(Path(saved["scratch"]), saved["origin"], port=int(saved["port"]), project=str(saved["project"]), bridge_address=saved.get("bridge_address"))
        stack.started = True
        return stack

    # ---- life cycle
    def prepare(self) -> None:
        from tests.oidc_world import certificates      # the same test certificate authority as the stand-in provider, made with the openssl command
        (self.mount / "certs").mkdir(parents=True)
        self.secrets_dir.mkdir(mode=0o700)
        for directory in (self.mount, self.mount / "certs"):
            os.chmod(directory, 0o755)
        made = certificates() if self.bridge_address is None else certificates((f"DNS:{BRIDGE_NAME}", f"IP:{self.bridge_address}"))
        for name in ("ca.pem", "server.pem", "server.key"):      # (a throwaway key for a test certificate, in a directory only this user can reach)
            shutil.copyfile(made[name], self.mount / "certs" / name)
            os.chmod(self.mount / "certs" / name, 0o644)
        shutil.copyfile(FIXTURES / "blueprint.yaml", self.mount / "blueprint.yaml")
        os.chmod(self.mount / "blueprint.yaml", 0o644)
        lines = {"POSTGRES_PASSWORD": self.database_password, "AUTHENTIK_POSTGRESQL__PASSWORD": self.database_password, "AUTHENTIK_SECRET_KEY": self.secret_key,
                 "AUTHENTIK_BOOTSTRAP_PASSWORD": self.bootstrap_password, "AUTHENTIK_BOOTSTRAP_TOKEN": self.bootstrap_token, "FC42_CLIENT_SECRET": self.client_secret,
                 "FC42_ALICE_PASSWORD": self.passwords["alice"], "FC42_BOB_PASSWORD": self.passwords["bob"], "FC42_CAROL_PASSWORD": self.passwords["carol"],
                 "FC42_REDIRECT_URI": self.origin + "/sign-in"}
        private_file(self.env_file, "".join(f"{key}={value}\n" for key, value in lines.items()))

    def compose(self, *arguments: str, timeout: int = 600) -> subprocess.CompletedProcess[str]:
        environment = {**os.environ, "FC42_AUTHENTIK_BIND": self.bridge_address or "127.0.0.1", "FC42_AUTHENTIK_PORT": str(self.port), "FC42_MOUNT": str(self.mount), "FC42_ENV_FILE": str(self.env_file)}
        return subprocess.run(["docker", "compose", "-p", self.project, "-f", str(FIXTURES / "compose.yaml"), *arguments], env=environment, capture_output=True, text=True, timeout=timeout)

    def start(self, deadline_seconds: int = 600) -> None:
        self.started = True       # (so that a failure part way still runs ``down -v``)
        done = self.compose("up", "-d")
        if done.returncode != 0:
            raise RuntimeError("Docker could not start Authentik (docker compose up failed); the last lines said: " + done.stderr.strip()[-400:])
        self.wait_until_ready(deadline_seconds)

    def stop(self) -> None:
        """Remove exactly this run's containers, network and volumes.  Images stay cached.  A run that was killed leaves ``docker compose -p forgecommand-fc42-<random> down -v`` to do by hand."""
        if self.started:
            self.compose("down", "-v", timeout=300)
            self.started = False

    def tls_context(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=str(self.ca_file))

    def wait_until_ready(self, deadline_seconds: int) -> None:
        """Poll Authentik's own discovery address over verified TLS until the provider the blueprint creates answers; a plain failure message names the last thing seen."""
        deadline = time.monotonic() + deadline_seconds
        last = "no answer yet"
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(self.issuer + ".well-known/openid-configuration", context=self.tls_context(), timeout=10) as answer:       # noqa: S310 - https on loopback
                    if answer.status == 200:
                        return
                    last = f"answered {answer.status}"
            except urllib.error.HTTPError as exc:
                last = f"answered {exc.code} (the blueprint may not be applied yet)"
            except (urllib.error.URLError, OSError) as exc:
                last = f"not reachable yet ({type(exc).__name__})"
            time.sleep(3)
        states = self.compose("ps", "-a", "--format", "{{.Service}}={{.State}}", timeout=60).stdout.split()
        raise RuntimeError(f"Authentik did not become ready within {deadline_seconds} seconds ({last}); containers: {', '.join(states) or 'none'}. "
                           f"Check Docker; remove leftovers with: docker compose -p {self.project} down -v")

    # ---- Authentik's own administration API (what an administrator does at the provider)
    def api(self, method: str, path: str, payload: Any = None) -> Any:
        request = urllib.request.Request(self.base + path, method=method, data=None if payload is None else json.dumps(payload).encode(),
                                         headers={"Authorization": "Bearer " + self.bootstrap_token, "Content-Type": "application/json", "Accept": "application/json"})
        with urllib.request.urlopen(request, context=self.tls_context(), timeout=30) as answer:      # noqa: S310 - https on loopback
            raw = answer.read()
        return json.loads(raw) if raw else None

    def version(self) -> str:
        return str(self.api("GET", "/api/v3/admin/version/")["version_current"])

    def remove_from_group(self, username: str, group: str) -> None:
        user = self.api("GET", "/api/v3/core/users/?" + urllib.parse.urlencode({"username": username}))["results"][0]["pk"]
        found = self.api("GET", "/api/v3/core/groups/?" + urllib.parse.urlencode({"name": group}))["results"][0]["pk"]
        self.api("POST", f"/api/v3/core/groups/{found}/remove_user/", {"pk": user})


class Browser:
    """A person's browser, as far as the sign-in needs one: an HTTP client with cookies that follows redirects itself, so that it can stop at the controller's return address, and that completes
    Authentik's sign-in flow through the flow-executor API the way Authentik's own page does.  It never mints a code or a token."""

    def __init__(self, stack: AuthentikStack, return_address: str) -> None:
        self.stack, self.return_address = stack, return_address
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), urllib.request.HTTPSHandler(context=stack.tls_context()), NoRedirect)
        self.stages: list[str] = []       # the interactive stages the last ``authorize`` had to answer (empty: signed in at the provider already)

    def _send(self, url: str, payload: Any = None) -> tuple[int, Mapping[str, str], bytes]:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json, text/html"}
        for cookie in self.jar:
            if cookie.name == "authentik_csrf":
                headers["X-authentik-CSRF"] = cookie.value or ""
        data = None
        if payload is not None:
            data, headers["Content-Type"] = json.dumps(payload).encode(), "application/json"
        try:
            answer: Any = self.opener.open(urllib.request.Request(url, data=data, headers=headers), timeout=30)
        except urllib.error.HTTPError as exc:
            answer = exc
        return int(answer.status if hasattr(answer, "status") else answer.code), dict(answer.headers), answer.read()

    def _flow(self, api: str, username: str, password: str) -> str:
        """Answer one flow's challenges until it sends the browser on; returns where to."""
        payload: Any = None
        for _ in range(10):
            status, headers, body = self._send(api, payload)
            location = None
            for _redirect in range(5):       # (a posted answer is acknowledged with a redirect back to the executor)
                if status not in (301, 302, 303):
                    break
                location = urllib.parse.urljoin(api, headers["Location"])
                if "/api/v3/flows/executor/" not in location:
                    return location
                status, headers, body = self._send(location)
            if status != 200:
                raise RuntimeError(f"Authentik's sign-in flow answered {status} where a challenge was expected")
            challenge = json.loads(body)
            component = challenge.get("component")
            if component == "xak-flow-redirect":
                return urllib.parse.urljoin(api, challenge["to"])
            self.stages.append(str(component))
            if component == "ak-stage-identification":
                payload = {"component": component, "uid_field": username}
            elif component == "ak-stage-password":
                payload = {"component": component, "password": password}
            else:
                raise RuntimeError(f"Authentik's sign-in flow asked for something this test cannot answer: {component}")
        raise RuntimeError("Authentik's sign-in flow did not finish")

    def authorize(self, authorization_url: str, username: str) -> dict[str, str]:
        """Open the controller's authorization address at Authentik, sign in there if Authentik asks, and return the query (``code``, ``state``, maybe ``iss`` or ``error``) of the return address."""
        self.stages = []
        url = authorization_url
        for _ in range(12):
            if url.startswith(self.return_address):
                return {key: values[0] for key, values in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}
            status, headers, body = self._send(url)
            if status in (301, 302, 303):
                url = urllib.parse.urljoin(url, headers["Location"])
                continue
            parts = urllib.parse.urlsplit(url)
            if not parts.path.startswith("/if/flow/"):
                raise RuntimeError(f"Authentik answered {status} at {parts.path}, which is not a sign-in step")
            slug = parts.path.split("/")[3]
            api = f"{parts.scheme}://{parts.netloc}/api/v3/flows/executor/{slug}/?query=" + urllib.parse.quote(parts.query)
            url = self._flow(api, username, self.stack.passwords[username])
        raise RuntimeError("Authentik sent the browser round in circles")


class Controller:
    """A real ``forgecommand serve`` on 127.0.0.1 with its own state directory, driven by the command line as a person would set it up."""

    def __init__(self, scratch: Path, port: int) -> None:
        self.root = scratch / "root"
        self.port, self.dashboard_port = port, free_port(NEVER_PORTS | {port})
        self.origin = f"http://127.0.0.1:{port}"
        self.log = scratch / "controller.log"
        self.socket_directory = Path(tempfile.mkdtemp(prefix="fc42-", dir=tempfile.gettempdir() if len(tempfile.gettempdir()) < 60 else "/tmp"))
        self.process: subprocess.Popen[bytes] | None = None
        self.state = self.root / ".runtime" / "state"

    def environment(self) -> dict[str, str]:
        environment = {**os.environ, "FORGECOMMAND_OUTPUT": "json", "PYTHONPATH": os.pathsep.join(filter(None, [str(SOURCE / "src"), os.environ.get("PYTHONPATH", "")]))}
        environment.pop("FORGECOMMAND_OIDC_TEST_ALLOW_LOOPBACK_HTTP", None)      # real TLS is what is proved here
        return environment

    def cli(self, *arguments: str, timeout: int = 120) -> tuple[int, Any]:
        done = subprocess.run([sys.executable, "-B", "-m", "forgecommand.cli", "--root", str(self.root), *arguments], env=self.environment(), capture_output=True, text=True, timeout=timeout)
        try:
            return done.returncode, json.loads(done.stdout)
        except ValueError:
            return done.returncode, {"unreadable": done.stdout[-300:] + done.stderr[-300:]}

    def prepare(self) -> None:
        from tests import fast_fixtures
        fast_fixtures.copy_config(SOURCE / "config", self.root / "config")
        self.state.mkdir(parents=True, mode=0o700)
        status, answer = self.cli("account", "create", "Alex", "--role", "admin", "--yes")      # a first account must exist before anyone can sign in through a provider
        assert status == 0, answer
        status, answer = self.cli("token", "issue", "--principal", "fc42-listener", "--kind", "human", "--preset", "dashboard-read", "--expires-in", "2h")   # (the API listener needs one; unused)
        assert status == 0 and "token" in answer, "the listener token could not be issued"

    def start(self, deadline_seconds: int = 90) -> None:
        arguments = [sys.executable, "-B", "-m", "forgecommand.cli", "--root", str(self.root), "serve", "--host", "127.0.0.1", "--port", str(self.dashboard_port),
                     "--control-socket", str(self.socket_directory / "c.sock"), "--api-listen", f"127.0.0.1:{self.port}", "--api-allow-origin", self.origin]
        descriptor = os.open(self.log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            self.process = subprocess.Popen(arguments, env=self.environment(), stdout=descriptor, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        finally:
            os.close(descriptor)
        deadline = time.monotonic() + deadline_seconds
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"the scratch controller stopped at once (exit {self.process.returncode}); see its log {self.log}")
            try:
                if self.get("/api/v1/sign-in/oidc/start?check=true")[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.5)
        raise RuntimeError(f"the scratch controller did not answer on {self.origin} within {deadline_seconds} seconds; see its log {self.log}")

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(30)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(10)
        shutil.rmtree(self.socket_directory, ignore_errors=True)

    # ---- over HTTP, as the sign-in page and the dashboard do
    def call(self, method: str, path: str, *, headers: Mapping[str, str] | None = None, body: Any = None) -> tuple[int, Any]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            payload = None if body is None else json.dumps(body).encode()
            connection.request(method, path, body=payload, headers={"User-Agent": USER_AGENT, **({"Content-Type": "application/json"} if payload else {}), **(headers or {})})
            answer = connection.getresponse()
            raw = answer.read()
        finally:
            connection.close()
        try:
            return answer.status, json.loads(raw)
        except ValueError:
            return answer.status, raw

    def get(self, path: str, session: str | None = None) -> tuple[int, Any]:
        return self.call("GET", path, headers={"Authorization": "Bearer " + session} if session else None)

    def begin(self, binding: str | None = None) -> tuple[int, Any, str]:
        """The sign-in page's first step.  The random value it keeps for the tab is sent along; it is returned so the page's second step can present it."""
        binding = binding or secrets.token_hex(24)
        status, body = self.call("GET", "/api/v1/sign-in/oidc/start", headers={"X-ForgeCommand-Sign-In-Binding": binding, "X-ForgeCommand-Dashboard": self.origin})
        return status, body, binding

    def finish(self, query: Mapping[str, str], binding: str) -> tuple[int, Any]:
        """The sign-in page's second step: the code and state the provider sent back (and its ``iss`` when it sent one), with the tab's value."""
        sent: dict[str, str] = {"code": query["code"], "state": query["state"], "binding": binding}
        if "iss" in query:
            sent["iss"] = query["iss"]
        return self.call("POST", "/api/v1/sign-in", body={"oidc": sent, "remember": False})

    def sign_out(self, session: str) -> tuple[int, Any]:
        return self.call("POST", "/api/v1/sign-out", headers={"Authorization": "Bearer " + session})

    # ---- what the controller kept
    def recorded(self) -> str:
        """Every row of every table of the controller's database, as text (read only), for looking for a secret in it."""
        connection = sqlite3.connect(f"file:{self.state / 'controller.sqlite3'}?mode=ro", uri=True)
        try:
            parts = []
            for (table,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall():
                parts.append(json.dumps(connection.execute(f'SELECT * FROM "{table}"').fetchall(), default=str))      # noqa: S608 - table names come from sqlite_master
            return "\n".join(parts)
        finally:
            connection.close()

    def rows(self, sql: str, *parameters: Any) -> list[tuple[Any, ...]]:
        connection = sqlite3.connect(f"file:{self.state / 'controller.sqlite3'}?mode=ro", uri=True)
        try:
            return connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()


def scratch_directory() -> Path:
    path = Path(tempfile.mkdtemp(prefix="fc42-run-", dir=os.environ.get("FORGECOMMAND_TEST_SCRATCH") or None))
    os.chmod(path, 0o700)
    return path
