"""FC-WEB-HTTPS HTTPS-1 browser proof (contract r1 S4): a real headless Chromium, with the web authority trusted in a scratch NSS store, accepts the allowed certificate and the real
listener and refuses a parent, a sibling, an out-of-constraint name or address, a clientAuth-only certificate, a certificate below a CA leaf and the authority itself as a server certificate.

It needs a Chromium binary (``FORGECOMMAND_TEST_CHROMIUM``, or a Playwright download under ``~/.cache/ms-playwright``) and ``certutil``; without them every test here is skipped, never faked.
Acceptance runs set ``FORGECOMMAND_REQUIRE_BROWSER_PROOF=1``: a missing Chromium, ``certutil`` or an address-space limit is then a test failure, not a skip (Sol S7).  Only Chromium/NSS is
proven here; Firefox and Safari are a stated limitation of HTTPS-1 until their runs exist.
Run it under a cgroup memory cap, not ``prlimit --as`` (a browser reserves far more address space than it uses).  The scratch HOME and NSS store are removed afterwards; the real browser
profile and the live controller are never touched, and the only ports are ephemeral loopback ones.
"""
from __future__ import annotations

import glob
import os
import re
import resource
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from forgecommand.intents import OperatorTokens
from forgecommand.service import BackgroundServer, build_api_server
from forgecommand.web_authority import WebAuthority, WebTlsState
from tests import fast_fixtures
from tests.password_world import PasswordWorld
from tests.private_home import user_home
from tests.test_web_https import END_ENTITY, NAME, craft_leaf, openssl

MARKER = "FC-WEB-HTTPS-MARKER"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def find_chromium() -> str | None:
    configured = os.environ.get("FORGECOMMAND_TEST_CHROMIUM")
    if configured and os.access(configured, os.X_OK):
        return configured
    found = sorted(glob.glob(os.path.join(user_home(), ".cache/ms-playwright/chromium-*/chrome-linux/chrome")))
    return found[-1] if found else None


CHROMIUM, CERTUTIL = find_chromium(), shutil.which("certutil")
ADDRESS_LIMITED = resource.getrlimit(resource.RLIMIT_AS)[0] not in (resource.RLIM_INFINITY, -1)
SKIP = None if CHROMIUM and CERTUTIL and not ADDRESS_LIMITED else ("no Chromium or certutil here, or the run is under an address-space limit (use a cgroup cap)")


class _Page(BaseHTTPRequestHandler):
    def do_GET(self) -> None:      # noqa: N802
        body = f"<html><body>{MARKER}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


REQUIRED = os.environ.get("FORGECOMMAND_REQUIRE_BROWSER_PROOF") == "1"


@unittest.skipIf(SKIP and not REQUIRED, SKIP or "")
class ChromiumTrustsOnlyWhatTheAuthorityAdmits(PasswordWorld):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.work = Path(cls.temp.name)
        cls.home = cls.work / "home"
        cls.home.mkdir()
        cls.authority = WebAuthority(cls.work / "state")
        cls.allowed = cls.authority.server_credentials([NAME, "127.0.0.1"]).path
        store = cls.home / ".pki" / "nssdb"
        store.mkdir(parents=True)
        env = {"PATH": "/usr/bin:/bin", "HOME": str(cls.home)}
        subprocess.run([CERTUTIL, "-N", "-d", f"sql:{store}", "--empty-password"], check=True, env=env, capture_output=True)
        subprocess.run([CERTUTIL, "-A", "-d", f"sql:{store}", "-n", "forgecommand-web-test", "-t", "C,,", "-i", str(cls.authority.certificate_path)], check=True, env=env, capture_output=True)

    def serve_pair(self, pair: Path, host: str = "127.0.0.1") -> int:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(pair))
        server = ThreadingHTTPServer((host, 0), _Page)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join(5)))
        return server.server_address[1]

    def browse(self, url: str) -> str:
        """What headless Chromium, with the scratch NSS store as its only trust addition, shows for ``url`` (the page's DOM, or its error page)."""
        profile = Path(tempfile.mkdtemp(prefix="profile-", dir=self.work))
        self.addCleanup(shutil.rmtree, profile, True)
        done = subprocess.run(
            [CHROMIUM, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--disable-background-networking", "--password-store=basic",
             f"--user-data-dir={profile}", "--host-resolver-rules=MAP * 127.0.0.1, EXCLUDE 127.0.0.*", "--dump-dom", url],
            env={"PATH": "/usr/bin:/bin", "HOME": str(self.home)}, capture_output=True, timeout=90, text=True)
        return done.stdout + done.stderr

    def assert_trusted(self, pair: Path, url_host: str, *, bind: str = "127.0.0.1") -> None:
        port = self.serve_pair(pair, bind)
        shown = self.browse(f"https://{url_host}:{port}/")
        self.assertIn(MARKER, shown, shown[:500])

    def assert_refused(self, pair: Path, url_host: str, *, bind: str = "127.0.0.1") -> None:
        port = self.serve_pair(pair, bind)
        shown = self.browse(f"https://{url_host}:{port}/")
        self.assertNotIn(MARKER, shown)
        code = re.search(r"(ERR_(?:CERT|SSL)_[A-Z_0-9]+)", shown)      # a refusal because of the certificate or its use, not a refused connection or a timeout
        self.assertIsNotNone(code, "Chromium refused for no certificate reason: " + (re.search(r"ERR_[A-Z_0-9]+", shown) or re.search(r"<title>.*</title>", shown) or re.search(".", "none")).group(0))
        return code.group(1)

    def test_the_allowed_leaf_is_accepted_by_name_and_by_address(self) -> None:
        self.assert_trusted(self.allowed, NAME)
        self.assert_trusted(self.allowed, "127.0.0.1")

    def test_a_certificate_for_the_authority_s_own_leaf_is_not_trusted_without_the_authority(self) -> None:
        """The control: a browser that was not given the authority refuses the very same allowed leaf (so the acceptance above is the authority's doing)."""
        other_home = self.work / "empty-home"
        (other_home / ".pki" / "nssdb").mkdir(parents=True, exist_ok=True)
        subprocess.run([CERTUTIL, "-N", "-d", f"sql:{other_home / '.pki' / 'nssdb'}", "--empty-password"], check=True, env={"PATH": "/usr/bin:/bin", "HOME": str(other_home)}, capture_output=True)
        port = self.serve_pair(self.allowed)
        profile = Path(tempfile.mkdtemp(prefix="profile-", dir=self.work))
        self.addCleanup(shutil.rmtree, profile, True)
        done = subprocess.run([CHROMIUM, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", f"--user-data-dir={profile}",
                               "--host-resolver-rules=MAP * 127.0.0.1, EXCLUDE 127.0.0.*", "--dump-dom", f"https://{NAME}:{port}/"],
                              env={"PATH": "/usr/bin:/bin", "HOME": str(other_home)}, capture_output=True, timeout=90, text=True)
        self.assertNotIn(MARKER, done.stdout + done.stderr)

    def test_the_real_authenticated_listener_is_trusted(self) -> None:
        web = WebTlsState(self.authority, (NAME, "127.0.0.1"))
        server = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=OperatorTokens(self.db), web_tls=web)
        self.addCleanup(BackgroundServer(server, "test-web-tls-browser").start().stop)
        shown = self.browse(f"https://{NAME}:{server.server_address[1]}/")
        self.assertNotRegex(shown, r"ERR_CERT|chrome-error|ERR_SSL")
        self.assertTrue(shown.strip(), "the page showed nothing")

    def test_each_certificate_outside_the_allowed_one_is_refused(self) -> None:
        refused = {
            "parent": (craft_leaf(self.authority, self.work, "b-parent", san="DNS:example.test", extensions=END_ENTITY), "example.test", "127.0.0.1"),
            "sibling": (craft_leaf(self.authority, self.work, "b-sibling", san="DNS:other.example.test", extensions=END_ENTITY), "other.example.test", "127.0.0.1"),
            "outside name": (craft_leaf(self.authority, self.work, "b-outside", san="DNS:bank.example.org", extensions=END_ENTITY), "bank.example.org", "127.0.0.1"),
            "outside address": (craft_leaf(self.authority, self.work, "b-ip", san="IP:127.0.0.2", extensions=END_ENTITY), "127.0.0.2", "127.0.0.2"),
            "client only": (craft_leaf(self.authority, self.work, "b-client", san=f"DNS:{NAME}",
                                       extensions="basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth"), NAME, "127.0.0.1"),
        }
        authority_itself = self.work / "b-authority-itself.pem"
        authority_itself.write_bytes(self.authority.certificate_path.read_bytes() + self.authority.key_path.read_bytes())
        refused["the authority itself"] = (authority_itself, NAME, "127.0.0.1")
        # a certificate below a CA the authority signed: the chain is longer than the authority's path length allows
        ca_pair = craft_leaf(self.authority, self.work, "b-subca", san=f"DNS:{NAME}", extensions="basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,digitalSignature")
        ca_certificate, ca_key = self.work / "b-subca.crt", self.work / "b-subca.key"
        ca_certificate.write_bytes(ca_pair.read_bytes().split(b"-----BEGIN PRIVATE KEY-----")[0])
        ca_key.write_bytes(b"-----BEGIN PRIVATE KEY-----" + ca_pair.read_bytes().split(b"-----BEGIN PRIVATE KEY-----")[1])
        below = craft_leaf(self.authority, self.work, "b-below", san=f"DNS:{NAME}", extensions=END_ENTITY, signer=(ca_certificate, ca_key))
        below_certificate, below_key = below.read_bytes().split(b"-----BEGIN PRIVATE KEY-----")[0], b"-----BEGIN PRIVATE KEY-----" + below.read_bytes().split(b"-----BEGIN PRIVATE KEY-----")[1]
        chained = self.work / "b-chained.pem"
        chained.write_bytes(below_certificate + ca_certificate.read_bytes() + below_key)
        refused["below a CA leaf"] = (chained, NAME, "127.0.0.1")
        self.assertEqual(0, openssl("version").returncode)
        self.codes: dict[str, str] = {}
        for label, (pair, host, bind) in refused.items():
            with self.subTest(label):
                self.codes[label] = self.assert_refused(pair, host, bind=bind)
        print("\nChromium refusals:", self.codes)


if __name__ == "__main__":
    unittest.main()
