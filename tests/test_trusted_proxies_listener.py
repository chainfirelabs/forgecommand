"""FC-TRUSTED-PROXY: the listener wiring around ``trusted_proxies``: the handler's sign-in client and audit source, the ``--api-trusted-proxy`` flag, the serve environment and the chart.  No live ports."""
from __future__ import annotations

import email.message
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from forgecommand import cli, service
from forgecommand.errors import ConductorError

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy" / "helm" / "forgecommand"
GATEWAY = "192.0.2.10"


def handler_for(peer: str, forwarded: list[str], trusted: tuple[str, ...]):
    """A real handler class from ``make_handler`` with only the peer and the header lines faked (a real socket peer on this machine is always loopback)."""
    cls = service.make_handler(os.devnull, trusted_proxies=trusted)
    instance = object.__new__(cls)
    instance.client_address = (peer, 40000)
    headers = email.message.Message()
    for line in forwarded:
        headers["X-Forwarded-For"] = line
    instance.headers = headers
    return instance


class HandlerSource(unittest.TestCase):
    def test_listed_proxy_makes_the_forwarded_client_the_throttle_and_audit_source(self) -> None:
        handler = handler_for(GATEWAY, ["198.51.100.7"], ("192.0.2.0/24",))
        self.assertEqual("198.51.100.7", handler._client())
        self.assertEqual(f"{GATEWAY} (proxy says 198.51.100.7)", handler._source())

    def test_unlisted_peer_header_is_ignored(self) -> None:
        handler = handler_for("203.0.113.9", ["198.51.100.7"], ("192.0.2.0/24",))
        self.assertEqual("203.0.113.9", handler._client())
        self.assertEqual("203.0.113.9", handler._source())

    def test_listed_proxy_without_the_setting_is_not_believed(self) -> None:
        self.assertEqual(GATEWAY, handler_for(GATEWAY, ["198.51.100.7"], ())._client())

    def test_spoofed_leftmost_entry_loses_to_the_rightmost_untrusted(self) -> None:
        handler = handler_for(GATEWAY, ["10.9.9.9, 198.51.100.7"], (GATEWAY,))
        self.assertEqual("198.51.100.7", handler._client())
        self.assertEqual("198.51.100.7", handler_for(GATEWAY, ["10.9.9.9", "198.51.100.7"], (GATEWAY,))._client())


class Flag(unittest.TestCase):
    def test_parse_repeatable_and_default(self) -> None:
        args = cli.build_parser().parse_args(["serve", "--api-listen", "0.0.0.0:8766", "--api-trusted-proxy", GATEWAY, "--api-trusted-proxy", "192.0.2.0/24"])
        self.assertEqual([GATEWAY, "192.0.2.0/24"], args.api_trusted_proxy)
        self.assertEqual([], cli.build_parser().parse_args(["serve"]).api_trusted_proxy)

    def test_validation_normalises_and_drops_repeats(self) -> None:
        self.assertEqual((GATEWAY, "192.0.2.0/24"), service.validate_trusted_proxy_flags([GATEWAY, "192.0.2.0/24", GATEWAY]))

    def test_refusals_name_the_flag(self) -> None:
        for bad in ("proxy.example.test", "0.0.0.0/0", "::/0", ""):
            with self.assertRaises(ConductorError) as caught:
                service.validate_trusted_proxy_flags([bad])
            self.assertIn("--api-trusted-proxy", str(caught.exception), bad)


class ServeEnvironment(unittest.TestCase):
    """ECO-D-113: `forgecommand serve` resolves FORGECOMMAND_API_TRUSTED_PROXIES itself, once, into the ServeConfig (the entrypoint no longer translates it)."""

    def resolved(self, *flags: str, **env: str):
        from forgecommand.config import WebTls
        from forgecommand.serve_config import resolve_serve_config
        args = cli.build_parser().parse_args(["serve", *flags])
        settings = type("S", (), {"database": "/nonexistent/state/controller.sqlite3", "web_tls": WebTls()})()
        return resolve_serve_config(args, env, root=Path("/nonexistent"), settings=settings)

    def test_each_entry_becomes_a_proxy_in_order(self) -> None:
        self.assertEqual(("192.0.2.10", "192.0.2.0/24"), self.resolved(FORGECOMMAND_API_LISTEN="0.0.0.0:8766", FORGECOMMAND_API_TRUSTED_PROXIES="192.0.2.10  192.0.2.0/24").api_trusted_proxies)
        with self.assertRaises(ConductorError):       # every entry is checked by the controller's own rule
            self.resolved(FORGECOMMAND_API_LISTEN="0.0.0.0:8766", FORGECOMMAND_API_TRUSTED_PROXIES="192.0.2.10 *")

    def test_ignored_without_the_listener_or_when_empty(self) -> None:
        self.assertEqual((), self.resolved(FORGECOMMAND_API_TRUSTED_PROXIES="192.0.2.10").api_trusted_proxies)
        self.assertEqual((), self.resolved(FORGECOMMAND_API_LISTEN="0.0.0.0:8766", FORGECOMMAND_API_TRUSTED_PROXIES="").api_trusted_proxies)

    def test_the_port_and_proxies_apply_to_either_listener_source(self) -> None:
        """Env-only and argv-only listeners: the published port and the proxies follow the EFFECTIVE listener, whether it came from FORGECOMMAND_API_LISTEN or --api-listen."""
        for flags, env in (((), {"FORGECOMMAND_API_LISTEN": "0.0.0.0:8766"}), (("--api-listen", "0.0.0.0:8766"), {})):
            with self.subTest(flags=flags, env=sorted(env)):
                config = self.resolved(*flags, **env, FORGECOMMAND_PUBLISHED_PORT="8443", FORGECOMMAND_API_TRUSTED_PROXIES="192.0.2.10 192.0.2.0/24")
                self.assertEqual(("0.0.0.0:8766", 8443, ("192.0.2.10", "192.0.2.0/24")), (config.api_listen, config.api_published_port, config.api_trusted_proxies))
                self.assertEqual((8443, ("192.0.2.10", "192.0.2.0/24")), (config.serve_options()["api_published_port"], config.serve_options()["api_trusted_proxies"]))

    def test_an_explicit_flag_replaces_the_variable(self) -> None:
        self.assertEqual(("192.0.2.99",), self.resolved("--api-trusted-proxy", "192.0.2.99", FORGECOMMAND_API_LISTEN="0.0.0.0:8766",
                                                        FORGECOMMAND_API_TRUSTED_PROXIES="192.0.2.10").api_trusted_proxies)


@unittest.skipIf(shutil.which("helm") is None, "helm is required")
class Chart(unittest.TestCase):
    def render(self, values: dict) -> subprocess.CompletedProcess:
        temp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
        self.addCleanup(os.unlink, temp.name)
        json.dump(values, temp)
        temp.close()
        return subprocess.run(["helm", "template", "rel", str(CHART), "-f", temp.name], capture_output=True, text=True, timeout=120, check=False)

    def test_entries_render_as_flags_after_the_origins(self) -> None:
        done = self.render({"listener": {"enabled": True, "allowOrigins": ["https://ops.example.test"], "trustedProxies": ["10.244.0.0/16", "192.0.2.10"]}})
        self.assertEqual(0, done.returncode, done.stderr)
        text = done.stdout
        self.assertLess(text.index("--api-allow-origin"), text.index("--api-trusted-proxy"))
        self.assertIn('- "10.244.0.0/16"', text)
        self.assertEqual(2, text.count("--api-trusted-proxy"))

    def test_empty_renders_no_flag_and_everything_open_is_refused(self) -> None:
        self.assertNotIn("--api-trusted-proxy", self.render({"listener": {"enabled": True}}).stdout)
        for bad in ("0.0.0.0/0", "::/0", "gateway.example.test"):
            self.assertNotEqual(0, self.render({"listener": {"enabled": True, "trustedProxies": [bad]}}).returncode, bad)


if __name__ == "__main__":
    unittest.main()
