"""ECO-D-113 (FC-TLS-BIND): one resolved ServeConfig; the TLS rule enforced at the authenticated listener's bind; the entrypoint only marks the install packaged;
restore never enters serve initialization; a packaged policy violation keeps running with the listener closed, a hand-run fails.

Every test here runs (no optional-dependency skip).  Ports are scratch ports chosen by the kernel; 127.0.0.2 stands for a LAN address: Linux binds it, and the policy
does not call it loopback (exactly 127.0.0.1 or ::1).
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, serve_config, service
from forgecommand.config import WebTls
from forgecommand.errors import ConductorError
from tests.test_controller_lock_health import make_root
from tests.test_private_access import _OMP, deployment_profile

SOURCE = Path(__file__).resolve().parents[1]
ENTRYPOINT = SOURCE / "deploy" / "docker" / "entrypoint.sh"
REAL_CLI_STUB = ('#!/bin/sh\nprintf "%s\\n" "$*" > "$FC_ARGS"\n'
                 'PYTHONPATH={src}${{PYTHONPATH:+:$PYTHONPATH}} exec {python} -P -c "import sys; from forgecommand.entry import cli; sys.exit(cli())" "$@"\n')
# The CLI with ONE change: right after the ServeConfig is resolved, the process environment is rewritten to say the opposite of what was resolved.  If anything later read a
# serve variable, the listener would open as plain http.
MUTATING_CLI = r'''
import os, sys
from forgecommand import serve_config, cli
real = serve_config.resolve_serve_config
def resolve_then_change_the_environment(*args, **kwargs):
    config = real(*args, **kwargs)
    os.environ.update({"FORGECOMMAND_API_ALLOW_PLAIN_HTTP": "1", "FORGECOMMAND_ALLOW_UNSPECIFIED_BIND": "1", "FORGECOMMAND_PACKAGED_INSTALL": "0",
                       "FORGECOMMAND_API_LISTEN": "127.0.0.1:1", "FORGECOMMAND_PUBLISHED_PORT": "9", "FORGECOMMAND_API_TRUSTED_PROXIES": "192.0.2.99"})
    sys.stderr.write("test: environment changed after resolution\n"); sys.stderr.flush()
    return config
serve_config.resolve_serve_config = resolve_then_change_the_environment
sys.exit(cli.main(sys.argv[1:]))
'''


def free_port(host: str = "127.0.0.1") -> int:
    while True:
        with socket.socket() as probe:
            probe.bind((host, 0))
            port = probe.getsockname()[1]
        if port not in (8000, 8765, 8766):
            return port


def connects(host: str, port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(2)
        return probe.connect_ex((host, port)) == 0


def clean_environment(**extra: str) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("FORGECOMMAND_")}
    env.update(extra)
    return env


def resolved(*flags: str, web_tls: WebTls | None = None, **env: str) -> serve_config.ServeConfig:
    args = cli.build_parser().parse_args(["serve", *flags])
    settings = types.SimpleNamespace(database="/nonexistent/state/controller.sqlite3", web_tls=web_tls or WebTls())
    return serve_config.resolve_serve_config(args, env, root=Path("/nonexistent"), settings=settings)


class RecordedServe(unittest.TestCase):
    """The real parser and the real serve branch of cli.main; only the long-running service.serve is a recorder."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = make_root(self.base)

    def run_cli(self, *args: str, before: tuple[str, ...] = (), after_resolve=None, **env: str) -> tuple[int, list[dict], str]:
        served: list[dict] = []
        output = io.StringIO()
        real = serve_config.resolve_serve_config

        def resolve(*a, **kw):
            config = real(*a, **kw)
            if callable(after_resolve):
                after_resolve()
            elif after_resolve is not None:
                os.environ.update(after_resolve)
            return config
        with patch.dict(os.environ, {"FORGECOMMAND_CONTROL_SOCKET": "off", **env}), patch("forgecommand.service.serve", side_effect=lambda *a, **kw: served.append(kw)), \
                patch("forgecommand.serve_config.resolve_serve_config", side_effect=resolve), contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            for name in serve_config.SERVE_ENVIRONMENT:
                if name not in env and name != "FORGECOMMAND_CONTROL_SOCKET":
                    os.environ.pop(name, None)
            try:
                code = cli.main(["--root", str(self.root), *before, "serve", "--port", "0", *args])
            except SystemExit as exit_:
                code = int(exit_.code)
        return code, served, output.getvalue()

    def serve(self, *args: str, **kw) -> dict:
        code, served, output = self.run_cli(*args, **kw)
        self.assertEqual((0, 1), (code, len(served)), output)
        return served[0]


class OneResolvedConfig(RecordedServe):
    """Point 1: CLI arguments, FORGECOMMAND_* variables and controller.json become ONE ServeConfig, and serve receives explicit values from it."""

    def test_an_env_only_and_an_argv_only_listener_get_the_published_port_and_the_trusted_proxies(self) -> None:
        extra = {"FORGECOMMAND_PUBLISHED_PORT": "8443", "FORGECOMMAND_API_TRUSTED_PROXIES": "192.0.2.10 192.0.2.0/24", "FORGECOMMAND_PACKAGED_INSTALL": "1"}
        for args, env in (((), {"FORGECOMMAND_API_LISTEN": "127.0.0.1:8766"}), (("--api-listen", "127.0.0.1:8766"), {})):
            for before in ((), ("--json",)):
                with self.subTest(args=args, env=sorted(env), before=before):
                    kwargs = self.serve(*args, before=before, **env, **extra)
                    self.assertEqual(("127.0.0.1:8766", 8443, ("192.0.2.10", "192.0.2.0/24")),
                                     (kwargs["api_listen"], kwargs["api_published_port"], kwargs["api_trusted_proxies"]))

    def test_without_a_listener_the_port_and_proxies_mean_nothing(self) -> None:
        kwargs = self.serve(FORGECOMMAND_PUBLISHED_PORT="8443", FORGECOMMAND_API_TRUSTED_PROXIES="192.0.2.10")
        self.assertEqual((None, None, ()), (kwargs["api_listen"], kwargs["api_published_port"], kwargs["api_trusted_proxies"]))

    def test_an_explicit_flag_wins_over_its_variable(self) -> None:
        kwargs = self.serve("--api-listen", "127.0.0.1:9001", "--api-published-port", "9443", "--api-trusted-proxy", "192.0.2.99", "--api-allow-origin", "https://a.example.test",
                            FORGECOMMAND_API_LISTEN="127.0.0.1:8766", FORGECOMMAND_PUBLISHED_PORT="8443", FORGECOMMAND_API_TRUSTED_PROXIES="192.0.2.10",
                            FORGECOMMAND_API_ALLOW_ORIGIN="https://b.example.test")
        self.assertEqual(("127.0.0.1:9001", 9443, ("192.0.2.99",), ("https://a.example.test",)),
                         (kwargs["api_listen"], kwargs["api_published_port"], kwargs["api_trusted_proxies"], kwargs["api_allowed_origins"]))

    def test_allow_unspecified_bind_is_resolved_once_to_an_explicit_boolean(self) -> None:
        for env, flags, expected in (({}, (), False), ({"FORGECOMMAND_ALLOW_UNSPECIFIED_BIND": "1"}, (), True), ({"FORGECOMMAND_ALLOW_UNSPECIFIED_BIND": "yes"}, (), False),
                                     ({}, ("--api-allow-unspecified-bind",), True)):
            with self.subTest(env=env, flags=flags):
                self.assertIs(expected, self.serve(*flags, **env)["api_allow_unspecified"])

    def test_the_plain_http_variable_and_the_packaged_marker_are_exactly_1(self) -> None:
        for value in ("true", "yes", "0", "", " 1", "11"):
            with self.subTest(value=value):
                config = resolved(FORGECOMMAND_API_ALLOW_PLAIN_HTTP=value, FORGECOMMAND_PACKAGED_INSTALL=value)
                self.assertEqual((False, False), (config.api_allow_plain_http, config.packaged_install))
        config = resolved(FORGECOMMAND_API_ALLOW_PLAIN_HTTP="1", FORGECOMMAND_PACKAGED_INSTALL="1")
        self.assertEqual((True, True), (config.api_allow_plain_http, config.packaged_install))

    def test_the_two_policy_choices_contradict_each_other_in_either_form(self) -> None:
        code, served, output = self.run_cli("--api-require-tls", "--api-allow-plain-http")
        self.assertEqual((2, []), (code, served), output)
        code, served, output = self.run_cli("--api-require-tls", FORGECOMMAND_API_ALLOW_PLAIN_HTTP="1")
        self.assertEqual((2, []), (code, served), output)
        self.assertIn("FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1", output)

    def test_web_tls_is_read_from_controller_json_into_the_config(self) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        body["web_tls"] = {"mode": "own", "names": ["ops.example.test"]}
        path.write_text(json.dumps(body))
        kwargs = self.serve("--api-listen", "192.0.2.10:8766")       # a hand-run on a LAN address needs no flag with web_tls own
        self.assertEqual(("own", ("ops.example.test",)), (kwargs["web_tls"].mode, kwargs["web_tls"].names))


class NothingReadsTheEnvironmentAfterResolution(RecordedServe):
    """R7c S3: after resolve_serve_config returns, changing os.environ changes nothing (CLI, preflight, serve and bind)."""

    OPPOSITE = {"FORGECOMMAND_API_ALLOW_PLAIN_HTTP": "1", "FORGECOMMAND_ALLOW_UNSPECIFIED_BIND": "1", "FORGECOMMAND_PACKAGED_INSTALL": "1", "FORGECOMMAND_API_LISTEN": "127.0.0.1:1",
                "FORGECOMMAND_PUBLISHED_PORT": "9", "FORGECOMMAND_API_TRUSTED_PROXIES": "192.0.2.99", "FORGECOMMAND_WORKER_LISTEN": "127.0.0.1:2",
                "FORGECOMMAND_WORKER_NAMES": "w.example.test", "FORGECOMMAND_CONTROL_SOCKET": "/tmp/x.sock"}

    def test_the_values_serve_receives_do_not_change(self) -> None:
        for args, env in ((("--api-listen", "127.0.0.1:8766"), {"FORGECOMMAND_PACKAGED_INSTALL": "1"}),
                          ((), {"FORGECOMMAND_API_LISTEN": "0.0.0.0:8766", "FORGECOMMAND_ALLOW_UNSPECIFIED_BIND": "1", "FORGECOMMAND_PACKAGED_INSTALL": "1",
                                "FORGECOMMAND_PUBLISHED_PORT": "8443", "FORGECOMMAND_API_TRUSTED_PROXIES": "192.0.2.10"})):
            with self.subTest(args=args):
                before = self.serve(*args, **env)
                after = self.serve(*args, after_resolve=self.OPPOSITE, **env)
                for kwargs in (before, after):
                    kwargs.pop("controller_lock")        # (a lock object per run)
                self.assertEqual(before, after)
                self.assertIs(False, after["api_allow_plain_http"])

    def test_a_hand_run_refusal_does_not_change_when_the_environment_says_plain_http_later(self) -> None:
        code, served, output = self.run_cli("--api-listen", "192.0.2.10:8766", after_resolve=self.OPPOSITE)
        self.assertEqual((1, []), (code, served))
        self.assertIn("--api-allow-plain-http", output)

    def test_no_serve_variable_is_read_after_resolution(self) -> None:
        """A recording environment replaces os.environ right after resolution; the rest of the serve branch must not look up any serve variable in it."""
        reads: list[str] = []

        class Recording(dict):
            def __getitem__(self, key):
                reads.append(key)
                return super().__getitem__(key)

            def get(self, key, default=None):
                reads.append(key)
                return super().get(key, default)

            def __contains__(self, key):
                reads.append(key)
                return super().__contains__(key)
        real = serve_config.resolve_serve_config
        served: list[dict] = []

        def resolve(*a, **kw):
            config = real(*a, **kw)
            os.environ = Recording(os.environ)        # noqa: B003 - deliberately replaced for this one test, restored below
            return config
        saved = os.environ
        try:
            with patch.dict(saved, {"FORGECOMMAND_PACKAGED_INSTALL": "1", "FORGECOMMAND_API_LISTEN": "127.0.0.1:8766", "FORGECOMMAND_CONTROL_SOCKET": "off"}), \
                    patch("forgecommand.serve_config.resolve_serve_config", side_effect=resolve), \
                    patch("forgecommand.service.serve", side_effect=lambda *a, **kw: served.append(kw)), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(0, cli.main(["--root", str(self.root), "serve", "--port", "0"]))
        finally:
            os.environ = saved
        self.assertEqual(1, len(served))
        self.assertEqual([], sorted(set(reads) & set(serve_config.SERVE_ENVIRONMENT)))

    def test_the_bind_reads_no_environment(self) -> None:
        tokens = types.SimpleNamespace(sign_in_available=lambda: types.SimpleNamespace(any=True))
        with patch.dict(os.environ, self.OPPOSITE):
            with self.assertRaises(service.ListenerPolicyError):
                service.build_api_server("127.0.0.2:0", database_path="unused", safe_settings=None, intents=None, tokens=tokens)
            with self.assertRaisesRegex(ConductorError, "every network interface"):
                service.build_api_server("0.0.0.0:0", database_path="unused", safe_settings=None, intents=None, tokens=tokens, allow_plain_http=True)
            with self.assertRaisesRegex(ConductorError, "every network interface"):
                service.parse_listen_address("[::]:8766")


class BindTimeRefusal(unittest.TestCase):
    """Point 2: build_api_server, the one function that binds the authenticated listener, applies the TLS rule on its explicit arguments before the socket exists."""

    def setUp(self) -> None:
        self.tokens = types.SimpleNamespace(sign_in_available=lambda: types.SimpleNamespace(any=True))
        self.port = free_port("127.0.0.2")

    def build(self, listen: str, **kwargs):
        return service.build_api_server(listen, database_path="unused", safe_settings=None, intents=None, tokens=self.tokens, **kwargs)

    def test_a_plain_non_loopback_listener_is_refused_before_any_socket_is_made(self) -> None:
        for listen in (f"127.0.0.2:{self.port}", f"[::ffff:127.0.0.1]:{self.port}", "192.0.2.10:8766", "[fd00::5]:8766"):
            for wait in (False, True):
                with self.subTest(listen=listen, wait=wait), patch.object(service, "_AuthenticatedTCPServer", side_effect=AssertionError("bound")), \
                        patch.object(service, "_AuthenticatedTCPServerV6", side_effect=AssertionError("bound")):
                    with self.assertRaises(service.ListenerPolicyError) as caught:
                        self.build(listen, wait_for_token=wait)
                    for words in (listen, "web_tls", "--api-allow-plain-http"):
                        self.assertIn(words, str(caught.exception))
                    self.assertFalse(caught.exception.require_tls)
        with self.assertRaises(service.ListenerPolicyError):
            self.build("0.0.0.0:0", allow_unspecified=True)        # every interface alone is never permission for plain http
        self.assertFalse(connects("127.0.0.2", self.port))

    def test_the_opt_in_binds_and_loopback_binds_as_before(self) -> None:
        for listen, kwargs in ((f"127.0.0.2:{self.port}", {"allow_plain_http": True}), ("127.0.0.1:0", {}), ("[::1]:0", {})):
            with self.subTest(listen=listen):
                try:
                    server = self.build(listen, **kwargs)
                except OSError as exc:       # (a host without IPv6 loopback)
                    self.assertIn("::1", listen, exc)
                    continue
                try:
                    self.assertIsNotNone(server)
                finally:
                    server.server_close()

    def test_require_tls_refuses_plain_on_every_address(self) -> None:
        for listen in ("127.0.0.1:0", f"127.0.0.2:{self.port}"):
            with self.subTest(listen=listen), self.assertRaises(service.ListenerPolicyError) as caught:
                self.build(listen, require_tls=True)
            self.assertTrue(caught.exception.require_tls)

    def test_a_bad_address_is_an_address_error_not_a_tls_error(self) -> None:
        for listen in ("localhost:8766", " 127.0.0.2:8766", "127.0.0.2:8766 ", "ops.example.test:8766", "127.0.0.2"):
            with self.subTest(listen=listen), self.assertRaises(ConductorError) as caught:
                self.build(listen)
            self.assertNotIsInstance(caught.exception, service.ListenerPolicyError)
            self.assertNotIn("web_tls", str(caught.exception))
        with self.assertRaisesRegex(ConductorError, "127.0.0.1 or ::1"):
            self.build("localhost:8766")

    def test_loopback_is_exactly_127_0_0_1_and_ipv6_1(self) -> None:
        for listen in ("127.0.0.1:8766", "[::1]:8766", "[0:0:0:0:0:0:0:1]:8766", "[0000::0001]:8766"):
            self.assertTrue(service.listen_address_is_loopback(listen), listen)
        for listen in ("127.0.0.2:8766", "127.255.255.254:1", "[::ffff:127.0.0.1]:8766", "localhost:8766", "0.0.0.0:8766", "[::]:8766", "not-an-address", " 127.0.0.1:1"):
            self.assertFalse(service.listen_address_is_loopback(listen), listen)


class HandRunThroughTheRealServe(RecordedServe):
    """Point 5, interactive: a hand-run stops with an error (non-zero) and binds nothing, at the preflight and, when the preflight is bypassed, at the bind itself."""

    def setUp(self) -> None:
        super().setUp()
        previous = signal.getsignal(signal.SIGTERM)
        self.addCleanup(signal.signal, signal.SIGTERM, previous)

    def real_cli(self, *args: str, **env: str) -> tuple[int, str]:
        output = io.StringIO()
        with patch.dict(os.environ, {"FORGECOMMAND_CONTROL_SOCKET": "off", **env}), contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            for name in serve_config.SERVE_ENVIRONMENT:
                if name not in env and name != "FORGECOMMAND_CONTROL_SOCKET":
                    os.environ.pop(name, None)
            code = cli.main(["--root", str(self.root), "serve", "--port", str(free_port()), *args])
        return code, output.getvalue()

    def test_the_preflight_refuses_with_both_fixes(self) -> None:
        port = free_port("127.0.0.2")
        for args, env in ((("--api-listen", f"127.0.0.2:{port}"), {}), ((), {"FORGECOMMAND_API_LISTEN": f"127.0.0.2:{port}"})):
            with self.subTest(args=args, env=sorted(env)):
                code, output = self.real_cli(*args, **env)
                self.assertEqual(1, code, output)
                for words in (f"127.0.0.2:{port}", "web_tls", "--api-allow-plain-http"):
                    self.assertIn(words, output)
                self.assertFalse(connects("127.0.0.2", port))

    def test_with_the_preflight_bypassed_the_bind_refuses_and_the_command_fails(self) -> None:
        port = free_port("127.0.0.2")
        with patch.object(serve_config.ServeConfig, "interactive_refusal", lambda _self: None):
            code, output = self.real_cli("--api-listen", f"127.0.0.2:{port}")
        self.assertEqual(1, code, output)
        self.assertIn("--api-allow-plain-http", output)
        self.assertFalse(connects("127.0.0.2", port))


class SetupStillRefuses127002(unittest.TestCase):
    def test_setup_takes_a_plain_listener_only_on_127_0_0_1_or_ipv6_1(self) -> None:
        from forgecommand.errors import ConfigurationError
        from forgecommand.workstation_setup import inspect, render_user_unit, validate_api_listen
        for listen in ("127.0.0.2:8766", "[::ffff:127.0.0.1]:8766", "127.255.255.254:8766", "localhost:8766"):
            with self.subTest(listen=listen):
                with self.assertRaises(ConfigurationError):
                    validate_api_listen(listen)
                with tempfile.TemporaryDirectory() as base:
                    (Path(base) / "config").mkdir()
                    with self.assertRaises(ConfigurationError):
                        inspect(deployment_profile(), api_listen=listen, **_OMP, repository_roots=[], env={"HOME": base}, config_root=str(Path(base) / "config"))
        for listen in ("127.0.0.1:8766", "[::1]:8766"):
            self.assertEqual(listen, validate_api_listen(listen))
        with tempfile.TemporaryDirectory() as base:     # with web_tls own a private address is taken, and the unit carries --api-require-tls
            config = Path(base) / "config"
            config.mkdir()
            (config / "controller.json").write_text(json.dumps({"web_tls": {"mode": "own", "names": ["ops.example.test"]}}))
            inputs = inspect(deployment_profile(), api_listen="127.0.0.2:8766", **_OMP, repository_roots=[], env={"HOME": base}, config_root=str(config))["payload"]["inputs"]
            self.assertIn("--api-listen 127.0.0.2:8766 --api-require-tls", render_user_unit(deployment_profile(), inputs))


class SavedSettingsResolvedOnce(RecordedServe):
    """ECO-D-115 S2: controller.json's trusted_proxies (and the first saved origins) are resolved INTO the ServeConfig; after resolution an edit of controller.json changes
    neither the listener, the TLS mode, the plain-http opt-out nor the trusted proxies (until a restart), and the bind reads no saved proxy list."""

    def write_saved(self, origins: list[str], proxies: list[str], **more) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        body.update({"api_allow_origins": origins, "trusted_proxies": proxies, **more})
        path.write_text(json.dumps(body))

    def test_saved_trusted_proxies_are_in_the_resolved_config(self) -> None:
        self.write_saved(["https://a.example.test"], ["192.0.2.10"])
        kwargs = self.serve("--api-listen", "127.0.0.1:8766", "--api-trusted-proxy", "198.51.100.1")
        self.assertEqual(("198.51.100.1", "192.0.2.10"), kwargs["api_trusted_proxies"])
        self.assertEqual(("https://a.example.test",), kwargs["api_saved_origins"])

    def test_an_edit_after_resolution_changes_nothing_the_bind_uses(self) -> None:
        self.write_saved(["https://a.example.test"], ["192.0.2.10"])
        listen = ("--api-listen", "127.0.0.1:8766")
        before = self.serve(*listen, FORGECOMMAND_PACKAGED_INSTALL="1")
        edits = (
            ("origins only", lambda: self.write_saved(["https://b.example.test"], ["192.0.2.10"])),
            ("proxies only", lambda: self.write_saved(["https://a.example.test"], ["203.0.113.9"])),
            ("everything", lambda: self.write_saved(["https://b.example.test"], ["203.0.113.9"], web_tls={"mode": "own", "names": ["ops.example.test"]})),
        )
        for label, edit in edits:
            with self.subTest(edit=label):
                self.write_saved(["https://a.example.test"], ["192.0.2.10"])
                after = self.serve(*listen, after_resolve=edit, FORGECOMMAND_PACKAGED_INSTALL="1")
                for kwargs in (before, after):
                    kwargs.pop("controller_lock", None)
                self.assertEqual(before, after)
                self.assertEqual(("127.0.0.1:8766", False, False, ("192.0.2.10",)),
                                 (after["api_listen"], after["api_allow_plain_http"], after["web_tls"].mode == "own", after["api_trusted_proxies"]))
        restarted = self.serve(*listen, FORGECOMMAND_PACKAGED_INSTALL="1")        # the edit (left by the last subtest) takes effect at the next start
        self.assertEqual(("203.0.113.9",), restarted["api_trusted_proxies"])
        self.assertEqual(("https://b.example.test",), restarted["api_saved_origins"])

    def test_the_bind_uses_only_the_resolved_proxies_and_origins_stay_live(self) -> None:
        import dataclasses
        from forgecommand.config import Settings
        from forgecommand.database import Database
        settings = Settings.from_root(self.root)
        Path(settings.database).parent.mkdir(parents=True, exist_ok=True)
        database = Database(settings.database)
        database.migrate()
        # The controller's own settings say something else entirely: the saved values as they were edited after resolution.
        # R2 S5: the saved web_tls says own; the resolved value passed to serve says off, and the bind must use the resolved one.
        edited = dataclasses.replace(settings, trusted_proxies=("203.0.113.9",), api_allow_origins=("https://b.example.test",),
                                     web_tls=WebTls(mode="own", names=("ops.example.test",)))
        controller = types.SimpleNamespace(settings=edited, db=database, recover=lambda: {})
        captured: dict = {}

        def build(listen, **kwargs):
            captured.update(kwargs, listen=listen)
            raise ConductorError("test: stop at the bind")
        with patch.object(service, "build_api_server", side_effect=build), patch.object(service.signal, "signal"):
            with self.assertRaisesRegex(ConductorError, "stop at the bind"):
                service.serve(controller, "127.0.0.1", free_port(), api_listen="127.0.0.1:8766", api_trusted_proxies=("192.0.2.10",),
                              api_saved_origins=("https://a.example.test",), web_tls=WebTls())
        self.assertEqual(("192.0.2.10",), captured["trusted_proxies"])
        self.assertIsNone(captured["web_tls"], "the resolved web_tls (off) is used at the bind, not the controller's saved own")
        holder = captured["allowed_origins"]
        self.assertIn("https://a.example.test", holder.snapshot())
        self.assertNotIn("https://b.example.test", holder.snapshot())
        # NF3e2b stays: a later SAVE of api_allow_origins reaches the holder live (the controller's apply path) and touches no other listener setting.
        frozen = {key: captured[key] for key in ("listen", "trusted_proxies", "allow_plain_http", "require_tls", "web_tls", "allow_unspecified", "published_port")}
        self.assertTrue(holder.set_saved(("https://c.example.test",)))
        self.assertIn("https://c.example.test", holder.snapshot())
        self.assertEqual(frozen, {key: captured[key] for key in frozen})


class Scratch(unittest.TestCase):
    def scratch(self) -> Path:
        scratch = Path(tempfile.mkdtemp(prefix="fc-tls-bind-"))
        self.addCleanup(shutil.rmtree, scratch, True)
        (scratch / "bin").mkdir()
        stub = scratch / "bin" / "forgecommand"
        stub.write_text(REAL_CLI_STUB.format(src=SOURCE / "src", python=sys.executable))
        stub.chmod(0o755)
        # The entrypoint runs the seeding bootstrap as `python -P -m forgecommand.config_seed` (the image's venv python); here that is this interpreter on src.
        shim = scratch / "bin" / "python"
        shim.write_text(f'#!/bin/sh\nPYTHONPATH={SOURCE / "src"}${{PYTHONPATH:+:$PYTHONPATH}} exec {sys.executable} "$@"\n')
        shim.chmod(0o755)
        (scratch / "seed").mkdir()
        return scratch

    def entrypoint_env(self, scratch: Path, root: Path, **extra: str) -> dict[str, str]:
        return clean_environment(PATH=f"{scratch / 'bin'}:{os.environ['PATH']}", FORGECOMMAND_ROOT=str(root), FORGECOMMAND_SEED=str(scratch / "seed"),
                                 FC_ARGS=str(scratch / "args"), **extra)


class ServiceMarkerAndHandRun(Scratch):
    """ECO-D-115 S3: setup-written units carry FORGECOMMAND_SERVICE_UNIT=1 (tests/test_web_https.py checks the rendered unit); through the real CLI, a marked service
    with --api-require-tls and no web_tls own keeps running with the listener closed, and the same command unmarked (a hand-run) exits non-zero naming the two fixes."""

    def command(self, root: Path, loopback: int, api: int) -> list[str]:
        return [sys.executable, "-P", "-c", "import sys; from forgecommand.entry import cli; sys.exit(cli())", "--root", str(root), "serve", "--port", str(loopback),
                "--api-listen", f"127.0.0.2:{api}", "--api-require-tls"]

    def test_an_unmarked_hand_run_exits_non_zero_with_both_fixes(self) -> None:
        scratch = self.scratch()
        root = make_root(scratch)
        api = free_port("127.0.0.2")
        env = clean_environment(PYTHONPATH=os.pathsep.join([str(SOURCE / "src"), os.environ.get("PYTHONPATH", "")]))
        done = subprocess.run(self.command(root, free_port(), api), env=env, capture_output=True, text=True, timeout=120, check=False)
        text = done.stdout + done.stderr
        self.assertNotEqual(0, done.returncode, text)
        for words in ("--api-require-tls was given", f"127.0.0.2:{api}", "web_tls own in the controller's settings", "drop --api-require-tls", "127.0.0.1 or ::1"):
            self.assertIn(words, text)
        self.assertFalse(connects("127.0.0.2", api))

    def test_the_marked_service_keeps_running_with_the_listener_closed(self) -> None:
        scratch = self.scratch()
        root = make_root(scratch)
        api, loopback = free_port("127.0.0.2"), free_port()
        env = clean_environment(PYTHONPATH=os.pathsep.join([str(SOURCE / "src"), os.environ.get("PYTHONPATH", "")]), FORGECOMMAND_SERVICE_UNIT="1")
        log = scratch / "log"
        with log.open("w") as handle:
            process = subprocess.Popen(self.command(root, loopback, api), env=env, stdout=handle, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 90
                while time.monotonic() < deadline and "the authenticated listener was not started" not in log.read_text() and process.poll() is None:
                    time.sleep(0.1)
                time.sleep(0.5)
                text = log.read_text()
                self.assertIsNone(process.poll(), text)
                self.assertFalse(connects("127.0.0.2", api))
                self.assertTrue(connects("127.0.0.1", loopback), text)
                self.assertIn("only over https", text)
            finally:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(30)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(10)


class EntrypointIsArgumentAgnostic(Scratch):
    """ECO-D-115 S1: through the REAL entrypoint and the REAL CLI, every global-option ordering (--json, --root PATH, both, either order, --json after the command):
    serve, upgrade apply and migrate-with-backup seed the EFFECTIVE root; restore, --help (alone or after a command), an unknown command and a usage error never seed."""

    SEEDED = (("serve",), ("upgrade", "apply"), ("migrate-with-backup",))
    NEVER = (("restore", "plan", "--from", "BACKUP", "--into", "INTO"), ("--help",), ("serve", "--help"), ("upgrade", "apply", "--help"),
             ("restore", "--help"), ("no-such-command",), ("serve", "--no-such-option"))

    def orderings(self, effective: Path) -> tuple[tuple[tuple[str, ...], tuple[str, ...], bool], ...]:
        """(before the command, after the command, whether the effective root is ``effective`` rather than the entrypoint's root)."""
        root = str(effective)
        return (((), (), False), (("--json",), (), False), (("--root", root), (), True), (("--json", "--root", root), (), True),
                (("--root", root, "--json"), (), True), ((), ("--json",), False))

    def test_the_cli_decides_after_parsing_every_ordering(self) -> None:
        scratch = self.scratch()
        (scratch / "seed" / "seed-marker.json").write_text("{}\n")
        case = 0
        for command in (*self.SEEDED, *self.NEVER):
            for before, after, explicit in self.orderings(scratch / "PLACEHOLDER"):
                case += 1
                entry, effective = scratch / f"entry-{case}", scratch / f"effective-{case}"
                entry.mkdir()
                effective.mkdir()
                before = tuple(str(effective) if part == str(scratch / "PLACEHOLDER") else part for part in before)
                words = tuple({"BACKUP": str(scratch / "no-backup"), "INTO": str(scratch / f"into-{case}")}.get(part, part) for part in command)
                tail = () if "--help" in words else after
                argv = ["sh", str(ENTRYPOINT), *before, *words, *tail]
                with self.subTest(argv=argv[2:]):
                    env = self.entrypoint_env(scratch, entry, FORGECOMMAND_CONTROL_SOCKET="relative/stop.sock")   # a seeded serve then stops (exit 2) before starting
                    done = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=120, check=False)
                    self.assertTrue((scratch / "args").read_text().startswith(f"--root {entry} "), "the entrypoint passes the command line through unchanged")
                    seeded_root, other = (effective, entry) if explicit else (entry, effective)
                    if command in self.SEEDED:
                        self.assertTrue((seeded_root / "config" / "seed-marker.json").is_file(), done.stderr)
                    else:
                        self.assertFalse((seeded_root / "config").exists(), done.stderr)
                        self.assertNotIn("cannot seed", done.stderr)
                    self.assertFalse((other / "config").exists(), "only the effective root is ever seeded")
                    if "--help" in words:
                        self.assertEqual(0, done.returncode, done.stderr)
                    if command in (("no-such-command",), ("serve", "--no-such-option")):
                        self.assertEqual(2, done.returncode, done.stderr)

    def test_the_script_inspects_no_argument(self) -> None:
        code = "\n".join(line for line in ENTRYPOINT.read_text().splitlines() if not line.lstrip().startswith("#"))
        for word in ("case ", "$1", "$2", "${1", "${2", "shift", "restore", "upgrade", "migrate", "--json", "config_seed", "python"):
            self.assertNotIn(word, code)
        self.assertIn('if [ "$#" -eq 0 ]; then\n  set -- serve\nfi', code)


class RootAfterTheCommand(Scratch):
    """ECO-D-115 S1 (R2): through the REAL entrypoint and the REAL CLI, --root PATH after the command or between its words means what it means before the command, and
    the last --root wins (argparse's rule; the entrypoint's own --root is always first)."""

    def test_root_after_or_inside_the_command_seeds_that_root(self) -> None:
        scratch = self.scratch()
        (scratch / "seed" / "seed-marker.json").write_text("{}\n")
        cases = (lambda e, o: ["serve", "--root", e], lambda e, o: ["upgrade", "--root", e, "apply"], lambda e, o: ["migrate-with-backup", "--root", e],
                 lambda e, o: ["serve", f"--root={e}"], lambda e, o: ["--root", o, "serve", "--root", e], lambda e, o: ["--root", e, "--json", "upgrade", "apply"])
        for number, case in enumerate(cases):
            entry, effective, other = (scratch / f"{name}-{number}" for name in ("entry", "effective", "other"))
            for folder in (entry, effective, other):
                folder.mkdir()
            words = case(str(effective), str(other))
            with self.subTest(argv=words):
                env = self.entrypoint_env(scratch, entry, FORGECOMMAND_CONTROL_SOCKET="relative/stop.sock")
                done = subprocess.run(["sh", str(ENTRYPOINT), *words], env=env, capture_output=True, text=True, timeout=120, check=False)
                self.assertNotIn("unrecognized arguments", done.stderr)
                self.assertTrue((effective / "config" / "seed-marker.json").is_file(), done.stderr)
                self.assertFalse((entry / "config").exists(), "only the effective (last) root is seeded")
                self.assertFalse((other / "config").exists(), "an earlier --root loses to a later one")

    def test_the_normalisation_keeps_argparse_rules(self) -> None:
        parser = cli.build_parser()
        self.assertEqual("/b", parser.parse_args(cli.global_root_first(["--root", "/a", "serve", "--root", "/b", "--port", "0"])).root)
        self.assertEqual(["serve", "--root"], cli.global_root_first(["serve", "--root"]), "a --root without a value is left for argparse to report")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            cli.main(["serve", "--root"])
        self.assertEqual(2, raised.exception.code)


UNQUALIFIED_STORAGE_CLI = (
    "import sys\nfrom unittest.mock import patch\nfrom forgecommand import config_seed\nfrom forgecommand.entry import cli\n"
    "with patch.object(config_seed, 'filesystem_magic', return_value=0x12345678):\n    sys.exit(cli())\n")


class UnqualifiedStorageStopsEveryStateWriter(Scratch):
    """ECO-D-115 item 2 (R2 S3): restore apply is never seeded, yet on an unqualified state volume (here a statfs magic no allowlist names, with the real, working flock and
    renameat2) the REAL entrypoint and CLI stop it with exit 78 and the one-line message before its destination changes; a read-only restore plan still runs."""

    def test_restore_apply_is_refused_before_the_destination_changes(self) -> None:
        scratch = self.scratch()
        backup, database_sha = make_real_backup(scratch)
        driver = scratch / "driver.py"
        driver.write_text(UNQUALIFIED_STORAGE_CLI)
        (scratch / "bin" / "forgecommand").write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" > "$FC_ARGS"\nPYTHONPATH={SOURCE / "src"} exec {sys.executable} -P {driver} "$@"\n')
        into = scratch / "into"
        into.mkdir()
        env = self.entrypoint_env(scratch, into)
        options = ["--from", str(backup), "--into", str(into), "--expected-sha256", database_sha]
        planned = subprocess.run(["sh", str(ENTRYPOINT), "--json", "restore", "plan", *options], env=env, capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(0, planned.returncode, planned.stderr)
        digest = json.loads(planned.stdout)["plan_digest"]
        for words in (["--json", "restore", "apply", *options, "--confirm", digest], ["restore", "apply", *options, "--confirm", digest, "--root", str(scratch / "key-root")]):
            with self.subTest(argv=words):
                done = subprocess.run(["sh", str(ENTRYPOINT), *words], env=env, capture_output=True, text=True, timeout=120, check=False)
                self.assertEqual(78, done.returncode, done.stderr + done.stdout)
                self.assertTrue(done.stderr.startswith("forgecommand: unsupported storage:"), done.stderr)
                self.assertIn("statfs type 0x12345678", done.stderr)
                self.assertIn("must use local or block storage", done.stderr)
                self.assertEqual([], list(into.iterdir()), "the restore destination is unchanged")


def tree_state(top: Path, *, directory_times: bool = True) -> dict[str, tuple]:
    """Every entry under ``top`` (``top`` included): kind, mode, mtime and, for a file, its sha256 and size; a link's target.  Equal states mean a byte-identical tree.
    ``directory_times=False`` leaves out directory mtimes (a writer's no-replace probe creates and removes two temporaries, which moves its directory's mtime)."""
    import hashlib
    state: dict[str, tuple] = {}
    for path in [top, *sorted(top.rglob("*"))]:
        info = path.lstat()
        key = str(path.relative_to(top))
        if path.is_symlink():
            state[key] = ("link", os.readlink(path))
        elif path.is_dir():
            state[key] = ("dir", info.st_mode, info.st_mtime_ns if directory_times else None)
        else:
            state[key] = ("file", info.st_mode, info.st_mtime_ns, info.st_size, hashlib.sha256(path.read_bytes()).hexdigest())
    return state


def native_cli(argv: list[str], *, magic: int | None = None, rename: object = "real") -> tuple[int, str, str]:
    """The REAL CLI in this process as a NATIVE install (no FORGECOMMAND_PACKAGED_INSTALL, no seed): ``magic`` fakes the statfs type, ``rename`` the renameat2 result."""
    from forgecommand import config_seed
    out, err = io.StringIO(), io.StringIO()
    environment = {key: value for key, value in os.environ.items() if key not in ("FORGECOMMAND_PACKAGED_INSTALL", "FORGECOMMAND_SEED", "FORGECOMMAND_ROOT")}
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, environment, clear=True))
        if magic is not None:
            stack.enter_context(patch.object(config_seed, "filesystem_magic", return_value=magic))
        if rename != "real":
            stack.enter_context(patch.object(config_seed, "_renameat2_noreplace", return_value=rename))
        stack.enter_context(contextlib.redirect_stdout(out))
        stack.enter_context(contextlib.redirect_stderr(err))
        try:
            status = cli.main(argv)
        except SystemExit as exc:
            status = exc.code if isinstance(exc.code, int) else 1
    return status, out.getvalue(), err.getvalue()


class RestoreCase(Scratch):
    def restore_case(self) -> tuple[Path, list[str]]:
        """A planned native restore: (its empty --into folder, the restore apply command line that would fill it)."""
        scratch = self.scratch()
        backup, database_sha = make_real_backup(scratch)
        into = scratch / "into"
        into.mkdir()
        options = ["--from", str(backup), "--into", str(into), "--expected-sha256", database_sha]
        status, out, err = native_cli(["--json", "--root", str(scratch / "key-root"), "restore", "plan", *options])
        self.assertEqual(0, status, err)
        digest = json.loads(out)["plan_digest"]
        return into, ["--root", str(scratch / "key-root"), "restore", "apply", *options, "--confirm", digest]


class StorageRuleIsUniversal(RestoreCase):
    """ECO-D-128 (TLS-BIND-R2 S2): the storage qualification runs for EVERY install type.  A NATIVE install (no packaged marker) on unqualified storage refuses a
    state-writing command with exit 78, naming the filesystem and telling the person to put the state on a local disk with --root; nothing changes."""

    def test_a_native_writer_on_unqualified_storage_exits_78(self) -> None:
        into, argv = self.restore_case()
        before = tree_state(into.parent, directory_times=False)
        for magic, named in ((0x12345678, "statfs type 0x12345678"), (0x6969, "is on NFS, a network filesystem"), (0x01021994, "is on tmpfs")):
            with self.subTest(magic=magic):
                status, _out, err = native_cli(argv, magic=magic)
                self.assertEqual(78, status, err)
                self.assertTrue(err.startswith("forgecommand: unsupported storage:"), err)
                self.assertIn(named, err)
                self.assertIn("native install: put the controller state on a local disk", err)
                self.assertIn("pass that folder to --root", err)
                self.assertNotIn("Docker Compose", err, "a native install is not told about container volumes")
                self.assertEqual(before, tree_state(into.parent, directory_times=False), "nothing changed")

    def test_a_native_writer_on_qualified_storage_runs(self) -> None:
        into, argv = self.restore_case()
        status, _out, err = native_cli(argv)
        self.assertEqual(0, status, err)
        self.assertTrue((into / ".runtime" / "state" / "controller.sqlite3").is_file(), err)
        self.assertEqual([], [path.name for path in into.parent.rglob(".seed-tmp-*")], "the no-replace probe leaves nothing behind")


class EveryWriterProbesNoReplace(RestoreCase):
    """ECO-D-129 (TLS-BIND-R2 S6): the general writer gate proves atomic no-replace publication (the probe seeding uses), not only the filesystem identity.  On an
    allowlisted filesystem (this test's real one) with renameat2 RENAME_NOREPLACE unavailable, a NON-seeding writer (restore apply) exits 78 before anything changes."""

    def test_restore_apply_without_rename_noreplace_is_refused(self) -> None:
        import errno
        into, argv = self.restore_case()
        before = tree_state(into.parent, directory_times=False)
        for rename, words in ((None, "no renameat2"), (errno.EINVAL, "RENAME_NOREPLACE"), (errno.ENOSYS, "RENAME_NOREPLACE"), (0, "replaced an existing name")):
            with self.subTest(rename=rename):
                status, _out, err = native_cli(argv, rename=rename)
                self.assertEqual(78, status, err)
                self.assertIn("does not support atomic no-replace publication", err)
                self.assertIn(words, err)
                self.assertEqual(before, tree_state(into.parent, directory_times=False), "the probe's temporaries are gone and nothing else changed")

    def test_a_read_only_command_is_never_probed(self) -> None:
        root = make_root(self.scratch())
        with patch("forgecommand.config_seed.probe_noreplace", side_effect=AssertionError("a read-only command must not write a probe")):
            status, _out, err = native_cli(["--root", str(root), "health"])
        self.assertNotIn("AssertionError", err)
        self.assertIn(status, (0, 1))


class ReadOnlyCommandsLeaveUnqualifiedStorageByteIdentical(Scratch):
    """ECO-D-128 (TLS-BIND-R2 S1): every exempt (STATE_READ_ONLY_COMMANDS) command runs on unqualified storage, but the whole state tree (an installed root with a migrated
    database and an existing .runtime holding today's and an expired CLI log) is byte-identical afterwards: no log directory, no JSONL append, no expired-log deletion."""

    def argv_for(self, scratch: Path, database: Path) -> dict[tuple[str, ...], list[str]]:
        missing = str(scratch / "outside" / "missing.json")
        return {
            ("completion",): ["completion", "bash"], ("health",): ["health"], ("status",): ["status"], ("events",): ["events"], ("doctor",): ["doctor"], ("trace",): ["trace", "no-such-task"],
            ("metrics",): ["metrics"], ("contract",): ["contract", "validate", "fleet", "--input", missing],
            ("inspect",): ["inspect", "--repository", str(scratch / "outside")],
            ("restore", "plan"): ["restore", "plan", "--from", str(scratch / "outside" / "no-backup"), "--into", str(scratch / "outside" / "into")],
            ("agent-tool", "status"): ["agent-tool", "status"],
            ("assistant-adapter", "validate"): ["assistant-adapter", "validate", missing],
            ("assistant-adapter", "list"): ["assistant-adapter", "list", "--database", str(database)],
            ("assistant-adapter", "show"): ["assistant-adapter", "show", "nothing", "--database", str(database)],
            ("assistant-adapter", "conformance", "plan"): ["assistant-adapter", "conformance", "plan", missing, "--conformance-id", "c1"],
            ("runtime-adapter", "validate"): ["runtime-adapter", "validate", missing],
            ("runtime-adapter", "list"): ["runtime-adapter", "list", "--database", str(database)],
            ("runtime-adapter", "show"): ["runtime-adapter", "show", "nothing", "--database", str(database)],
            ("runtime-adapter", "conformance", "plan"): ["runtime-adapter", "conformance", "plan", missing, "--conformance-id", "c1"],
            ("objective", "planning-bundle"): ["objective", "planning-bundle", "--brief", missing],
            ("objective", "validate-plan"): ["objective", "validate-plan", "--brief", missing, "--plan", missing],
            ("objective", "review-bundle"): ["objective", "review-bundle", "no-such-plan"],
            ("environment", "inspect"): ["environment", "inspect", "--directory", str(scratch / "outside"), "--registry", missing, "--policy", missing],
            ("environment", "preview"): ["environment", "preview", "--inspection", missing, "--policy", missing],
            ("environment", "edit"): ["environment", "edit", "--preview", missing, "--changes", missing, "--policy", missing],
            ("environment", "show"): ["environment", "show", "--preview", missing],
            ("fleet", "draft"): ["fleet", "draft", "--fleet-id", "fleet-one", "--deployment-profile-id", "profile-one", "--endpoint", "https://endpoint.invalid"],
            ("fleet", "check-id"): ["fleet", "check-id", "fleet-one"],
        }

    def installed_root(self, scratch: Path) -> tuple[Path, Path]:
        from forgecommand.config import DEFAULT_RUNTIME_DIR, Settings
        from forgecommand.database import Database
        root = make_root(scratch)
        settings = Settings.from_root(root)
        Database(settings.database).migrate()
        logs = root / DEFAULT_RUNTIME_DIR / "logs" / "cli"
        logs.mkdir(parents=True, exist_ok=True)
        (logs / "cli-20000101.jsonl").write_text('{"expired": true}\n')
        os.utime(logs / "cli-20000101.jsonl", (946684800, 946684800))
        (logs / f"cli-{time.strftime('%Y%m%d', time.gmtime())}.jsonl").write_text('{"today": true}\n')
        (scratch / "outside").mkdir()
        return root, Path(settings.database)

    def test_every_exempt_command_leaves_the_tree_byte_identical(self) -> None:
        scratch = self.scratch()
        root, database = self.installed_root(scratch)
        commands = self.argv_for(scratch, database)
        # (setup reset reads and removes files in the user's home, so it is exercised only with an isolated HOME in test_unqualified_state_setup)
        self.assertEqual(set(cli.STATE_READ_ONLY_COMMANDS) - {("setup", "reset")}, set(commands), "every exemption is exercised here (a new one must be added)")
        before = tree_state(root)
        for prefix, words in sorted(commands.items()):
            for json_mode in ((), ("--json",)):
                with self.subTest(command=prefix, json=bool(json_mode)):
                    status, out, err = native_cli([*json_mode, "--root", str(root), *words], magic=0x6969)
                    self.assertNotEqual(78, status, err)
                    self.assertNotIn("Full result logged", out + err)
                    self.assertEqual(before, tree_state(root), f"{' '.join(words)} changed the state tree: {out[-400:]} {err[-400:]}")

    def test_on_qualified_storage_the_result_is_still_logged(self) -> None:
        """The control: the same root on this test's real (qualified) filesystem is logged as before (today's file grows, the expired one goes), so the byte-identical
        result above is the gate's doing, not a command that never logs."""
        scratch = self.scratch()
        root, _database = self.installed_root(scratch)
        logs = root / ".runtime" / "logs" / "cli"
        today = logs / f"cli-{time.strftime('%Y%m%d', time.gmtime())}.jsonl"
        size = today.stat().st_size
        status, _out, err = native_cli(["--json", "--root", str(root), "status"])
        self.assertEqual(0, status, err)
        self.assertGreater(today.stat().st_size, size, "the invocation was appended")
        self.assertFalse((logs / "cli-20000101.jsonl").exists(), "the expired log was removed")


class EntrypointOnlyMarks(Scratch):
    """Point 3: the entrypoint marks the install packaged and execs; it builds no serve option from the environment."""

    def test_the_entrypoint_has_no_serve_or_tls_code(self) -> None:
        text = ENTRYPOINT.read_text()
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        self.assertIn("export FORGECOMMAND_PACKAGED_INSTALL=1", code)
        for word in ("--api-", "--worker-", "--control-socket", "FORGECOMMAND_API_", "FORGECOMMAND_WORKER_", "FORGECOMMAND_PUBLISHED_PORT", "FORGECOMMAND_CONTROL_SOCKET",
                     "plain", "tls", "TLS"):
            self.assertNotIn(word, code)
        self.assertIn('exec forgecommand --root "$root" "$@"', code)

    def test_the_command_line_is_passed_through_unchanged_whatever_the_environment_says(self) -> None:
        scratch = self.scratch()
        (scratch / "root").mkdir()
        stub = scratch / "bin" / "forgecommand"
        stub.write_text('#!/bin/sh\nprintf "%s\\n" "$FORGECOMMAND_PACKAGED_INSTALL $*" > "$FC_ARGS"\n')
        env = self.entrypoint_env(scratch, scratch / "root", FORGECOMMAND_API_LISTEN="0.0.0.0:8766", FORGECOMMAND_API_TRUSTED_PROXIES="192.0.2.10",
                                  FORGECOMMAND_WORKER_LISTEN="0.0.0.0:9443", FORGECOMMAND_PUBLISHED_PORT="8766")
        for given, expected in (((), "serve"), (("--json", "serve"), "--json serve"), (("serve", "--port", "1"), "serve --port 1"), (("status",), "status")):
            with self.subTest(given=given):
                subprocess.run(["sh", str(ENTRYPOINT), *given], env=env, check=True, timeout=30)
                self.assertEqual(f"1 --root {scratch / 'root'} {expected}", (scratch / "args").read_text().strip())


class PackagedStart(Scratch):
    """Point 5, packaged: through the real entrypoint and the real CLI (and the CLI alone with the marker), a policy violation keeps the process alive with the listener
    closed, the loopback page up, and ONE log line naming the two fixes.  The opt-in opens it."""

    def start(self, argv: list[str], env: dict[str, str], *, expect_line: str) -> tuple[subprocess.Popen, Path]:
        log = Path(tempfile.mkdtemp(prefix="fc-tls-bind-log-")) / "stderr"
        self.addCleanup(shutil.rmtree, log.parent, True)
        handle = log.open("w")
        self.addCleanup(handle.close)
        process = subprocess.Popen(argv, env=env, stdout=handle, stderr=subprocess.STDOUT)

        def stop() -> None:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(30)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(10)
        self.addCleanup(stop)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline and expect_line not in log.read_text() and process.poll() is None:
            time.sleep(0.1)
        time.sleep(0.5)
        return process, log

    def assert_alive_and_closed(self, process: subprocess.Popen, log: Path, *, api: tuple[str, int], loopback_port: int) -> None:
        text = log.read_text()
        self.assertIsNone(process.poll(), text)
        self.assertFalse(connects(*api), "the authenticated listener must be closed")
        self.assertTrue(connects("127.0.0.1", loopback_port), text)
        lines = [line for line in text.splitlines() if "the authenticated listener was not started" in line]
        self.assertEqual(1, len(lines), text)
        for words in (f"{api[0]}:{api[1]}", "use TLS", "web_tls own", "plain http on purpose", "--api-allow-plain-http", "FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1"):
            self.assertIn(words, lines[0])
        process.send_signal(signal.SIGTERM)
        process.wait(30)

    def test_through_the_real_entrypoint_env_only_listener(self) -> None:
        scratch = self.scratch()
        root = make_root(scratch)
        api_port, loopback_port = free_port("127.0.0.2"), free_port()
        env = self.entrypoint_env(scratch, root, FORGECOMMAND_API_LISTEN=f"127.0.0.2:{api_port}", FORGECOMMAND_PUBLISHED_PORT="8443",
                                  FORGECOMMAND_API_TRUSTED_PROXIES="192.0.2.10", FORGECOMMAND_CONTROL_SOCKET="off")
        process, log = self.start(["sh", str(ENTRYPOINT), "serve", "--port", str(loopback_port)], env,
                                  expect_line="the authenticated listener was not started")
        self.assertEqual(f"--root {root} serve --port {loopback_port}", (scratch / "args").read_text().strip())
        self.assert_alive_and_closed(process, log, api=("127.0.0.2", api_port), loopback_port=loopback_port)

    def test_through_the_real_cli_argv_only_listener_with_the_environment_changed_after_resolution(self) -> None:
        scratch = self.scratch()
        root = make_root(scratch)
        api_port, loopback_port = free_port("127.0.0.2"), free_port()
        env = clean_environment(PYTHONPATH=os.pathsep.join([str(SOURCE / "src"), os.environ.get("PYTHONPATH", "")]), FORGECOMMAND_PACKAGED_INSTALL="1",
                                FORGECOMMAND_PUBLISHED_PORT="8443", FORGECOMMAND_API_TRUSTED_PROXIES="192.0.2.10")
        process, log = self.start([sys.executable, "-P", "-c", MUTATING_CLI, "--root", str(root), "serve", "--port", str(loopback_port), "--api-listen", f"127.0.0.2:{api_port}"],
                                  env, expect_line="the authenticated listener was not started")
        self.assertIn("test: environment changed after resolution", log.read_text())
        self.assert_alive_and_closed(process, log, api=("127.0.0.2", api_port), loopback_port=loopback_port)

    def test_a_hand_run_through_the_real_cli_exits_non_zero(self) -> None:
        scratch = self.scratch()
        root = make_root(scratch)
        api_port = free_port("127.0.0.2")
        env = clean_environment(PYTHONPATH=os.pathsep.join([str(SOURCE / "src"), os.environ.get("PYTHONPATH", "")]))
        done = subprocess.run([sys.executable, "-P", "-c", "import sys; from forgecommand.entry import cli; sys.exit(cli())", "--root", str(root), "serve", "--port",
                               str(free_port()), "--api-listen", f"127.0.0.2:{api_port}"], env=env, capture_output=True, text=True, timeout=120, check=False)
        self.assertNotEqual(0, done.returncode)
        self.assertIn("--api-allow-plain-http", done.stdout + done.stderr)
        self.assertFalse(connects("127.0.0.2", api_port))


def make_real_backup(scratch: Path) -> tuple[Path, str]:
    """A genuine backup made by the repository's own backup path from a real, migrated controller database: (backup folder, database sha256)."""
    from forgecommand import backups
    from forgecommand.config import Settings
    from forgecommand.database import Database
    spec = importlib.util.spec_from_file_location("make_seed_tls_bind", SOURCE / "deploy" / "docker" / "make_seed.py")
    make_seed = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(make_seed)
    key_root = scratch / "key-root"
    key_root.mkdir()
    make_seed.make_seed(SOURCE / "config", key_root / "config")
    settings = Settings.from_root(key_root)
    Database(settings.database).migrate()
    made = backups.create_backup(settings, dest_dir=scratch / "backups")
    return Path(made["backup"]), made["database_sha256"]


class RestoreNeverEntersServe(Scratch):
    """Point 4: restore through the real entrypoint and the real CLI, in every spelling (--json first, --root PATH, both), plans and applies.  The serve variables in the
    environment would be a usage error (exit 2) if serve initialization ran at all; restore succeeds and no control socket appears."""

    def test_a_valid_restore_through_the_real_entrypoint(self) -> None:
        scratch = self.scratch()
        (scratch / "seed" / "seed-marker.json").write_text("{}\n")
        backup, database_sha = make_real_backup(scratch)
        poison = {"FORGECOMMAND_WORKER_LISTEN": "0.0.0.0:9443", "FORGECOMMAND_CONTROL_SOCKET": "relative/c.sock", "FORGECOMMAND_API_LISTEN": "127.0.0.2:8766"}
        for label in ("--json", "--root --json", "--root"):
            for apply in (False, True):
                with self.subTest(spelling=label, apply=apply):
                    name = f"{label.replace(' ', '')}-{'apply' if apply else 'plan'}"
                    into, effective = scratch / f"into{name}", scratch / f"effective{name}"
                    into.mkdir()
                    effective.mkdir()
                    # The entrypoint's own root is the --into root in every spelling (the Kubernetes restore Job's shape), --root PATH first included (ECO-D-113 W2):
                    # a seeded config there would make restore refuse the root, and the seed marker must never appear in it.
                    entry_root = into
                    leading = ["--json"] if label == "--json" else ["--root", str(effective), *(["--json"] if "--json" in label else [])]
                    tail = [] if "--json" in label else ["--json"]
                    options = ["--from", str(backup), "--into", str(into), "--expected-sha256", database_sha]
                    env = self.entrypoint_env(scratch, entry_root, **poison)
                    planned = subprocess.run(["sh", str(ENTRYPOINT), *leading, "restore", "plan", *options, *tail], env=env, capture_output=True, text=True, timeout=120, check=False)
                    self.assertEqual(0, planned.returncode, planned.stderr + planned.stdout)
                    digest = json.loads(planned.stdout)["plan_digest"]
                    self.assertIn("restore plan", (scratch / "args").read_text())
                    if apply:
                        done = subprocess.run(["sh", str(ENTRYPOINT), *leading, "restore", "apply", *options, "--confirm", digest, "--accept-unauthenticated", *tail],
                                              env=env, capture_output=True, text=True, timeout=120, check=False)
                        self.assertEqual(0, done.returncode, done.stderr + done.stdout)
                        self.assertTrue(any(into.rglob("controller.sqlite3")), "the restore wrote the database")
                    for folder in (into, effective, entry_root):
                        self.assertFalse(any(folder.rglob("control.sock")), folder)
                    self.assertFalse((effective / "config").exists(), "nothing is seeded into the effective root")
                    self.assertFalse((into / "config" / "seed-marker.json").exists(), "restore is never seeded, however it is spelled")
                    if not apply:
                        self.assertFalse((into / "config").exists(), "a planned restore leaves its --into root untouched")

    def test_restore_does_not_resolve_serve_settings(self) -> None:
        calls: list[object] = []
        with patch("forgecommand.serve_config.resolve_serve_config", side_effect=lambda *a, **kw: calls.append(a)), \
                patch.dict(os.environ, {"FORGECOMMAND_PACKAGED_INSTALL": "1", "FORGECOMMAND_WORKER_LISTEN": "0.0.0.0:9443"}), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            scratch = self.scratch()
            code = cli.main(["--root", str(scratch), "--json", "restore", "plan", "--from", str(scratch / "none"), "--into", str(scratch / "into")])
        self.assertNotEqual(2, code)
        self.assertEqual([], calls)


class HiddenCommandStaysHidden(unittest.TestCase):
    def test_help_and_the_usage_line_never_show_the_internal_init_step(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["--help"])
        self.assertNotIn("migrate-with-backup", out.getvalue())
        self.assertIn("serve", out.getvalue())
        self.assertEqual("migrate-with-backup", cli.build_parser().parse_args(["migrate-with-backup"]).command, "still parseable")


if __name__ == "__main__":
    unittest.main()
