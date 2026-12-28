"""FC-41.3d8: the opt-in worker listener in the container install (serve environment options, compose overlay, host command prefix, wizard hand-off, address hint).

Fakes only: the real serve parser with the serve loop recorded, a small fake step context for the wizard helpers, and (when ``docker`` is installed) the read-only
``docker compose config`` command, which starts nothing and opens no port.  No live controller, no network.
"""
from __future__ import annotations

import contextlib
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli
from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from forgecommand import workstation_setup as ws
from forgecommand.serve_config import SERVE_ENVIRONMENT
from tests import test_fc413a1_container_mode as a1
from tests.test_controller_lock_health import make_root

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = "deploy/compose/compose.worker-listener.yaml"
COMPOSE = "docker compose"
CONTAINER = {"FORGECOMMAND_CONTAINER": "1"}
LISTENING = {**CONTAINER, "FORGECOMMAND_WORKER_LISTEN": "0.0.0.0:9443", "FORGECOMMAND_WORKER_ADDRESS": "10.0.0.20:9443"}


class Fake:
    """The part of a step context the helpers use."""

    def __init__(self, environment: dict[str, str]) -> None:
        self.environment = environment
        self.given: dict[str, object] = {}
        self.said: list[str] = []
        self.commands: list[str] = []

    def say(self, text: str) -> None:
        self.said.append(text)

    def say_commands(self, *commands: str) -> None:
        self.commands.extend(commands)

    @property
    def text(self) -> str:
        return "\n".join([*self.said, *self.commands])

    def value(self, *_args: object, **_kwargs: object) -> str:
        raise StopIteration                    # the question after the hint

    def checked_value(self, *_args: object, **_kwargs: object) -> str:
        raise StopIteration                    # the checked question after the hint


class HostCommandTests(unittest.TestCase):
    def test_off_is_plain(self) -> None:
        self.assertEqual(ws.host_compose_command({}), COMPOSE)
        self.assertEqual(ws.host_compose_command({"FORGECOMMAND_WORKER_LISTEN": ""}), COMPOSE)
        self.assertEqual(ws.host_compose_command({"FORGECOMMAND_COMPOSE_PROJECT": "fc413"}), COMPOSE)

    def test_on_is_still_plain_because_the_env_file_holds_the_overlay(self) -> None:
        self.assertEqual(ws.host_compose_command({"FORGECOMMAND_WORKER_LISTEN": "0.0.0.0:9443"}), COMPOSE)
        self.assertEqual(ws.host_compose_command({"FORGECOMMAND_WORKER_LISTEN": "0.0.0.0:9443", "FORGECOMMAND_COMPOSE_PROJECT": "fc413"}), COMPOSE)
        self.assertTrue(ws.host_resume_command(LISTENING).startswith(f"{COMPOSE} exec forgecommand"))


class ListenerAddressTests(unittest.TestCase):
    def test_host_mode_ignores_the_container_variables_and_reads_the_unit(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            fake = Fake({"FORGECOMMAND_WORKER_LISTEN": "0.0.0.0:9443", "FORGECOMMAND_WORKER_ADDRESS": "10.0.0.20:9443", "HOME": scratch, "XDG_CONFIG_HOME": scratch + "/c"})
            self.assertIsNone(steps_module._listener_address(fake))          # no unit file in the scratch home

    def test_container_mode_reads_the_overlay_address(self) -> None:
        self.assertEqual(steps_module._listener_address(Fake(LISTENING)), "10.0.0.20:9443")
        self.assertEqual(steps_module._listener_address(Fake({**LISTENING, "FORGECOMMAND_WORKER_ADDRESS": "[2001:db8::20]:9443"})), "[2001:db8::20]:9443")

    def test_container_mode_without_the_listener_or_with_a_bad_address_is_none(self) -> None:
        self.assertIsNone(steps_module._listener_address(Fake(CONTAINER)))
        self.assertIsNone(steps_module._listener_address(Fake({**CONTAINER, "FORGECOMMAND_WORKER_ADDRESS": "10.0.0.20:9443"})))          # address without the listener
        for bad in ("", "10.0.0.20", ":9443", "10.0.0.20:", "10.0.0.20:http", "10.0.0.20:0", "10.0.0.20:70000", "[]:9443"):
            with self.subTest(bad=bad):
                self.assertIsNone(steps_module._listener_address(Fake({**LISTENING, "FORGECOMMAND_WORKER_ADDRESS": bad})))

    def test_the_container_never_reads_the_unit_file(self) -> None:
        import pathlib
        from unittest import mock
        with mock.patch.object(pathlib.Path, "read_text", side_effect=AssertionError("a unit file was read")):
            self.assertEqual(steps_module._listener_address(Fake(LISTENING)), "10.0.0.20:9443")
            self.assertIsNone(steps_module._listener_address(Fake(CONTAINER)))


class HandOffTests(a1.Guarded):
    def probe(self) -> sw.Step:
        return sw.Step(name="listener-probe", title="A probe", phase="install and configure", check=lambda _c: sw.FactResult(False, "Not yet."),
                       act=lambda c: steps_module._turn_on_listener(c, {"url": "http://10.0.0.20:8000"}))

    def test_without_the_listener_it_hands_off_the_settings_step_and_the_resume_command(self) -> None:
        code, text = self.run_steps((self.probe(),), answers=self.answers(), env=self.container_env())
        self.assertEqual(code, 1, text)
        self.assertIn("Needs you:", text)
        self.assertIn("sh deploy/compose/settings.sh plan --overlay worker-listener --worker-address <", text)
        self.assertIn("sh deploy/compose/settings.sh apply --confirm <digest from the plan> --overlay worker-listener", text)
        self.assertIn(f"{COMPOSE} up -d", text)
        self.assertNotIn("export FORGECOMMAND_", text)
        self.assertNotIn(" -f deploy/compose/", text)
        self.assertIn(f"{COMPOSE} exec forgecommand forgecommand setup wizard --resume", text)
        self.assertIn("TLS 1.3", text)
        self.assertIn("0.0.0.0", text)                                           # said only as a warning
        for forbidden in ("systemctl", "setup worker-listener", "model_host_ip"):
            self.assertNotIn(forbidden, text)
        self.assertEqual(self.calls(), [])

    def test_with_a_listener_that_has_no_usable_address_the_overlay_is_not_said_twice(self) -> None:
        env = self.container_env(FORGECOMMAND_WORKER_LISTEN="0.0.0.0:9443")
        code, text = self.run_steps((self.probe(),), answers=self.answers(), env=env)
        self.assertEqual(code, 1, text)
        self.assertIn(f"{COMPOSE} up -d", text)
        self.assertEqual(text.count("settings.sh plan --overlay worker-listener"), 1)


class ServerHintTests(unittest.TestCase):
    def hint(self, environment: dict[str, str]) -> str:
        fake = Fake(environment)
        with self.assertRaises(StopIteration):
            steps_module._server_target(fake, lambda _host: [])                # type: ignore[arg-type]
        return "\n".join(fake.said)

    def test_the_line_is_said_only_in_the_container(self) -> None:
        inside = self.hint(CONTAINER)
        self.assertIn("host.docker.internal", inside)
        self.assertIn("127.0.0.1 is the container itself", inside)
        self.assertIn("not only 127.0.0.1", inside)
        outside = self.hint({})
        self.assertNotIn("host.docker.internal", outside)
        plain = f"{steps_module._SERVER_HINT}\n{steps_module._BACK_HINT}"   # the hint, then the one line on going back
        self.assertEqual(outside, plain)
        self.assertEqual(self.hint({"FORGECOMMAND_CONTAINER": "true"}), plain)


class ServeEnvironmentTests(unittest.TestCase):
    """ECO-D-113: the worker-listener and control-socket variables are resolved by `forgecommand serve` itself (serve_config.resolve_serve_config); the entrypoint no longer
    translates them.  The real parser and the real serve branch run through cli.main; only the long-running serve loop is a recorder."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.root_path = make_root(self.base)

    def run_cli(self, *args: str, before: tuple[str, ...] = (), root: Path | None = None, packaged: bool = True, **env: str) -> tuple[int, list[dict], str]:
        served: list[dict] = []
        output = io.StringIO()
        full = {"FORGECOMMAND_CONTROL_SOCKET": "off", **({"FORGECOMMAND_PACKAGED_INSTALL": "1"} if packaged else {}), **env}   # the socket has its own tests below
        with patch.dict(os.environ, full), patch("forgecommand.service.serve", side_effect=lambda *a, **kw: served.append(kw)), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            for name in SERVE_ENVIRONMENT:
                if name not in full:
                    os.environ.pop(name, None)
            try:
                code = cli.main(["--root", str(root or self.root_path), *before, "serve", "--port", "0", *args])
            except SystemExit as exit_:
                code = int(exit_.code)
        return code, served, output.getvalue()

    def serve(self, *args: str, before: tuple[str, ...] = (), **env: str) -> dict:
        code, served, error = self.run_cli(*args, before=before, **env)
        self.assertEqual((0, 1), (code, len(served)), error)
        return served[0]

    def test_unset_is_nothing_configured(self) -> None:
        kwargs = self.serve()
        self.assertEqual((None, (), False), (kwargs["worker_listen"], kwargs["worker_names"], kwargs["worker_allow_unspecified"]))
        self.assertEqual("0.0.0.0:8766", self.serve(FORGECOMMAND_API_LISTEN="0.0.0.0:8766", FORGECOMMAND_API_ALLOW_PLAIN_HTTP="1", FORGECOMMAND_ALLOW_UNSPECIFIED_BIND="1",
                                                     FORGECOMMAND_WORKER_NAMES="10.0.0.20", FORGECOMMAND_WORKER_ALLOW_UNSPECIFIED_BIND="1")["api_listen"])
        self.assertIsNone(self.serve(FORGECOMMAND_WORKER_LISTEN="")["worker_listen"])      # names without a listener start nothing

    def test_set_passes_the_listener_and_each_name_in_order(self) -> None:
        for before in ((), ("--json",)):
            kwargs = self.serve(before=before, FORGECOMMAND_WORKER_LISTEN="0.0.0.0:9443", FORGECOMMAND_WORKER_NAMES="10.0.0.20  worker.example.test *",
                                FORGECOMMAND_WORKER_ALLOW_UNSPECIFIED_BIND="1")
            self.assertEqual(("0.0.0.0:9443", ("10.0.0.20", "worker.example.test", "*"), True),
                             (kwargs["worker_listen"], kwargs["worker_names"], kwargs["worker_allow_unspecified"]))       # the star is a name, never a file glob

    def test_the_allow_flag_needs_exactly_one(self) -> None:
        for value in ("true", "yes", "0", "", " 1", "11"):
            with self.subTest(value=value):
                self.assertFalse(self.serve(FORGECOMMAND_WORKER_LISTEN="10.0.0.20:9443", FORGECOMMAND_WORKER_NAMES="10.0.0.20",
                                            FORGECOMMAND_WORKER_ALLOW_UNSPECIFIED_BIND=value)["worker_allow_unspecified"])
        self.assertTrue(self.serve(FORGECOMMAND_WORKER_LISTEN="0.0.0.0:9443", FORGECOMMAND_WORKER_NAMES="10.0.0.20",
                                   FORGECOMMAND_WORKER_ALLOW_UNSPECIFIED_BIND="1")["worker_allow_unspecified"])

    def test_an_explicit_flag_wins_over_the_variables(self) -> None:
        kwargs = self.serve("--worker-listen", "10.0.0.21:9443", "--worker-name", "w.example.test", FORGECOMMAND_WORKER_LISTEN="0.0.0.0:9443",
                            FORGECOMMAND_WORKER_NAMES="10.0.0.20", FORGECOMMAND_WORKER_ALLOW_UNSPECIFIED_BIND="1")
        self.assertEqual(("10.0.0.21:9443", ("w.example.test",), False), (kwargs["worker_listen"], kwargs["worker_names"], kwargs["worker_allow_unspecified"]))

    def test_names_empty_stops_with_plain_words_and_starts_nothing(self) -> None:
        for names in ({}, {"FORGECOMMAND_WORKER_NAMES": ""}, {"FORGECOMMAND_WORKER_NAMES": "   "}):
            with self.subTest(names=names):
                code, served, error = self.run_cli(FORGECOMMAND_WORKER_LISTEN="0.0.0.0:9443", **names)
                self.assertEqual((2, []), (code, served))
                self.assertIn("FORGECOMMAND_WORKER_NAMES is empty", error)
                self.assertIn("Nothing was started", error)

    # P2-06: a container's controller serves a control socket so `repo add --confirm` can register live from `exec`.
    def socket(self) -> str:
        return str(self.root_path / ".runtime" / "state" / "control.sock")

    def test_default_adds_the_socket_and_makes_its_private_directory(self) -> None:
        for before in ((), ("--json",)):
            self.assertEqual(self.socket(), self.serve(before=before, FORGECOMMAND_CONTROL_SOCKET="")["control_socket"])
        self.assertEqual(0o700, (self.root_path / ".runtime" / "state").stat().st_mode & 0o777)

    def test_a_group_writable_default_directory_is_made_private_again(self) -> None:
        state = self.root_path / ".runtime" / "state"
        state.mkdir(parents=True, exist_ok=True)
        state.chmod(0o770)
        self.serve(FORGECOMMAND_CONTROL_SOCKET="")
        self.assertEqual(0o700, state.stat().st_mode & 0o777)

    def test_an_argument_already_given_is_left_alone(self) -> None:
        for given in (["--control-socket", "/run/x.sock"], ["--control-socket=/run/x.sock"]):
            with self.subTest(given=given):
                self.assertEqual("/run/x.sock", self.serve(*given, FORGECOMMAND_CONTROL_SOCKET="")["control_socket"])

    def test_off_starts_none_and_an_absolute_path_is_used(self) -> None:
        self.assertIsNone(self.serve(FORGECOMMAND_CONTROL_SOCKET="off")["control_socket"])
        path = str(self.base / "sock-dir" / "c.sock")
        self.assertEqual(path, self.serve(FORGECOMMAND_CONTROL_SOCKET=path)["control_socket"])
        self.assertTrue((self.base / "sock-dir").is_dir())

    def test_only_a_packaged_install_gets_a_socket_by_default(self) -> None:
        code, served, error = self.run_cli(packaged=False, FORGECOMMAND_CONTROL_SOCKET="")
        self.assertEqual((0, 1), (code, len(served)), error)
        self.assertIsNone(served[0]["control_socket"])

    def test_a_path_over_100_characters_or_a_relative_one_stops_in_plain_words(self) -> None:
        for value in ("/" + "a" * 120 + "/c.sock", "relative/c.sock"):
            with self.subTest(value=value[:20]):
                code, served, error = self.run_cli(FORGECOMMAND_CONTROL_SOCKET=value)
                self.assertEqual((2, []), (code, served))
                self.assertIn("Nothing was started", error)
        long_base = self.base / ("r" * 100)
        long_base.mkdir()
        code, served, error = self.run_cli(root=make_root(long_base), FORGECOMMAND_CONTROL_SOCKET="")
        self.assertEqual((2, []), (code, served))
        self.assertIn("longer than 100 characters", error)

    def test_other_commands_get_no_serve_settings(self) -> None:
        calls: list[object] = []
        with patch("forgecommand.serve_config.resolve_serve_config", side_effect=lambda *a, **kw: calls.append(a)), \
                patch.dict(os.environ, {"FORGECOMMAND_PACKAGED_INSTALL": "1", "FORGECOMMAND_WORKER_LISTEN": "0.0.0.0:9443", "FORGECOMMAND_CONTROL_SOCKET": "relative"}), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["--root", str(self.root_path), "health"])
        self.assertNotEqual(2, code)          # the bad serve variables are not even looked at
        self.assertEqual([], calls)
        self.assertFalse((self.root_path / ".runtime" / "state" / "control.sock").exists())


@unittest.skipUnless(shutil.which("docker"), "docker is not installed")
class OverlayTests(unittest.TestCase):
    def config(self, **env: str) -> subprocess.CompletedProcess[str]:
        base = {key: value for key, value in os.environ.items() if not key.startswith(("FORGECOMMAND_", "COMPOSE_"))}
        return subprocess.run(["docker", "compose", "-f", "deploy/compose/compose.yaml", "-f", OVERLAY, "config"], cwd=ROOT, env={**base, **env}, capture_output=True,
                              text=True, timeout=60, check=False)

    def test_with_the_address_it_publishes_there_only(self) -> None:
        done = self.config(FORGECOMMAND_WORKER_PUBLISH_ADDRESS="192.0.2.20")
        self.assertEqual(done.returncode, 0, done.stderr)
        for needle in ("host_ip: 192.0.2.20", "published: \"9443\"", "FORGECOMMAND_WORKER_LISTEN: 0.0.0.0:9443", "FORGECOMMAND_WORKER_ALLOW_UNSPECIFIED_BIND: \"1\"",
                       "FORGECOMMAND_WORKER_NAMES: 192.0.2.20", "FORGECOMMAND_WORKER_ADDRESS: 192.0.2.20:9443", "host.docker.internal=host-gateway"):
            self.assertIn(needle, done.stdout)
        self.assertIn("cap_drop", done.stdout)
        self.assertIn("read_only: true", done.stdout)

    def test_the_port_and_names_can_be_changed(self) -> None:
        done = self.config(FORGECOMMAND_WORKER_PUBLISH_ADDRESS="192.0.2.20", FORGECOMMAND_WORKER_PUBLISH_PORT="9555", FORGECOMMAND_WORKER_NAMES="192.0.2.20 worker.example.test")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("FORGECOMMAND_WORKER_ADDRESS: 192.0.2.20:9555", done.stdout)
        self.assertIn("FORGECOMMAND_WORKER_NAMES: 192.0.2.20 worker.example.test", done.stdout)

    def test_without_the_address_it_refuses_and_says_what_to_name(self) -> None:
        done = self.config()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("name the host address workers connect to", done.stderr)

    def test_the_overlay_adds_no_privilege(self) -> None:
        body = "\n".join(line for line in (ROOT / OVERLAY).read_text().splitlines() if not line.lstrip().startswith("#"))
        for word in ("privileged", "cap_add", "security_opt", "user:", "volumes", "network_mode"):
            self.assertNotIn(word, body)


if __name__ == "__main__":
    unittest.main()
