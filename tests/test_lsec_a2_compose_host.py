"""A plain-HTTP Compose listener behind a reverse proxy needs the public host name it is reached at.

The listener bound to every interface with no allowed name answers only for address literals and localhost, so a proxy forwarding the public name is refused.
These tests pin the Compose half of the guided fix: ``settings.sh --allow-host NAME`` writes ``FORGECOMMAND_API_ALLOW_HOST`` (tested with the script in
test_container_settings_env), ``forgecommand serve`` reads that variable into the listener's allowed hosts, and in the Compose container (``FORGECOMMAND_COMPOSE=1``,
set by compose.yaml) the wrong-host refusal and the wrong-address page name that guided command, never a file edit and never a flag nobody can pass to the container.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest import mock

from forgecommand import cli, service
from forgecommand.errors import ConductorError
from forgecommand.intents import IntentInvalid
from forgecommand.serve_config import SERVE_ENVIRONMENT
from forgecommand.service import make_handler
from tests.test_intent_transports import TransportWorld
from tests.test_m6_auth_listener import _fake_request, _host_check

PROXY_NAME = "dash.example.test"
GUIDED = "settings.sh plan --allow-host NAME"
ROOT = Path(__file__).resolve().parents[1]


def _resolved(*flags: str, **env: str):
    from forgecommand.config import WebTls
    from forgecommand.serve_config import resolve_serve_config
    args = cli.build_parser().parse_args(["serve", *flags])
    settings = type("S", (), {"database": "/nonexistent/state/controller.sqlite3", "web_tls": WebTls()})()
    return resolve_serve_config(args, env, root=Path("/nonexistent"), settings=settings)


class ServeEnvironmentTests(unittest.TestCase):
    LISTEN = {"FORGECOMMAND_API_LISTEN": "0.0.0.0:8766", "FORGECOMMAND_API_ALLOW_PLAIN_HTTP": "1"}  # noqa: S104 - the Compose listener under test

    def test_the_variable_is_a_serve_setting(self) -> None:
        self.assertIn("FORGECOMMAND_API_ALLOW_HOST", SERVE_ENVIRONMENT)

    def test_comma_separated_names_become_the_listeners_allowed_hosts(self) -> None:
        config = _resolved(**self.LISTEN, FORGECOMMAND_API_ALLOW_HOST="Dash.Example.Test, ops.example.test:8443")
        self.assertEqual((PROXY_NAME, "ops.example.test:8443"), config.api_allowed_hosts)
        self.assertEqual((PROXY_NAME, "ops.example.test:8443"), config.serve_options()["api_allowed_hosts"])

    def test_a_flag_given_replaces_the_variable(self) -> None:
        config = _resolved("--api-allow-host", "other.example.test", **self.LISTEN, FORGECOMMAND_API_ALLOW_HOST=PROXY_NAME)
        self.assertEqual(("other.example.test",), config.api_allowed_hosts)

    def test_a_value_that_is_not_a_host_name_is_refused(self) -> None:
        with self.assertRaises(ConductorError) as refused:
            _resolved(**self.LISTEN, FORGECOMMAND_API_ALLOW_HOST="https://dash.example.test/")
        self.assertIn("FORGECOMMAND_API_ALLOW_HOST", str(refused.exception))
        self.assertIn("settings.sh", str(refused.exception))

    def test_no_listener_means_the_variable_is_not_read(self) -> None:
        self.assertEqual((), _resolved(FORGECOMMAND_API_ALLOW_HOST=PROXY_NAME).api_allowed_hosts)


class ComposeRefusalWordsTests(TransportWorld):
    def handler(self):
        return make_handler(str(self.db.path), check_host=True, boundary="private-network", host="0.0.0.0", port=8766, deployment="compose")  # noqa: S104 - the case under test

    def test_in_compose_the_refusal_names_settings_sh_and_no_flag_or_file(self) -> None:
        handler = self.handler()
        with self.assertRaises(IntentInvalid) as refused:
            _host_check(handler, _fake_request(handler, f"{PROXY_NAME}:8766", ("0.0.0.0", 8766)))  # noqa: S104
        words = str(refused.exception)
        self.assertIn(GUIDED, words)
        self.assertNotIn("--api-allow-host", words)
        self.assertNotIn("edit", words.lower())

    def test_the_wrong_address_page_in_compose_names_settings_sh(self) -> None:
        handler = self.handler()
        page = handler._wrong_address_page(_fake_request(handler, f"{PROXY_NAME}:8766", ("0.0.0.0", 8766))).decode()  # noqa: SLF001, S104 - the page under test
        self.assertIn(GUIDED, page)
        self.assertNotIn("--api-allow-host", page)

    def test_the_compose_container_is_recognised_from_its_signal_and_kubernetes_wins(self) -> None:
        self.assertEqual("compose", service.listener_deployment({"FORGECOMMAND_COMPOSE": "1"}))
        self.assertEqual("", service.listener_deployment({"FORGECOMMAND_COMPOSE": "yes"}))
        self.assertEqual("kubernetes", service.listener_deployment({"FORGECOMMAND_COMPOSE": "1", "FORGECOMMAND_KUBERNETES": "1"}))
        with mock.patch.dict("os.environ", {"FORGECOMMAND_COMPOSE": "1"}, clear=False):
            self.assertIn(service.listener_deployment(), ("compose", "kubernetes"))


class GuideTests(unittest.TestCase):
    def test_the_container_guide_names_the_guided_command_for_a_proxy(self) -> None:
        text = (ROOT / "docs" / "guides" / "install-container.md").read_text()
        section = text[text.index("## Run behind a reverse proxy"):text.index("## Accounts, set-password links")]
        self.assertIn("--allow-host", section)
        self.assertIn("settings.sh plan", section)


if __name__ == "__main__":
    unittest.main()
