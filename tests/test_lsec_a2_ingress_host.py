"""A plain-HTTP listener behind an Ingress or proxy needs the public host name it is reached at.

The listener bound to every interface with no allowed name answers only for address literals and localhost, so an Ingress forwarding the public name is
refused.  These tests pin the guided fix: the chart renders a bare host name as ``--api-allow-host``, ``setup kubernetes`` asks for the name whenever the
release takes plain HTTP behind an Ingress and puts it into ``listener.allowHosts``, and the listener's refusal names that guided command (never a file
edit, never a bare flag the person cannot pass to a pod).  Real ``helm template`` for the chart (skipped when helm is not installed); fakes for the cluster.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import service
from forgecommand.intents import IntentInvalid
from forgecommand.service import make_handler
from tests.test_fc414a3a_setup_kubernetes import Case
from tests.test_intent_transports import TransportWorld
from tests.test_m6_auth_listener import _fake_request, _host_check

CHART_DIR = Path(__file__).resolve().parents[1] / "deploy" / "helm" / "forgecommand"
INGRESS_NAME = "dash.example.test"


def _controller_args(listener: dict) -> tuple[list[str], list[dict]]:
    if shutil.which("helm") is None:
        raise unittest.SkipTest("helm is not installed")
    values = {"image": {"repository": "registry.example.test/forgecommand", "digest": "sha256:" + "a" * 64}, "listener": listener}
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "v.json"
        path.write_text(json.dumps(values))
        done = subprocess.run(["helm", "template", "forgecommand", str(CHART_DIR), "-f", str(path), "--show-only", "templates/statefulset.yaml"],
                              capture_output=True, text=True, check=False, timeout=120)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    import yaml  # noqa: PLC0415 - only this test reads the chart's YAML
    (workload,) = [item for item in yaml.safe_load_all(done.stdout) if item]
    container = next(item for item in workload["spec"]["template"]["spec"]["containers"] if item["name"] == "forgecommand")
    return container["args"], container.get("env", [])


class ChartRenderTests(unittest.TestCase):
    def test_plain_http_with_a_bare_host_name_renders_the_allow_host_argument(self) -> None:
        args, env = _controller_args({"enabled": True, "allowPlainHttp": True, "allowHosts": [INGRESS_NAME]})
        self.assertIn("--api-allow-host", args)
        self.assertEqual(INGRESS_NAME, args[args.index("--api-allow-host") + 1])
        self.assertIn({"name": "FORGECOMMAND_API_ALLOW_PLAIN_HTTP", "value": "1"}, env)

    def test_a_host_with_a_port_still_renders(self) -> None:
        args, _env = _controller_args({"enabled": True, "allowPlainHttp": True, "allowHosts": ["localhost:18766"]})
        self.assertEqual("localhost:18766", args[args.index("--api-allow-host") + 1])

    def test_the_values_file_says_plain_http_behind_an_ingress_needs_the_name_and_names_the_guided_command(self) -> None:
        text = (CHART_DIR / "values.yaml").read_text()
        self.assertIn("forgecommand setup kubernetes --resume", text)


class WizardTests(Case):
    STEP = "cluster-listener-host"

    def deployed(self, listener: dict) -> None:
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-namespace")))      # writes the stamp and values, stops at the install's yes
        self.put("sts_stamp", json.loads((self.state / "release-stamp.json").read_text())["stamp"])
        self.put("release", "deployed")
        self.put("hand_values.json", json.dumps({"listener": listener}))        # turned on with helm by the person, as the guide says
        (self.fake / "argv.log").unlink()

    def upgrades(self) -> list[list[str]]:
        return [call for call in self.programs("helm") if "upgrade" in call or "install" in call]

    def test_plain_http_behind_an_ingress_asks_for_the_host_name_and_puts_it_into_allow_hosts(self) -> None:
        self.deployed({"enabled": True, "allowPlainHttp": True})
        answers = self.answers(inputs={self.STEP: {"listener_host_names": INGRESS_NAME}}, confirm=("cluster-context", "cluster-namespace", "cluster-release", self.STEP))
        _code, out, err = self.run_setup(answers)
        self.assertEqual(1, len(self.upgrades()), out + err)
        call = self.upgrades()[0]
        self.assertEqual(str(self.state / "values.yaml"), call[call.index("-f") + 1])
        carried = json.loads((self.fake / "carried_seen.json").read_text())["values"]
        self.assertEqual([INGRESS_NAME], carried["listener"]["allowHosts"])
        self.assertTrue(carried["listener"]["enabled"])
        self.assertTrue(carried["listener"]["allowPlainHttp"])
        self.assertIn("public host name", out)

    def test_no_upgrade_without_a_yes(self) -> None:
        self.deployed({"enabled": True, "allowPlainHttp": True})
        answers = self.answers(inputs={self.STEP: {"listener_host_names": INGRESS_NAME}})
        self.run_setup(answers)
        self.assertEqual([], self.upgrades())

    def test_a_name_that_is_not_a_host_name_is_refused_before_anything_runs(self) -> None:
        self.deployed({"enabled": True, "allowPlainHttp": True})
        answers = self.answers(inputs={self.STEP: {"listener_host_names": "https://dash.example.test/"}}, confirm=("cluster-context", "cluster-namespace", "cluster-release", self.STEP))
        _code, out, err = self.run_setup(answers)
        self.assertEqual([], self.upgrades())
        self.assertIn("host name", out + err)

    def test_nothing_is_asked_when_the_name_is_set_or_plain_http_is_not_chosen(self) -> None:
        for listener in ({"enabled": True, "allowPlainHttp": True, "allowHosts": [INGRESS_NAME]}, {"enabled": True}, {"enabled": False, "allowPlainHttp": True}):
            with self.subTest(listener):
                self.deployed(listener)
                _code, out, _err = self.run_setup()
                self.assertEqual([], self.upgrades())
                self.assertNotIn("public host name", out)
                (self.fake / "hand_values.json").unlink()


class RefusalWordsTests(TransportWorld):
    def refusal(self, deployment: str) -> str:
        handler = make_handler(str(self.db.path), check_host=True, boundary="private-network", host="0.0.0.0", port=8766, deployment=deployment)  # noqa: S104 - the case under test
        with self.assertRaises(IntentInvalid) as refused:
            _host_check(handler, _fake_request(handler, f"{INGRESS_NAME}:8766", ("0.0.0.0", 8766)))  # noqa: S104
        return str(refused.exception)

    def test_in_kubernetes_the_refusal_names_the_guided_setup_and_no_flag_or_file(self) -> None:
        words = self.refusal("kubernetes")
        self.assertIn("forgecommand setup kubernetes --resume", words)
        self.assertNotIn("--api-allow-host", words)
        self.assertNotIn("edit", words.lower())

    def test_the_wrong_address_page_in_kubernetes_names_the_guided_setup(self) -> None:
        handler = make_handler(str(self.db.path), check_host=True, boundary="private-network", host="0.0.0.0", port=8766, deployment="kubernetes")  # noqa: S104
        page = handler._wrong_address_page(_fake_request(handler, f"{INGRESS_NAME}:8766", ("0.0.0.0", 8766))).decode()  # noqa: SLF001, S104 - the page under test
        self.assertIn("forgecommand setup kubernetes --resume", page)
        self.assertNotIn("--api-allow-host", page)

    def test_the_pod_is_recognised_from_the_charts_signal(self) -> None:
        with mock.patch.dict("os.environ", {"FORGECOMMAND_KUBERNETES": "1"}, clear=False):
            self.assertEqual("kubernetes", service.listener_deployment())
        with mock.patch.dict("os.environ", {"FORGECOMMAND_KUBERNETES": "yes"}, clear=False):
            self.assertNotEqual("kubernetes", service.listener_deployment())


if __name__ == "__main__":
    unittest.main()
