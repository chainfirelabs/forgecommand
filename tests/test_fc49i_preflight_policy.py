"""FC-49i: the quick model-server check before any case reaches a declared off-loopback model server under the controller's inference_network_policy."""
from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest import mock

from forgecommand import qualification_run as run
from forgecommand.config import ConfigurationError
from forgecommand.inference_policy import InferenceNetworkPolicy

URL = "http://10.42.0.9:8080/v1"
POLICY = InferenceNetworkPolicy.from_body({"private_targets": ["10.42.0.0/16"], "allow_plain_http": True, "acknowledgement": "a" * 64, "insecure_network": True})


class _Response:
    status = 200

    def read(self, _limit: int) -> bytes:
        return b"{}"


class _Connection:
    made: list[tuple[str, int, object]] = []

    def __init__(self, host: str, port: int, *, policy: object, **_options: object) -> None:
        _Connection.made.append((host, port, policy))

    def request(self, *args: object, **kwargs: object) -> None:
        pass

    def getresponse(self) -> _Response:
        return _Response()

    def close(self) -> None:
        pass


class PreflightPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        _Connection.made = []
        patcher = mock.patch.object(run, "CheckedHTTPConnection", _Connection)
        patcher.start()
        self.addCleanup(patcher.stop)

    def quick(self, policy: InferenceNetworkPolicy | None) -> str:
        settings = SimpleNamespace(omp_executable="/nonexistent/agent-tool", inference_network_policy=policy)
        return run._quick_checks(settings, SimpleNamespace(url=URL), run.Seams(agent_version=lambda _path: "agent/1.0"))

    def test_a_declared_off_loopback_server_is_checked_under_the_policy(self) -> None:
        self.assertEqual("agent/1.0", self.quick(POLICY))
        self.assertEqual([("10.42.0.9", 8080, POLICY)], _Connection.made)

    def test_without_a_policy_the_off_loopback_server_is_still_refused(self) -> None:
        with self.assertRaises(ConfigurationError) as caught:
            self.quick(None)
        self.assertIn("loopback", str(caught.exception))
        self.assertEqual([], _Connection.made)


if __name__ == "__main__":
    unittest.main()
