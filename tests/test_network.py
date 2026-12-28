import json
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand.network import endpoint_healthy, netbird_available


class HTTPResponse:
    def __init__(self, body, status=200):
        self.status = status
        self.body = json.dumps(body).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self):
        return self.body


class NetworkTests(unittest.TestCase):
    @patch("forgecommand.network.direct_opener")
    def test_openai_endpoint_requires_configured_model_when_declared(self, urlopen):
        urlopen.return_value.open.return_value = HTTPResponse({"data": [{"id": "model-a"}]})

        self.assertTrue(endpoint_healthy("http://127.0.0.1:1234"))
        self.assertTrue(endpoint_healthy(
            "http://127.0.0.1:1234", expected_model_id="model-a",
        ))
        self.assertFalse(endpoint_healthy(
            "http://127.0.0.1:1234", expected_model_id="model-b",
        ))

    @patch("forgecommand.network.direct_opener")
    def test_malformed_model_catalog_fails_closed(self, urlopen):
        urlopen.return_value.open.return_value = HTTPResponse({"models": ["model-a"]})

        self.assertFalse(endpoint_healthy(
            "http://127.0.0.1:1234", expected_model_id="model-a",
        ))

    @patch("forgecommand.network.shutil.which", return_value="/usr/bin/netbird")
    @patch("forgecommand.network.subprocess.run")
    def test_netbird_requires_connected_management_state(self, run, _which):
        run.return_value = SimpleNamespace(
            returncode=0,
            stdout=json.dumps({
                "management": {"connected": False},
                "peer": {"status": "Connected"},
            }),
        )

        self.assertFalse(netbird_available())

    @patch("forgecommand.network.shutil.which", return_value="/usr/bin/netbird")
    @patch("forgecommand.network.subprocess.run")
    def test_netbird_accepts_connected_management_state(self, run, _which):
        run.return_value = SimpleNamespace(
            returncode=0, stdout=json.dumps({"management": {"connected": True}}),
        )

        self.assertTrue(netbird_available())

    @patch("forgecommand.network.shutil.which", return_value="/usr/bin/netbird")
    @patch("forgecommand.network.subprocess.run", side_effect=subprocess.TimeoutExpired("netbird", 5))
    def test_netbird_timeout_fails_closed(self, _run, _which):
        self.assertFalse(netbird_available())


if __name__ == "__main__":
    unittest.main()
