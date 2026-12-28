"""FC-46k: product bugs a fresh install met while following the guides (fc-46i gaps 1, 5, 8)."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.errors import ConfigurationError
from forgecommand.network import endpoint_healthy
from forgecommand.repositories import discover_repository
from forgecommand.workstation_setup import apply, deployment_profile, inspect, plan

_OMP = {"omp_executable": "/opt/omp/bin/omp", "omp_configuration_root": "/opt/omp/config"}


class _Response:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self):
        return json.dumps({"data": [{"id": "model-a"}]}).encode()


class ModelsUrlTests(unittest.TestCase):
    @patch("forgecommand.network.direct_opener")
    def test_a_declared_v1_url_is_probed_once_at_v1_models(self, direct_opener) -> None:
        opener = direct_opener.return_value
        opener.open.return_value = _Response()
        for url in ("http://127.0.0.1:1234/v1", "http://127.0.0.1:1234/v1/", "http://127.0.0.1:1234"):
            self.assertTrue(endpoint_healthy(url, expected_model_id="model-a"))
        self.assertEqual([call.args[0] for call in opener.open.call_args_list], ["http://127.0.0.1:1234/v1/models"] * 3)


class RepositoryDiscoveryTests(unittest.TestCase):
    def _git(self, path: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True)

    def test_missing_origin_head_or_origin_is_a_plain_refusal_not_a_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            checkout = Path(temp) / "repo"
            checkout.mkdir()
            self._git(checkout, "init", "-q", "-b", "main")
            with self.assertRaisesRegex(ConfigurationError, "no remote named 'origin'"):
                discover_repository(checkout)
            self._git(checkout, "remote", "add", "origin", "git@example.test:team/repo.git")
            with self.assertRaisesRegex(ConfigurationError, "has no commits yet"):
                discover_repository(checkout)


class FreshAccountSetupTests(unittest.TestCase):
    def test_clean_apply_succeeds_when_the_state_root_exists_without_setup_plans(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            # The wizard keeps its own plan file in the state root before setup has ever applied.
            (base / "state").mkdir(mode=0o700)
            (base / "state" / "setup-plan.json").write_text("{}\n", encoding="utf-8")
            inspection = inspect(deployment_profile(), **_OMP, config_root=base / "config", state_root=base / "state", repository_roots=[],
                                 launcher_path=base / "bin" / "launch", unit_path=base / ".config/systemd/user/forge.service",
                                 env={"HOME": str(base)})
            planned = plan(inspection, mode="CLEAN")
            result = apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            self.assertEqual(result["status"], "APPLIED")
            self.assertTrue((base / "config" / "controller.json").is_file())


if __name__ == "__main__":
    unittest.main()
