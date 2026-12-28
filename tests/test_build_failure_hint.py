"""Row 11e P4d: a failed ``docker build`` in the offline bundle builder says what to try next.  No Docker, network or build runs; ``run`` is mocked."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build_offline_bundle.py"
spec = importlib.util.spec_from_file_location("build_offline_bundle_hint", SCRIPT)
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)


class BuildFailureHintTests(unittest.TestCase):
    def failing_build(self, network: str | None) -> str:
        def fake_run(argv, **_):
            if argv[:3] == ["docker", "buildx", "build"]:
                raise bundle.BundleError("docker build failed (1): could not resolve mirror")
            return ""
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(bundle, "run", side_effect=fake_run), \
                mock.patch.object(bundle, "verify_wheelhouse", return_value=[]), \
                mock.patch.object(bundle, "resolve_base_image_id", return_value="sha256:x"), \
                mock.patch.object(bundle, "source_date_epoch", return_value=7), \
                mock.patch.object(bundle, "stage_context"):
            with self.assertRaises(bundle.BundleError) as caught:
                bundle.build(Path(folder) / "out", image_tag="t:1", wheel_source=Path(folder), platform="p", remove_image=False,
                             base_image="b", build_network=network)
        return str(caught.exception)

    def test_default_network_failure_names_the_mirror_and_the_next_step(self) -> None:
        message = self.failing_build(None)
        self.assertIn("could not resolve mirror", message)
        self.assertIn("package mirror", message)
        self.assertIn("--build-network host", message)

    def test_a_given_network_is_not_told_to_use_host(self) -> None:
        message = self.failing_build("bridge")
        self.assertNotIn("--build-network host", message)
        self.assertIn("bridge", message)


if __name__ == "__main__":
    unittest.main()
