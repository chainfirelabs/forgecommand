"""M10b (1.0.0 installer review): the sandbox remedy, the service's dashboard port, the controller unit's restart policy,
the offline bundle builder's sdist fetch and its prerequisite checks.  No Docker, network, helm or system change runs."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand.errors import ConfigurationError
from forgecommand.workstation_setup import deployment_profile, inspect, plan, render_user_unit

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "build_offline_bundle.py"
spec = importlib.util.spec_from_file_location("build_offline_bundle_m10b", SCRIPT)
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)

_OMP = {"omp_executable": "/opt/omp/bin/omp", "omp_configuration_root": "/opt/omp/config"}


def _inspection(base: Path, **extra: object) -> dict:
    return inspect(deployment_profile(), **_OMP, config_root=base / "config", state_root=base / "state", repository_roots=[],
                   launcher_path=base / "bin" / "forgecommand-workstation",
                   unit_path=base / ".config" / "systemd/user" / "forgecommand-workstation.service", env={"HOME": str(base)}, **extra)


class SandboxRemedyTests(unittest.TestCase):
    """INST-02: exact steps, in a document that ships."""

    def test_the_install_guide_gives_the_exact_steps_for_ubuntu(self) -> None:
        text = (ROOT / "docs/guides/install.md").read_text()
        for needed in ("apparmor_restrict_unprivileged_userns", "/etc/apparmor.d/", "sudo apparmor_parser -r", "forgecommand doctor --prerequisites"):
            self.assertIn(needed, text)
        self.assertIn("## Allow the check sandbox on Ubuntu 24.04 or later", text)

    def test_the_wizards_remedy_names_a_shipped_document_and_the_command(self) -> None:
        source = (ROOT / "src/forgecommand/doctor_prerequisites.py").read_text()
        self.assertNotIn("docs/deployment-options.md", source)
        self.assertIn("docs/guides/install.md", source)
        self.assertIn("apparmor_parser -r", source)
        shipped = ROOT / "src/forgecommand/docs_shipped/docs/guides/install.md"
        self.assertTrue(shipped.is_file())
        self.assertIn("apparmor_restrict_unprivileged_userns", shipped.read_text())


class DashboardPortTests(unittest.TestCase):
    """INST-03: a guided way to give the setup-made service another dashboard port."""

    def test_the_port_is_an_option_of_the_inspection_and_reaches_the_unit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            inspection = _inspection(Path(temporary), dashboard_port=8800)
            unit = render_user_unit(inspection["payload"]["profile"], inspection["payload"]["inputs"])
            self.assertIn("--port 8800 ", unit)
            self.assertNotIn("--port 8765", unit)
            self.assertEqual(8800, inspection["payload"]["inputs"]["dashboard_port"])
            self.assertIn("--port 8800 ", [m for m in plan(inspection, mode="CLEAN")["payload"]["mutations"] if m["path"].endswith(".service")][0]["content"])

    def test_without_the_option_nothing_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            inspection = _inspection(Path(temporary))
            self.assertNotIn("dashboard_port", inspection["payload"]["inputs"])
            self.assertIn("--port 8765 ", render_user_unit(inspection["payload"]["profile"], inspection["payload"]["inputs"]))

    def test_a_port_that_is_not_usable_is_refused_in_plain_words(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            for bad in (0, 80, 70000, "8800", True):
                with self.subTest(port=bad), self.assertRaises(ConfigurationError) as caught:
                    _inspection(Path(temporary), dashboard_port=bad)
                self.assertIn("dashboard port", str(caught.exception))
            with self.assertRaises(ConfigurationError) as caught:
                _inspection(Path(temporary), dashboard_port=8766, api_listen="127.0.0.1:8766")
            self.assertIn("dashboard port", str(caught.exception))

    def test_a_port_something_else_is_listening_on_is_refused_before_the_unit_is_written(self) -> None:
        import socket
        with tempfile.TemporaryDirectory() as temporary, socket.socket() as held:
            held.bind(("127.0.0.1", 0))
            held.listen(1)
            port = held.getsockname()[1]
            if port < 1024:
                self.skipTest("scratch port below 1024")
            with self.assertRaises(ConfigurationError) as caught:
                _inspection(Path(temporary), dashboard_port=port)
            words = str(caught.exception)
            self.assertIn(f"dashboard port {port}", words)
            self.assertIn("already in use", words)
            self.assertIn("--dashboard-port", words)
            self.assertFalse((Path(temporary) / ".config" / "systemd/user" / "forgecommand-workstation.service").exists())

    def test_the_busy_port_refusal_never_suggests_a_port_that_is_itself_refused(self) -> None:
        """Issues row 151: the suggestion skips the refused port, ports in use and ports another listener names; with none free it names none."""
        from forgecommand import workstation_setup as ws
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.object(ws, "_port_is_busy", lambda port: port in (8800, 8801)), self.assertRaises(ConfigurationError) as caught:
                _inspection(Path(temporary), dashboard_port=8800, api_listen="127.0.0.1:8802")
            words = str(caught.exception)
            self.assertIn("dashboard port 8800", words)
            self.assertIn("for example `--dashboard-port 8803`", words)
            self.assertNotIn("--dashboard-port 8800`", words)
            with mock.patch.object(ws, "_port_is_busy", lambda port: True), self.assertRaises(ConfigurationError) as caught:
                _inspection(Path(temporary), dashboard_port=8800)
            self.assertNotIn("for example", str(caught.exception))
            self.assertIn("Choose a free dashboard port from 1024 to 65535", str(caught.exception))

    def test_the_services_own_port_is_not_refused_on_resume(self) -> None:
        import socket
        with tempfile.TemporaryDirectory() as temporary, socket.socket() as held:
            held.bind(("127.0.0.1", 0))
            held.listen(1)
            port = held.getsockname()[1]
            if port < 1024:
                self.skipTest("scratch port below 1024")
            unit = Path(temporary) / ".config" / "systemd/user" / "forgecommand-workstation.service"
            unit.parent.mkdir(parents=True)
            unit.write_text(f"[Service]\nExecStart=/x serve --host 127.0.0.1 --port {port} --desktop-notifications\n")
            self.assertEqual(port, _inspection(Path(temporary), dashboard_port=port)["payload"]["inputs"]["dashboard_port"])

    def test_the_command_offers_it_and_the_guide_no_longer_misstates_it(self) -> None:
        done = subprocess.run(["python3", "-c", "import sys; from forgecommand.cli import main; sys.exit(main(['setup', 'inspect', '--help']))"], capture_output=True, text=True, check=False,
                              env={"HOME": os.environ["HOME"], "PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"})
        self.assertIn("--dashboard-port", done.stdout + done.stderr)
        guide = (ROOT / "docs/guides/setup-wizard.md").read_text()
        self.assertNotIn("`forgecommand serve --port` changes it", guide)
        self.assertIn("--dashboard-port", guide)


class ControllerRestartTests(unittest.TestCase):
    """INST-04: the controller unit restarts after a failure, with a start limit."""

    def test_the_written_unit_restarts_on_failure_with_a_start_limit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            inspection = _inspection(Path(temporary))
            unit = render_user_unit(inspection["payload"]["profile"], inspection["payload"]["inputs"])
        self.assertIn("\nRestart=on-failure\n", unit)
        self.assertIn("\nRestartSec=", unit)
        self.assertIn("\nStartLimitBurst=", unit)
        self.assertIn("\nStartLimitIntervalSec=", unit)
        self.assertLess(unit.index("StartLimitBurst="), unit.index("[Service]"), "start limits belong in [Unit]")

    def test_the_packaged_template_says_the_same(self) -> None:
        template = (ROOT / "src/forgecommand/templates/forgecommand-workstation.service.in").read_text()
        self.assertIn("\nRestart=on-failure\n", template)

    def test_a_profile_stored_with_the_earlier_unit_digest_still_validates(self) -> None:
        stored = json.loads(json.dumps(deployment_profile()))
        for field in ("template_sha256", "resource_sha256"):
            stored["payload"][field]["unit"] = "be105929f19cc164b48812bea4de5e9f44b2faefce4f05c3430eb82d9541b4b2"
        from forgecommand.workstation_setup import payload_sha256
        stored["payload_sha256"] = payload_sha256(stored["payload"])
        with tempfile.TemporaryDirectory() as temporary:
            _inspection_with = inspect(stored, **_OMP, config_root=Path(temporary) / "config", state_root=Path(temporary) / "state", repository_roots=[],
                                       launcher_path=Path(temporary) / "bin" / "l", unit_path=Path(temporary) / ".config/systemd/user/u.service", env={"HOME": temporary})
            self.assertIn("payload", _inspection_with)


class SdistFetchTests(unittest.TestCase):
    """INST-06: the source archive comes through pip, so pip's own index and proxy settings apply."""

    def test_the_archive_is_fetched_with_pip_download_and_never_with_urllib(self) -> None:
        seen: list[list[str]] = []

        def fake_pip(argv, **kwargs):
            seen.append(list(argv))
            target = Path(argv[argv.index("-d") + 1])
            (target / "demo-1.0.tar.gz").write_bytes(b"locked archive")
            return subprocess.CompletedProcess(argv, 0, "", "")

        import hashlib
        pin = ("1.0", hashlib.sha256(b"locked archive").hexdigest(), "https://example.invalid/demo-1.0.tar.gz")
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(bundle.subprocess, "run", side_effect=fake_pip):
            target = Path(temporary)
            archive = bundle.fetch_sdist("demo", pin, target)
        self.assertEqual("demo-1.0.tar.gz", archive.name)
        self.assertEqual(1, len(seen), seen)
        self.assertEqual(["download"], [a for a in seen[0] if a == "download"])
        self.assertIn("--require-hashes", seen[0])
        self.assertIn("--no-binary=:all:", seen[0])

    def test_the_wording_says_pip_settings_apply(self) -> None:
        guide = (ROOT / "docs/guides/install.md").read_text()
        self.assertIn("pip.conf", guide)
        self.assertNotIn("urllib", SCRIPT.read_text().split("def fetch_sdist")[1].split("def build_pure_wheel")[0])


class BundlePrerequisiteTests(unittest.TestCase):
    """INST-07: helm, buildx and the base image are checked before any work, and a failed build leaves no output folder."""

    def run_build(self, fake_run, folder: str) -> tuple[Exception | None, list[list[str]]]:
        calls: list[list[str]] = []

        def recording(argv, **kwargs):
            calls.append(list(argv))
            return fake_run(argv, **kwargs)

        with mock.patch.object(bundle, "run", side_effect=recording), mock.patch.object(bundle, "verify_wheelhouse", return_value=[]), \
                mock.patch.object(bundle, "resolve_base_image_id", return_value="sha256:b"), mock.patch.object(bundle, "source_date_epoch", return_value=7), \
                mock.patch.object(bundle, "stage_context"), mock.patch.object(bundle, "fetch_wheels", side_effect=AssertionError("fetched before the checks")), \
                mock.patch.object(bundle, "verify_directory", return_value=[]):
            try:
                bundle.build(Path(folder) / "out", image_tag="t:1", wheel_source=Path(folder), platform="p", remove_image=False, base_image="b")
            except Exception as exc:  # noqa: BLE001  (the test reports what was raised)
                return exc, calls
        return None, calls

    def test_a_missing_helm_stops_the_build_before_the_image_is_built(self) -> None:
        def fake_run(argv, **_):
            if argv[0] == "helm":
                raise bundle.BundleError("cannot run helm: [Errno 2] No such file or directory: 'helm'")
            return ""
        with tempfile.TemporaryDirectory() as folder:
            error, calls = self.run_build(fake_run, folder)
            self.assertIsInstance(error, bundle.BundleError, error)
            self.assertIn("helm", str(error))
            self.assertFalse(any(argv[:3] == ["docker", "buildx", "build"] for argv in calls), calls)
            self.assertEqual([], sorted(p.name for p in Path(folder).iterdir()), "the failed build left a folder behind")

    def test_a_missing_buildx_stops_the_build_before_any_work(self) -> None:
        def fake_run(argv, **_):
            if argv[:3] == ["docker", "buildx", "version"]:
                raise bundle.BundleError("docker buildx failed (1): unknown command")
            return ""
        with tempfile.TemporaryDirectory() as folder:
            error, calls = self.run_build(fake_run, folder)
            self.assertIsInstance(error, bundle.BundleError, error)
            self.assertIn("buildx", str(error))
            self.assertEqual([], sorted(p.name for p in Path(folder).iterdir()))

    def test_a_late_failure_leaves_no_output_folder_and_no_scratch_folder(self) -> None:
        def fake_run(argv, **_):
            if argv[:2] == ["helm", "package"]:
                raise bundle.BundleError("helm package failed (1): chart broken")
            return "sha256:x\n" if argv[:3] == ["docker", "image", "inspect"] else ""
        with tempfile.TemporaryDirectory() as folder:
            error, _calls = self.run_build(fake_run, folder)
            self.assertIsInstance(error, bundle.BundleError, error)
            self.assertEqual([], sorted(p.name for p in Path(folder).iterdir()), "the failed build left a folder behind")

    def test_the_guide_lists_every_prerequisite(self) -> None:
        text = (ROOT / "docs/guides/offline-bundle.md").read_text()
        for needed in ("helm", "buildx", "docker pull"):
            self.assertIn(needed, text)


if __name__ == "__main__":
    unittest.main()
