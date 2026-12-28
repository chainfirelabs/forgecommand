"""L-INST: installer, wizard and packaging polish (Lows of the 1.0.0 review).

Each test names the behaviour a person meets; the file-reading ones read the shipped text, never a private member.
"""
from __future__ import annotations

import importlib.util
import io
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts" / "install_check.py"


def text_of(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def load_checker():
    spec = importlib.util.spec_from_file_location("install_check_l_inst", CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DirtyTreeWarning(unittest.TestCase):
    @unittest.skipIf(shutil.which("git") is None, "git is not installed")
    def test_a_modified_checkout_is_warned_about(self) -> None:
        check = load_checker()
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            tree = tmp / "src-tree"
            (tree / "src" / "forgecommand").mkdir(parents=True)
            (tree / "src" / "forgecommand" / "__init__.py").write_text('__version__ = "0.0.1"\n')
            (tree / "pyproject.toml").write_text("[project]\n")
            (tree / "LICENSE").write_text("licence\n")

            def git(*args: str) -> None:
                subprocess.run(["git", "-C", str(tree), "-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", *args],
                               check=True, capture_output=True, stdin=subprocess.DEVNULL)
            git("init", "-q")
            git("add", "-A")
            git("commit", "-q", "-m", "first")
            (tree / "LICENSE").write_text("changed\n")
            out, err = io.StringIO(), io.StringIO()
            code = check.main(["--source-dir", str(tree), "--data-dir", str(tmp / "data"), "--product-dir", "forgecommand", "--product-cmd", "forgecommand",
                               "--python", sys.executable], out, err)
            self.assertEqual(code, 0, err.getvalue())
            warnings = [line for line in out.getvalue().splitlines() if line.startswith("warn=")]
            self.assertEqual(len(warnings), 1, out.getvalue())
            self.assertIn("uncommitted changes", warnings[0])


class SandboxDetailIsNotCutMidWord(unittest.TestCase):
    def test_a_long_bubblewrap_error_ends_at_a_word(self) -> None:
        from forgecommand import verification
        words = " ".join("unprivileged" for _ in range(40))
        done = SimpleNamespace(returncode=1, stderr=words, stdout="")
        with mock.patch.object(verification.Path, "is_file", return_value=True), mock.patch.object(verification.subprocess, "run", return_value=done):
            available, detail = verification.probe_check_sandbox()
        self.assertFalse(available)
        self.assertEqual(detail.rstrip("…").split()[-1], "unprivileged", detail)


class WizardWords(unittest.TestCase):
    def test_a_tilde_path_is_refused_as_not_a_full_path(self) -> None:
        from forgecommand.setup_wizard import WizardError
        from forgecommand import setup_wizard_steps
        _absolute_path = vars(setup_wizard_steps)["_absolute_path"]
        with self.assertRaises(WizardError):
            _absolute_path("~/agent-config", "The agent tool's configuration folder")
        self.assertEqual(str(_absolute_path("/opt/agent", "x")), "/opt/agent")

    def test_the_plan_summary_is_plain_language(self) -> None:
        from forgecommand import setup_wizard_steps
        _show_install_plan = vars(setup_wizard_steps)["_show_install_plan"]
        said: list[str] = []
        context = SimpleNamespace(say=said.append, state_root="/state")
        _show_install_plan(context, {"payload": {"mutations": []}}, ["PLAN_DIGEST", "CONFIGURATION_WRITE", "USER_LAUNCHER", "USER_SYSTEMD_UNIT"])
        joined = "\n".join(said)
        self.assertNotIn("plan digest, configuration write", joined)
        self.assertNotIn("user systemd unit", joined)
        self.assertIn("the user service", joined)

    def test_the_configure_step_does_not_promise_the_wrong_next_step(self) -> None:
        self.assertNotIn("the next step does that after your yes", text_of("src/forgecommand/setup_wizard_steps.py"))

    def test_the_guide_describes_what_ctrl_c_prints(self) -> None:
        self.assertNotIn("says that setup is not complete", text_of("docs/guides/setup-wizard.md"))

    def test_doctor_names_the_agent_tool_neutrally(self) -> None:
        self.assertNotIn("OMP executable", text_of("src/forgecommand/doctor.py"))


class ContainerFiles(unittest.TestCase):
    def test_expose_lists_only_the_published_port(self) -> None:
        expose = [line for line in text_of("Dockerfile").splitlines() if line.startswith("EXPOSE")]
        self.assertEqual(expose, ["EXPOSE 8766"])

    def test_compose_bounds_memory_and_processes_and_keeps_the_image_version(self) -> None:
        compose = text_of("deploy/compose/compose.yaml")
        self.assertRegex(compose, r"(?m)^    mem_limit: \$\{FORGECOMMAND_MEMORY_LIMIT:-\d+[mg]\}$")
        self.assertRegex(compose, r"(?m)^    pids_limit: \d+$")
        self.assertIn("forgecommand:1.0.0", compose)

    def test_the_image_headers_name_the_command_that_fetches_every_wheel(self) -> None:
        for relative in ("Dockerfile", "deploy/docker/Dockerfile.worker"):
            header = "\n".join(text_of(relative).splitlines()[:14])
            self.assertIn("python3 scripts/build_offline_bundle.py wheels deploy/wheelhouse", header, relative)
        self.assertNotIn("pip download --require-hashes ...", text_of("Dockerfile"))

    def test_the_base_image_pin_records_its_version_and_date(self) -> None:
        head = "\n".join(text_of("Dockerfile").splitlines()[:12])
        self.assertIn("python --version", head)
        self.assertRegex(head, r"20\d\d-\d\d-\d\d")

    def test_the_worker_recipe_uses_the_same_dated_snapshot_as_the_controller(self) -> None:
        pattern = r"(?m)^ARG DEBIAN_SNAPSHOT=(\d{8}T\d{6}Z)$"
        worker = re.search(pattern, text_of("deploy/docker/Dockerfile.worker"))
        controller = re.search(pattern, text_of("Dockerfile"))
        self.assertIsNotNone(worker)
        self.assertIsNotNone(controller)
        self.assertEqual(controller.group(1), worker.group(1))
        self.assertNotIn("live Debian mirror", text_of("deploy/docker/Dockerfile.worker"))

    def test_the_release_procedure_has_a_base_and_snapshot_refresh_step(self) -> None:
        releases = text_of("docs/development/releases.md")
        self.assertIn("DEBIAN_SNAPSHOT", releases)
        self.assertRegex(releases, r"(?i)base image digest")


class Records(unittest.TestCase):
    def test_the_bundle_manifest_records_every_installed_system_package(self) -> None:
        source = text_of("scripts/build_offline_bundle.py")
        self.assertRegex(source, r'"git", "bubblewrap", "ca-certificates", "openssh-client", "openssl"')

    def test_the_notices_cover_openssl_the_moby_profiles_and_the_font_version(self) -> None:
        notices = text_of("THIRD-PARTY-NOTICES.md")
        self.assertRegex(notices, r"(?m)^\| openssl \|")
        self.assertIn("moby", notices)
        self.assertIn("693b77d4f32ee9b8bfc995589b5fad5e99adf2832738661f5402f9978429a8e3", notices)


class ChartText(unittest.TestCase):
    def test_the_chart_carries_no_work_package_ids(self) -> None:
        for relative in ("deploy/helm/forgecommand/values.yaml", "deploy/helm/forgecommand/templates/statefulset.yaml"):
            self.assertIsNone(re.search(r"Stage 1\d[ab]|FC-\d+\.\d|ECO-D-\d+", text_of(relative)), relative)


class Docs(unittest.TestCase):
    def test_deployment_options_matches_the_chart_and_the_installer(self) -> None:
        text = text_of("docs/deployment-options.md")
        self.assertNotIn("requires a token store", text)
        self.assertNotIn("No RBAC objects and no service-account token", text)
        self.assertNotIn("the agent version this release needs", text)
        self.assertIn("install.sh", text)

    def test_removal_steps_name_the_installer_made_folders(self) -> None:
        install = text_of("docs/guides/install.md")
        self.assertIn("forgecommand-kubernetes", install)
        self.assertRegex(install, r"rm -r[f]? [^\n]*forgecommand-worker")
        self.assertIn("forgecommand-kubernetes", text_of("docs/guides/install-kubernetes.md"))


if __name__ == "__main__":
    unittest.main()
