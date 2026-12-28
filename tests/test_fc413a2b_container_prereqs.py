"""FC-41.3a2b: the prerequisite fix words in container mode (D7), the suggested agent-program path, and no existing-install offer in the container.  Fakes only; no Docker."""
from __future__ import annotations

import io
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import doctor_prerequisites as dp
from forgecommand import setup_wizard as sw
from forgecommand import workstation_setup as ws

ROOT = Path(__file__).resolve().parents[1]
CONTAINER = {"FORGECOMMAND_CONTAINER": "1", "PATH": "/nonexistent"}
HOST = {"PATH": "/nonexistent"}
FORBIDDEN = re.compile(r"apt|dnf|--privileged|SYS_ADMIN|sudo")
PROBE = "forgecommand.verification.probe_check_sandbox"


def sandbox(env: dict[str, str], detail: str):
    with mock.patch(PROBE, return_value=(False, detail)):
        return dp._sandbox(env)


class SandboxWordsTests(unittest.TestCase):
    def test_container_words_name_the_override_and_the_profile_step(self) -> None:
        for detail in ("bubblewrap is not installed at /usr/bin/bwrap", "bubblewrap cannot create its sandbox here: Operation not permitted"):
            with self.subTest(detail=detail):
                found = sandbox(CONTAINER, detail)
                self.assertEqual(found.status, "BLOCKED")
                self.assertIn(f"{ws.host_compose_command(CONTAINER)} up -d", found.remediation)
                self.assertIn("settings.sh plan --overlay check-sandbox", found.remediation)
                self.assertNotIn(" -f deploy/compose/", found.remediation)
                self.assertIn("docs/guides/install-container.md, Let the checks run their sandbox", found.remediation)
                self.assertIsNone(FORBIDDEN.search(found.remediation), found.remediation)

    def test_the_project_name_comes_from_the_env_file(self) -> None:
        found = sandbox({**CONTAINER, "FORGECOMMAND_COMPOSE_PROJECT": "fc413check"}, "x")
        self.assertIn("`docker compose up -d`", found.remediation)
        self.assertNotIn(" -p ", found.remediation)

    def test_off_mode_words_are_today_s_words(self) -> None:
        missing = sandbox(HOST, "bubblewrap is not installed at /usr/bin/bwrap")
        self.assertEqual(missing.remediation, "Install bubblewrap and its helper tools. " + dp._APT_DNF.format(apt="bubblewrap util-linux", dnf="bubblewrap util-linux"))
        blocked = sandbox({**HOST, "FORGECOMMAND_CONTAINER": "true"}, "bubblewrap cannot create its sandbox here: Operation not permitted")
        self.assertTrue(blocked.remediation.startswith("Allow unprivileged user namespaces for bubblewrap. On Ubuntu 24.04 or later"))      # e4840f53 named the release that restricts them
        self.assertNotIn("compose", blocked.remediation)


class AgentProgramWordsTests(unittest.TestCase):
    def test_container_words_give_both_ways(self) -> None:
        found = dp._agent_program("/usr/local/bin/omp", "/nonexistent", env=CONTAINER)
        self.assertEqual(found.status, "BLOCKED")
        fix = found.remediation
        for needle in ("settings.sh plan --overlay agent --agent-program", "settings.sh apply --confirm", "/usr/local/bin/omp", "FROM the ForgeCommand image", "Dockerfile.worker",
                       "absolute path", "regular file", "not the host replacing it", "controller's user", "data volume"):
            self.assertIn(needle, fix)
        self.assertIsNone(FORBIDDEN.search(fix), fix)

    def test_off_mode_words_are_today_s_words(self) -> None:
        found = dp._agent_program("omp", "/nonexistent", env=HOST)
        self.assertEqual(found.remediation, "Install the agent command-line tool, or give its full path with `--agent-program /full/path`, and make sure the file can be run "
                                            "by you. Then run `forgecommand doctor --prerequisites --agent-program omp` again.")

    def test_run_prerequisites_passes_the_environment_on(self) -> None:
        with mock.patch(PROBE, return_value=(False, "bubblewrap is not installed")):
            report = dp.run_prerequisites("/usr/local/bin/omp", env=CONTAINER)
        words = {item["check_id"]: item["remediation"] for item in report["checks"]}
        self.assertIn("--overlay check-sandbox", words["prerequisites.sandbox"])
        self.assertIn("--overlay agent", words["prerequisites.agent_program"])

    def test_the_default_path_is_the_seeds_path(self) -> None:
        from forgecommand.runtime.omp import CONTAINER_IMAGE_AGENT_PROGRAM
        self.assertEqual(CONTAINER_IMAGE_AGENT_PROGRAM, "/usr/local/bin/omp")
        seed = (ROOT / "deploy" / "docker" / "make_seed.py").read_text(encoding="utf-8")
        self.assertIn(CONTAINER_IMAGE_AGENT_PROGRAM, seed)


class AgentOverrideFileTests(unittest.TestCase):
    def test_the_override_only_adds_a_required_read_only_mount(self) -> None:
        text = (ROOT / "deploy" / "compose" / "compose.agent.yaml").read_text(encoding="utf-8")
        body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        self.assertIn("${FORGECOMMAND_AGENT_PROGRAM:?", body)
        self.assertNotIn(":-", body)
        self.assertIn("target: /usr/local/bin/omp", body)
        self.assertIn("read_only: true", body)
        for word in ("privileged", "cap_add", "security_opt", "SYS_ADMIN", "user:"):
            self.assertNotIn(word, body)


class WizardStepTests(unittest.TestCase):
    def test_the_container_suggests_the_seed_path(self) -> None:
        from forgecommand import setup_wizard_steps as steps
        for env, expected in ((CONTAINER, "/usr/local/bin/omp"), (HOST, None)):
            with self.subTest(env=env):
                seen: dict[str, object] = {}
                context = mock.Mock()
                context.environment = env
                context.checked_value.side_effect = lambda key, prompt, problem, default=None: seen.setdefault("default", default) or "omp"
                with mock.patch.object(steps, "_read_check", return_value=sw.FactResult(True, "ok")):
                    steps._agent_program_step().check(context)
                self.assertEqual(seen["default"], expected)


class ExistingInstallOfferTests(unittest.TestCase):
    def run_wizard(self, env: dict[str, str]) -> tuple[mock.Mock, mock.Mock]:
        step = sw.Step(name="probe", title="A probe", phase="install and configure", check=lambda _c: sw.FactResult(True, "Fine."), act=lambda _c: None)
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch("forgecommand.setup_existing.offer", return_value=None) as offer, \
                mock.patch("forgecommand.setup_reset.run_systemctl", side_effect=AssertionError("systemctl must not run")) as systemctl:
            code = sw.run_from_arguments(resume=False, answers_path=None, plain=True, state_root=folder, out=io.StringIO(), err=io.StringIO(), env=env,
                                         steps=[step], completion=lambda: sw.FactResult(True, "End."), interactive=False)
        self.assertEqual(code, 0)
        return offer, systemctl

    def test_never_offered_in_the_container(self) -> None:
        with tempfile.TemporaryDirectory() as volume:      # a finished wizard reads the controller's folder, so it is never a real one
            offer, systemctl = self.run_wizard({**CONTAINER, "FORGECOMMAND_ROOT": volume})
        offer.assert_not_called()
        systemctl.assert_not_called()

    def test_still_offered_otherwise(self) -> None:
        offer, _ = self.run_wizard({"PATH": "/nonexistent", "FORGECOMMAND_CONTAINER": "0"})
        offer.assert_called_once()


if __name__ == "__main__":
    unittest.main()
