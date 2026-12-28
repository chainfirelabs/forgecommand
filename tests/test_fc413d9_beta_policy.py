"""FC-41.3d9: the container install carries the Beta 2.0 execution policy, the D4 configure step restores a missing one, and printed host commands keep the agent overlay.

Scratch directories only: no Docker, no network, no port, no live controller."""
from __future__ import annotations

import importlib.util
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from forgecommand import workstation_setup as ws
from forgecommand.beta_execution_policy import BetaExecutionPolicy
from tests import test_fc413a1_container_mode as base

ROOT = Path(__file__).resolve().parents[1]


def load_make_seed():
    spec = importlib.util.spec_from_file_location("make_seed_fc413d9", ROOT / "deploy" / "docker" / "make_seed.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SeedTests(unittest.TestCase):
    def test_the_seed_writes_the_policy_readable_and_it_parses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source, volume = Path(tmp) / "source", Path(tmp) / "volume"
            source.mkdir()
            (source / "controller.json").write_text(json.dumps({"rollout_mode": "SHADOW"}), encoding="utf-8")
            (source / "repositories.json").write_text(json.dumps({"repositories": {"x": {}}}), encoding="utf-8")
            load_make_seed().make_seed(source, volume / "config")
            policy = volume / "config" / ws.BETA_POLICY_RELATIVE
            self.assertEqual(policy.read_text(encoding="utf-8"), ws.beta_execution_policy_text())
            # FC-41.3d10: the seed is a non-secret template the unprivileged runtime user must read; the entrypoint's umask 077 makes the volume copy private.
            self.assertEqual(stat.S_IMODE(policy.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(policy.parent.stat().st_mode), 0o755)
            self.assertTrue(BetaExecutionPolicy.from_root(volume).profiles)


class ConfigureTests(base.Guarded):
    def run_configure(self, *, yes: bool = True) -> tuple[int, str]:
        answers = self.answers(configure={"create_agent_config_folder": True}) if yes else self.answers()
        return self.run_steps(self.container_install()[:1], answers=answers, env=self.container_env())

    @property
    def policy(self) -> Path:
        return self.vconfig / ws.BETA_POLICY_RELATIVE

    def test_a_missing_policy_fails_the_check_and_nothing_is_written_without_a_yes(self) -> None:
        self.seed(policy=False)
        code, text = self.run_configure(yes=False)
        self.assertEqual(code, 1, text)
        self.assertIn("execution policy is missing", text)
        self.assertFalse(self.policy.exists())

    def test_the_act_writes_only_a_missing_policy_private_and_it_parses(self) -> None:
        body = self.seed(policy=False)
        code, text = self.run_configure()
        self.assertEqual(code, 0, text)
        self.assertEqual(self.policy.read_text(encoding="utf-8"), ws.beta_execution_policy_text())
        self.assertEqual(stat.S_IMODE(self.policy.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.policy.parent.stat().st_mode), 0o700)
        self.assertEqual((self.vconfig / "controller.json").read_bytes(), body)
        self.assertEqual(sorted(path.name for path in self.policy.parent.iterdir()), [self.policy.name])
        self.assertTrue(BetaExecutionPolicy.from_root(self.volume).profiles)
        self.assertEqual(self.calls(), [["status", "--json"]])  # + the switches read after Complete (fed7670c, row 71)

    def test_a_present_valid_policy_is_left_byte_identical(self) -> None:
        self.seed()
        raw = json.dumps(json.loads(ws.beta_execution_policy_text()), indent=4).encode()     # valid, but not the shipped bytes
        self.policy.write_bytes(raw)
        before = self.policy.stat().st_mtime_ns
        code, text = self.run_configure(yes=False)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.policy.read_bytes(), raw)
        self.assertEqual(self.policy.stat().st_mtime_ns, before)

    def test_a_malformed_policy_fails_in_plain_words_and_is_never_overwritten(self) -> None:
        self.seed()
        for raw in (b"not json", b"{}", b'{"execution_policy": {"schema_version": "1.0", "policy_id": "x", "profiles": []}}'):
            with self.subTest(raw=raw):
                self.policy.write_bytes(raw)
                code, text = self.run_configure()
                self.assertEqual(code, 1, text)
                self.assertIn("unreadable or malformed", text)
                self.assertIn("never overwrites", text)
                self.assertEqual(self.policy.read_bytes(), raw)

    def test_a_symlink_at_the_path_is_refused(self) -> None:
        self.seed(policy=False)
        target = self.base / "elsewhere.json"
        target.write_text("{}", encoding="utf-8")
        self.policy.parent.mkdir(mode=0o700)
        os.symlink(target, self.policy)
        code, text = self.run_configure()
        self.assertEqual(code, 1, text)
        self.assertIn("not a regular file", text)
        self.assertTrue(self.policy.is_symlink())
        self.assertEqual(target.read_text(encoding="utf-8"), "{}")

    def test_a_symlinked_folder_is_refused(self) -> None:
        self.seed(policy=False)
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        os.symlink(elsewhere, self.policy.parent)
        code, text = self.run_configure()
        self.assertEqual(code, 1, text)
        self.assertIn("is a link", text)
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_a_missing_folder_and_policy_are_both_made_after_one_yes(self) -> None:
        self.seed(policy=False, make_folder=False)
        code, text = self.run_configure()
        self.assertEqual(code, 0, text)
        self.assertTrue(self.omp.is_dir())
        self.assertTrue(self.policy.is_file())


class ComposeTests(unittest.TestCase):
    def test_the_printed_command_is_plain_because_the_env_file_holds_the_agent_overlay(self) -> None:
        plain = ws.host_compose_command({})
        self.assertEqual(plain, "docker compose")
        self.assertEqual(ws.host_compose_command({"FORGECOMMAND_AGENT_PROGRAM": "/opt/agent"}), plain)
        both = ws.host_compose_command({"FORGECOMMAND_AGENT_PROGRAM": "/opt/agent", "FORGECOMMAND_WORKER_LISTEN": "0.0.0.0:1"})
        self.assertEqual(both, plain)

    def test_the_overlay_hands_the_variable_to_the_container(self) -> None:
        self.assertIn("FORGECOMMAND_AGENT_PROGRAM: ${FORGECOMMAND_AGENT_PROGRAM}", (ROOT / "deploy" / "compose" / "compose.agent.yaml").read_text(encoding="utf-8"))

    def test_the_resume_command_is_plain(self) -> None:
        self.assertEqual(ws.host_resume_command({"FORGECOMMAND_AGENT_PROGRAM": "/opt/agent"}), "docker compose exec forgecommand forgecommand setup wizard --resume")


if __name__ == "__main__":
    unittest.main()
