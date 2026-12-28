"""R22-ADMIN-TRUTH-2: command help, guide words and shown reasons match what the code does."""
from __future__ import annotations

import io
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import agent_config_cli, cli, settings_store
from forgecommand import agent_configurations as agents
from forgecommand import qualification_run as run
from forgecommand import qualification_suite as suite
from tests import fast_fixtures
from tests.test_settings_cli import SettingsCliWorld

ROOT = Path(__file__).resolve().parents[1]
OLD_NOUN = re.compile(r'(?<![\w."-])configurations?(?![\w."-])', re.IGNORECASE)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def help_of(*words: str) -> str:
    out = io.StringIO()
    with redirect_stdout(out), unittest.TestCase().assertRaises(SystemExit):
        cli.build_parser().parse_args([*words, "--help"])
    return " ".join(out.getvalue().split())


def stored(enabled: str) -> SimpleNamespace:
    """The two things ``explain`` reads from the store: the current record and its values."""
    record = SimpleNamespace(readable=True, agent_configurations_enabled=enabled == "on", values=dict(settings_store.DEFAULTS))
    return SimpleNamespace(current=lambda: record)


class AgentSetupWords(unittest.TestCase):
    def test_the_help_says_agent_setup(self) -> None:
        for words in ([], ["register"], ["list"], ["show"], ["explain"], ["select"], ["rollback"]):
            text = help_of("agent-config", *words)
            self.assertIsNone(OLD_NOUN.search(text), f"{words}: {text}")

    def test_the_help_gives_skills_and_limits_to_workers_only(self) -> None:
        planner, worker = agents.support_for("planner-reviewer"), agents.support_for("worker")
        self.assertEqual((False, frozenset()), ("skills" in planner.fields, planner.limits))
        self.assertTrue("skills" in worker.fields and worker.limits)
        top = help_of("agent-config")
        self.assertNotIn("extra instructions, fewer skills", top)
        register = help_of("agent-config", "register")
        self.assertRegex(register, r"--skill NAME a skill the setup allows \(worker only")

    def test_the_help_says_which_limits_a_worker_does_not_read(self) -> None:
        self.assertEqual({"runtime_limit_seconds"}, set(agents.LIMIT_PACKET_KEY))
        register = help_of("agent-config", "register")
        self.assertEqual(2, register.count(agents.LIMIT_NOT_READ), register)

    def test_explain_answers_in_the_same_words(self) -> None:
        for enabled in ("off", "on"):
            answer = agent_config_cli.explain(stored(enabled), adapter="worker", role=None, repository="example/project", task="T1", request=None, task_type="implementation")
            said = " ".join([str(answer.get("reason")), str(answer["how"]), *answer["trace"]]).replace(agents.FLAG_COMMAND, "")
            self.assertIsNone(OLD_NOUN.search(said), said)


class SettingsSetHelp(SettingsCliWorld):
    def accepted(self) -> list[str]:
        """The keys ``settings set`` takes itself: every stored key it neither calls unknown nor sends to another command."""
        found = []
        for key in settings_store.DEFAULTS:
            _code, out, err = self.cli("settings", "set", key, "not-a-value", "--yes")
            said = out + err
            if "is not a setting this controller has" not in said and "own command" not in said:
                found.append(key)
        return found

    def test_the_key_and_value_help_name_every_key_the_command_takes(self) -> None:
        keys = self.accepted()
        self.assertGreater(len(keys), 5)
        text = help_of("settings", "set")
        key_help = text.split(" key the setting:", 1)[1].split(" value ", 1)[0]
        value_help = text.split(" value ", 2)[-1].split(" --reason TEXT why", 1)[0]
        for key in keys:
            self.assertIn(key, key_help)
            self.assertIn(key, value_help)
        self.assertEqual(sorted(keys), sorted(settings_store.SETTINGS_SET_KEYS))


class SkillsGuide(unittest.TestCase):
    def test_the_approvals_card_line_names_the_page_that_approves_and_revokes(self) -> None:
        page = (ROOT / "src/forgecommand/templates/skills.js").read_text(encoding="utf-8")
        for intent in ("skills.approve_command", "skills.revoke_command"):
            self.assertIn(f"intent:'{intent}'", page)
        guide = (ROOT / "docs/guides/admin-page.md").read_text(encoding="utf-8")
        line = next(item for item in guide.splitlines() if item.startswith("This card shows when at least one script is approved."))
        self.assertNotIn("stay at the workstation", line)
        self.assertIn("Skills and Tools page", line)
        self.assertIn("workstation command line", line)


class ShownReasons(unittest.TestCase):
    SENTENCE = "Check it with `first command --all` and then run it again. "

    def assert_whole_commands(self, shown: str) -> None:
        self.assertEqual(0, shown.count("`") % 2, shown[-120:])
        self.assertIn("(The rest of this text is too long to show.)", shown)

    def test_a_role_that_faults_keeps_whole_commands(self) -> None:
        def fault(*_args: object) -> dict:
            raise RuntimeError(self.SENTENCE * 20)
        pre = SimpleNamespace(endpoint=SimpleNamespace(endpoint_id="example-endpoint"), roles=[suite.PLANNER_ROLE])
        with tempfile.TemporaryDirectory() as folder, patch.object(run, "_role_case", fault):
            case = run._run_one_role(pre, run.Seams(), Path(folder), suite.PLANNER_ROLE, 1, True)  # noqa: SLF001 - the per-role step itself
        self.assert_whole_commands(case["reason"])
        self.assertLessEqual(len(case["reason"]), 500)

    def test_recorded_reasons_keep_whole_commands(self) -> None:
        row = {"event_type": "DISPATCH_FAILED", "reason": self.SENTENCE * 20, "details_json": "{}"}
        with patch.object(run, "_row", lambda *_args: row):
            for read in (run._latest_reason, run._dispatch_note):  # noqa: SLF001 - the two readers of a recorded reason
                self.assert_whole_commands(read(None, "T1"))

    def test_no_reason_is_cut_by_length_alone(self) -> None:
        source = (ROOT / "src/forgecommand/qualification_run.py").read_text(encoding="utf-8")
        cut = [line.strip()[:120] for line in source.splitlines() if re.search(r'(\["reason"\]|"reason":) *(= *)?_bounded\(|_bounded\((exc|reason|why)\b|reason = .*\)\[:\d+\]', line)]
        self.assertEqual([], cut)


if __name__ == "__main__":
    unittest.main()
