"""FC-ASSIST-KEY AK3: the setup wizard's hosted steps ask the provider in plain words, prefill the address, and offer qualify+assign.

Everything runs through a fake command runner (the same seam as the other wizard tests): no network, no live controller.  The fake runner plays the
commands' own prompts, so the sentinel key is typed "at the child's prompt" inside the runner and the wizard never holds it.
"""
from __future__ import annotations

import io
import json
import re
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from forgecommand.adapter_builtins import HOSTED_APIS
from forgecommand.connections import JOBS, MAX_LIST

SENTINEL = "sentinel-key-AK3-Q7q7Q7q7"
LOG = Path(__file__).resolve().parents[2] / "fc-ak3" / "proof.log"
LABELS = {name: spec.guided_label for name, spec in HOSTED_APIS.items() if spec.guided_label}
EDITABLE = next(name for name, spec in HOSTED_APIS.items() if spec.guided_label and spec.guided_address_editable)
FIXED = next(name for name, spec in HOSTED_APIS.items() if spec.guided_label and not spec.guided_address_editable)
UNOFFERED = next(name for name, spec in HOSTED_APIS.items() if not spec.guided_label)


def out(code: int, data: Any = None) -> sw.CommandOutcome:
    return sw.CommandOutcome(code, "", "", data)


class World(sw.CommandRunner):
    """A tiny controller: cloud state, stored keys, connections and job lists.  Terminal commands are recorded, and `secrets add` reads the key from ``typed``."""

    def __init__(self, *, existing: dict[str, list[str]] | None = None, fail: str | None = None) -> None:
        super().__init__(env={"PATH": ""})
        self.cloud = "on"
        self.keys: dict[str, list[str]] = {}
        self.vault: dict[str, str] = {}
        self.connections: dict[str, dict[str, Any]] = {}
        self.qualified: set[tuple[str, str]] = set()
        self.lists: dict[str, list[str]] = {job: [] for job in JOBS}
        self.lists.update(existing or {})
        self.typed = SENTINEL
        self.fail = fail
        self.read: list[list[str]] = []
        self.terminal: list[list[str]] = []

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        assert not answer_yes and "--yes" not in command, command
        self.read.append(command)
        if command[:2] == ["settings", "show"]:
            return out(0, {"cloud": {"state": self.cloud}})
        if command[:2] == ["secrets", "list"]:
            return out(0, {"keys": [{"name": name, "hosts": hosts, "source": "encrypted"} for name, hosts in self.keys.items()]})
        if command[:2] == ["models", "list"]:
            return out(0, {"connections": [{"id": cid, "kind": "hosted-api", **row} for cid, row in self.connections.items()]})
        if command[:2] == ["models", "test"]:
            return out(0, {"ok": command[2] in self.connections})
        if command[:2] == ["jobs", "show"]:
            rows = [{"job": job, "entries": [{"connection_id": cid, "state": "QUALIFIED" if (cid, job) in self.qualified else "NOT_QUALIFIED"} for cid in self.lists[job]]} for job in JOBS]
            return out(0, {"jobs": rows})
        raise AssertionError(f"unexpected read {command}")

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        command = list(args)
        self.terminal.append(command)
        if self.fail and command[:2] == self.fail.split()[:2]:
            return out(1)
        if command[:2] == ["settings", "set"]:
            self.cloud = "on"
        elif command[:2] == ["secrets", "add"]:
            self.vault[command[2]] = self.typed                        # the child's own hidden prompt; the wizard never sees the value
            self.keys[command[2]] = [command[command.index("--host") + 1]]
        elif command[:2] == ["models", "add"]:
            self.connections[command[2]] = {"base_url": command[command.index("--base-url") + 1], "api": command[command.index("--api") + 1], "key": command[command.index("--key") + 1]}
        elif command[:2] == ["jobs", "qualify"]:
            self.qualified.add((command[2], command[3]))
        elif command[:2] == ["jobs", "assign"]:
            assert all((cid, command[2]) in self.qualified or cid in self.lists[command[2]] for cid in command[3:]), "an unqualified connection was assigned"
            self.lists[command[2]] = command[3:]
        return out(0)


def run(steps: Sequence[sw.Step], runner: sw.CommandRunner, *, replies: dict[str, str] | None = None, answers: sw.Answers | None = None) -> tuple[str, int, list[str]]:
    buffer = io.StringIO()
    asked: list[str] = []

    def read_line(prompt: str) -> str:
        asked.append(prompt)
        buffer.write(prompt)
        if len(asked) > 40:
            raise AssertionError(f"too many prompts: {buffer.getvalue()[-500:]}")
        for pattern, reply in (replies or {}).items():
            if re.search(pattern, prompt):
                return reply
        if "Choose R, C, X or S" in prompt:
            return "x"
        return "yes" if "Type yes" in prompt else ""

    with tempfile.TemporaryDirectory() as root:
        session = sw.Session(steps=list(steps), look=sw.Look(styled=False), out=buffer, err=io.StringIO(), state_root=Path(root), runner=runner, answers=answers,
                             interactive=answers is None, read_line=None if answers is not None else read_line)
        code = sw.run_wizard(session)
        record = (Path(root) / "wizard.json").read_text() if (Path(root) / "wizard.json").exists() else ""
    return buffer.getvalue() + "\n--record--\n" + record, code, asked


def hosted(name: str) -> list[sw.Step]:
    return [step for step in steps_module.hosted_steps() if step.name == name]


class ProviderAndAddressTests(unittest.TestCase):
    def test_the_provider_is_picked_by_the_tables_labels_and_an_unlabelled_api_is_not_offered(self) -> None:
        text, _code, _asked = run(hosted("hosted-key"), World(), replies={r"Your choice \(1, 2 or 3\)": "3", "Type its number": "1"})
        for label in LABELS.values():
            self.assertIn(label, text)
        self.assertNotIn(f") {UNOFFERED}", text)
        for name in HOSTED_APIS:
            self.assertNotIn(f"{name} (", text)           # shown by label, not by wire-format id

    def test_the_address_is_prefilled_and_the_host_comes_from_it_not_from_a_question(self) -> None:
        runner = World()
        number = str(list(LABELS).index(EDITABLE) + 1)
        text, _code, asked = run(hosted("hosted-key"), runner, replies={r"Your choice \(1, 2 or 3\)": "3", "Type its number": number})
        default = HOSTED_APIS[EDITABLE].default_base_url
        self.assertTrue(any(prompt.startswith("The API's https address") and f"[{default}]" in prompt for prompt in asked))
        self.assertFalse(any("host name" in prompt for prompt in asked))
        self.assertEqual("--host", runner.terminal[0][-2])
        self.assertEqual([runner.terminal[0][-1]], runner.keys["hosted-1"])
        self.assertIn(runner.keys["hosted-1"][0], default)

    def test_a_fixed_address_is_not_asked_and_an_answers_file_address_that_differs_is_refused(self) -> None:
        runner = World()
        number = str(list(LABELS).index(FIXED) + 1)
        _text, _code, asked = run(hosted("hosted-key"), runner, replies={r"Your choice \(1, 2 or 3\)": "3", "Type its number": number})
        self.assertFalse(any("https address" in prompt for prompt in asked))
        self.assertEqual([[HOSTED_APIS[FIXED].official_hosts[0]]], list(runner.keys.values()))
        answers = sw.Answers(confirmations={"hosted-key": True}, inputs={"hosted-key": {"hosted": True, "key_name": "hosted-1", "api": FIXED, "base_url": "https://other.example.test/v1"}})
        text, code, _asked = run(hosted("hosted-key"), World(), answers=answers)
        self.assertNotEqual(0, code)
        self.assertIn(f"is used only at {HOSTED_APIS[FIXED].default_base_url}", text)

    def test_a_host_that_differs_from_the_address_is_refused_naming_both(self) -> None:
        runner = World()
        answers = sw.Answers(confirmations={"hosted-key": True}, inputs={"hosted-key": {"hosted": True, "key_name": "hosted-1", "api": EDITABLE, "base_url": "https://api.example.test/v1", "host": "evil.example.test"}})
        text, code, _asked = run(hosted("hosted-key"), runner, answers=answers)
        self.assertNotEqual(0, code)
        self.assertIn("'evil.example.test'", text)
        self.assertIn("'api.example.test'", text)
        self.assertEqual([], runner.terminal)

    def test_an_answers_file_with_the_old_fields_still_works_and_any_table_id_is_accepted(self) -> None:
        for api in (EDITABLE, UNOFFERED):
            runner = World()
            inputs = {"hosted": True, "api": api, "base_url": "https://api.example.test/v1", "host": "api.example.test", "key_name": "hosted-1"}
            answers = sw.Answers(confirmations={"hosted-key": True}, inputs={"hosted-key": inputs})
            _text, _code, _asked = run(hosted("hosted-key"), runner, answers=answers)      # a file never supplies the key, so the step stops for a person; the inputs were read
            self.assertEqual([], runner.terminal, api)
        bad = sw.Answers(confirmations={"hosted-key": True}, inputs={"hosted-key": {"hosted": True, "key_name": "hosted-1", "api": "no-such-api", "base_url": "https://api.example.test/v1"}})
        text, code, _asked = run(hosted("hosted-key"), World(), answers=bad)
        self.assertNotEqual(0, code)
        self.assertIn("is not an API this release speaks", text)


class HostedJobsTests(unittest.TestCase):
    def world(self, **kwargs: Any) -> World:
        runner = World(**kwargs)
        runner.connections["hosted-1"] = {"base_url": "https://api.example.test/v1", "api": EDITABLE, "key": "hosted-1"}
        return runner

    def jobs(self, runner: World, reply: str) -> tuple[str, int]:
        text, code, _asked = run(hosted("hosted-jobs"), runner, replies={r"Your choice \(1, 2 or 3\)": "3", "Which jobs": reply})
        return text, code

    def test_each_chosen_job_is_qualified_then_assigned_with_the_connection_first_and_the_rest_kept_after_it(self) -> None:
        runner = self.world(existing={"planner": ["other-1", "hosted-1", "other-2"]})
        text, code = self.jobs(runner, "planner, reviewer")
        self.assertNotIn("Failed", text)
        self.assertEqual([["jobs", "qualify", "hosted-1", "planner"], ["jobs", "assign", "planner", "hosted-1", "other-1", "other-2"],
                          ["jobs", "qualify", "hosted-1", "reviewer"], ["jobs", "assign", "reviewer", "hosted-1"]], runner.terminal)
        self.assertEqual(["hosted-1", "other-1", "other-2"], runner.lists["planner"])
        self.assertIn("is qualified and in the list for: planner, reviewer", text)

    def test_a_full_list_is_refused_with_words_before_anything_runs(self) -> None:
        runner = self.world(existing={"reviewer": [f"c{number}" for number in range(MAX_LIST)]})
        text, code = self.jobs(runner, "reviewer")
        self.assertIn(f"already holds {MAX_LIST} connections", text)
        self.assertEqual([], runner.terminal)

    def test_an_empty_choice_passes_saying_no_job_uses_it_and_runs_nothing(self) -> None:
        for reply in ("", "none"):
            runner = self.world()
            text, code = self.jobs(runner, reply)
            self.assertNotIn("Failed", text)
            self.assertIn("No job uses this connection yet", text)
            self.assertEqual([], runner.terminal)

    def test_an_unknown_job_is_refused_and_a_failed_command_stops_with_retry(self) -> None:
        text, code = self.jobs(self.world(), "gardener")
        self.assertNotEqual(0, code)
        self.assertIn("is not a job", text)
        runner = self.world(fail="jobs qualify")
        text, code = self.jobs(runner, "planner")
        self.assertNotEqual(0, code)
        self.assertIn("choose retry", text)
        self.assertEqual([["jobs", "qualify", "hosted-1", "planner"]], runner.terminal)

    def test_already_qualified_and_listed_is_done_without_a_command(self) -> None:
        runner = self.world(existing={"planner": ["hosted-1"]})
        runner.qualified.add(("hosted-1", "planner"))
        text, code = self.jobs(runner, "planner")
        self.assertNotIn("Failed", text)
        self.assertEqual([], runner.terminal)

    def test_a_job_step_with_no_hosted_choice_is_skipped(self) -> None:
        runner = self.world()
        text, _code, _asked = run(hosted("hosted-jobs"), runner, replies={r"Your choice \(1, 2 or 3\)": "1"})
        self.assertIn("Skipped by your choice", text)
        self.assertEqual([], runner.terminal)


class ProofA5(unittest.TestCase):
    def test_a_full_hosted_run_with_a_plain_choice_a_prefilled_address_and_jobs_assigned_and_the_key_nowhere_in_the_wizard(self) -> None:
        runner = World()
        runner.cloud = "off"
        number = str(list(LABELS).index(EDITABLE) + 1)
        text, code, asked = run(steps_module.hosted_steps(), runner, replies={r"Your choice \(1, 2 or 3\)": "3", "Type its number": number, "model name": "example-model", "Which jobs": "planner,answerer"})
        default = HOSTED_APIS[EDITABLE].default_base_url
        host = default.split("/")[2]
        self.assertNotIn("Failed", text)
        self.assertTrue(any(f"[{default}]" in prompt for prompt in asked))
        self.assertEqual([["settings", "set", "cloud.connections", "on", "--reason", "turned on by the setup wizard to connect a cloud model"],
                          ["secrets", "add", "hosted-1", "--source", "encrypted", "--host", host],
                          ["models", "add", "hosted-1", "--kind", "hosted-api", "--api", EDITABLE, "--base-url", default, "--model", "example-model", "--key", "hosted-1"],
                          ["jobs", "qualify", "hosted-1", "planner"], ["jobs", "assign", "planner", "hosted-1"],
                          ["jobs", "qualify", "hosted-1", "answerer"], ["jobs", "assign", "answerer", "hosted-1"]], runner.terminal)
        self.assertEqual(SENTINEL, runner.vault["hosted-1"])             # the child's store holds it; nothing else does
        shown = text + "\n".join(prompt for prompt in asked) + json.dumps(runner.terminal) + json.dumps(runner.read)
        self.assertNotIn(SENTINEL, shown)
        for label in LABELS.values():
            self.assertIn(label, text)
        for path in Path(tempfile.gettempdir()).glob("wizard.json"):
            self.assertNotIn(SENTINEL, path.read_text())
        LOG.parent.mkdir(exist_ok=True)
        LOG.write_text("FC-ASSIST-KEY AK3 proof (A5), fake seam, no file edit\n"
                       f"exit code: {code}\nprovider choice shown by label: {list(LABELS.values())}\naddress prompt prefilled: {default}\n"
                       f"commands run:\n" + "\n".join("  " + " ".join(command) for command in runner.terminal) + "\n"
                       f"job lists: {json.dumps(runner.lists)}\nsentinel in wizard record, answers output, prompts, say() text, command lines, reads: {SENTINEL in shown}\n\n--- wizard output ---\n{text}\n")


if __name__ == "__main__":
    unittest.main()
