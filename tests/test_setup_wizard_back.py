"""R18-WIZARD-BACK: ``back`` works at every question of a step, a connection can be left alone or removed when no job uses it, an edit offers the kind's
effort levels with the current value as the default, and a job list entry that this run requalifies is never dropped by default."""
from __future__ import annotations

import inspect
import io
import re
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from forgecommand import job_qualification
from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from forgecommand.adapter_builtins import TOOL_KINDS
from forgecommand.qualification_gate import QUALIFICATION_CONTROLLER_BUILD_MISMATCH, explain
from tests.test_setup_wizard_assistant import SignedInRunner, fake_tool_folder
from tests.test_setup_wizard_models import outcome

BACK_LINE = "Type back at any question to start this step again."
KIND = "codex-cli"
KEEP = "Keep it, change its model or effort"
EDIT = "What to edit"
BUILD_STALE = f"it has no valid qualification for the 'planning' role ({explain(QUALIFICATION_CONTROLLER_BUILD_MISMATCH)}). Requalify the Fleet"


class Runner(SignedInRunner):
    """The signed-in tool controller, with edit and remove, one declared model server in an active Fleet, and job list entries given as the controller gives them."""

    def __init__(self, tools: str = "") -> None:
        super().__init__(tools)
        self.cloud = "on"
        self.entries: dict[str, list[dict[str, Any]]] | None = None
        self.active: str | None = "fleet-1"
        self.retired: list[str] = []

    def capture(self, args: Sequence[str], **kwargs: Any) -> sw.CommandOutcome:
        command = list(args)
        if command[:3] == ["setup", "endpoint", "list"]:
            self.reads.append(command)
            return outcome(0, {"endpoints": [{"endpoint_id": "model-server-1", "primary": True, "url": "http://127.0.0.1:8081", "model_roles": ["implementation", "planner"]}],
                               "retired_endpoints": [{"endpoint_id": name} for name in self.retired]})
        if command[:2] == ["fleet", "list"]:
            self.reads.append(command)
            return outcome(0, {"active_fleet_id": self.active, "fleets": [{"fleet_id": "fleet-1", "manifest_digest": "a" * 64}]})
        if command[:2] == ["fleet", "status"]:
            self.reads.append(command)
            return outcome(0, {"deployment_profile_id": "model-server-1", "capabilities": {"omp-acp:model-server-1": {"endpoint_id": "model-server-1"}}})
        if command[:2] == ["jobs", "show"] and self.entries is not None:
            self.reads.append(command)
            return outcome(0, {"jobs": [{"job": job, "entries": [dict(item) for item in items]} for job, items in self.entries.items()]})
        return super().capture(args, **kwargs)

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        command = list(args)
        if command[:2] == ["jobs", "qualify"] and self.entries is not None:
            for item in self.entries.get(command[3], []):
                if item["connection_id"] == command[2]:
                    item.update(state="QUALIFIED", usable=True)
        if command[:2] == ["models", "edit"]:
            self.terminal.append(command)
            self.connections[command[2]][command[3][2:]] = None if command[4] == "none" else command[4]
            return outcome(0)
        if command[:2] == ["models", "remove"]:
            self.terminal.append(command)
            del self.connections[command[2]]
            return outcome(0)
        if command[:2] == ["jobs", "assign"] and self.entries is not None:
            self.terminal.append(command)
            held = {item["connection_id"]: item for item in self.entries.get(command[2], [])}
            self.entries[command[2]] = [held.get(name, {"connection_id": name, "state": "QUALIFIED", "usable": True}) for name in command[3:]]
            return outcome(0)
        return super().passthrough(args)


class Harness(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.tools = fake_tool_folder(self.root)

    def run_steps(self, steps: Sequence[sw.Step], runner: sw.CommandRunner, replies: list[str], answers: sw.Answers | None = None) -> tuple[int, str, list[str]]:
        out = io.StringIO()
        lines = iter(replies)
        asked: list[str] = []

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            reply = next(lines, None)
            if reply is None:
                raise EOFError
            out.write(prompt + reply + "\n")
            return reply
        session = sw.Session(steps=list(steps), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root / "state", runner=runner, answers=answers,
                             interactive=answers is None, read_line=read_line)
        return sw.run_wizard(session), out.getvalue(), asked

    def agent(self, *, used: bool = True, second: bool = False) -> Runner:
        runner = Runner(self.tools)
        runner.connections["assistant-1"] = {"kind": KIND, "model": "example-model", "effort": "high", "label": "assistant-1"}
        if second:
            runner.connections["assistant-2"] = {"kind": KIND, "model": "example-model", "effort": None, "label": "assistant-2"}
        runner.jobs = {"planner": ["assistant-1"] if used else []}
        return runner

    def connection_step(self) -> Sequence[sw.Step]:
        return steps_module.assistant_steps()[:1]

    def edits(self, runner: Runner) -> list[list[str]]:
        return [command for command in runner.terminal if command[:2] == ["models", "edit"]]


class BackTests(Harness):
    def test_back_at_keep_change_add_starts_the_step_again(self) -> None:
        runner = self.agent()
        _code, text, asked = self.run_steps(self.connection_step(), runner, ["2", "back", "", "", ""])
        self.assertNotIn("Please type keep, change or add.", text)
        self.assertIn("Going back", text)
        self.assertEqual(2, sum(KEEP in prompt for prompt in asked), asked)
        self.assertEqual([], runner.terminal)

    def test_back_at_the_edit_question_starts_again_with_the_earlier_answer_as_default(self) -> None:
        runner = self.agent()
        _code, text, asked = self.run_steps(self.connection_step(), runner, ["2", "change", "back", "keep", ""])
        self.assertNotIn("Please type label, model", text)
        self.assertIn("Going back", text)
        self.assertTrue(any(KEEP in prompt and "[change]" in prompt for prompt in asked), asked)
        self.assertEqual([], runner.terminal)

    def test_back_after_the_field_keeps_it_as_the_default_and_edits_nothing(self) -> None:
        runner = self.agent()
        _code, _text, asked = self.run_steps(self.connection_step(), runner, ["2", "change", "effort", "back", "", "", "", ""])
        self.assertTrue(any(prompt.startswith(EDIT) and "[effort]" in prompt for prompt in asked), asked)
        self.assertEqual([], self.edits(runner))

    def test_back_at_the_engine_keep_or_change_question(self) -> None:
        step = sw.Step(name="k", title="Found", phase="models", check=lambda _c: sw.FactResult(True, "x is there"), act=lambda _c: None, keep_or_change=("k",))
        _code, text, asked = self.run_steps([step], Runner(), ["back", ""])
        self.assertEqual(2, len(asked), text)
        self.assertIn("Going back", text)

    def test_back_at_a_question_of_a_check_and_at_a_plan_yes(self) -> None:
        done: list[str] = []

        def check(context: sw.StepContext) -> sw.FactResult:
            context.value("first", "First")
            return sw.FactResult(bool(done), "not yet")

        def act(context: sw.StepContext) -> None:
            if context.confirm_plan("Go?"):
                done.append(str(context.value("first", "First")))
        step = sw.Step(name="c", title="Check asks", phase="models", check=check, act=act)
        _code, text, asked = self.run_steps([step], Runner(), ["one", "back", "", "yes"])
        self.assertEqual(["First: ", "Go? Type yes to apply it, or no to stop: ", "First [one]: ", "Go? Type yes to apply it, or no to stop: "], asked, text)
        self.assertEqual(["one"], done)

    def test_back_at_a_name_change_undoes_the_new_name_and_offers_it_again(self) -> None:
        seen: list[str] = []

        def act(context: sw.StepContext) -> None:
            if not seen:
                context.set_name("fleet_id", "fleet-2")
                seen.append("set")
            else:
                seen.append(str(context.explicit("fleet_id")))
                seen.append(context.reused("fleet_id", "fleet-1"))
            context.value("more", "More")
        step = sw.Step(name="n", title="Names", phase="models", check=lambda _c: sw.FactResult(len(seen) > 1, "x"), act=act)
        self.run_steps([step], Runner(), ["back", "x"])
        self.assertEqual(["set", "None", "fleet-2"], seen)

    def test_the_header_says_back_at_a_terminal_and_not_with_an_answers_file(self) -> None:
        _code, text, _asked = self.run_steps(self.connection_step(), self.agent(), ["2", "", ""])
        self.assertIn(f"Phase: Model connections\n{BACK_LINE}\n" if "Phase: Model connections" in text else BACK_LINE, text)
        _code, text, _asked = self.run_steps(self.connection_step(), self.agent(), [], sw.Answers(confirmations={}, inputs={}))
        self.assertNotIn(BACK_LINE, text)

    def test_input_ending_after_back_stops_the_run(self) -> None:
        code, text, _asked = self.run_steps(self.connection_step(), self.agent(), ["2", "back"])
        self.assertNotEqual(0, code, text)
        self.assertIn("--resume", text)


class EditAndRemoveTests(Harness):
    def test_the_edit_question_offers_nothing_and_enter_changes_nothing(self) -> None:
        runner = self.agent()
        _code, text, asked = self.run_steps(self.connection_step(), runner, ["2", "change", "", ""])
        self.assertIn("What to edit: label, model, effort, or nothing [nothing]: ", asked)
        self.assertIn("Nothing was changed: 'assistant-1' is kept as it is.", text)
        self.assertEqual([], runner.terminal)

    def test_the_effort_question_lists_the_kinds_levels_with_the_current_one_as_default(self) -> None:
        runner = self.agent()
        _code, text, asked = self.run_steps(self.connection_step(), runner, ["2", "change", "effort", "", ""])
        for number, name in enumerate(["none", *TOOL_KINDS[KIND].efforts], 1):
            self.assertIn(f"{number}) {name}\n", text)
        self.assertIn("The new effort (its number or name) [high]: ", asked)
        self.assertEqual([], runner.terminal, "taking the default changes nothing")

    def test_an_effort_picked_by_number_is_edited(self) -> None:
        runner = self.agent()
        self.run_steps(self.connection_step(), runner, ["2", "change", "effort", "1", ""])
        self.assertEqual([["models", "edit", "assistant-1", "--effort", "none"]], self.edits(runner))

    def test_model_and_label_show_the_current_value_and_enter_changes_nothing(self) -> None:
        for field, current in (("model", "example-model"), ("label", "assistant-1")):
            runner = self.agent()
            _code, _text, asked = self.run_steps(self.connection_step(), runner, ["2", "change", field, "", ""])
            self.assertIn(f"The new {field} [{current}]: ", asked)
            self.assertEqual([], runner.terminal)

    def test_it_says_where_jobs_are_chosen_with_the_next_steps_own_title(self) -> None:
        _code, text, _asked = self.run_steps(self.connection_step(), self.agent(), ["2", "", ""])
        title = steps_module.assistant_steps()[1].title.removesuffix(" (optional)")
        self.assertIn(f'The jobs a connection does are chosen in the next step, "{title}".', text)

    def test_a_connection_a_job_uses_is_not_offered_for_removal_and_the_line_says_why(self) -> None:
        _code, text, asked = self.run_steps(self.connection_step(), self.agent(), ["2", "remove", "", ""])
        self.assertIn("Remove is not offered for assistant-1 (used by planner)", text)
        self.assertIn("Please type keep, change or add.", text)
        self.assertFalse(any("or remove" in prompt for prompt in asked), asked)

    def test_a_connection_no_job_uses_is_removed_by_the_command_with_its_own_yes(self) -> None:
        runner = self.agent(second=True)
        _code, text, asked = self.run_steps(self.connection_step(), runner, ["2", "remove", "", ""])
        self.assertTrue(any("Type keep, change, add or remove [keep]" in prompt for prompt in asked), asked)
        self.assertEqual([["models", "remove", "assistant-2"]], runner.terminal, text)

    def test_choosing_among_unused_connections_has_a_way_out(self) -> None:
        runner = self.agent(used=False, second=True)
        _code, text, _asked = self.run_steps(self.connection_step(), runner, ["2", "remove", "", "keep", "1", ""])
        self.assertIn("3) nothing", text)
        self.assertEqual([], runner.terminal)


class JobListTests(Harness):
    def jobs_steps(self) -> Sequence[sw.Step]:
        later = [sw.Step(name=name, title=name, phase=steps_module.FLEET_PHASE, check=lambda _c: sw.FactResult(True, "done", nothing_found=True), act=lambda _c: None)
                 for name in ("qualification", "activation")]
        jobs = [step for step in steps_module.local_model_steps() if step.name == "model-jobs"]
        return (steps_module.assistant_steps()[1], *later, *jobs)

    def listed(self, entry: dict[str, Any]) -> Runner:
        runner = self.agent(used=False)
        runner.connections["local-1"] = {"kind": "local-model", "endpoint_id": "model-server-1"}
        runner.entries = {"planner": [{"usable": False, **entry}]}
        return runner

    def local(self, words: str = BUILD_STALE, state: str = "STALE_IDENTITY") -> dict[str, Any]:
        return {"connection_id": "local-1", "kind": "local-model", "cloud": False, "state": state, "words": words}

    def assigns(self, runner: Runner) -> list[list[str]]:
        return [command for command in runner.terminal if command[:2] == ["jobs", "assign"]]

    def test_a_local_entry_the_fleet_steps_requalify_is_kept_without_a_question_and_the_new_one_joins_after_them(self) -> None:
        runner = self.listed(self.local())
        original = runner.passthrough
        order: list[str] = []

        def passthrough(args: Sequence[str]) -> sw.CommandOutcome:
            order.append(" ".join(args))
            return original(args)
        runner.passthrough = passthrough  # type: ignore[method-assign]
        steps = list(self.jobs_steps())
        steps[1] = sw.Step(name="qualification", title="q", phase=steps_module.FLEET_PHASE, check=lambda _c: (order.append("fleet"), sw.FactResult(True, "done", nothing_found=True))[1], act=lambda _c: None)
        _code, text, asked = self.run_steps(steps, runner, ["2", "", "planner", "", "2"])
        self.assertFalse(any("Drop " in prompt for prompt in asked), asked)
        self.assertIn("'local-1' is kept: the steps", text)
        self.assertIn("planner: qualified, not in the list yet", text)
        self.assertEqual([["jobs", "assign", "planner", "assistant-1", "local-1"]], self.assigns(runner), text)
        self.assertLess(order.index("fleet"), order.index("jobs assign planner assistant-1 local-1"))

    def test_any_other_local_fault_is_asked_with_default_no(self) -> None:
        runner = self.listed(self.local("its latest qualification failed", "NOT_QUALIFIED"))
        _code, _text, asked = self.run_steps(self.jobs_steps()[:1], runner, ["2", "", "planner", "", "", "x"])
        self.assertTrue(any(prompt.startswith("Drop 'local-1'") and "kept unless you say yes" in prompt and prompt.endswith("[no]: ") for prompt in asked), asked)
        self.assertFalse(any("local-1" not in command for command in self.assigns(runner)), "a kept entry is never left out of a saved list")

    def test_without_the_later_fleet_steps_or_an_active_fleet_the_stale_entry_is_asked_with_default_no(self) -> None:
        for steps, active in ((self.jobs_steps()[:1], "fleet-1"), (self.jobs_steps(), None)):
            runner = self.listed(self.local())
            runner.active = active
            _code, text, asked = self.run_steps(steps, runner, ["2", "", "planner", "", "", "x"])
            self.assertTrue(any(prompt.startswith("Drop 'local-1'") and prompt.endswith("[no]: ") for prompt in asked), (asked, text))

    def test_an_answers_file_keeps_the_local_entry_unless_it_says_to_drop_it(self) -> None:
        runner = self.listed(self.local())
        answers = sw.Answers(confirmations={}, inputs={"assistant-jobs": {"cloud_model": "agent", "connection_id": "assistant-1", "jobs": "planner"}})
        _code, text, _asked = self.run_steps(self.jobs_steps(), runner, [], answers)
        self.assertNotIn("Dropped: local-1", text)
        self.assertEqual([], self.assigns(runner), text)

    def test_what_nothing_in_the_run_can_fix_is_dropped_by_default(self) -> None:
        changed = "its model, effort or the tool's version changed since it was qualified for the planning job, so it must be qualified again"
        gone = {"connection_id": "old-1", "kind": "unknown", "cloud": True, "state": "NOT_QUALIFIED", "words": "it is not a model connection any more"}
        cloud = {"connection_id": "old-1", "kind": KIND, "cloud": True, "state": "STALE_IDENTITY", "words": changed}
        retired = self.local("its model endpoint is not configured", "NOT_QUALIFIED")
        for entry in (gone, cloud, retired):
            runner = self.listed(entry)
            runner.retired = ["model-server-1"] if entry is retired else []
            _code, text, asked = self.run_steps(self.jobs_steps()[:1], runner, ["2", "", "planner", "", ""])
            self.assertTrue(any(prompt.startswith("Drop ") and "dropped unless you say no" in prompt and prompt.endswith("[yes]: ") for prompt in asked), (asked, text))
            self.assertEqual([["jobs", "assign", "planner", "assistant-1"]], self.assigns(runner), text)

    def test_the_changed_words_are_the_job_qualification_records_own(self) -> None:
        self.assertIn(getattr(steps_module, "_CHANGED_SINCE_QUALIFIED"), inspect.getsource(job_qualification.JobQualifications.status))


class PassedThroughOutputTests(Harness):
    def child(self, lines: Sequence[tuple[str, bool | None]]) -> str:
        out = io.StringIO()
        session = sw.Session(steps=[], look=sw.Look(styled=True), out=out, err=io.StringIO(), state_root=self.root / "state", runner=Runner(), interactive=True)
        session.framed = True
        for line, open_row in lines:
            session.show_child(line, open_row)
        return out.getvalue()

    def test_a_childs_escape_sequences_are_removed_whole(self) -> None:
        asked = "Qualify it now? [\x1b[1;38;5;208my\x1b[0m/N] "
        for open_row in (True, False, None):
            text = self.child([(asked + "\x1b]0;title\x07\x1b[2J\x1b[", open_row)])
            plain = re.sub(r"\x1b\[[0-9;]*m", "", text)
            self.assertIn("Qualify it now? [y/N]", plain)
            self.assertNotIn("[1;38", plain)
            self.assertNotIn("title", plain)
            self.assertNotIn("\x1b", plain, "nothing but the wizard's own colours")

    def test_the_logged_result_line_is_shown_once_in_a_step(self) -> None:
        text = self.child([("(Full result logged to first.json)", False), ("done", False), ("(Full result logged to second.json)", False)])
        self.assertEqual(1, text.count("Full result logged"))

    def test_a_list_that_is_already_as_wanted_is_not_assigned_again(self) -> None:
        runner = self.agent(used=False)
        runner.entries = {"planner": [{"connection_id": "assistant-1", "state": "NOT_QUALIFIED", "usable": False, "words": "it has not been qualified"}]}
        _code, text, _asked = self.run_steps(steps_module.assistant_steps()[1:], runner, ["2", "", "planner", "", "x"])
        self.assertEqual([["jobs", "qualify", "assistant-1", "planner"]], runner.terminal, text)
        self.assertIn("planner: done: 'assistant-1' is first in the list.", text)


if __name__ == "__main__":
    unittest.main()
