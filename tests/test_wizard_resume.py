"""R16-WIZARD-RESUME: ``setup wizard --resume`` continues at the stopped step; answered questions are not asked again, and every step's state is still checked."""
from __future__ import annotations

import dataclasses
import json
import stat
import unittest

from forgecommand import setup_wizard as sw
from tests import wizard_fakes as fakes
from tests.test_setup_wizard import WizardWorld

PREREQ = "prerequisites"
INSTALL = "install and configure"


def ask_step(world, name: str, phase: str) -> sw.Step:
    """A step that asks its question in the CHECK (as the agent-program step does) and is done when the marker holds that answer."""
    marker = world / f"done-{name}"

    def check(context: sw.StepContext) -> sw.FactResult:
        tool = str(context.value("tool", "Name of the tool"))
        done = marker.exists() and marker.read_text() == tool
        return sw.FactResult(done, f"{name} uses {tool}" if done else f"{name} is not set up for {tool} yet")

    def act(context: sw.StepContext) -> None:
        with (world / "acts.log").open("a") as handle:
            handle.write(name + "\n")
        marker.write_text(str(context.value("tool", "Name of the tool")))

    return sw.Step(name=name, title=f"Set up {name}", phase=phase, check=check, act=act)


class ResumeTests(WizardWorld):
    def steps(self) -> list[sw.Step]:
        return [fakes.simple_step(self.world, "first", PREREQ), ask_step(self.world, "tool", PREREQ),
                fakes.simple_step(self.world, "model", INSTALL, confirm="Add the example model connection at example.test."),
                fakes.simple_step(self.world, "last", INSTALL)]

    def stop_at(self, failing: str, replies: list[str]) -> sw.ResumeRecord:
        (self.world / f"fail-{failing}").write_text("")
        code, _, _ = self.scripted(self.steps(), [*replies, "3"])
        self.assertEqual(1, code)
        self.assertEqual(failing, self.record()["reached_step"])
        (self.world / f"fail-{failing}").unlink()
        return sw.read_record(self.state_root)

    def test_an_answer_given_before_the_stopped_step_is_not_asked_again(self) -> None:
        record = self.stop_at("last", ["example-tool", "yes"])
        code, out, prompts = self.scripted(self.steps(), [], resume=record)
        self.assertEqual([], prompts, "no question is asked again on a resume")
        self.assertIn("Steps 1 to 3 are checked again quietly; you continue at step 4.", out)
        self.assertIn("Steps 1 to 3 are still done.", out)
        self.assertIn("Step 4 of 4: Set up last", out)
        self.assertNotIn("Step 2 of 4", out)
        self.assertTrue((self.world / "done-last").exists())
        self.assertEqual("example-tool", (self.world / "done-tool").read_text())

    def test_a_step_that_is_no_longer_done_is_caught_and_asked_for_plainly(self) -> None:
        record = self.stop_at("last", ["example-tool", "yes"])
        (self.world / "done-first").unlink()          # the state changed after the person stopped
        code, out, prompts = self.scripted(self.steps(), [], resume=record)
        self.assertIn("This step was done when you stopped, but now first is not in place yet", out)
        self.assertIn("Step 1 of 4: Set up first", out)
        self.assertTrue((self.world / "done-first").exists(), "the step ran again")
        self.assertEqual([], prompts, "the later steps are still quiet; no question was asked")

    def test_a_plain_reason_is_said_without_the_done_when_you_stopped_lead_in(self) -> None:
        """A new Fleet just made is qualified but not active: the person never stopped at that step, so the line states the fact and nothing about stopping."""
        record = self.stop_at("last", ["example-tool", "yes"])
        (self.world / "done-first").unlink()
        steps = self.steps()
        real = steps[0].check
        reason = "The new Fleet 'new-fleet' is qualified but not active yet. The active Fleet is 'old-fleet'."

        def check(context: sw.StepContext) -> sw.FactResult:
            fact = real(context)
            return fact if fact.done else sw.FactResult(False, reason, plain=True)
        steps[0] = dataclasses.replace(steps[0], check=check)
        code, out, prompts = self.scripted(steps, [], resume=record)
        self.assertIn(reason, out)
        self.assertNotIn("done when you stopped", out)
        self.assertTrue((self.world / "done-first").exists(), "the step ran again")

    def test_a_changed_step_that_asks_offers_its_earlier_answer_as_the_default(self) -> None:
        record = self.stop_at("last", ["example-tool", "yes"])
        (self.world / "done-tool").write_text("other")          # the state no longer matches the answer
        code, out, prompts = self.scripted(self.steps(), [""], resume=record)
        self.assertIn("This step was done when you stopped, but now tool is not set up for example-tool yet", out)
        self.assertEqual(["Name of the tool [example-tool]: "], prompts[:1])
        self.assertEqual("example-tool", (self.world / "done-tool").read_text())

    def test_a_consent_is_never_reused(self) -> None:
        record = self.stop_at("last", ["example-tool", "yes"])
        (self.world / "done-model").unlink()          # the change was undone: it needs the person's yes again
        code, out, prompts = self.scripted(self.steps(), ["no"], resume=record)
        self.assertIn("This step was done when you stopped, but now model is not in place yet", out)
        self.assertEqual(1, len(prompts))
        self.assertIn("Type yes to go ahead", prompts[0])
        self.assertFalse((self.world / "done-model").exists(), "no was respected; nothing ran")

    def test_a_step_with_no_kept_answers_asks_as_before(self) -> None:
        record = self.stop_at("last", ["example-tool", "yes"])
        record.answers.clear()
        code, out, prompts = self.scripted(self.steps(), ["example-tool"], resume=record)
        self.assertEqual(["Name of the tool: "], prompts)
        self.assertIn("Step 4 of 4: Set up last", out)

    def test_the_resume_line_names_what_will_happen(self) -> None:
        record = self.stop_at("model", ["example-tool", "yes"])
        _, out, _ = self.scripted(self.steps(), ["yes"], resume=record)
        self.assertIn("Resuming. Last time you stopped at step 3 of 4. Steps 1 to 2 are checked again quietly; you continue at step 3.", out)


def word_step(world, name: str, phase: str) -> sw.Step:
    """A step that asks a shared one-word choice in the CHECK (as the cloud-model choice does) and is done when the marker holds that word."""
    marker = world / f"done-{name}"

    def ask(context: sw.StepContext, default: str) -> str:
        reply = str(context.value("path_reply", "Which path", default=default))
        context.given.pop("path_reply", None)          # as the real question does (_ask_once): the typed reply is not kept, only the choice
        return reply

    def chosen(context: sw.StepContext) -> str:
        return context.word_choice("path", ("none", "agent", "api"), lambda default: ask(context, default), default="none")

    def check(context: sw.StepContext) -> sw.FactResult:
        word = chosen(context)
        done = marker.exists() and marker.read_text() == word
        return sw.FactResult(done, f"{name} follows {word}" if done else f"{name} does not follow {word} yet")

    def act(context: sw.StepContext) -> None:
        marker.write_text(chosen(context))

    return sw.Step(name=name, title=f"Set up {name}", phase=phase, check=check, act=act)


class ResumeWordChoiceTests(WizardWorld):
    """Coordinator repair on the r16 batch: a one-word choice shared by several steps (the cloud-model path) is not asked again on a resume either."""

    def steps(self) -> list[sw.Step]:
        return [fakes.simple_step(self.world, "first", PREREQ), word_step(self.world, "pick", PREREQ), fakes.simple_step(self.world, "last", INSTALL)]

    def test_a_one_word_choice_made_before_the_stopped_step_is_not_asked_again(self) -> None:
        (self.world / "fail-last").write_text("")
        code, _, _ = self.scripted(self.steps(), ["agent", "3"])
        self.assertEqual(1, code)
        (self.world / "fail-last").unlink()
        record = sw.read_record(self.state_root)
        code, out, prompts = self.scripted(self.steps(), [], resume=record)
        self.assertEqual([], prompts, "the one-word choice is not asked again on a resume")
        self.assertIn("Steps 1 to 2 are still done.", out)
        self.assertEqual("agent", (self.world / "done-pick").read_text())


class RecordTests(WizardWorld):
    def test_the_record_keeps_answers_not_consents_and_stays_private(self) -> None:
        answers = self.answers_file({"schema_version": "1.0", "confirmations": {"model": True}, "inputs": {"install": {"target": "example.test"}}})
        self.run_wizard(fakes.fake_steps(self.world), answers=answers)
        raw = (self.state_root / sw.RECORD_NAME).read_text()
        data = json.loads(raw)
        self.assertEqual({"target": "example.test"}, data["steps"]["install"]["answers"])
        self.assertNotIn("answers", data["steps"]["model"], "a confirmation is never kept")
        self.assertEqual(0o600, stat.S_IMODE((self.state_root / sw.RECORD_NAME).stat().st_mode))
        self.assertEqual({"target": "example.test"}, sw.read_record(self.state_root).answers["install"])

    def test_an_older_record_without_answers_still_loads(self) -> None:
        sw.write_record(self.state_root, sw.ResumeRecord(reached_step="install", digests={"prereqs": "a" * 64}))
        record = sw.read_record(self.state_root)
        self.assertEqual({}, record.answers)
        self.assertEqual("install", record.reached_step)

    def test_a_malformed_answers_entry_is_refused(self) -> None:
        digest = "a" * 64
        bad = ({"input_digest": digest, "answers": "text"}, {"input_digest": digest, "answers": {"Bad Key": "x"}},
               {"input_digest": digest, "answers": {"key": ["list"]}}, {"input_digest": digest, "answers": {"key": "x" * 600}},
               {"input_digest": digest, "answers": {"key": "x"}, "extra": 1}, {"input_digest": digest, "answers": {"key": 1.5}})
        for entry in bad:
            with self.subTest(entry=entry):
                self.state_root.mkdir(exist_ok=True)
                path = self.state_root / sw.RECORD_NAME
                path.write_text(json.dumps({"schema_version": "1.0", "reached_step": "", "steps": {"prereqs": entry}}))
                path.chmod(0o600)
                with self.assertRaises(sw.WizardError):
                    sw.read_record(self.state_root)


if __name__ == "__main__":
    unittest.main()
