"""`qualification run --activate`: one command, plain y/N questions, the same controller methods the printed commands use.

Built on the deterministic RunWorld of test_qualification_run (loopback fake model server, fake telemetry, fake worker): no live root,
service or unit is touched.  The answers are scripted; the interactive-terminal check is exercised through fake stdin/stdout objects.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import unittest
from pathlib import Path
from datetime import UTC, datetime
from unittest.mock import patch

from forgecommand.config import Settings
from forgecommand.database import CURRENT_SCHEMA_VERSION, read_only_connection
from forgecommand.qualification_gate import qualified_capability, dispatch_capability_id

from forgecommand import cli, fleet_requalify as fr, operator_commands as oc, qualification_run as run, render
from forgecommand.errors import ConfigurationError
from tests import test_qualification_run as base
from tests.test_qualification_run import ENDPOINT, FLEET, RunWorld, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)


class Answers:
    def __init__(self, *answers: str) -> None:
        self.pending = list(answers)
        self.questions: list[str] = []

    def __call__(self, question: str) -> str:
        self.questions.append(question)
        return self.pending.pop(0) if self.pending else ""


class Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


class ActivateWorld(RunWorld):
    def passed(self, **request) -> tuple[dict, run.RunRequest, run.Seams]:
        status, summary = self.run_quick(request=request or None)
        self.assertEqual(0, status, summary)
        return summary, self.request(**request), self.seams()

    def offer(self, summary, request, seams, *answers: str) -> tuple[dict, Answers, list[str]]:
        ask, said = Answers(*answers), []
        return run.offer_activation(request, summary, seams, ask=ask, say=said.append), ask, said

    def gate(self, role: str) -> object:
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return qualified_capability(connection, Settings.from_root(self.root), endpoint_id=ENDPOINT, capability_id=dispatch_capability_id(Settings.from_root(self.root), ENDPOINT), role=role,
                                        now=datetime.now(UTC), min_kind="QUICK", controller_build=base.BUILD)

    def activated_fleet(self) -> str | None:
        return self.controller.active_fleet_id()


class ActivateTests(ActivateWorld):
    def test_yes_activates_in_process_with_the_plan_file_digest_and_a_plain_summary(self) -> None:
        self.import_fleet()
        summary, request, seams = self.passed()
        result, ask, said = self.offer(summary, request, seams, "y")
        self.assertEqual("ACTIVATED", result["status"], result)
        self.assertEqual([f"Activate Fleet {FLEET} now? [y/N]"], ask.questions)
        self.assertEqual(FLEET, self.activated_fleet())
        self.assertEqual(1, self.activation_events())
        self.assertTrue(self.gate("implementation").qualified)
        text = "\n".join(said)
        for needle in (FLEET, ENDPOINT, "Qualification valid until", "Profile change:", "no (deployment profile", "Controller now:", "does not pause or resume"):
            self.assertIn(needle, text)
        self.assertNotIn(summary["activation_plan"]["plan_digest"], text, "the digest is never shown for typing")
        self.assertEqual(f"activate-{summary['run_id']}", result["event_id"])

    def test_anything_but_yes_declines_and_nothing_is_confirmed_or_activated(self) -> None:
        self.import_fleet()
        for answer in ("", "n", "no", "maybe", "yep", "Y please"):
            with self.subTest(answer=answer):
                summary, request, seams = self.passed()
                result, _ask, said = self.offer(summary, request, seams, answer)
                self.assertEqual("DECLINED", result["status"])
                self.assertEqual(0, self.activation_events())
                self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) c FROM fleet_confirmation_records")[0]["c"])
                self.assertIn("What to do next", " ".join(said))

    def test_a_failed_or_partial_suite_is_never_offered(self) -> None:
        self.import_fleet()

        def lazy(worktree: Path, case) -> tuple[str, list[str]]:
            base._edit(worktree, "calc.py", lambda text: text + "# looked at it\n")
            return "SUCCESS", ["calc.py"]
        status, summary = self.run_quick(base.FakeWorker(bounded_repair=lazy))
        self.assertEqual("PARTIAL", summary["result"])
        result, ask, _said = self.offer(summary, self.request(), self.seams(), "y")
        self.assertEqual("NOT_OFFERED", result["status"])
        self.assertEqual([], ask.questions)
        self.assertEqual(0, self.activation_events())

    def test_a_run_restricted_to_some_roles_does_not_offer_activation(self) -> None:
        self.import_fleet()
        summary, request, seams = self.passed(roles=["implementation"])
        result, ask, _said = self.offer(summary, request, seams, "y")
        self.assertEqual("NOT_OFFERED", result["status"])
        self.assertEqual("NOT_PLANNED", summary["activation_plan"]["status"])
        self.assertIn("could not take work", result["reason"])  # F-053: the plan was refused, and the reason says why
        self.assertEqual([], ask.questions)

    def test_a_profile_change_asks_a_second_separate_question_naming_both_profiles(self) -> None:
        old, _notes = base.run.draft_fleet_manifest(self.settings, fleet_id="fleet-old", deployment_profile_id="profile-old", endpoint_ids=[ENDPOINT])
        self.import_fleet(old)
        summary, request, seams = self.passed(fleet_id="fleet-old")
        self.assertEqual("ACTIVATED", self.offer(summary, request, seams, "y")[0]["status"])
        self.import_fleet(self.draft())
        summary, request, seams = self.passed()
        # Yes to the first question, no to the second: nothing is confirmed.
        result, ask, said = self.offer(summary, request, seams, "y", "n")
        self.assertEqual("DECLINED", result["status"])
        self.assertEqual(2, len(ask.questions))
        self.assertIn("'profile-old'", ask.questions[1])
        self.assertIn("'profile-one'", ask.questions[1])
        self.assertIn("PROFILE_CHANGE", "\n".join(said))
        self.assertEqual("fleet-old", self.activated_fleet())
        # Yes to both: both confirmations are recorded and the new Fleet is active.
        summary, request, seams = self.passed()
        result, ask, _said = self.offer(summary, request, seams, "yes", "yes")
        self.assertEqual("ACTIVATED", result["status"], result)
        self.assertEqual(["FLEET_ACTIVATION", "PROFILE_CHANGE"], result["confirmations"])
        self.assertEqual(FLEET, self.activated_fleet())

    def test_a_controller_refusal_surfaces_plainly_and_activates_nothing(self) -> None:
        self.import_fleet()
        summary, request, seams = self.passed()
        with patch.object(self.controller, "activate_fleet", side_effect=ConfigurationError("activation plan is stale")):
            result, _ask, said = self.offer(summary, request, seams, "y")
        self.assertEqual("REFUSED", result["status"])
        self.assertIn("activation plan is stale", result["reason"])
        self.assertIn("Not activated", "\n".join(said))
        self.assertEqual(0, self.activation_events())

    def test_a_plan_file_that_is_not_the_private_one_the_run_wrote_is_refused(self) -> None:
        self.import_fleet()
        summary, request, seams = self.passed()
        plan_path = Path(summary["activation_plan"]["path"])
        os.chmod(plan_path, 0o644)
        result, ask, _said = self.offer(summary, request, seams, "y")
        self.assertEqual("REFUSED", result["status"])
        self.assertEqual([], ask.questions)
        os.chmod(plan_path, 0o600)
        plan = json.loads(plan_path.read_text())
        plan["plan_digest"] = "0" * 64
        plan_path.write_text(json.dumps(plan))
        os.chmod(plan_path, 0o600)
        result, ask, _said = self.offer(summary, request, seams, "y")
        self.assertEqual("REFUSED", result["status"])
        self.assertEqual(0, self.activation_events())


class ActivationWordsTests(ActivateWorld):
    """The activation words report the pause and drain switches that were read, and no printed command is cut."""

    def switch(self, key: str, on: bool) -> None:
        self.controller.set_switch(key, on, actor=base.ACTOR, reason="test setup")

    def activate(self) -> tuple[dict, str]:
        self.import_fleet()
        summary, request, seams = self.passed()
        result, _ask, said = self.offer(summary, request, seams, "y")
        self.assertEqual("ACTIVATED", result["status"], result)
        return result, "\n".join(said)

    def test_a_controller_that_is_not_paused_or_drained_has_nothing_to_resume(self) -> None:
        for key in ("paused", "workers_drain"):
            self.switch(key, False)
        result, text = self.activate()
        self.assertIn("there is nothing to resume", text)
        self.assertNotIn("stays paused", text)
        self.assertEqual([], result["next"])
        self.assertIn("there is nothing to resume", result["controller_words"])

    def test_a_paused_controller_gets_only_the_resume_command(self) -> None:
        self.switch("paused", True)
        self.switch("workers_drain", False)
        result, text = self.activate()
        command = f"forgecommand --root {shlex.quote(str(self.root))} resume`"
        self.assertIn("The controller is paused; its workers are not drained.", text)
        self.assertIn(command, text)
        self.assertIn(command, " ".join(result["next"]))
        self.assertNotIn("workers resume", text)

    def test_each_switch_that_is_on_names_only_its_own_command(self) -> None:
        prefix = f"forgecommand --root {shlex.quote(str(self.root))}"
        cases = ((False, True, False, ["workers resume`"]), (True, True, False, [f"{prefix} resume`", "workers resume`"]), (False, False, True, ["clear-emergency-stop --reason"]))
        for paused, drained, stop, wanted in cases:
            with self.subTest(paused=paused, drained=drained, stop=stop):
                for key, on in (("paused", paused), ("workers_drain", drained), ("emergency_stop", stop)):
                    self.switch(key, on)
                report = run.controller_state_report(self.controller, self.root)
                joined = " ".join(report["next"])
                self.assertEqual(len(wanted), len(report["next"]), report)
                for needle in wanted:
                    self.assertIn(needle, joined)
                self.assertNotIn("nothing to resume", report["controller_words"])

    def test_a_state_that_cannot_be_read_is_said_so(self) -> None:
        with patch.object(self.controller.db, "query", side_effect=ConfigurationError("locked")):
            report = run.controller_state_report(self.controller, self.root)
        self.assertIn("could not be read", report["controller_words"])
        self.assertIn(f"forgecommand --root {shlex.quote(str(self.root))} status`", " ".join(report["next"]))
        self.assertNotIn("resume`", " ".join(report["next"]))

    def test_the_reason_there_is_no_activation_plan_keeps_every_command_whole(self) -> None:
        self.import_fleet()

        def lazy(worktree: Path, case) -> tuple[str, list[str]]:
            target = worktree / "calc.py"
            target.write_text(target.read_text(encoding="utf-8") + "# looked at it\n", encoding="utf-8")
            return "SUCCESS", ["calc.py"]
        _status, summary = self.run_quick(base.FakeWorker(bounded_repair=lazy))
        plan = summary["activation_plan"]
        self.assertEqual("NOT_PLANNED", plan["status"], summary)
        whole = f"`{oc.requalify_fleet_command()}`"
        self.assertIn(whole, plan["reason"])
        self.assertIn(whole, " ".join(summary["next"]))
        offered, _ask, _said = self.offer(summary, self.request(), self.seams(), "y")
        self.assertIn(whole, offered["reason"])
        summary["activation"] = offered
        self.assertIn(whole, render.render(("qualification", "run"), summary))

    def test_a_shortened_text_never_ends_inside_a_command(self) -> None:
        command = "`forgecommand qualification run --endpoint example-endpoint --service-unit example.service`"
        text = f"First sentence. Run {command} and then {command}, then stop. Last sentence."
        for limit in range(60, len(text) + 1):
            short = oc.bounded_words(text, limit)
            self.assertLessEqual(len(short), limit)
            self.assertEqual(0, short.count("`") % 2, short)
            self.assertEqual(short.count("`") // 2, short.count(command), short)
        self.assertEqual(text, oc.bounded_words(text, len(text)))

    def test_the_dashboard_retry_refusal_keeps_the_commands_whole(self) -> None:
        command = f"`{oc.requalify_fleet_command()}`"
        reason = "Fleet example was not activated because a model could not take work. " + "Qualify it (" + " and ".join([command] * 4) + "), then activate."

        class Planner:
            def plan_fleet_activation(self, **_kwargs):
                raise ConfigurationError(reason)
        with self.assertRaises(fr.RequalifyRefused) as caught:
            vars(fr.FleetRequalifier)["_retry_plan"](fr.FleetRequalifier, Planner(), {"job_id": "job-1", "fleet_id": FLEET}, "head-1")
        self.assertIn(reason, str(caught.exception))

    def test_the_requalify_result_does_not_claim_work_was_allowed_when_a_pause_stayed(self) -> None:
        message = "Fleet example is active with the new qualification. New work stays paused."
        for status in ("ACTIVATED", "DECLINED"):
            with self.subTest(status):
                text = render.render(("qualification", "requalify-fleet"), {"job": {"job_id": "job-1", "fleet_id": FLEET, "state_words": "Done", "message": message}, "activation": {"status": status}})
                self.assertIn("New work stays paused", text)
                self.assertNotIn("allowed again", text)


class CliTests(ActivateWorld):
    def argv(self, *extra: str) -> list[str]:
        return ["--root", str(self.root), "qualification", "run", "--endpoint", ENDPOINT, "--fleet-id", FLEET, "--service-unit", "model-server.service",
                "--actor", base.ACTOR, "--reason", "quick requalification", *extra]

    def run_cli(self, argv: list[str], *, tty: bool, answers: tuple[str, ...] = ()) -> tuple[int, dict | None, str]:
        out, err = (Tty() if tty else io.StringIO()), io.StringIO()
        ask = Answers(*answers)
        seams = self.seams()
        real_execute, real_offer = run.execute, run.offer_activation
        with patch("sys.stdout", out), patch("sys.stderr", err), patch("sys.stdin", Tty() if tty else io.StringIO()), \
                patch.object(run, "execute", lambda request, _seams=None: real_execute(request, seams)), \
                patch.object(run, "offer_activation", lambda request, summary, _seams=None, **kw: real_offer(request, summary, seams, ask=ask, say=lambda line: print(line, file=err))):
            status = cli.main(argv)
        text = out.getvalue()
        try:
            body = json.loads(text[text.index("{"):]) if "{" in text else None
        except json.JSONDecodeError:
            body = None
        return status, body, err.getvalue()

    def test_without_a_terminal_activate_is_refused_before_the_suite_runs(self) -> None:
        self.import_fleet()
        with patch.object(run, "execute", side_effect=AssertionError("the suite must not start")):
            out, err = io.StringIO(), io.StringIO()
            with patch("sys.stdout", out), patch("sys.stderr", err):
                status = cli.main(self.argv("--activate"))
        self.assertEqual(cli.EXIT_REFUSED, status)
        self.assertIn("ACTIVATE_NEEDS_TERMINAL", out.getvalue() + err.getvalue())
        self.assertIn("interactive terminal", out.getvalue() + err.getvalue())
        self.assertEqual(0, self.activation_events())

    def test_a_terminal_yes_activates_and_reports_it_in_the_json(self) -> None:
        self.import_fleet()
        status, body, _err = self.run_cli(self.argv("--activate"), tty=True, answers=("y",))
        self.assertEqual(cli.EXIT_OK, status)
        self.assertEqual("ACTIVATED", body["activation"]["status"])
        self.assertEqual([], body["next"])
        self.assertEqual(FLEET, self.activated_fleet())

    def test_a_terminal_yes_on_a_drained_controller_prints_the_workers_resume_command(self) -> None:
        self.import_fleet()
        self.controller.set_switch("workers_drain", True, actor=base.ACTOR, reason="test setup")
        status, body, err = self.run_cli(self.argv("--activate"), tty=True, answers=("y",))
        self.assertEqual(cli.EXIT_OK, status)
        self.assertEqual(1, len(body["next"]), body["next"])
        self.assertIn("workers resume`", body["next"][0])
        self.assertIn("next: " + body["next"][0], err)

    def test_a_terminal_no_exits_zero_and_keeps_the_printed_next_commands(self) -> None:
        self.import_fleet()
        status, body, err = self.run_cli(self.argv("--activate"), tty=True, answers=("n",))
        self.assertEqual(cli.EXIT_OK, status)
        self.assertEqual("DECLINED", body["activation"]["status"])
        self.assertIn("next: ", err)
        self.assertEqual(0, self.activation_events())

    def test_a_controller_refusal_exits_non_zero(self) -> None:
        self.import_fleet()
        with patch.object(self.controller, "activate_fleet", side_effect=ConfigurationError("not today")):
            status, body, err = self.run_cli(self.argv("--activate"), tty=True, answers=("y",))
        self.assertEqual(cli.EXIT_REFUSED, status)
        self.assertEqual("REFUSED", body["activation"]["status"])
        self.assertIn("next: ", err)

    def test_a_failed_suite_never_prompts_and_exits_non_zero(self) -> None:
        self.import_fleet()
        self.telemetry.restarts_after = 5  # the endpoint restarts during the run: every role fails the health policy
        status, body, _err = self.run_cli(self.argv("--activate"), tty=True, answers=("y",))
        self.assertEqual("FAIL", body["result"])
        self.assertNotEqual(cli.EXIT_OK, status)
        self.assertNotIn("activation", body or {})
        self.assertEqual(0, self.activation_events())

    def test_a_run_that_passes_only_some_roles_exits_non_zero_with_activate(self) -> None:
        """F-079: the run records what passed, but nothing was activated, so a script must not read --activate as done."""
        self.import_fleet()
        status, body, err = self.run_cli(self.argv("--activate", "--roles", "implementation"), tty=True, answers=("y",))
        self.assertEqual("NOT_OFFERED", body["activation"]["status"])
        self.assertEqual(cli.EXIT_REFUSED, status)
        self.assertIn("The Fleet was not activated", err)
        self.assertEqual(0, self.activation_events())

    def test_without_activate_the_output_is_unchanged(self) -> None:
        self.import_fleet()
        status, body, _err = self.run_cli(self.argv(), tty=False)
        self.assertEqual(cli.EXIT_OK, status)
        self.assertNotIn("activation", body)
        self.assertTrue(body["activation_plan"]["nothing_activated"])


if __name__ == "__main__":
    unittest.main()
