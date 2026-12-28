"""FC-48s2: `agent-tool activate JOB_ID` is a person's yes or no, at a terminal, for the requalify job `agent-tool qualify` left ready.  It adds no authority: the requalifier
refuses and activates.  No terminal means nothing is activated; No leaves the job waiting; qualify's note names this command and the real job id."""
from __future__ import annotations

import contextlib
import io
import json
from unittest.mock import patch

from forgecommand import cli, fleet_requalify as fr, qualification_run as qrun

from tests.test_fc48f3_candidate import CandidateWorld, RecordingRun, setUpModule  # noqa: F401  (the module's scratch databases)


class ActivateWorld(CandidateWorld):
    def qualify(self) -> str:
        """Leave a job READY_TO_ACTIVATE the way a person would: `agent-tool qualify`."""
        out, err = io.StringIO(), io.StringIO()
        self.run = RecordingRun(self)   # (the world's PASS records name the tool this run was asked to qualify)
        with patch.object(qrun, "execute", self.run), patch("forgecommand.runtime.acp.installed_omp_version", lambda _path: "example-agent/1.0"), \
                patch("forgecommand.controller.endpoint_healthy", return_value=False), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "--json", "agent-tool", "qualify"])
        self.assertEqual(0, code, out.getvalue() + err.getvalue())
        self.qualify_err = err.getvalue()
        job_id = json.loads(out.getvalue())["job_id"]
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(job_id)["state"])
        return job_id

    def run_activate(self, job_id: str, *, terminal: bool = True, answer: str | BaseException = "y", extra: tuple[str, ...] = ()) -> tuple[int, str, str, list[str]]:
        out, err, asked = io.StringIO(), io.StringIO(), []

        def ask(question: str) -> str:
            asked.append(question)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        with patch("forgecommand.controller.endpoint_healthy", return_value=False), patch("forgecommand.qualification_run.interactive_terminal", lambda: terminal), \
                patch("forgecommand.qualification_run._default_ask", ask), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "--json", "agent-tool", "activate", job_id, *extra])
        return code, out.getvalue(), err.getvalue(), asked


class ActivateCliTests(ActivateWorld):
    def test_the_parser_takes_a_job_id_an_actor_and_json_and_names_no_product(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["agent-tool", "activate", "job-1", "--actor", "someone"])
        self.assertEqual(("activate", "job-1", "someone"), (args.agent_tool_command, args.job_id, args.actor))
        self.assertIsNone(parser.parse_args(["agent-tool", "activate", "job-1"]).actor)
        shown, stray = io.StringIO(), io.StringIO()
        with self.assertRaises(SystemExit), contextlib.redirect_stdout(shown), contextlib.redirect_stderr(stray):
            parser.parse_args(["agent-tool", "activate", "--help"])
        shown = shown.getvalue()
        self.assertIn("JOB_ID", shown)
        for word in ("claude", "opus", "sonnet", "haiku", "codex", "workstation"):
            self.assertNotIn(word, shown.lower())

    def test_without_a_terminal_it_is_refused_in_words_and_nothing_is_activated(self) -> None:
        job_id = self.qualify()
        head = self.head_event()
        code, out, err, asked = self.run_activate(job_id, terminal=False)
        self.assertEqual(1, code, out + err)
        self.assertEqual([], asked, "no question is asked without a person")
        self.assertIn("ACTIVATE_NEEDS_TERMINAL", out + err)
        self.assertIn("run `forgecommand agent-tool activate JOB_ID` again from a terminal", out + err)
        self.assertIn("dashboard", out + err)
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(job_id)["state"])
        self.assertEqual(head, self.head_event())

    def test_yes_activates_the_job_and_says_what_it_showed_first(self) -> None:
        job_id = self.qualify()
        head = self.head_event()
        code, out, err, asked = self.run_activate(job_id)
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("ACTIVATED", fr.ACTIVATED, job_id), (result["status"], result["state"], result["job_id"]))
        self.assertEqual(fr.ACTIVATED, self.job(job_id)["state"])
        self.assertNotEqual(head, self.head_event(), "the Fleet's activation was recorded")
        self.assertEqual([f"Activate Fleet {result['fleet_id']} with this agent tool now? [y/N]"], asked)
        shown = self.job(job_id)["endpoints"][0]["agent_tool"]
        self.assertIn(f"candidate for {self.job(job_id)['endpoints'][0]['endpoint_id']} on {shown['machine']}: {shown['adapter_id']} {shown['version']} {shown['sha256']} ({shown['requested']})", err)
        self.assertIn("passed (", err)
        self.assertIn("can be activated until", err)

    def test_the_activation_event_names_its_real_type_and_fleet_and_the_plain_block_has_no_none(self) -> None:
        from forgecommand import render
        job_id = self.qualify()
        code, out, err, _asked = self.run_activate(job_id)
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        row = self.controller.db.query("SELECT event_type,fleet_id FROM fleet_activation_events WHERE event_id=?", (result["event_id"],))[0]
        self.assertEqual({"event_id": result["event_id"], "event_type": row["event_type"], "fleet_id": row["fleet_id"]}, result["activation_event"])
        self.assertEqual(("ACTIVATED", result["fleet_id"]), (row["event_type"], row["fleet_id"]))
        text = render.render(("agent-tool", "activate"), result)
        self.assertIn("Event type: ACTIVATED", text)
        self.assertIn(f"Fleet: {result['fleet_id']}", text)
        self.assertNotIn("none", text.lower().replace("nothing", ""))

    def test_a_field_that_cannot_be_read_is_left_out_not_shown_as_none(self) -> None:
        facts = fr._activation_event_facts(self.controller, {"event_id": "no-such-event"}, "unused")
        self.assertEqual({"event_id": "no-such-event"}, facts)

    def test_no_changes_nothing_and_leaves_the_job_waiting_not_cancelled(self) -> None:
        job_id = self.qualify()
        head = self.head_event()
        for answer in ("n", "", "maybe"):
            code, out, err, _asked = self.run_activate(job_id, answer=answer)
            self.assertEqual(0, code, out + err)
            result = json.loads(out)
            self.assertEqual(("NOT_ACTIVATED", fr.READY_TO_ACTIVATE), (result["status"], result["state"]))
            self.assertIn("stays waiting until", result["message"])
            self.assertIn("dashboard", result["message"])
            self.assertIn(f"; run `forgecommand agent-tool activate {job_id}` again", result["message"])      # (row 79: the space after the time stays)
            self.assertEqual(fr.READY_TO_ACTIVATE, self.job(job_id)["state"], "still waiting, not declined or cancelled")
            self.assertEqual(head, self.head_event())

    def test_ctrl_c_at_the_question_activates_nothing(self) -> None:
        job_id = self.qualify()
        head = self.head_event()
        code, out, err, _asked = self.run_activate(job_id, answer=KeyboardInterrupt())
        self.assertEqual(1, code, out + err)
        self.assertIn("ACTIVATE_INTERRUPTED", out + err)
        self.assertIn("nothing was activated", out + err)
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(job_id)["state"])
        self.assertEqual(head, self.head_event())

    def test_a_job_that_is_not_ready_is_refused_by_the_requalifier_and_not_asked_about(self) -> None:
        job_id = self.qualify()
        self.requalifier().cancel("local:uid:1000", job_id)    # declined: no longer waiting
        self.assertEqual(fr.DECLINED, self.job(job_id)["state"])
        head = self.head_event()
        code, out, err, asked = self.run_activate(job_id)
        self.assertEqual(1, code, out + err)
        self.assertEqual([], asked)
        self.assertIn("REQUALIFY_NOT_READY", out + err)
        self.assertIn("Nothing was activated", out + err)
        self.assertEqual(fr.DECLINED, self.job(job_id)["state"])
        self.assertEqual(head, self.head_event())

    def test_an_unknown_job_is_refused_in_words(self) -> None:
        head = self.head_event()
        code, out, err, asked = self.run_activate("no-such-job")
        self.assertEqual(1, code, out + err)
        self.assertEqual([], asked)
        self.assertIn("REQUALIFY_JOB_UNKNOWN", out + err)
        self.assertIn("no-such-job", out + err)
        self.assertEqual(head, self.head_event())

    def test_a_plan_that_needs_the_workstation_is_refused_with_the_requalifiers_words(self) -> None:
        job_id = self.qualify()
        with self.controller.db.transaction() as connection:
            row = connection.execute("SELECT plan_json FROM fleet_requalify_jobs WHERE job_id=?", (job_id,)).fetchone()
            bundle = json.loads(row["plan_json"])
            bundle["needs_workstation"] = "Activating this Fleet also needs a confirmation given at the workstation."
            connection.execute("UPDATE fleet_requalify_jobs SET plan_json=? WHERE job_id=?", (json.dumps(bundle, sort_keys=True), job_id))
        head = self.head_event()
        code, out, err, asked = self.run_activate(job_id)
        self.assertEqual(1, code, out + err)
        self.assertEqual([], asked)
        self.assertIn("REQUALIFY_NEEDS_WORKSTATION", out + err)
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(job_id)["state"])
        self.assertEqual(head, self.head_event())


class QualifyNoteTests(ActivateWorld):
    def test_qualifys_note_names_the_activate_command_with_the_real_job_id_and_the_dashboard(self) -> None:
        job_id = self.qualify()
        self.assertIn(f"`forgecommand agent-tool activate {job_id}`", self.qualify_err)
        self.assertIn("dashboard", self.qualify_err)
        self.assertIn("A person must say yes", self.qualify_err)
        self.assertIn("unchanged", self.qualify_err)
