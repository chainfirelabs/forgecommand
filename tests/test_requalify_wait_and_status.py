"""Issue 232 item 2a: three small command-line pieces the upgrade wizard step builds on.

* ``qualification requalify-status`` prints the dashboard's ``GET /api/v1/fleet-requalify`` body and writes nothing (no sweep, no settle).
* ``qualification requalify-fleet --no-activate`` runs the same job, stops when it is ready without asking and without canceling, and needs no terminal.
* ``agent-tool activate JOB_ID`` words its question and its "no" without an agent tool when the job has no agent tool candidate; agent tool jobs keep their words.

Fakes and a throwaway root only: no model server, worker, service unit or network.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, fleet_requalify as fr, qualification_run as qrun

from tests.test_fc48s2_activate import ActivateWorld, setUpModule  # noqa: F401  (the module's scratch databases)
from tests.test_fleet_requalify import FakeRun, RequalifyWorld

NO_SWITCHES = {"paused": False, "workers_drain": False, "emergency_stop": False}


class NoToolWorld(RequalifyWorld):
    """An active Fleet whose record is from another build (the state after an upgrade), so a requalification is eligible and carries no agent tool candidate."""

    def setUp(self) -> None:
        super().setUp()
        self.configure_pane_transport_on_disk()
        self.active_other_build()

    def main(self, argv: list[str], *, terminal: bool, answers: list[str] | None = None, fake: FakeRun | None = None) -> tuple[int, str, str, list[str]]:
        out, err, asked = io.StringIO(), io.StringIO(), []
        self.run = fake or FakeRun(self)
        pending = list(answers or [])

        def ask(question: str) -> str:
            asked.append(question)
            return pending.pop(0) if pending else ""
        with patch("forgecommand.controller.endpoint_healthy", return_value=False), patch.object(qrun, "execute", self.run), patch("forgecommand.qualification_run._default_ask", ask), \
                patch("forgecommand.qualification_run.interactive_terminal", lambda: terminal), patch("time.sleep", lambda _seconds: None), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "--json", *argv])
        return code, out.getvalue(), err.getvalue(), asked

    def wait_for_person(self, *, terminal: bool = False) -> tuple[str, str]:
        """Run ``requalify-fleet --no-activate`` and return the job id and what it printed."""
        code, out, err, asked = self.main(["qualification", "requalify-fleet", "--no-activate", "--actor", "me", "--reason", "renew"], terminal=terminal)
        self.assertEqual(0, code, out + err)
        self.assertEqual([], asked)
        return json.loads(out)["job_id"], err

    def state_of_database(self) -> tuple[str, int, str]:
        """Everything a write could touch: the file bytes, the audit rows, the job rows."""
        path = Path(self.controller.settings.database)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        wal = Path(str(path) + "-wal")
        if wal.exists():
            digest += hashlib.sha256(wal.read_bytes()).hexdigest()
        audits = self.controller.db.query("SELECT COUNT(*) AS n FROM audit_events")[0]["n"]
        jobs = json.dumps([dict(row) for row in self.controller.db.query("SELECT * FROM fleet_requalify_jobs ORDER BY job_id")], default=str, sort_keys=True)
        return digest, audits, jobs


class RequalifyStatusTests(NoToolWorld):
    def test_the_parser_names_the_new_command_and_flag(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["qualification", "requalify-status"])
        self.assertEqual("requalify-status", args.qualification_command)
        args = parser.parse_args(["qualification", "requalify-fleet", "--actor", "a", "--reason", "r", "--no-activate"])
        self.assertTrue(args.no_activate)
        self.assertFalse(parser.parse_args(["qualification", "requalify-fleet", "--actor", "a", "--reason", "r"]).no_activate)

    def test_without_a_job_it_shows_the_eligibility_and_no_job(self) -> None:
        code, out, err, _asked = self.main(["qualification", "requalify-status"], terminal=False)
        self.assertEqual(0, code, out + err)
        body = json.loads(out)
        self.assertIsNone(body["job"])
        self.assertEqual(("BUILD_MISMATCH", True), (body["eligibility"]["code"], body["eligibility"]["eligible"]))
        self.assertEqual(self.controller.db.query("SELECT COUNT(*) AS n FROM fleet_requalify_jobs")[0]["n"], 0)

    def test_it_has_the_same_body_as_the_dashboards_answer(self) -> None:
        job_id, _err = self.wait_for_person()
        code, out, err, _asked = self.main(["qualification", "requalify-status"], terminal=False)
        self.assertEqual(0, code, out + err)
        body = json.loads(out)
        expected = fr.FleetRequalifier(lambda: self.controller, sleep=lambda _seconds: None).snapshot()
        self.assertEqual(set(expected), set(body))
        self.assertEqual(expected["eligibility"]["code"], body["eligibility"]["code"])
        self.assertEqual(expected["job"]["job_id"], body["job"]["job_id"])
        self.assertEqual(job_id, body["job"]["job_id"])

    def test_it_shows_a_job_that_is_ready_with_everything_the_wizard_needs(self) -> None:
        job_id, _err = self.wait_for_person()
        code, out, err, _asked = self.main(["qualification", "requalify-status"], terminal=False)
        self.assertEqual(0, code, out + err)
        job = json.loads(out)["job"]
        self.assertEqual((job_id, fr.READY_TO_ACTIVATE, "BUILD_MISMATCH"), (job["job_id"], job["state"], job["cause"]))
        self.assertTrue(job["state_words"] and job["message"] and job["fleet_id"])
        self.assertEqual(self.controller.db.query("SELECT plan_digest FROM fleet_requalify_jobs WHERE job_id=?", (job_id,))[0]["plan_digest"], job["ready"]["plan_digest"])
        self.assertEqual([entry["endpoint_id"] for entry in job["endpoints"]], [model["endpoint_id"] for model in job["ready"]["models"]])
        self.assertTrue(job["ready"]["expires_at"])
        self.assertEqual({"PASSED"}, {entry["state"] for entry in job["endpoints"]})
        self.assertTrue(job["can_cancel"])

    def test_it_writes_nothing_and_does_not_settle_a_job_nobody_decided_in_time(self) -> None:
        job_id, _err = self.wait_for_person()
        old = "2000-01-01T00:00:00Z"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE fleet_requalify_jobs SET updated_at=? WHERE job_id=?", (old, job_id))
        before = self.state_of_database()
        code, out, err, _asked = self.main(["qualification", "requalify-status"], terminal=False)
        self.assertEqual(0, code, out + err)
        self.assertEqual(before, self.state_of_database(), "the status command wrote to the database")
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(job_id)["state"], "a sweep would have expired it")
        self.assertEqual(fr.READY_TO_ACTIVATE, json.loads(out)["job"]["state"])

    def test_with_no_database_it_refuses_and_creates_none(self) -> None:
        with tempfile.TemporaryDirectory() as empty:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["--root", empty, "--json", "qualification", "requalify-status"])
            self.assertEqual(1, code)
            self.assertIn("nothing is claimed", out.getvalue() + err.getvalue())
            self.assertEqual([], sorted(Path(empty).iterdir()))

    def test_plain_output_reads_as_sentences(self) -> None:
        job_id, _err = self.wait_for_person()
        out, err = io.StringIO(), io.StringIO()
        with patch.dict("os.environ", {"FORGECOMMAND_OUTPUT": "plain"}), patch("forgecommand.controller.endpoint_healthy", return_value=False), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "qualification", "requalify-status"])
        self.assertEqual(0, code, out.getvalue() + err.getvalue())
        self.assertIn(f"Fleet requalification {job_id}", out.getvalue())
        self.assertIn(f"forgecommand agent-tool activate {job_id}", out.getvalue())


class NoActivateTests(NoToolWorld):
    def test_it_ends_ready_without_a_terminal_a_question_or_a_cancel(self) -> None:
        head = self.head_event()
        code, out, err, asked = self.main(["qualification", "requalify-fleet", "--no-activate", "--actor", "me", "--reason", "renew"], terminal=False)
        self.assertEqual(0, code, out + err)
        self.assertEqual([], asked)
        job = json.loads(out)
        self.assertEqual(fr.READY_TO_ACTIVATE, job["state"])
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(job["job_id"])["state"])
        self.assertIsNone(self.job(job["job_id"])["cancel_requested_at"])
        self.assertNotIn("FLEET_REQUALIFY_CANCELED", self.audit_types())
        self.assertEqual(head, self.head_event(), "nothing was activated")
        self.assertIn(f"forgecommand agent-tool activate {job['job_id']}", err)
        self.assertIn("Activate on the Fleet and qualification card", err)
        self.assertIn("nothing is switched yet", err)

    def test_at_a_terminal_it_still_asks_nothing(self) -> None:
        code, out, err, asked = self.main(["qualification", "requalify-fleet", "--no-activate", "--actor", "me", "--reason", "renew"], terminal=True, answers=["y"])
        self.assertEqual(0, code, out + err)
        self.assertEqual([], asked)
        self.assertEqual(fr.READY_TO_ACTIVATE, json.loads(out)["state"])

    def test_progress_lines_are_the_same_as_a_run_that_asks(self) -> None:
        _job_id, err = self.wait_for_person()
        self.assertIn(fr.FAILURE_NOTE, err)
        self.assertIn("passed (", err)

    def test_a_failed_model_is_still_a_refusal_and_the_job_does_not_wait(self) -> None:
        head = self.head_event()
        code, out, err, asked = self.main(["qualification", "requalify-fleet", "--no-activate", "--actor", "me", "--reason", "renew"], terminal=False,
                                          fake=FakeRun(self, fail={"implementation": "wrong answer"}))
        self.assertEqual(1, code, out + err)
        self.assertEqual([], asked)
        self.assertNotEqual(fr.READY_TO_ACTIVATE, json.loads(out)["state"])
        self.assertEqual(head, self.head_event())

    def test_without_the_flag_a_missing_terminal_is_still_refused_before_anything_runs(self) -> None:
        code, out, err, _asked = self.main(["qualification", "requalify-fleet", "--actor", "me", "--reason", "renew"], terminal=False)
        self.assertEqual(1, code)
        self.assertIn("interactive terminal", out + err)
        self.assertEqual([], self.run.requests)

    def test_the_waiting_job_can_then_be_activated_by_a_person(self) -> None:
        job_id, _err = self.wait_for_person()
        head = self.head_event()
        code, out, err, asked = self.main(["agent-tool", "activate", job_id], terminal=True, answers=["y"])
        self.assertEqual(0, code, out + err)
        self.assertEqual([f"Activate the new qualification for Fleet {self.job(job_id)['fleet_id']} now? [y/N]"], asked)
        self.assertEqual(fr.ACTIVATED, self.job(job_id)["state"])
        self.assertNotEqual(head, self.head_event())
        self.assertEqual(NO_SWITCHES, self.switches())


class ActivateWordsTests(NoToolWorld):
    def test_a_job_with_no_agent_tool_asks_about_the_qualification(self) -> None:
        job_id, _err = self.wait_for_person()
        fleet = self.job(job_id)["fleet_id"]
        code, out, err, asked = self.main(["agent-tool", "activate", job_id], terminal=True, answers=["n"])
        self.assertEqual(0, code, out + err)
        self.assertEqual([f"Activate the new qualification for Fleet {fleet} now? [y/N]"], asked)
        self.assertNotIn("candidate for", err)
        self.assertIn(f"Requalification {job_id} for Fleet {fleet} is ready", err)
        self.assertIn("passed (", err)
        result = json.loads(out)
        self.assertEqual(("NOT_ACTIVATED", fr.READY_TO_ACTIVATE), (result["status"], result["state"]))
        self.assertIn("The active Fleet is unchanged.", result["message"])
        self.assertNotIn("agent tool", result["message"])
        self.assertIn(f"run `forgecommand agent-tool activate {job_id}` again", result["message"])
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(job_id)["state"])

    def test_the_terminal_rule_stays(self) -> None:
        job_id, _err = self.wait_for_person()
        code, out, err, asked = self.main(["agent-tool", "activate", job_id], terminal=False)
        self.assertEqual(1, code)
        self.assertEqual([], asked)
        self.assertIn("ACTIVATE_NEEDS_TERMINAL", out + err)
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(job_id)["state"])


class AgentToolJobWordsTests(ActivateWorld):
    def test_an_agent_tool_job_keeps_its_question_and_its_no(self) -> None:
        job_id = self.qualify()
        fleet = self.job(job_id)["fleet_id"]
        code, out, err, asked = self.run_activate(job_id, answer="n")
        self.assertEqual(0, code, out + err)
        self.assertEqual([f"Activate Fleet {fleet} with this agent tool now? [y/N]"], asked)
        self.assertIn("candidate for ", err)
        result = json.loads(out)
        self.assertTrue(result["message"].startswith("Not activated. The active Fleet and its agent tool are unchanged. "), result["message"])
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(job_id)["state"])


if __name__ == "__main__":
    unittest.main()
