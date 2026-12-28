"""FC-48s6: two Fleet requalification commands at once.  They run beside `serve` by design, so they take no controller lock; the database refuses the second
run in words (one active job; activate's compare-and-swap) and nothing changes twice.  The rollback race is in test_fc48f2_agent_tool_rollback."""
from __future__ import annotations

import contextlib
import io
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, fleet_requalify as fr, qualification_run as qrun
from forgecommand.controller_lock import acquire_controller_lock

from tests.test_fc48f3_candidate import RecordingRun
from tests.test_fc48s2_activate import ActivateWorld, setUpModule  # noqa: F401  (the module's scratch databases)


class ConcurrentCommandTests(ActivateWorld):
    def cli(self, *argv: str, terminal: bool = False) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with patch.object(qrun, "execute", RecordingRun(self)), patch("forgecommand.runtime.acp.installed_omp_version", lambda _path: "example-agent/1.0"), \
                patch("forgecommand.controller.endpoint_healthy", return_value=False), patch("forgecommand.qualification_run.interactive_terminal", lambda: terminal), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "--json", *argv])
        return code, out.getvalue() + err.getvalue()

    def test_qualify_runs_beside_a_serve_that_holds_the_controller_lock(self) -> None:
        with acquire_controller_lock(Path(self.controller.settings.database).parent, purpose="serve"):
            self.qualify()   # the running service holding the lock is normal

    def test_a_second_qualify_is_refused_in_words_while_the_first_job_waits(self) -> None:
        self.qualify()
        self.assertEqual(1, self.jobs())
        code, text = self.cli("agent-tool", "qualify")
        self.assertNotEqual(0, code)
        self.assertIn("REQUALIFY_ALREADY_RUNNING", text)
        self.assertIn("already in progress", text)
        self.assertEqual(1, self.jobs(), "no second job was recorded")

    def test_requalify_fleet_is_refused_in_words_while_a_qualify_job_waits(self) -> None:
        job_id = self.qualify()
        head = self.head_event()
        code, text = self.cli("qualification", "requalify-fleet", "--actor", "operator-one", "--reason", "requalify", terminal=True)
        self.assertNotEqual(0, code)
        self.assertIn("already in progress", text)
        self.assertEqual((1, fr.READY_TO_ACTIVATE, head), (self.jobs(), self.job(job_id)["state"], self.head_event()), "the waiting job and the Fleet are untouched")

    def test_two_terminals_saying_yes_activate_once_and_the_second_is_told_why(self) -> None:
        job_id = self.qualify()
        before = self.events()
        other: dict = {}

        def answer_after_the_other_terminal(_question: str) -> str:
            # The other terminal said yes first, while this one was still deciding.
            other.update(fr.FleetRequalifier(lambda: self.controller).activate("local:uid:1001", job_id, fr.view(fr.get_job(self.controller.db, job_id))["ready"]["plan_digest"]))
            return "y"

        out, err = io.StringIO(), io.StringIO()
        with patch("forgecommand.controller.endpoint_healthy", return_value=False), patch("forgecommand.qualification_run.interactive_terminal", lambda: True), \
                patch("forgecommand.qualification_run._default_ask", answer_after_the_other_terminal), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "--json", "agent-tool", "activate", job_id])
        text = out.getvalue() + err.getvalue()
        self.assertTrue(other, text)
        self.assertNotEqual(0, code, text)
        self.assertIn("REQUALIFY_NOT_READY", text)
        self.assertIn("Nothing was activated", text)
        self.assertEqual(fr.ACTIVATED, self.job(job_id)["state"])
        self.assertEqual(before + 1, self.events(), "the Fleet was activated once")

    def events(self) -> int:
        return self.controller.db.query("SELECT COUNT(*) c FROM fleet_activation_events")[0]["c"]
