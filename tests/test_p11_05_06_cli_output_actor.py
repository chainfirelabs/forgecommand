"""P11-05/P11-06: command-line text built from stored or self-reported values reaches the terminal without control sequences, and a typed --actor is a label, never the recorded actor
for `agent-tool` and `certificates`."""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, qualification_run as qrun

from tests.test_certificates_cli import Renewing
from tests.test_fc48s2_activate import ActivateWorld, setUpModule  # noqa: F401  (the module's scratch databases)
from tests.test_fc48f3_candidate import RecordingRun

HOSTILE_VERSION = "example-agent/1.0\x1b[2J\x1b]0;owned\x07\x07"


class AgentToolWorld(ActivateWorld):
    def qualify_with(self, version: str, *extra: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        self.run = RecordingRun(self)
        with patch.object(qrun, "execute", self.run), patch("forgecommand.runtime.acp.installed_omp_version", lambda _path: version), \
                patch("forgecommand.controller.endpoint_healthy", return_value=False), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "--json", "agent-tool", "qualify", *extra])
        return code, out.getvalue(), err.getvalue()


class SelfReportedTextIsCleaned(AgentToolWorld):
    def test_a_version_the_agent_tool_reports_reaches_stderr_without_control_characters(self) -> None:
        _code, _out, err = self.qualify_with(HOSTILE_VERSION)
        self.assertIn("candidate for", err)          # mutant: print the line raw -> the ESC and BEL below are present
        for bad in ("\x1b", "\x07", "owned"):
            self.assertNotIn(bad, err)

    def test_say_cleans_a_progress_line_and_keeps_layout(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            cli._say("  step \x1b[31mred\x1b[0m\x07\n\tnext", file=cli.sys.stderr)  # noqa: SLF001 - the private progress-line writer is checked directly
        self.assertEqual("  step red\n\tnext\n", err.getvalue())


class TypedActorIsOnlyALabel(AgentToolWorld):
    def test_agent_tool_qualify_does_not_record_a_typed_actor(self) -> None:
        code, out, err = self.qualify_with("example-agent/1.0", "--actor", "somebody-else")
        self.assertEqual(0, code, out + err)
        actor = self.job(json.loads(out)["job_id"])["actor"]
        self.assertNotEqual("somebody-else", actor)       # mutant: leave agent-tool out of _DIRECT_AUTHORITY_COMMANDS -> the typed name is recorded
        self.assertTrue(actor.startswith("local-uid-"), actor)


class CertificatesActor(Renewing):
    def run_cli(self, *words: str) -> tuple[int, dict]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            status = cli.main(["--root", str(self.root), "--json", "certificates", *words])
        return status, json.loads(out.getvalue())

    def test_a_typed_actor_is_not_recorded_and_none_is_needed(self) -> None:
        self.issue_everything()
        _status, plan = self.run_cli("renew", "listener", "--plan")
        self.assertNotIn("YOUR-NAME", json.dumps(plan))
        status, done = self.run_cli("renew", "listener", "--confirm", plan["digest"], "--actor", "somebody-else")
        self.assertEqual(0, status, done)
        record = json.loads(Path(done["record"]).read_text())
        self.assertNotEqual("somebody-else", record["actor"])
        self.assertTrue(record["actor"].startswith("local-uid-"), record["actor"])

    def test_no_actor_typed_records_the_local_principal(self) -> None:
        self.issue_everything()
        _status, plan = self.run_cli("renew", "listener", "--plan")
        status, done = self.run_cli("renew", "listener", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertTrue(json.loads(Path(done["record"]).read_text())["actor"].startswith("local-uid-"))
