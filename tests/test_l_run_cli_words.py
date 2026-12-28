"""L-RUN: a missing sub-command or option says what to type (HO-RUN-08), and `repo cloud grant` records why (HO-RUN-10)."""
from __future__ import annotations

import contextlib
import io
import sqlite3
from contextlib import closing

from forgecommand import cli
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_operations import OperationsWorld, run_cli


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def argparse_error(*arguments: str) -> str:
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err), contextlib.suppress(SystemExit):
        cli.main(list(arguments))
    return err.getvalue()


class MissingWordsTests(OperationsWorld):
    def test_bare_diagnose_names_bundle_and_not_an_internal_name(self) -> None:
        text = argparse_error("--root", str(self.root), "diagnose")
        self.assertNotIn("diagnose_command", text)
        self.assertIn("say what to do: one of bundle.", text)
        self.assertIn("`forgecommand diagnose --help` shows", text)

    def test_diagnose_bundle_without_out_points_at_the_example(self) -> None:
        text = argparse_error("--root", str(self.root), "diagnose", "bundle")
        self.assertIn("this needs --out.", text)
        self.assertIn("`forgecommand diagnose bundle --help` shows", text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.suppress(SystemExit):
            cli.main(["diagnose", "bundle", "--help"])
        self.assertIn("forgecommand diagnose bundle --out ~/forgecommand-diagnose.tar", " ".join(out.getvalue().split()))

    def test_every_group_names_its_commands(self) -> None:
        text = argparse_error("--root", str(self.root), "repo", "cloud")
        self.assertNotIn("cloud_command", text)
        self.assertIn("say what to do: one of grant, list, revoke.", text)


class CloudGrantReasonTests(OperationsWorld):
    def reasons(self, event: str) -> list[str]:
        with closing(sqlite3.connect(self.settings().database)) as connection:
            return [row[0] for row in connection.execute("SELECT reason FROM audit_events WHERE event_type=? ORDER BY audit_id", (event,))]

    def test_the_reason_is_recorded_with_a_revoke_and_a_grant(self) -> None:
        code, _ = run_cli(self.root, "repo", "cloud", "revoke", REPOSITORY, "--reason", "moving the project off cloud for review", "--yes")
        self.assertEqual(0, code)
        self.assertEqual(["moving the project off cloud for review"], self.reasons("CLOUD_ACCESS_REVOKED"))
        code, _ = run_cli(self.root, "repo", "cloud", "grant", REPOSITORY, "--reason", "review finished", "--yes")
        self.assertEqual(0, code)
        self.assertEqual("review finished", self.reasons("CLOUD_ACCESS_GRANTED")[-1])

    def test_without_a_reason_the_history_says_what_changed(self) -> None:
        self.assertEqual(0, run_cli(self.root, "repo", "cloud", "revoke", REPOSITORY, "--yes")[0])
        self.assertEqual(["a repository's cloud access was revoked"], self.reasons("CLOUD_ACCESS_REVOKED"))


class SkippedRoleTests(OperationsWorld):
    def test_a_role_that_will_not_run_never_says_running(self) -> None:
        """HO-RUN-10: with the catalog or completion case failed no worker is started, so the role is never announced as running (up to N min)."""
        from pathlib import Path
        from types import SimpleNamespace

        from forgecommand import qualification_run as run
        events: list[dict] = []
        seams = SimpleNamespace(on_progress=events.append, should_cancel=None, monotonic=lambda: 0.0, worker_timeout=1800.0)
        pre = SimpleNamespace(endpoint=SimpleNamespace(endpoint_id="e1"), roles=("implementation",))
        case = run._run_one_role(pre, seams, Path(self.temp.name), "implementation", 1, False)  # noqa: SLF001 - the one role step, without a model server
        self.assertEqual("FAIL", case["result"])
        self.assertEqual(["role_finished"], [event["event"] for event in events])
        self.assertIn("skipped", events[0]["reason"])


if __name__ == "__main__":
    import unittest
    unittest.main()
