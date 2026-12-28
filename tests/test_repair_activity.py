"""Stage 18a repair cycle, activity and command surface: B-ACT (a secret that arrives in pieces), S-ACT1 (control characters), S-ACT3 (the revoke hint) and the redaction nit."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from forgecommand.activity import ActivitySink, MESSAGE_FORCE_CHARS, read_events
from forgecommand.render import render
from forgecommand.security import redact_text
from forgecommand.worker.ledger import WorkerLedger
from tests.test_activity import FeedWorld, SECRET_ONE, setUpModule  # noqa: F401
from tests.worker_world import AuthorityWorld, good_report

PASSWORD_VALUE = "SEEDEDSECRETVALUE7731"


def stored_text(database, attempt: str) -> str:
    return "\n".join(item["body"].get("text", "") for item in read_events(database, attempt, limit=200) if item["type"] == "message")


class SplitSecretTests(FeedWorld):
    """B-ACT: text is written in pieces, but a secret is never cut in the middle by that."""

    def assert_secret_free(self, database, attempt: str, secrets_seen: tuple[str, ...]) -> None:
        text = stored_text(database, attempt)
        raw = json.dumps([dict(row) for row in database.query("SELECT * FROM activity_events")])
        for secret in secrets_seen:
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, raw)
            self.assertNotIn(secret[12:], raw, "not even the tail of the secret")

    def test_a_key_and_its_value_arriving_in_two_pieces_are_redacted_together(self) -> None:
        attempt = self.add_attempt()
        sink = ActivitySink(self.db, attempt, "local")
        sink.message("x " * 299 + "password=")
        sink.message(PASSWORD_VALUE + " ok")
        sink.flush()
        self.assert_secret_free(self.db, attempt, (PASSWORD_VALUE,))
        self.assertIn("ok", stored_text(self.db, attempt))

    def test_a_token_cut_in_the_middle_by_the_size_limit_is_redacted_whole(self) -> None:
        attempt = self.add_attempt()
        sink = ActivitySink(self.db, attempt, "local")
        sink.message("x " * 295 + SECRET_ONE[:12])
        sink.message(SECRET_ONE[12:] + " done")
        sink.flush()
        self.assert_secret_free(self.db, attempt, (SECRET_ONE,))
        self.assertIn("done", stored_text(self.db, attempt))

    def test_a_key_then_a_space_then_the_value_is_not_split_at_the_space(self) -> None:
        attempt = self.add_attempt()
        sink = ActivitySink(self.db, attempt, "local")
        sink.message("word " * 120 + "password: ")
        sink.message(PASSWORD_VALUE + "\nnext line")
        sink.flush()
        self.assert_secret_free(self.db, attempt, (PASSWORD_VALUE,))

    def test_text_that_is_safe_to_write_is_still_written_before_the_end(self) -> None:
        attempt = self.add_attempt()
        sink = ActivitySink(self.db, attempt, "local")
        sink.message("line one\n" * 80)
        before = read_events(self.db, attempt)
        self.assertTrue(before, "a long run of whole lines is written without waiting for the end")
        sink.message("tail")
        sink.flush()
        joined = " ".join(item["body"]["text"] for item in read_events(self.db, attempt))
        self.assertEqual(("line one " * 80 + "tail").split(), joined.split(), "nothing is lost or repeated")

    def test_text_beyond_the_event_size_is_written_even_without_a_place_to_cut(self) -> None:
        attempt = self.add_attempt()
        sink = ActivitySink(self.db, attempt, "local")
        sink.message("a" * (MESSAGE_FORCE_CHARS * 2 + 10))
        self.assertTrue(read_events(self.db, attempt), "a run with no space in it does not stay in memory for ever")
        sink.flush()

    def test_the_workers_own_ledger_cuts_the_same_way(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ledger = WorkerLedger(Path(directory) / "ledger.sqlite3")
            ledger.migrate()
            sink = ActivitySink(ledger, "attempt-w", "remote")
            sink.message("x " * 299 + "password=")
            sink.message(PASSWORD_VALUE + " ok")
            sink.flush()
            self.assertNotIn(PASSWORD_VALUE, stored_text(ledger, "attempt-w"))
            sink = ActivitySink(ledger, "attempt-w2", "remote")
            sink.message("x " * 295 + SECRET_ONE[:12])
            sink.message(SECRET_ONE[12:] + " done")
            sink.flush()
            self.assertNotIn(SECRET_ONE[12:], json.dumps([dict(row) for row in ledger.query("SELECT * FROM activity_events WHERE attempt_id='attempt-w2'")]))


class MarkerAndPathTests(FeedWorld):
    def test_a_workers_limit_marker_is_kept_once_and_closes_the_feed(self) -> None:
        from forgecommand.activity import ActivityStore
        attempt = self.add_attempt()
        store = ActivityStore(self.db)
        store.accept_remote_chunk(attempt, 1, [{"type": "file_changed", "body": {"path": "a.py"}}, {"type": "truncated", "body": {"reason": "event limit"}}])
        store.accept_remote_chunk(attempt, 3, [{"type": "file_changed", "body": {"path": "b.py"}}])
        kinds = [item["type"] for item in store.events(attempt)]
        self.assertEqual(["file_changed", "truncated"], kinds, "the marker the worker reached is kept; nothing after it")

    def test_the_feed_shows_paths_and_commands_relative_to_the_working_copy(self) -> None:
        from types import SimpleNamespace
        from forgecommand.runtime import acp
        owner = next(value for value in vars(acp).values() if isinstance(value, type) and "_activity_text" in vars(value))
        fake = SimpleNamespace(mediator=SimpleNamespace(root="/home/someone/work/tree"))
        self.assertEqual("src/a.py", owner._activity_text(fake, "/home/someone/work/tree/src/a.py"))
        self.assertEqual("python3 -m unittest /home/someone/work/tree".replace("/home/someone/work/tree", "."), owner._activity_text(fake, "python3 -m unittest /home/someone/work/tree"))


class RedactionTests(unittest.TestCase):
    def test_an_enrollment_code_is_redacted_wherever_it_appears(self) -> None:
        code = "fcw1.abc123." + "Ab1_Cd2-Ef3Gh4Ij5" + "." + "a" * 64
        self.assertNotIn("Ab1_Cd2", redact_text(f"run forgecommand-worker enroll --controller x --code {code}"))


class ControlCharacterTests(AuthorityWorld):
    """S-ACT1: what a machine says about itself reaches a terminal only after control characters are gone."""

    def report_with_escapes(self) -> dict:
        report = good_report()
        report["self_test"] = {name: dict(item, detail="ok\x1b[31mred") for name, item in report["self_test"].items()}
        report["endpoints"] = [dict(report["endpoints"][0], model_identity="id\x1b[K")]
        return report

    def test_a_report_is_stored_without_control_characters(self) -> None:
        self.enroll(report=self.report_with_escapes())
        row = self.db.query("SELECT facts_json,self_test_json,endpoints_json FROM machine_identities")[0]
        for column in ("facts_json", "self_test_json", "endpoints_json"):
            self.assertNotIn("\\u001b", row[column])
            self.assertNotIn("\x1b", row[column])
            self.assertNotIn("\\u0007", row[column])

    def test_the_renderers_strip_them_even_from_data_stored_before(self) -> None:
        machine = {"machine_id": "example-machine", "status": "waiting for approval", "enrolled_at": "2026-10-13T00:00:00+00:00", "last_contact": "now", "running_jobs": 0,
                   "facts": {"os": "Linux\x1b]0;pwned\x07\x1b[2J", "arch": "x86_64"}, "self_test": {"sandbox": {"ok": True, "detail": "ok\x1b[31mred"}},
                   "endpoints": [{"name": "m\x1b[1A", "model_identity": "id\x1b[K", "healthy": True}], "qualification": "NONE"}
        out = render(("machine", "pending"), {"machines": [machine], "count": 1})
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        shown = render(("machine", "show"), {"machine_id": "example-machine", "kind": "enrolled", "enrolled": dict(machine, qualification_evidence=None), "summary": "x"})
        self.assertNotIn("\x1b", shown)


class HintTests(AuthorityWorld):
    def test_the_hint_for_taking_an_existing_machine_away_is_a_command_that_runs(self) -> None:
        self.enroll()
        with self.assertRaises(Exception) as caught:
            self.enrollment.create_code("example-machine", actor="admin")
        message = str(caught.exception)
        self.assertIn("forgecommand machine revoke --machine-id example-machine --actor operator --reason", message)


if __name__ == "__main__":
    unittest.main()
