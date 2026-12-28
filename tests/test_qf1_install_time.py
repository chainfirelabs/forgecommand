"""FC-QUAL-FAST QF-1: the resume record keeps the time the setup started and stores the time to the first activation."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from forgecommand import setup_wizard as sw

START = datetime(2026, 1, 2, 3, 0, 0, tzinfo=UTC)
LINE = "Time from the start of setup to the first activation: "


def done_step() -> sw.Step:
    return sw.Step(name="alpha", title="Alpha", phase=sw.PHASES[0], check=lambda context: sw.FactResult(True, "done"), act=lambda context: None)


class InstallTime(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name) / "state"

    def session(self, now: datetime, *, resume: sw.ResumeRecord | None = None) -> tuple[sw.Session, io.StringIO]:
        out = io.StringIO()
        session = sw.Session(steps=[done_step()], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=sw.CommandRunner({"HOME": self._temporary.name, "PATH": ""}),
                             interactive=False, resume=resume, clock=lambda: now)
        return session, out

    def test_record_round_trips_with_and_without_the_new_keys(self) -> None:
        old = sw.ResumeRecord(reached_step="alpha")
        sw.write_record(self.root, old)
        self.assertEqual({"schema_version", "reached_step", "steps"}, set(json.loads((self.root / sw.RECORD_NAME).read_text())))
        self.assertEqual(old, sw.read_record(self.root))
        new = sw.ResumeRecord(reached_step="alpha", install_started_at=START.isoformat(), install_seconds=125, first_activation_at=(START + timedelta(seconds=125)).isoformat())
        sw.write_record(self.root, new)
        self.assertEqual(new, sw.read_record(self.root))

    def test_a_malformed_time_is_refused(self) -> None:
        for key, value in (("install_started_at", "yesterday"), ("install_started_at", "2026-01-02T03:00:00"), ("install_seconds", -1), ("install_seconds", "9"),
                           ("install_seconds", True), ("first_activation_at", 5)):
            with self.subTest(key=key, value=value):
                sw.write_record(self.root, sw.ResumeRecord(reached_step="alpha"))
                path = self.root / sw.RECORD_NAME
                found = json.loads(path.read_text())
                found[key] = value
                path.write_text(json.dumps(found))
                with self.assertRaises(sw.WizardError):
                    sw.read_record(self.root)

    def test_the_start_is_set_once_and_a_resume_keeps_it(self) -> None:
        session, _ = self.session(START)
        sw.run_wizard(session)
        self.assertEqual(START.isoformat(), sw.read_record(self.root).install_started_at)
        later, _ = self.session(START + timedelta(hours=5), resume=sw.read_record(self.root))
        sw.run_wizard(later)
        self.assertEqual(START.isoformat(), sw.read_record(self.root).install_started_at)

    def test_the_first_activation_says_and_stores_the_time_once(self) -> None:
        sw.write_record(self.root, sw.ResumeRecord(install_started_at=START.isoformat()))
        session, out = self.session(START + timedelta(seconds=754))
        session.record = sw.read_record(self.root)
        session.note_first_activation()
        self.assertIn(LINE + "12 min 34 s.", out.getvalue())
        stored = sw.read_record(self.root)
        self.assertEqual(754, stored.install_seconds)
        self.assertEqual((START + timedelta(seconds=754)).isoformat(), stored.first_activation_at)
        again, out_again = self.session(START + timedelta(days=1))
        again.record = stored
        again.note_first_activation()
        self.assertEqual("", out_again.getvalue())
        self.assertEqual(754, sw.read_record(self.root).install_seconds)

    def test_a_negative_or_missing_start_says_unknown_and_stores_nothing(self) -> None:
        for started in (START.isoformat(), ""):
            with self.subTest(started=started):
                sw.write_record(self.root, sw.ResumeRecord(install_started_at=started))
                session, out = self.session(START - timedelta(seconds=5))
                session.record = sw.read_record(self.root)
                session.note_first_activation()
                self.assertIn(LINE + "unknown.", out.getvalue())
                stored = sw.read_record(self.root)
                self.assertIsNone(stored.install_seconds)
                self.assertEqual("", stored.first_activation_at)


if __name__ == "__main__":
    unittest.main()
