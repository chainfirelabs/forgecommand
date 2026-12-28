"""The Status page Qualification row follows the requalification job: running, finished and waiting, failed, or no job at all."""
from __future__ import annotations

import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from forgecommand import fleet_requalify as fr, operator_state as ops

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)


def job(state: str, **overrides) -> dict:
    row = {"job_id": "rj-" + "1" * 16, "state": state, "message": "", "finished_at": None,
           "endpoints": [{"endpoint_id": "a", "state": "PASSED"}, {"endpoint_id": "b", "state": "RUNNING"}, {"endpoint_id": "c", "state": "WAITING"}]}
    row.update(overrides)
    return row


class QualificationJobWordsTests(unittest.TestCase):
    def test_a_running_job_says_it_is_running_with_its_progress_and_no_command(self) -> None:
        for state in fr.RUNNING_STATES:
            words = ops.qualification_job_words(job(state), NOW)
            self.assertIn("A requalification is running", words["sentence"])
            self.assertIn("1 of 3 models are done", words["sentence"])
            self.assertNotIn("Requalify the model", words["action"])
            self.assertEqual(state, words["state"])

    def test_a_finished_job_points_at_the_activate_button(self) -> None:
        words = ops.qualification_job_words(job(fr.READY_TO_ACTIVATE), NOW)
        self.assertEqual("The requalification finished. Its results wait for you: review them and press Activate on the Fleet and qualification card.", words["action"])
        self.assertNotIn("Requalify the model", words["action"] + words["sentence"])
        self.assertNotIn("in progress", words["sentence"])

    def test_a_job_that_needs_a_person_or_failed_says_what_failed(self) -> None:
        failed = ops.qualification_job_words(job(fr.FAILED, message="local-small failed: wrong answer."), NOW)
        self.assertIn("The last requalification failed: local-small failed: wrong answer.", failed["sentence"])
        needs = ops.qualification_job_words(job(fr.NEEDS_PERSON, message="No one was present."), NOW)
        self.assertIn("could not finish on its own: No one was present.", needs["sentence"])
        self.assertIn("renew the qualification", needs["action"])
        for words in (failed, needs):
            self.assertNotIn("Requalify the model", words["action"])
            self.assertNotIn("forgecommand", words["action"] + words["sentence"])

    def test_no_job_gives_no_words_so_the_command_stays(self) -> None:
        self.assertIsNone(ops.qualification_job_words(None, NOW))
        self.assertIsNone(ops.qualification_job_words(job(fr.ACTIVATED), NOW))
        self.assertIsNone(ops.qualification_job_words(job(fr.DECLINED), NOW))

    def test_the_row_code_drops_the_command_only_when_words_apply(self) -> None:
        source = (Path(ops.__file__)).read_text(encoding="utf-8")
        self.assertIn('extra, action, command = words["sentence"], words["action"], None', source)
        self.assertIn('qualification["next_action"]', source)

    def test_a_failed_job_older_than_a_day_is_not_talked_about(self) -> None:
        class Empty:
            def execute(self, *_args):
                raise RuntimeError("unreadable")
        self.assertIsNone(ops.requalify_job_for_words(Empty(), NOW))
        self.assertGreater(fr.VIEW_RECENT_SECONDS, timedelta(hours=1).total_seconds())


class TemplateWordsTests(unittest.TestCase):
    def test_the_requalify_notices_are_state_aware(self) -> None:
        fleet = (TEMPLATES / "fleet.js").read_text(encoding="utf-8")
        admin = (TEMPLATES / "admin.js").read_text(encoding="utf-8")
        self.assertIn("function rqActiveWords(job,where)", fleet)
        self.assertIn("The requalification finished. Its results wait for you: review them and press Activate ", fleet)
        self.assertIn("rqActiveWords(job,", fleet)
        self.assertIn("Fleet.rqActiveWords(job,'below')", admin)
        self.assertNotIn("'A requalification is in progress. Its progress is shown below.'", admin)

    def test_the_status_row_links_to_the_fleet_card_when_the_results_wait(self) -> None:
        status = (TEMPLATES / "status.js").read_text(encoding="utf-8")
        self.assertIn("facts.requalify_job_state==='READY_TO_ACTIVATE'", status)
        self.assertIn("openCard('fleet')", status)


if __name__ == "__main__":
    unittest.main()
