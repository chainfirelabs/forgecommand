"""Suite version 5 only changes the wording of the behavior failure reasons to American spelling; the case definitions are unchanged."""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from forgecommand import qualification_suite as suite


class SuiteFiveWordsTests(unittest.TestCase):
    def test_the_suite_is_version_5_and_keeps_every_older_supported_version(self) -> None:
        self.assertEqual("5", suite.SUITE_VERSION)
        self.assertEqual(("2", "3", "4", "5"), suite.SUPPORTED_SUITE_VERSIONS)
        self.assertEqual(("3", "4", "5"), suite.JOB_CASE_VERSIONS)
        self.assertTrue(suite.version_has_role("5", suite.VISION_ROLE))
        self.assertTrue(suite.version_has_role("4", suite.VISION_ROLE))
        self.assertFalse(suite.version_has_role("3", suite.VISION_ROLE))

    def test_the_failure_reasons_say_behavior(self) -> None:
        case = SimpleNamespace(behaviour=(object(),))
        unreadable = suite.behaviour_failures(case, archive=lambda: None, run_checks=lambda *args, **kwargs: [])
        self.assertEqual(["the verified candidate could not be read to check its behavior"], unreadable)
        failing = suite.behaviour_failures(case, archive=lambda: b"not a tar archive", run_checks=lambda *args, **kwargs: [])
        self.assertEqual(1, len(failing))
        self.assertIn("behavior", failing[0])
        for reason in unreadable + failing:
            self.assertNotIn("behaviour", reason)

    def test_the_note_for_version_4_says_only_the_wording_changed(self) -> None:
        note = suite.newer_suite_note("4")
        self.assertIsNotNone(note)
        self.assertIn("failure reasons", note)


if __name__ == "__main__":
    unittest.main()
