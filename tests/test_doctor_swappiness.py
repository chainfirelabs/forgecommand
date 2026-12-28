"""R4-6: the doctor reports the host's vm.swappiness as information only, never as a failure."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from forgecommand.doctor import swappiness_diagnostic


class SwappinessDiagnosticTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.proc = Path(self.temp.name)

    def write(self, text: str) -> None:
        (self.proc / "sys" / "vm").mkdir(parents=True, exist_ok=True)
        (self.proc / "sys" / "vm" / "swappiness").write_text(text, encoding="ascii")

    def test_a_readable_value_is_reported_as_information(self) -> None:
        self.write("60\n")
        result = swappiness_diagnostic(self.proc)
        self.assertEqual(("host.swappiness", "HEALTHY", None), (result.check_id, result.status, result.remediation))
        self.assertEqual({"information_only": True, "swappiness": 60}, result.evidence)
        self.assertIn("is 60", result.reason)
        self.assertTrue(result.reason.startswith("information only"))

    def test_a_high_value_still_does_not_degrade(self) -> None:
        self.write("200\n")
        self.assertEqual("HEALTHY", swappiness_diagnostic(self.proc).status)

    def test_a_missing_or_garbled_file_says_it_could_not_be_read(self) -> None:
        missing = swappiness_diagnostic(self.proc)
        self.write("lots\n")
        garbled = swappiness_diagnostic(self.proc)
        for result in (missing, garbled):
            self.assertEqual("HEALTHY", result.status, "an unreadable value is information, never a failure")
            self.assertIsNone(result.evidence["swappiness"])
            self.assertIn("could not be read", result.reason)


if __name__ == "__main__":
    unittest.main()
