"""ECO-D-174: the not-dispatchable reason on the Fleet page and the Models card, from the one ``_not_dispatchable_reason`` the Status page uses (no second probe).

The Fleet page's line is checked in test_status_pages (the page script run against a hand-rolled DOM, escape case included).  Here: the data the pages call carries the field only when
the controller recorded a reason, with the Status page's text; and the page sources render it as text, never as markup.
"""
from __future__ import annotations

import json
import re
import time
import unittest
from pathlib import Path

from forgecommand import queries
from tests.test_g13_local_capability_evidence import LocalCapabilityEvidence
from unittest.mock import patch

TEMPLATES = Path(queries.__file__).parent / "templates"


class ReasonFieldTests(LocalCapabilityEvidence):
    def row(self) -> dict:
        return self.capability_rows()["omp-acp:local-primary"]

    def test_the_field_is_the_status_pages_reason_when_recorded_and_absent_when_not(self) -> None:
        self.controller.refresh_capabilities()
        status_text = json.loads(self.row()["evidence_json"])["not_dispatchable_reason"]   # the value the Status page's server row carries
        self.assertIn("cannot start the agent program", status_text)
        conn = self.controller.db.connect()
        try:
            self.assertEqual(status_text, queries.recorded_not_dispatchable_reason(conn, "omp-acp:local-primary", deadline=time.monotonic() + 5))
            self.assertEqual(status_text, queries.recorded_endpoint_reason(conn, "local-primary"))
            self.assertEqual({"not_dispatchable_reason": status_text}, queries.reason_field(status_text))
            with patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "bubblewrap sandbox starts")):
                self.controller.refresh_capabilities()
            self.assertIsNone(queries.recorded_endpoint_reason(conn, "local-primary"))
            self.assertIsNone(queries.recorded_not_dispatchable_reason(conn, "omp-acp:local-primary", deadline=time.monotonic() + 5))
            self.assertIsNone(queries.recorded_endpoint_reason(conn, "no-such-endpoint"))
            self.assertEqual({}, queries.reason_field(None))
        finally:
            conn.close()


class PageSourceTests(unittest.TestCase):
    def test_both_pages_show_the_reason_as_text_with_the_status_pages_words(self) -> None:
        for name, subject in (("fleet.js", "endpoint"), ("admin.js", "connection")):
            source = (TEMPLATES / name).read_text(encoding="utf-8")
            lines = [line for line in source.splitlines() if f"{subject}.not_dispatchable_reason" in line]
            self.assertEqual(1, len(lines), name)
            self.assertIn("'Not used for work: '+", lines[0])
            self.assertIn("'quiet'", lines[0])
            self.assertIsNone(re.search(r"innerHTML|insertAdjacentHTML", lines[0]), name)


if __name__ == "__main__":
    unittest.main()
