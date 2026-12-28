"""FC-31.6e3c: the Account page's idle limit reads "1 hour", not "1 hours", under node with the REAL helper cut from account.js."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest

from tests.test_request_pages import TEMPLATES

NODE = shutil.which("node")
ACCOUNT = (TEMPLATES / "account.js").read_text(encoding="utf-8")
WORDS = re.search(r"function words\([^\n]*", ACCOUNT)


class AccountIdleWordsTests(unittest.TestCase):
    def test_one_of_a_unit_is_singular_and_more_is_plural(self) -> None:
        assert NODE and WORDS
        cases = [60, 120, 3600, 7200, 86400, 172800, 5400]
        script = WORDS.group(0) + ";console.log(JSON.stringify(" + json.dumps(cases) + ".map(words)));"
        done = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30, check=True)
        self.assertEqual(json.loads(done.stdout),
                         ["1 minute", "2 minutes", "1 hour", "2 hours", "1 day", "2 days", "2 hours"])

    def test_both_session_lines_use_the_helper(self) -> None:
        self.assertGreaterEqual(ACCOUNT.count("words("), 3)
        self.assertNotIn("' hours'", ACCOUNT)


if __name__ == "__main__":
    unittest.main()
