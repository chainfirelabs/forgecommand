"""Row 79: the one command-line time format.  12-hour with AM or PM and the zone's abbreviation, Today or Yesterday, otherwise the date.  The zone is the test's own."""
from __future__ import annotations

import os
import time
import unittest
from datetime import UTC, datetime

from forgecommand import time_words

NOW = datetime(2026, 11, 4, 23, 45, tzinfo=UTC)      # 6:45 PM EST


class TimeWordsTests(unittest.TestCase):
    def setUp(self) -> None:
        before = os.environ.get("TZ")

        def restore() -> None:
            if before is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = before
            time.tzset()

        self.addCleanup(restore)
        os.environ["TZ"] = "America/New_York"
        time.tzset()

    def test_today_yesterday_and_another_date(self) -> None:
        self.assertEqual("Today 6:30 PM EST", time_words.words("2026-11-04T23:30:00+00:00", now=NOW))
        self.assertEqual("Yesterday 12:05 AM EST", time_words.words("2026-11-03T05:05:00Z", now=NOW))
        self.assertEqual("2026-10-07 8:04 PM EDT", time_words.words("2026-10-08T00:04:00+00:00", now=NOW))
        self.assertEqual("2026-11-06 12:00 PM EST", time_words.words("2026-11-06T17:00:00+00:00", now=NOW))

    def test_exact_always_gives_the_date(self) -> None:
        self.assertEqual("2026-11-04 6:30 PM EST", time_words.words("2026-11-04T23:30:00+00:00", exact=True, now=NOW))

    def test_a_time_with_no_zone_is_utc_and_what_is_not_a_time_is_unchanged(self) -> None:
        self.assertEqual("2026-11-04 6:30 PM EST", time_words.words("2026-11-04 23:30:00", exact=True))
        for other in ("", "unknown", "2026-11-04"):
            self.assertEqual(other, time_words.words(other))
        self.assertEqual("None", time_words.words(None))


if __name__ == "__main__":
    unittest.main()
