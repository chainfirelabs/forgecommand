"""Row 79: shown times follow the system's zone, so a test either pins its own zone or builds the expected text from the stored instant."""
from __future__ import annotations

import os
import time
import unittest
from datetime import datetime


def pin_zone(case: unittest.TestCase, zone: str = "America/New_York") -> None:
    """Set ``zone`` as this process's zone until ``case`` ends."""
    before = os.environ.get("TZ")

    def restore() -> None:
        if before is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = before
        time.tzset()

    case.addCleanup(restore)
    os.environ["TZ"] = zone
    time.tzset()


def exact_words(stamp: str | datetime) -> str:
    """The text a sentence shows for ``stamp`` (it has a zone) in the current zone, such as ``2026-11-02 9:05 AM EST``; written out here, apart from the product's own formatter."""
    moment = stamp if isinstance(stamp, datetime) else datetime.fromisoformat(stamp)
    assert moment.tzinfo is not None, stamp
    local = moment.astimezone()
    return f"{local:%Y-%m-%d} {int(f'{local:%I}')}:{local:%M} {local:%p} {local:%Z}"
