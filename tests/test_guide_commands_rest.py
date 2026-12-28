"""The sandboxed harness entries for the remaining guides (the group is named in ``ENTRY_GROUPS`` in tests/test_guide_commands.py)."""
from __future__ import annotations

import unittest

from tests import test_guide_commands as guide

SLOW_END_TO_END = True          # the runner (scripts/run_tests_parallel.py) reads both tags without importing
MODULE_TIMEOUT_SECONDS = 1800


class RestEntryTests(guide.entry_group_tests("rest")):
    pass


if __name__ == "__main__":
    unittest.main()
