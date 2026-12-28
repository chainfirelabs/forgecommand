"""PX11-W3 evidence, finding S4 (worker half), after ECO-D-163 (D6 deferred): the 512 MiB bundle cap holds for a full AND an incremental bundle.

The grant member ``max_full_bundle_bytes`` is gone; even a grant that still carried it must leave the input cap at the fixed 512 MiB.  Declared sizes only (a stub client records
``max_bytes``); nothing is written, no network, no controller port.

A defect that reproduces is an ``expectedFailure`` asserting the CORRECT behaviour.  Measured numbers go on a line starting ``EVIDENCE``.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import tests  # noqa: F401
from forgecommand.worker import executor as _executor
from forgecommand.worker.executor import INPUT_CAPS

MIB = 1024**2
GIB = 1024**3
DECLARED = 513 * MIB


def evidence(**numbers: Any) -> None:
    print("EVIDENCE " + " ".join(f"{key}={value}" for key, value in numbers.items()))


def download(prerequisites: list[str]) -> tuple[int, bool]:
    """(the ``max_bytes`` the worker passed for a 513 MiB bundle, whether that download was allowed by it)."""
    seen: list[int] = []

    def fetch(url: str, target: Path, **kw: Any) -> None:
        seen.append(kw["max_bytes"])

    grant = {"max_full_bundle_bytes": 4 * GIB, "bundle_prerequisites": prerequisites}
    job = SimpleNamespace(
        job_id="j-1",
        grant=grant,
        runner=SimpleNamespace(single_job=False),
        stop_waiting=lambda: False,
    )
    getattr(_executor, "_download_one")(
        job,
        SimpleNamespace(download=fetch),
        {"name": "bundle", "sha256": "0" * 64, "bytes": DECLARED},
        Path("unused"),
        ("job-packet", "j-1"),
    )  # type: ignore[arg-type]
    return seen[0], DECLARED <= seen[0]


class S4WorkerCap(unittest.TestCase):
    def test_s4_a_513_mib_full_bundle_is_refused_whatever_the_grant_carries(self) -> None:
        cap, allowed = download([])
        evidence(finding="S4", kind="full", declared=DECLARED, cap=cap, fixed=INPUT_CAPS["bundle"], allowed=allowed)
        self.assertEqual(INPUT_CAPS["bundle"], cap)
        self.assertFalse(allowed, "a full 513 MiB bundle is allowed above the fixed 512 MiB")

    def test_s4_a_513_mib_incremental_bundle_is_refused_whatever_the_grant_carries(self) -> None:
        cap, allowed = download(["1" * 40])
        evidence(finding="S4", kind="incremental", declared=DECLARED, cap=cap, fixed=INPUT_CAPS["bundle"], allowed=allowed)
        self.assertEqual(INPUT_CAPS["bundle"], cap)
        self.assertFalse(allowed, f"a 513 MiB INCREMENTAL bundle is allowed: the cap was {cap} bytes")


if __name__ == "__main__":
    unittest.main()
