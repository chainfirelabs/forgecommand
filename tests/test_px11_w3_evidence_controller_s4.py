"""PX11-W3 evidence, Sol finding S4 (controller half): the bundle limit is 512 MiB for full and incremental bundles alike (the raised-limit setting was removed).  Tests only.

Both halves assert the fixed 512 MiB rule.  The size is declared by a stub (no real 513 MiB file is written).
"""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest import mock

from forgecommand.errors import ConductorError
from forgecommand.pull_adapter import PullAdapter

GIB, MIB = 1024**3, 1024**2
PREREQ = "e" * 40


def evidence(**facts: Any) -> None:
    print("EVIDENCE " + " ".join(f"{key}={value}" for key, value in facts.items()))


class FakeGit:
    def _run_hardened(self, checkout: Any, *args: str, **kw: Any) -> Any:
        if args[0] == "bundle":
            Path(args[2]).write_bytes(b"stub")
        return mock.Mock(returncode=0, stderr=b"")


class S4IncrementalCap(unittest.TestCase):
    def make(self, prerequisites: tuple[str, ...], size: int) -> str | None:
        """Cut a stubbed bundle of the declared ``size``; None when accepted, else the refusal text."""
        adapter = PullAdapter(
            mock.Mock(),
            "/nonexistent",
            git=FakeGit(),
            registry=mock.Mock(),
        )
        with (
            TemporaryDirectory() as directory,
            mock.patch(
                "forgecommand.pull_adapter.bundle_prerequisites",
                return_value=list(prerequisites),
            ),
            mock.patch(
                "forgecommand.pull_adapter.file_sha256", return_value=("d" * 64, size)
            ),
        ):
            try:
                adapter._bundle(
                    mock.Mock(local_checkout=directory),
                    "a" * 40,
                    "job-1",
                    Path(directory) / "bundle",
                    prerequisites,
                )
            except ConductorError as refused:
                return str(refused)
        return None

    def test_s4_a_513_mib_full_bundle_is_refused_and_512_mib_is_allowed(
        self,
    ) -> None:
        self.assertIsNotNone(self.make((), 513 * MIB))
        self.assertIsNone(self.make((), 512 * MIB))

    def test_s4_a_513_mib_incremental_bundle_is_refused(
        self,
    ) -> None:
        outcome = self.make((PREREQ,), 513 * MIB)
        evidence(
            bundle_mib=513, prerequisites=1, refused=outcome is not None
        )
        self.assertIsNotNone(
            outcome,
            "a 513 MiB incremental bundle was accepted although incrementals stay bounded at 512 MiB",
        )


if __name__ == "__main__":
    unittest.main()
