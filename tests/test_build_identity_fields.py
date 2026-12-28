"""The build-identity document names the release, its libraries and the interpreter (SEC-09), and keeps controller_build and version as they were."""
from __future__ import annotations

import json
import re
import sqlite3
import sys
import tempfile
import unittest
from importlib import metadata
from pathlib import Path

from forgecommand import __version__
from forgecommand import build_identity as module

ROOT = Path(__file__).resolve().parents[1]
NOT_RECORDED = "not recorded"


def lock_names() -> list[str]:
    text = (ROOT / "deploy" / "wheelhouse" / "runtime.lock").read_text(encoding="utf-8")
    return re.findall(r"^([A-Za-z0-9_.-]+)==", text, re.MULTILINE)


class BuildIdentityFieldTests(unittest.TestCase):
    def test_old_keys_are_unchanged(self) -> None:
        identity = module.build_identity()
        self.assertEqual(module.controller_build(), identity["controller_build"])
        self.assertEqual(__version__, identity["version"])

    def test_python_sqlite_and_every_locked_distribution_are_named(self) -> None:
        identity = module.build_identity()
        self.assertEqual(sys.version.split()[0], identity["python"])
        self.assertEqual(sqlite3.sqlite_version, identity["sqlite"])
        names = lock_names()
        self.assertEqual(["attrs", "jsonschema", "pyrsistent"], sorted(names))
        self.assertEqual(sorted(names), sorted(identity["distributions"]))
        for name in names:
            self.assertEqual(metadata.version(name), identity["distributions"][name])

    def test_a_missing_distribution_is_named_not_installed(self) -> None:
        original = module.metadata.version
        def fake(name: str) -> str:
            if name == "attrs":
                raise module.metadata.PackageNotFoundError(name)
            return original(name)
        module.metadata.version = fake
        try:
            self.assertEqual("not installed", module.build_identity()["distributions"]["attrs"])
        finally:
            module.metadata.version = original

    def test_release_record_is_read_from_the_installed_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            release = Path(temp) / "forgecommand-abc1234"
            (release / "venv").mkdir(parents=True)
            (release / "INSTALLED").write_text("mode=source\nrelease_id=forgecommand-abc1234\nsource_commit=" + "a" * 40 + "\ntree=clean\n", encoding="utf-8")
            self.assertEqual(("forgecommand-abc1234", "a" * 40), module.release_record(str(release / "venv")))
            (release / "INSTALLED").write_text("mode=bundle\nrelease_id=forgecommand-abc1234\nsums_sha256=x\n", encoding="utf-8")
            self.assertEqual(("forgecommand-abc1234", NOT_RECORDED), module.release_record(str(release / "venv")))
            (release / "INSTALLED").write_text("mode=source\nrelease_id=forgecommand-abc1234\nsource_commit=none\n", encoding="utf-8")
            self.assertEqual(("forgecommand-abc1234", NOT_RECORDED), module.release_record(str(release / "venv")))

    def test_no_installed_file_gives_not_recorded_for_both(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual((NOT_RECORDED, NOT_RECORDED), module.release_record(str(Path(temp) / "venv")))

    def test_the_document_is_json_serialisable(self) -> None:
        json.dumps(module.build_identity())


if __name__ == "__main__":
    unittest.main()
