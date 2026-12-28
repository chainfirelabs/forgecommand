from __future__ import annotations

import tests  # noqa: F401  (defaults FORGECOMMAND_OUTPUT=json: these tests parse CLI stdout)
import io
import json
import shlex
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from forgecommand.cli import main
from tests import fast_fixtures
from forgecommand.config import Settings
from forgecommand.errors import ConfigurationError
from forgecommand.repositories import discover_repository, local_default_branch_problem

_SOURCE = Path(__file__).resolve().parents[1]


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


class LegacyTaskOnAcpTests(unittest.TestCase):
    def _root(self, transport: str) -> tuple[tempfile.TemporaryDirectory, Path]:
        temp = tempfile.TemporaryDirectory()
        root = Path(temp.name) / "controller"
        fast_fixtures.copy_config(_SOURCE / "config", root / "config")
        path = root / "config" / "controller.json"
        body = json.loads(path.read_text())
        if transport == "legacy":
            body["omp_execution"]["transport"] = "herdr-tui"
        else:
            self.assertEqual(body["omp_execution"]["transport"], "acp")
        path.write_text(json.dumps(body))
        return temp, root

    def _add(self, root: Path) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = main(["--root", str(root), "task", "add", "T-1", "example/forgecommand", "do the thing"])
        return status, out.getvalue() + err.getvalue()

    def test_legacy_positional_form_is_retired_on_every_transport(self) -> None:
        for transport in ("acp", "legacy"):
            with self.subTest(transport=transport):
                temp, root = self._root(transport)
                with temp:
                    status, text = self._add(root)
                    self.assertNotEqual(status, 0)
                    self.assertIn("Nothing was created", text)
                    self.assertIn("is retired", text)
                    self.assertIn("forgecommand run", text)
                    self.assertIn("--repo REPOSITORY_ID --check COMMAND", text)
                    self.assertIn("task add --brief", text)
                    self.assertIn("Work page", text)
                    self.assertNotIn('"created"', text)
                    import sqlite3
                    for database in root.rglob("controller.sqlite3"):
                        with sqlite3.connect(database) as connection:
                            self.assertEqual(connection.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 0)


class QuotedAdviceTests(unittest.TestCase):
    def test_the_missing_local_branch_advice_quotes_the_path_and_never_puts_a_dash_name_in_a_command(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary) / "my project"
            checkout.mkdir()
            _git(checkout, "init", "-q", "-b", "main")
            _git(checkout, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "first")
            quoted = shlex.quote(str(checkout))
            problem = local_default_branch_problem(checkout, "trunk")
            self.assertIn(f"git -C {quoted} fetch origin && git -C {quoted} branch trunk origin/trunk", problem)
            _git(checkout, "update-ref", "refs/remotes/origin/trunk", "HEAD")
            self.assertIn(f"create it with: git -C {quoted} branch trunk origin/trunk", local_default_branch_problem(checkout, "trunk"))
            _git(checkout, "update-ref", "refs/remotes/origin/-x", "HEAD")
            dashed = local_default_branch_problem(checkout, "-x")
            self.assertNotIn("git -C", dashed)
            self.assertIn("begins with a dash", dashed)


class SetupTrapTests(unittest.TestCase):
    def _body(self, adapter):
        body = json.loads((_SOURCE / "config" / "controller.json").read_text())
        body["environment_review_adapter"] = adapter
        body.update(omp_executable="/opt/test/bin/omp", omp_configuration_root="/opt/test/omp-config")      # (the shipped placeholders are refused at load before the adapter form is judged)
        return body

    def test_disabled_adapter_errors_name_the_accepted_form(self) -> None:
        for adapter in ({"enabled": False}, False, None, {"schema_version": "1.0", "enabled": False, "endpoint_id": "x"}):
            with self.subTest(adapter=adapter):
                with self.assertRaises(ConfigurationError) as caught:
                    Settings.from_body(_SOURCE, self._body(adapter))
                self.assertIn('{"schema_version": "1.0", "enabled": false}', str(caught.exception))

    def test_accepted_disabled_form_and_omission_load(self) -> None:
        self.assertFalse(Settings.from_body(_SOURCE, self._body({"schema_version": "1.0", "enabled": False})).environment_review_adapter["enabled"])

    def test_missing_local_default_branch_is_explained_at_registration(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); origin = base / "origin.git"; clone = base / "clone"
            subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
            seed = base / "seed"
            subprocess.run(["git", "init", "-q", "-b", "main", str(seed)], check=True)
            _git(seed, "config", "user.name", "T"); _git(seed, "config", "user.email", "t@example.invalid")
            (seed / "a").write_text("a\n"); _git(seed, "add", "a"); _git(seed, "commit", "-qm", "base")
            _git(seed, "push", "-q", str(origin), "main")
            subprocess.run(["git", "clone", "-q", str(origin), str(clone)], check=True)
            _git(clone, "checkout", "-q", "--detach")
            _git(clone, "branch", "-D", "main")
            problem = local_default_branch_problem(clone, "main")
            self.assertIn("branch main origin/main", problem)
            with self.assertRaises(ConfigurationError) as caught:
                discover_repository(clone)
            self.assertIn("branch main origin/main", str(caught.exception))
            _git(clone, "branch", "main", "origin/main")
            self.assertIsNone(local_default_branch_problem(clone, "main"))
            self.assertEqual(discover_repository(clone)["default_branch"], "main")


if __name__ == "__main__":
    unittest.main()
