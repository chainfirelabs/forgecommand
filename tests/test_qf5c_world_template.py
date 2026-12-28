"""FC-QUAL-FAST QF-5c: a run migrates one empty database once and every agent case copies it; the world a case starts from is content-equal to the isolated one."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import qualification_run as run
from forgecommand import qualification_suite as suite
from forgecommand.database import Database
from tests.test_qualification_run import FakeWorker, RunWorld

ROLES = ("implementation", "test", "documentation", "refactor", "bounded_repair", "verification")
_VOLATILE = re.compile(r"(_at|_id|_digest|_sha256)$|^(id|created|updated|applied)")


def _file_tree(directory: Path, skip: tuple[str, ...], placeholder: str, base: Path) -> list[tuple[str, str]]:
    out = []
    for path in sorted(directory.rglob("*")):
        relative = path.relative_to(directory)
        if path.is_file() and not any(part in skip for part in relative.parts):
            out.append((str(relative), hashlib.sha256(path.read_bytes().replace(str(base).encode(), placeholder.encode())).hexdigest()))
    return out


def database_view(path: Path) -> dict:
    """Schema SQL, user_version and every row, with columns that differ between any two isolated runs (timestamps, ids, digests) left out."""
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as connection:
        schema = [tuple(row) for row in connection.execute("SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name")]
        rows = {}
        for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall():
            cursor = connection.execute(f'SELECT * FROM "{name}"')
            columns = [item[0] for item in cursor.description]
            kept = [index for index, column in enumerate(columns) if not _VOLATILE.search(column)]
            rows[name] = sorted(json.dumps([row[index] for index in kept], default=str) for row in cursor.fetchall())
        return {"schema": schema, "user_version": connection.execute("PRAGMA user_version").fetchone()[0], "rows": rows}


def world_hash(base: Path, settings, repository: Path) -> str:
    env = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null", "PATH": "/usr/bin:/bin"}
    tree = subprocess.run(["git", "-C", str(repository), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True, env=env).stdout.strip()
    parts = {
        "config": _file_tree(Path(settings.root) / "config", (), "<BASE>", base),
        "schemas": _file_tree(Path(settings.root) / "schemas", (), "<BASE>", base),
        "repo": _file_tree(repository, (".git",), "<BASE>", base), "repo_tree": tree,
        "database": database_view(Path(settings.database)),
    }
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


class TemplateWorld(RunWorld):
    roles = list(ROLES)

    def setUp(self) -> None:
        super().setUp()
        self.import_fleet()
        self.pre = run.preflight(self.request(), self.seams())
        self.run_dir = Path(self.temp.name) / "rundir"
        (self.run_dir / "work").mkdir(parents=True)

    def world(self, role: str, tag: str, template: Path | None, checkpoint=None):
        base = Path(self.temp.name) / "worlds" / tag / role
        base.mkdir(parents=True)
        settings, repository, _rid, _notes = run.prepare_case_world(self.pre, suite.case_for_role(role), base, template, checkpoint)
        return base, settings, repository

    def hashes(self, tag: str, template: Path | None, roles=ROLES) -> dict[str, str]:
        out = {}
        for role in roles:
            base, settings, repository = self.world(role, tag, template)
            out[role] = world_hash(base, settings, repository)
        return out

    def seams_cancelling(self, after: int = 0):
        calls = []

        def cancel() -> bool:
            calls.append(1)
            return len(calls) > after

        return self.seams(should_cancel=cancel)


class WorldEqualityTests(TemplateWorld):
    def test_every_role_world_equals_the_isolated_world(self) -> None:
        isolated = self.hashes("iso", None)
        template = run.build_world_template(self.pre, self.run_dir)
        self.assertIsNotNone(template)
        self.assertEqual(isolated, self.hashes("tpl", template))
        self.assertEqual(len(set(isolated.values())), len(ROLES))      # the worlds still differ per case

    def test_two_case_orders_give_equal_hashes(self) -> None:
        template = run.build_world_template(self.pre, self.run_dir)
        forward = self.hashes("a", template)
        backward = self.hashes("b", template, tuple(reversed(ROLES)))
        self.assertEqual(forward, backward)

    def test_the_template_is_one_closed_file_and_built_once(self) -> None:
        template = run.build_world_template(self.pre, self.run_dir)
        self.assertEqual(["controller.sqlite3"], [item.name for item in template.parent.iterdir() if item.name.startswith("controller.sqlite3")])      # no -wal or -shm beside it
        stamp = template.stat().st_mtime_ns
        self.assertEqual(template, run.build_world_template(self.pre, self.run_dir))
        self.assertEqual(stamp, template.stat().st_mtime_ns)
        base, settings, _repository = self.world("implementation", "c", template)
        names = sorted(item.name for item in Path(settings.database).parent.iterdir())
        self.assertNotIn("controller.sqlite3.copying", names)

    def test_a_case_that_writes_to_its_world_leaves_template_and_next_world_alone(self) -> None:
        template = run.build_world_template(self.pre, self.run_dir)
        before = hashlib.sha256(template.read_bytes()).hexdigest()
        clean = self.hashes("x", template, ("test",))["test"]
        base, settings, repository = self.world("implementation", "w", template)
        with closing(sqlite3.connect(settings.database)) as connection:
            connection.execute("CREATE TABLE scribble(v)")
            connection.execute("INSERT INTO scribble VALUES(1)")
            connection.commit()
        (repository / "calc.py").write_text("changed", encoding="utf-8")
        Path(settings.root, "config", "policies.json").write_text("{}", encoding="utf-8")
        self.assertEqual(before, hashlib.sha256(template.read_bytes()).hexdigest())
        self.assertEqual(clean, self.hashes("y", template, ("test",))["test"])


class CancelAndFallbackTests(TemplateWorld):
    def test_a_cancel_during_the_template_build_leaves_nothing(self) -> None:
        for after in (0, 1):
            with self.assertRaises(run.RunCanceled):
                run.build_world_template(self.pre, self.run_dir, self.seams_cancelling(after))
            self.assertEqual([], list((self.run_dir / "work").iterdir()), f"cancel after {after} checks")
        self.assertIsNotNone(run.build_world_template(self.pre, self.run_dir))      # a later build is unaffected

    def test_a_cancel_during_a_case_copy_leaves_no_database_and_no_partial(self) -> None:
        template = run.build_world_template(self.pre, self.run_dir)

        def stop() -> None:
            raise run.RunCanceled()

        with self.assertRaises(run.RunCanceled):
            self.world("implementation", "z", template, stop)
        database_dir = Path(self.temp.name) / "worlds" / "z" / "implementation" / "root" / "runtime" / "state"
        self.assertEqual([], list(database_dir.glob("controller.sqlite3*")))
        self.assertEqual(hashlib.sha256(template.read_bytes()).hexdigest(), hashlib.sha256(Path(template).read_bytes()).hexdigest())

    def test_a_failing_template_build_falls_back_to_the_old_path(self) -> None:
        real = Database.migrate

        def failing(self_, *args, **kwargs):
            if run._TEMPLATE_DIRECTORY in str(self_.path):
                raise RuntimeError("boom")
            return real(self_, *args, **kwargs)

        with patch.object(Database, "migrate", failing):
            self.assertIsNone(run.build_world_template(self.pre, self.run_dir))
            self.assertIsNone(run.build_world_template(self.pre, self.run_dir))      # remembered: not retried per case
        self.assertEqual(self.hashes("iso", None, ("test",)), self.hashes("fb", None, ("test",)))
        self.assertFalse((self.run_dir / "work" / (run._TEMPLATE_DIRECTORY + ".building")).exists())

    def test_a_failing_copy_falls_back_to_migrating_the_case_database(self) -> None:
        template = run.build_world_template(self.pre, self.run_dir)
        iso = self.hashes("iso", None, ("test",))
        real = run.shutil.copyfile

        def copy(source, target, *args, **kwargs):
            if Path(source) == template:
                raise OSError("disk")
            return real(source, target, *args, **kwargs)

        with patch.object(run.shutil, "copyfile", copy):
            self.assertEqual(iso, self.hashes("fb", template, ("test",)))


class RunLevelTests(TemplateWorld):
    roles = ["implementation", "test"]

    def judged(self, summary: dict) -> dict:
        evidence = self.evidence(summary)
        out = {}
        for case in evidence["cases"]:
            if case.get("role") in ROLES:
                out[case["role"]] = (case["result"], case.get("reason"))
        return out

    def run_roles(self, roles: list[str], use_template: bool) -> tuple[dict, dict]:
        patcher = None if use_template else patch.object(run, "build_world_template", lambda *a, **k: None)
        if patcher:
            patcher.start()
            self.addCleanup(patcher.stop)
        code, summary = self.run_quick(FakeWorker(), request={"roles": roles})
        if patcher:
            patcher.stop()
            self.addCleanup(lambda: None)
        return summary, self.evidence(summary)

    def test_judged_evidence_is_equal_with_and_without_the_template_and_in_either_order(self) -> None:
        results = []
        for roles, use in ((["implementation", "test"], True), (["test", "implementation"], True), (["implementation", "test"], False)):
            summary, evidence = self.run_roles(roles, use)
            results.append({case["role"]: (case["result"], case.get("reason")) for case in evidence["cases"] if case.get("role") in ROLES})
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0], results[2])
        self.assertEqual({"PASS"}, {item[0] for item in results[0].values()})

    def test_the_template_goes_with_the_run_and_phase_time_is_recorded(self) -> None:
        summary, evidence = self.run_roles(["implementation", "test"], True)
        run_dir = Path(summary["evidence"]["path"]).parent
        self.assertEqual([], [item.name for item in (run_dir / "work").iterdir() if item.name.startswith(run._TEMPLATE_DIRECTORY)])
        phases = [case["details"]["phases"]["world_preparation"] for case in evidence["cases"] if case.get("role") in ROLES]
        self.assertTrue(phases and all(value is not None for value in phases))
        print("world_preparation seconds per case:", phases)

    def test_a_cancel_in_a_run_removes_the_template_and_no_case_world_is_used(self) -> None:
        calls = []

        def cancel() -> bool:
            calls.append(1)
            return any(Path(self.root).rglob(run._TEMPLATE_DIRECTORY))      # the first check after the template exists

        with self.assertRaises(run.RunCanceled):
            self.run_quick(FakeWorker(), request={"roles": ["implementation"]}, should_cancel=cancel)
        self.assertEqual([], list(Path(self.root).rglob(run._TEMPLATE_DIRECTORY + "*")))


if __name__ == "__main__":
    import unittest

    unittest.main()
