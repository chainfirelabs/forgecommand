"""Cheap fresh controllers and repositories for tests (FR-40).

A fresh ``Controller`` used to run all 40 migration scripts on an empty database (about 0.5 s) and each test
rebuilt a git repository with six subprocesses.  Both are now copied from a template that is built once per
process:

* ``use_scratch_databases`` patches ``Database`` for the duration of a test or module.  When the database file does
  not exist yet it is restored from a migrated template with the SQLite backup API (a single self-contained file, no
  WAL sidecars), then the real migration runner runs on it exactly as it would on any current-schema database, so the
  full structural verification still happens.  It also lowers ``synchronous`` to NORMAL; scratch databases are thrown
  away, so durability is irrelevant.  The change is a test patch: ``Database.synchronous`` is ``FULL`` outside it and
  nothing in ``src`` lowers it.
* ``make_repository`` copies a template git repository with ``copytree``.

A module opts in from ``setUpModule`` (``fast_fixtures.use_scratch_databases()``); the patch is undone by a module
cleanup, so it never leaks into another module of the same process.  It is deliberately module-scoped: a fixture that is
driven by hand from another test (``fixture.setUp()``) would otherwise have to remember to run its cleanups.  Do not opt
in a module that exercises migration, restore or upgrade of a *fresh* database itself: it must see the real 40-script
replay.
"""
from __future__ import annotations

import atexit
import json
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand.database import Database
from forgecommand.job_routes import JobRoutes
from forgecommand.runtime.herdr import HerdrRuntime

_REAL_JOB_STATUS = JobRoutes.status


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_CONFIG = REPOSITORY_ROOT / "examples" / "config"


def fill_agent_paths(config_dir: Path | str) -> None:
    """The shipped configuration and its example carry placeholder agent paths (a configuration that still holds them is refused at load, FC-37.4).  A test that
    installs them as they are fills in the two required paths the way an operator must: a stand-in program that exists, and a directory for its configuration."""
    import json
    path = Path(config_dir) / "controller.json"
    body = json.loads(path.read_text(encoding="utf-8"))
    body["omp_executable"] = str(stub_agent_program())
    body["omp_configuration_root"] = str(_scratch_root() / "omp-config")
    path.write_text(json.dumps(body, indent=2), encoding="utf-8")


def overlay_example_config(config_dir: Path | str) -> None:
    """The shipped configuration names no model, endpoint or repository (a fresh install starts empty); most tests need a model and a project, which this adds from examples/config."""
    destination = Path(config_dir)
    for name in ("controller.json", "repositories.json"):
        shutil.copyfile(EXAMPLE_CONFIG / name, destination / name)
    (destination / "deployment-profiles").mkdir(exist_ok=True)
    for path in (EXAMPLE_CONFIG / "deployment-profiles").glob("*.json"):
        shutil.copyfile(path, destination / "deployment-profiles" / path.name)
    fill_agent_paths(destination)


def copy_config(source: Path | str, destination: Path | str) -> None:
    """Copy a ``config`` directory for a test controller and turn the optional pane-based runtime on in the copy (Stage 17b.1: it is off in the shipped configuration).

    Most of the existing controller tests drive a stubbed pane runtime; they keep doing so through this one copy.  The tests of the off-by-default behaviour build their own configuration."""
    import json
    shutil.copytree(source, destination)
    if Path(source).resolve() == (REPOSITORY_ROOT / "config").resolve():
        overlay_example_config(destination)
    path = Path(destination) / "controller.json"
    if path.is_file():
        body = json.loads(path.read_text(encoding="utf-8"))
        body.setdefault("legacy_pane_runtime", {"enabled": True, "session": "test-session"})
        body["omp_executable"] = str(stub_agent_program())   # the shipped example path names no real program; tests need one that exists
        pane, folder = body["legacy_pane_runtime"], body.get("omp_configuration_root")
        if isinstance(pane, dict) and "launch_files" not in pane and isinstance(folder, str) and Path(folder).resolve().is_relative_to(_scratch_root().resolve()):
            pane["launch_files"] = neutral_pane_launch_files(Path(folder))      # R21-PANE-NEUTRAL: a pane dispatch needs its listed launch files to exist
        path.write_text(json.dumps(body, indent=2), encoding="utf-8")


def neutral_pane_launch_files(configuration_root: Path) -> dict:
    """Make a made-up set of pane launch files inside ``configuration_root`` and return the ``launch_files`` block that lists them."""
    block = {"configuration_files": ["settings/first.yml", "settings/second.yml"], "prompt_files": ["notes/first.md", "notes/second.md"],
             "extension_file": "home/addons/state-report.ts", "agent_folder": "home"}
    for name in (*block["configuration_files"], *block["prompt_files"], block["extension_file"]):
        (configuration_root / name).parent.mkdir(parents=True, exist_ok=True)
        (configuration_root / name).write_text("example\n", encoding="utf-8")
    (configuration_root / block["agent_folder"]).mkdir(parents=True, exist_ok=True)
    return block

def stub_agent_program() -> Path:
    """An executable file that stands in for the installed agent program (nothing launches it; launch code only checks that it exists)."""
    path = _scratch_root() / "bin" / "omp"
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\necho example-agent/0.0.0\n", encoding="utf-8")
        path.chmod(0o755)
    return path


_LOCK = threading.RLock()
_STATE: dict[str, Path] = {}
_REPOSITORIES: dict[tuple[str, str], Path] = {}


def _scratch_root() -> Path:
    root = _STATE.get("root")
    if root is None:
        root = Path(tempfile.mkdtemp(prefix="forgecommand-test-templates-"))
        atexit.register(shutil.rmtree, root, ignore_errors=True)
        _STATE["root"] = root
    return root


def template_database() -> Path:
    """The migrated, journal-free template database, built once per process by the real ``Database.migrate``."""
    with _LOCK:
        template = _STATE.get("database")
        if template is None:
            path = _scratch_root() / "database" / "controller.sqlite3"
            Database(path).migrate()
            with closing(sqlite3.connect(path)) as connection:
                connection.execute("PRAGMA journal_mode = DELETE")
            for suffix in ("-wal", "-shm"):
                path.with_name(path.name + suffix).unlink(missing_ok=True)
            _STATE["database"] = template = path
        return template


_REAL_MIGRATE_UNLOCKED = Database._migrate_unlocked


def _seeded_migrate_unlocked(self: Database, *, explicit_upgrade: bool = False) -> None:
    """Restore the migrated template when the database does not exist yet, then run the real runner on it.

    ``Database.migrate`` still decides whether a change is needed and takes the controller lock exactly as in production;
    only the 40-script replay on an empty file is replaced, and the real runner then verifies the copy completely.
    """
    if not self.path.exists():
        with closing(sqlite3.connect(template_database())) as source, closing(sqlite3.connect(self.path)) as destination:
            source.backup(destination)
    _REAL_MIGRATE_UNLOCKED(self, explicit_upgrade=explicit_upgrade)


# A fixed controller build for every test that is not about the build itself (the real one is a digest of the source tree).
TEST_BUILD = "e" * 64


def assume_qualified_dispatch(case: unittest.TestCase | None = None) -> None:
    """Make the D-013 qualification gate neutral for tests that exercise something else (test-only; nothing in ``src`` knows).

    Shipped policy profiles set ``require_qualified_dispatch``, and an attempt whose capability holds no qualification is never trusted
    (human-gated, never auto-accepted).  Most controller tests dispatch to legacy test endpoints that cannot be qualified and are not
    about qualification, so for them this fixes the build identity, reads every policy as not requiring qualified dispatch, and reads
    every attempt as trusted.  ``tests/test_qualified_dispatch.py`` and the migration/contract tests call neither this nor
    ``use_scratch_databases()`` with its default, so they exercise the real rules.
    """
    from forgecommand import build_identity
    cleanup = case.addCleanup if case is not None else unittest.addModuleCleanup
    build_identity.controller_build.cache_clear()
    for target, name, value in (("forgecommand.build_identity.compute_build_digest", None, lambda: TEST_BUILD),
                                ("forgecommand.profiles.EffectivePolicy.qualification_requirement", None, lambda self: (False, self.min_qualification_kind)),
                                ("forgecommand.review_pipeline.trust_refusal", None, lambda connection, attempt_id, **_: None)):
        patcher = patch(target, value)
        patcher.start()
        cleanup(patcher.stop)
    cleanup(build_identity.controller_build.cache_clear)
    # The model connections of a job list are likewise read as qualified for their job (Stage 17b.1), except in the tests that are about that qualification (``real_job_status``).
    from forgecommand.job_qualification import QUALIFIED, QualificationStatus
    patcher = patch("forgecommand.job_routes.JobRoutes.status", lambda self, connection, job: QualificationStatus(QUALIFIED, "assumed qualified for this test"))
    patcher.start()
    cleanup(patcher.stop)
    # The reviewer list used for environment review: a test that exercises the review itself reads every configured model (and the configured reviewer form's model) as listed, unless
    # the test stored a list of its own.
    from forgecommand import agent_routing
    from forgecommand.environment_saga import EnvironmentSagaMixin
    real = EnvironmentSagaMixin._environment_reviewer_list

    def permissive(self, node):
        endpoints, models, trace = real(self, node)
        if endpoints or models or trace.entries:
            return endpoints, models, trace
        adapter = self.settings.environment_review_adapter
        listed = {item.endpoint_id: index for index, item in enumerate(self.settings.inference_endpoints)}
        tools = frozenset({str(adapter.get("model"))}) if adapter.get("enabled") is True and adapter.get("model") else frozenset()
        everything = agent_routing.Trace("reviewer", "0" * 64, len(listed) + len(tools))
        everything.usable = {}   # type: ignore[attr-defined]
        return listed, tools, everything
    patcher = patch.object(EnvironmentSagaMixin, "_environment_reviewer_list", permissive)
    patcher.start()
    cleanup(patcher.stop)


def real_job_status(case: unittest.TestCase) -> None:
    """Put the real qualification judgement of job-list entries back for one test case (the module's fixture assumes every entry is qualified)."""
    from forgecommand import job_routes
    patcher = patch.object(job_routes.JobRoutes, "status", _REAL_JOB_STATUS)
    patcher.start()
    case.addCleanup(patcher.stop)


def _hermetic_pane_run(self: HerdrRuntime, *args: str, timeout: int = 10) -> str:
    """A pane runtime that is running and empty, so no test ever asks a real session anything (the optional pane-based runtime is stubbed in the tests that exercise it)."""
    if args[:2] == ("status", "server"):
        return "server running"
    if args[:2] == ("api", "snapshot"):
        return json.dumps({"result": {"snapshot": {"version": "0.9.0", "protocol": 22, "workspaces": [], "panes": [], "agents": []}}})
    if args[:2] == ("agent", "list"):
        return json.dumps({"result": {"agents": []}})
    return json.dumps({"result": {}})


def use_scratch_databases(case: unittest.TestCase | None = None, *, assume_qualified: bool = True) -> None:
    """Treat every database opened from now on as a throwaway scratch database.

    A new database is seeded from the migrated template, and ``synchronous`` is NORMAL (a scratch database is never
    expected to survive power loss).  Call it from ``setUpModule``: the change ends with the module's cleanups.  A test case may
    be passed for a case that the runner itself is guaranteed to clean up (never for a fixture that other tests drive by hand).  Production code is untouched: ``Database.synchronous`` is
    ``FULL`` again as soon as the cleanup runs, and nothing in ``src`` ever lowers it.
    """
    template_database()  # build before patching, with the production class
    cleanup = case.addCleanup if case is not None else unittest.addModuleCleanup
    for target, name, value in ((Database, "_migrate_unlocked", _seeded_migrate_unlocked), (Database, "synchronous", "NORMAL"), (HerdrRuntime, "_run", _hermetic_pane_run)):
        patcher = patch.object(target, name, value)
        patcher.start()
        cleanup(patcher.stop)
    if assume_qualified:
        assume_qualified_dispatch(case)


def make_repository(destination: Path | str, *, readme: str = "test\n", branch: str = "main") -> Path:
    """Create a one-commit git repository (``README.md`` = ``readme``, committed as "base") at ``destination``."""
    destination = Path(destination)
    key = (readme, branch)
    with _LOCK:
        template = _REPOSITORIES.get(key)
        if template is None:
            template = _scratch_root() / f"repository-{len(_REPOSITORIES)}"
            template.mkdir(parents=True)
            def git(*args):
                return subprocess.run(["git", "-C", str(template), *args], check=True, capture_output=True)
            subprocess.run(["git", "init", "-q", "-b", branch, str(template)], check=True)
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.invalid")
            (template / "README.md").write_text(readme)
            git("add", "README.md")
            git("commit", "-qm", "base")
            _REPOSITORIES[key] = template
    shutil.copytree(template, destination, symlinks=True)
    return destination


def settle_end_check(database: object, attempt_id: str, outcome: str = "MATCH") -> None:
    """FC-43c1: settle an attempt's PENDING end check, as the slice that observes the server at the end of an attempt will.  A test that needs a trusted attempt calls this; the trust rule is not weakened."""
    with database.transaction() as connection:  # type: ignore[attr-defined]
        changed = connection.execute("UPDATE attempt_end_checks SET outcome=?,settled_at=? WHERE attempt_id=? AND outcome='PENDING'", (outcome, "2026-01-01T00:00:00+00:00", attempt_id)).rowcount
    if changed != 1:
        raise AssertionError(f"attempt {attempt_id} has no PENDING end check to settle")
