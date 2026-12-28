"""FC-37.4 (D-107): lint, version, packaging and repository hygiene.

What is checked: the pinned lint configuration and its recorded counts; one source for the version; the entry points (a real wheel built from this tree, installed into a scratch
virtual environment, upgraded from and rolled back to the 0.1.0 build of an earlier commit); a controller and a worker of different product versions; the neutral shipped
configuration; the downgrade fixture's true name; the Dockerfile's static pins; the current heads of the state documents; and the links in the documents.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from urllib.parse import unquote

import forgecommand
from forgecommand.config import Settings
from forgecommand.errors import ConfigurationError
from tests.test_worker_stdio import SessionWorld
from tests.worker_e2e import MACHINE, E2EWorld, setUpModule  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
RUFF_VERSION = "0.17.3"
# The earlier build the upgrade and the rollback are tried against (the 0.1.0 wheel): a commit of this repository.
EARLIER_BUILD = "fc5d942"

# The exact rule lists and recorded counts (S6): changing any of them is a decision, recorded in D-107's successor, not a drive-by edit.
SELECT = ["E4", "E7", "E9", "F", "N802", "N815", "S102"]
IGNORE = ["E402", "E701", "E702", "F401", "F402", "F811", "F841"]
BASELINE = {
    "E402": (7, "ignored"), "E701": (734, "ignored"), "E702": (1508, "ignored"), "F401": (400, "ignored"), "F402": (3, "ignored"), "F811": (15, "ignored"), "F841": (46, "ignored"),
    "BLE001": (139, "unselected"), "SLF001": (3263, "unselected"), "ARG002": (470, "unselected"), "PLC2701": (108, "unselected"),
}


def ruff_path() -> str | None:
    found = shutil.which("ruff")
    if found is None:
        return None
    version = subprocess.run([found, "--version"], capture_output=True, text=True).stdout.strip()
    return found if version == f"ruff {RUFF_VERSION}" else None


class VersionTests(unittest.TestCase):
    def test_the_version_has_one_source_and_everything_agrees(self) -> None:
        self.assertEqual("1.0.0", forgecommand.__version__)
        self.assertIn("version", PYPROJECT["project"]["dynamic"])
        self.assertNotIn("version", PYPROJECT["project"], "the version is read from __version__, not written a second time")
        self.assertEqual({"attr": "forgecommand.__version__"}, PYPROJECT["tool"]["setuptools"]["dynamic"]["version"])
        from forgecommand.cli import main
        from io import StringIO
        from contextlib import redirect_stdout
        output = StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as stopped:
            main(["--version"])
        self.assertEqual((0, "ForgeCommand 1.0.0\n"), (stopped.exception.code, output.getvalue()))

    def test_the_changelog_and_the_release_guide_say_how_versions_are_made(self) -> None:
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("Keep a Changelog", changelog)
        self.assertFalse((ROOT / "docs" / "archive").exists())      # (the development releases are in git history, which the changelog names)
        history = (ROOT / "docs" / "development" / "changelog-history.md").read_text(encoding="utf-8")
        self.assertIn("is in git history at commit c9cb0eeb", history)
        self.assertRegex(changelog, r"(?m)^## \\\[1\.0\.0\]$")      # (the bracket is escaped so the Docs page does not read it as a link)
        guide = (ROOT / "docs" / "development" / "releases.md").read_text(encoding="utf-8")
        for words in ("1.0.0", "0.1.0", "operator", "tag", "database schema", "not a compatibility check"):
            self.assertIn(words, guide, words)

    def test_the_acp_client_info_is_a_known_fixed_value(self) -> None:
        # Reported, not changed: the agent-protocol client name and version sent to a runtime is fixed text, not the product version.
        text = (ROOT / "src" / "forgecommand" / "runtime" / "acp.py").read_text(encoding="utf-8")
        self.assertIn('"clientInfo": {"name": "forgecommand", "version": "0.1.0"}', text)
        guide = (ROOT / "docs" / "development" / "releases.md").read_text(encoding="utf-8")
        self.assertIn("clientInfo", guide)


class LintConfigurationTests(unittest.TestCase):
    def test_the_rule_lists_and_the_recorded_counts_are_pinned(self) -> None:
        tool = PYPROJECT["tool"]
        self.assertEqual(f"=={RUFF_VERSION}", tool["ruff"]["required-version"])
        self.assertEqual(SELECT, tool["ruff"]["lint"]["select"])
        self.assertEqual(IGNORE, tool["ruff"]["lint"]["ignore"])
        recorded = {rule: (row["count"], row["state"]) for rule, row in tool["forgecommand"]["lint-baseline"].items()}
        self.assertEqual(BASELINE, recorded)
        for rule, row in tool["forgecommand"]["lint-baseline"].items():
            self.assertTrue(row["reason"].strip(), f"{rule} has no reason")
        # every ignored rule is in the table, and nothing in the table is both selected and ignored
        self.assertEqual({rule for rule, (_count, state) in BASELINE.items() if state == "ignored"}, set(IGNORE))
        self.assertFalse(set(SELECT) & set(IGNORE))
        mypy = tool["forgecommand"]["type-baseline"]["mypy"]
        self.assertEqual("2.4.1", mypy["version"])
        self.assertGreater(mypy["errors"], 0)
        self.assertEqual(["src/forgecommand"], tool["mypy"]["files"])

    def test_the_hook_runs_ruff_and_names_the_pinned_version(self) -> None:
        hook = (ROOT / "scripts" / "hooks" / "pre-push").read_text(encoding="utf-8")
        self.assertIn(f"\nRUFF_VERSION={RUFF_VERSION}\n", hook)
        self.assertRegex(hook, r'(?m)^CHECKS=".* ruff state_docs"$')
        self.assertIn("ruff check --no-cache src tests scripts", hook)

    def test_the_tree_passes_the_pinned_ruff_and_every_recorded_count_still_holds(self) -> None:
        ruff = ruff_path()
        if ruff is None:
            self.skipTest(f"ruff {RUFF_VERSION} is not installed, so the lint run and the recorded counts were not checked (pip install ruff=={RUFF_VERSION})")
        done = subprocess.run([ruff, "check", "--no-cache", "src", "tests", "scripts"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(0, done.returncode, done.stdout[-3000:] + done.stderr[-1000:])
        for rule, (count, state) in BASELINE.items():
            arguments = [ruff, "check", "--no-cache", "--isolated", "--select", rule, "--output-format", "concise", "src", "tests", "scripts"]
            if rule == "PLC2701":
                arguments.insert(-3, "--preview")
            found = subprocess.run(arguments, cwd=ROOT, capture_output=True, text=True).stdout
            self.assertEqual(count, len(re.findall(r"(?m)^\S+:\d+:\d+: ", found)), f"{rule} ({state}) no longer has the recorded count: record the new count in pyproject.toml")


class DowngradeFixtureTests(unittest.TestCase):
    def test_the_set_has_a_true_name_and_the_old_names_still_import(self) -> None:
        from tests import schema_downgrade as fixture
        self.assertIs(fixture.OBJECTS_ADDED_AFTER_SCHEMA_70, fixture.SCHEMA71_72_OBJECTS)
        self.assertIs(fixture.TABLES_ADDED_AFTER_SCHEMA_70, fixture.SCHEMA71_72_TABLES)
        self.assertTrue(fixture.OBJECTS_ADDED_AFTER_SCHEMA_70 >= set(fixture.TABLES_ADDED_AFTER_SCHEMA_70))
        self.assertEqual(fixture.SCHEMA68_70_OBJECTS | fixture.OBJECTS_ADDED_AFTER_SCHEMA_70, fixture.SCHEMA68_72_OBJECTS)

    def test_the_set_is_exactly_what_the_migrations_add_on_top_of_schema_70(self) -> None:
        # Derived from the migration files themselves: a migration that adds an object and a fixture that was not edited cannot both pass.
        import sqlite3
        from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
        from tests import schema_downgrade as fixture
        from tests.test_work_project_migration import historical
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "controller.sqlite3"
            historical(path, 70)
            with closing(sqlite3.connect(path)) as connection:
                older = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
            Database(path).migrate()
            with closing(sqlite3.connect(path)) as connection:
                self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
                names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
        added = {name for name in names - older if not name.startswith("sqlite_autoindex_")}
        self.assertEqual(set(fixture.OBJECTS_ADDED_AFTER_SCHEMA_70), added)


class ShippedConfigurationTests(unittest.TestCase):
    def test_the_shipped_and_example_configuration_carry_neutral_placeholders_and_still_load(self) -> None:
        for path in (ROOT / "config" / "controller.json", ROOT / "examples" / "config" / "controller.json"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("/usr/local/bin", text, path.name)
            self.assertNotIn("/var/lib/", text, path.name)
            self.assertIn("/absolute/path/CHANGE_ME/omp", text, path.name)

    def test_a_path_key_still_holding_the_placeholder_is_refused_at_load_with_the_key_and_the_fix(self) -> None:
        import json
        from tests import fast_fixtures
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(ROOT / "config", root / "config")
            with self.assertRaises(ConfigurationError) as refused:
                Settings.from_root(root)             # the shipped file as it is: both paths are placeholders
            words = str(refused.exception)
            for needed in ("omp_executable", "CHANGE_ME", "forgecommand setup setting omp_executable", "absolute path"):
                self.assertIn(needed, words)
            body = json.loads((root / "config" / "controller.json").read_text(encoding="utf-8"))
            body["omp_executable"] = "/opt/example/bin/omp"
            (root / "config" / "controller.json").write_text(json.dumps(body), encoding="utf-8")
            with self.assertRaises(ConfigurationError) as second:
                Settings.from_root(root)             # one real path is not enough: the other key is named
            self.assertIn("omp_configuration_root", str(second.exception))
            body["omp_configuration_root"] = "/opt/CHANGE_ME_NOT/omp-config"        # only a whole CHANGE_ME segment is the placeholder
            (root / "config" / "controller.json").write_text(json.dumps(body), encoding="utf-8")
            self.assertEqual("/opt/example/bin/omp", Settings.from_root(root).omp_executable)
            shutil.rmtree(root / "config")
            shutil.copytree(ROOT / "config", root / "config")
            fast_fixtures.fill_agent_paths(root / "config")
            Settings.from_root(root)
        # the example configuration carries the same placeholders and the same refusal
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "config").mkdir()
            shutil.copy2(ROOT / "examples" / "config" / "controller.json", Path(directory) / "config" / "controller.json")
            with self.assertRaises(ConfigurationError):
                Settings.from_root(Path(directory))

    def test_the_two_path_keys_stay_required_with_a_plain_error(self) -> None:
        import json
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(ROOT / "config", root / "config")
            body = json.loads((root / "config" / "controller.json").read_text(encoding="utf-8"))
            body.update(omp_executable="/opt/example/bin/omp", omp_configuration_root="/opt/example/omp-config")
            for key in ("omp_executable", "omp_configuration_root"):
                without = {name: value for name, value in body.items() if name != key}
                (root / "config" / "controller.json").write_text(json.dumps(without), encoding="utf-8")
                with self.assertRaises(ConfigurationError) as refused:
                    Settings.from_root(root)
                self.assertIn(key, str(refused.exception))

    def test_a_configuration_with_only_the_old_keys_still_loads_and_means_the_same(self) -> None:
        # The frozen old-key forms are proved in tests/test_legacy_translation.py and tests/test_rebrand_upgrade.py; here: the shipped policy file carries the three
        # neutral flag names (FC-37.9) and none of the earlier spellings, and the translation module's table maps one to the other.
        import json
        from forgecommand import legacy_translation as legacy
        profiles = json.loads((ROOT / "config" / "policies.json").read_text(encoding="utf-8"))["profiles"]
        every_key = {key for profile in profiles.values() for key in profile}
        self.assertEqual({"assistant_can_push", "require_model_review", "model_review_high"}, set(legacy.POLICY_FLAG_RENAMES.values()))
        for earlier, neutral in legacy.POLICY_FLAG_RENAMES.items():
            if neutral != "model_review_high":          # retired: the shipped profiles no longer set it
                self.assertIn(neutral, every_key)
            self.assertNotIn(earlier, every_key)
        self.assertNotIn("model_review_high", every_key)

    def test_the_container_seed_writes_the_images_own_agent_paths_over_the_placeholders(self) -> None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("make_seed_under_test", ROOT / "deploy" / "docker" / "make_seed.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            module.make_seed(ROOT / "config", Path(directory) / "seed")
            import json
            seed = json.loads((Path(directory) / "seed" / "controller.json").read_text(encoding="utf-8"))
        self.assertEqual(("/usr/local/bin/omp", "/var/lib/forgecommand/omp-config"), (seed["omp_executable"], seed["omp_configuration_root"]))
        with tempfile.TemporaryDirectory() as directory:
            module.make_seed(ROOT / "config", Path(directory) / "config")
            self.assertEqual("/usr/local/bin/omp", Settings.from_root(Path(directory)).omp_executable, "the image's seed loads: its paths are real, not placeholders")


class DockerfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    def test_the_packages_come_from_a_dated_snapshot_with_signature_checks_left_on(self) -> None:
        self.assertRegex(self.text, r"(?m)^ARG DEBIAN_SNAPSHOT=20\d{6}T\d{6}Z$")
        for archive in ("debian/", "debian-security/"):
            self.assertIn(f"snapshot.debian.org/archive/{archive}", self.text)
        for weakening in ("trusted=yes", "AllowInsecure", "allow-unauthenticated", "AllowDowngradeToInsecureRepositories", "--force-yes"):
            self.assertNotIn(weakening, self.text)
        self.assertRegex(self.text, r'apt-get install -y --no-install-recommends git bubblewrap ca-certificates openssh-client')

    def test_it_says_exactly_what_the_one_build_showed_and_claims_no_identical_rebuild(self) -> None:
        guide = (ROOT / "docs" / "guides" / "offline-bundle.md").read_text(encoding="utf-8")
        for words in ("1:2.47.3-0+deb13u1", "0.12.0-1~deb13u1", "1:10.0p1-7+deb13u4", "20250419", "Byte-identical rebuilds are NOT claimed"):
            self.assertIn(words, self.text, words)
        for words in ("dated Debian snapshot", "DEBIAN_SNAPSHOT", "not guaranteed to be byte-identical"):
            self.assertIn(words, guide, words)
        self.assertNotIn("not been proved by a build", self.text + guide)
        self.assertIn("--network host", self.text.split("ARG DEBIAN_SNAPSHOT")[0].split("FC-37.4 (D-107)")[1], "the build-only host network remedy sits with the snapshot comment")

    def test_the_wheelhouse_comment_names_a_command_that_exists(self) -> None:
        lock = (ROOT / "deploy" / "wheelhouse" / "build.lock").read_text(encoding="utf-8")
        self.assertNotIn("build_offline_bundle.py wheelhouse", lock + (ROOT / "Dockerfile").read_text(encoding="utf-8"))
        self.assertIn("pip download --require-hashes --only-binary=:all: --platform manylinux2014_x86_64 --python-version 3.12", lock)
        self.assertIn("sha256sum --check --strict MANIFEST.sha256", lock)
        script = (ROOT / "scripts" / "build_offline_bundle.py").read_text(encoding="utf-8")
        self.assertIn('sub.add_parser("build")', script)       # (the command the lock file points at for fetching them itself)
        self.assertIn("build_offline_bundle.py wheels deploy/wheelhouse", (ROOT / "docs" / "guides" / "offline-bundle.md").read_text(encoding="utf-8"))

    def test_the_unspecified_bind_variable_carries_the_host_network_warning(self) -> None:
        lines = self.text.splitlines()
        index = next(number for number, line in enumerate(lines) if line.startswith("ENV FORGECOMMAND_ALLOW_UNSPECIFIED_BIND"))
        warning = "\n".join(lines[max(0, index - 4):index])
        self.assertIn("WARNING", warning)
        self.assertIn("--network host", warning)
        self.assertIn("hostNetwork", warning)


class DocumentationTests(unittest.TestCase):
    def test_the_state_documents_start_with_a_current_head_and_the_history_is_still_there(self) -> None:
        current = (ROOT / "docs" / "state" / "CURRENT.md").read_text(encoding="utf-8")
        head = current[:current.index("## Active gate")]
        self.assertIn("## Now", head)
        self.assertIn("CHANGELOG.md", head)
        self.assertIn("../validation.md", head)
        self.assertIn("DECISIONS.md", head)
        for kept in ("Schema version 67 (FC-27.2)", "Release status (corrected by FC-37.1)", "FC-34.1 (agent configurations", "## Phase 3 record (historical)"):
            self.assertIn(kept, current)
        validation = (ROOT / "docs" / "validation.md").read_text(encoding="utf-8")
        first_entry = validation.index("\n## Phase 4")
        head = validation[:first_entry]
        self.assertIn("Evidence now", head)
        self.assertIn("by package, not strictly by date", head)
        self.assertIn("FC-27.2", validation[:6000])
        self.assertLess(first_entry, 3000, "the head is short")

    def test_the_head_of_validation_points_at_entries_that_exist(self) -> None:
        validation = (ROOT / "docs" / "validation.md").read_text(encoding="utf-8")
        head = validation[:validation.index("\n## Phase 4")]
        for title in re.findall(r"`(## [^`]+)`", head):
            self.assertTrue(("\n" + title) in validation, title)

    def test_the_invariants_say_task_states_are_not_guarded_by_a_trigger(self) -> None:
        text = (ROOT / "docs" / "architecture" / "invariants.md").read_text(encoding="utf-8")
        self.assertIn("enforced in code and by who holds a writable database", text)
        self.assertIn("**not** enforced by a database trigger", text)
        self.assertIn("validate_transition", text)
        migrations = "\n".join(path.read_text(encoding="utf-8") for path in (ROOT / "src" / "forgecommand" / "migrations").glob("*.sql"))
        self.assertIsNone(re.search(r"(?i)CREATE\s+TRIGGER\s+\w+\s+(?:BEFORE|AFTER)\s+UPDATE\s+(?:OF\s+state\s+)?ON\s+tasks\b", migrations), "the document would then be wrong")

    def test_no_relative_link_in_the_documents_is_broken(self) -> None:
        broken = []
        for path in sorted((ROOT / "docs").rglob("*.md")) + [ROOT / "README.md", ROOT / "CHANGELOG.md"]:
            text = path.read_text(encoding="utf-8", errors="replace")
            text = re.sub(r"```.*?```", "", text, flags=re.S)
            text = re.sub(r"`[^`\n]*`", "", text)           # a link written inside backticks is an example (one archived guide shows a pattern that looks like a link)
            for match in re.finditer(r"\]\(([^)#\s]+)(#[^)]*)?\)", text):
                target = match.group(1)
                if re.match(r"[a-z][a-z0-9+.-]*:", target) or target.startswith("/"):
                    continue
                if not (path.parent / unquote(target)).exists():
                    broken.append(f"{path.relative_to(ROOT)} -> {target}")
        self.assertEqual([], broken)

    def test_the_loopback_listener_limit_is_recorded_not_changed(self) -> None:
        guide = (ROOT / "docs" / "development" / "releases.md").read_text(encoding="utf-8")
        self.assertIn("Known limits", guide)
        self.assertIn("IPv4", guide)
        self.assertIn("operator service host must be literal loopback 127.0.0.1", (ROOT / "src" / "forgecommand" / "service.py").read_text(encoding="utf-8"))


def _planted_directory(base: Path) -> tuple[Path, Path]:
    """A directory holding a package that would run if anything imported it from the working directory, and the file it writes if it does."""
    plant = base / "planted"
    (plant / "forgecommand").mkdir(parents=True)
    marker = base / "PLANT_RAN"
    (plant / "forgecommand" / "__init__.py").write_text(f"open({str(marker)!r}, 'w').write('ran')\n", encoding="utf-8")
    return plant, marker


class WorkingDirectoryIsNotOnTheImportPathTests(unittest.TestCase):
    """R1 (repair cycle 1): `python -m` puts the current directory first on sys.path, so every launcher that starts a command that way uses -P (Python 3.11 or newer)."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="fc-plant ")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.plant, self.marker = _planted_directory(self.base)

    def run_from_plant(self, command: list[str], **extra: str) -> subprocess.CompletedProcess[str]:
        environment = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
        environment.update(extra)
        return subprocess.run(command, cwd=self.plant, env=environment, capture_output=True, text=True, timeout=120)

    def test_the_control_without_p_does_run_the_planted_package(self) -> None:
        # (so the checks below mean something)
        self.run_from_plant([sys.executable, "-B", "-m", "forgecommand.cli", "--version"], PYTHONPATH=str(ROOT / "src"))
        self.assertTrue(self.marker.exists())

    def test_the_source_checkout_wrappers_run_nothing_planted_and_still_honour_the_checkouts_pythonpath(self) -> None:
        shown = self.run_from_plant([str(ROOT / "bin" / "forgecommand"), "--version"])
        self.assertEqual((0, "ForgeCommand 1.0.0\n"), (shown.returncode, shown.stdout), shown.stderr)
        worker = self.run_from_plant([str(ROOT / "bin" / "forgecommand-worker"), "--root", str(self.base / "w"), "--json", "status"])
        self.assertEqual(0, worker.returncode, worker.stderr)
        self.assertFalse(self.marker.exists(), "something planted in the working directory ran")
        # a caller's own PYTHONPATH still works under -P (the wrapper adds the checkout's src/ in front of it)
        extra = self.base / "extra"
        extra.mkdir()
        again = self.run_from_plant([str(ROOT / "bin" / "forgecommand"), "--version"], PYTHONPATH=str(extra))
        self.assertEqual((0, "ForgeCommand 1.0.0\n"), (again.returncode, again.stdout))
        check = self.run_from_plant([sys.executable, "-P", "-c", "import sys; print(sys.path[:2])"], PYTHONPATH=str(extra))
        self.assertIn(str(extra), check.stdout)

    def test_the_launcher_setup_writes_names_p_and_still_has_the_release_in_its_text(self) -> None:
        from forgecommand.workstation_setup import launcher_script as _launcher
        with patch("forgecommand.workstation_setup.sys.executable", "/home/example/.local/share/forgecommand/forgecommand-0123abc/venv/bin/python3"):
            text = _launcher()
        self.assertEqual('#!/bin/sh\nexec /home/example/.local/share/forgecommand/forgecommand-0123abc/venv/bin/python3 -B -P -m forgecommand.cli "$@"\n', text)
        # the readers of this text outside this repository (read only): the deployment's upgrade script takes the release id from it with this pattern,
        # and its product-qualification tool looks for the module name
        done = subprocess.run(["sed", "-n", r"s#.*/share/forgecommand/\(forgecommand-[0-9a-f]\{7,40\}\)/venv/.*#\1#p"], input=text, capture_output=True, text=True)
        self.assertEqual("forgecommand-0123abc\n", done.stdout)
        self.assertIn("forgecommand.cli", text)

    def test_every_other_module_start_of_a_command_is_isolated_or_names_p(self) -> None:
        for relative in ("src/forgecommand/acp_runtime_controller.py", "src/forgecommand/worker/executor.py"):
            self.assertIn('[sys.executable, "-P", "-m", "forgecommand.runtime.acp_supervisor"', (ROOT / relative).read_text(encoding="utf-8"), relative)
        self.assertIn('"-I", "-m", "forgecommand.check_job_runner"', (ROOT / "src" / "forgecommand" / "check_jobs.py").read_text(encoding="utf-8"))   # -I implies -P
        # ECO-D-115 S1: the legacy migrate-with-backup step is a CLI command that calls migrate_init in-process; the entrypoint starts no module of its own
        self.assertIn("migrate_init.main([", (ROOT / "src" / "forgecommand" / "cli.py").read_text(encoding="utf-8"))
        self.assertNotIn("-m forgecommand.", (ROOT / "deploy" / "docker" / "entrypoint.sh").read_text(encoding="utf-8"))
        # nothing in the shipped sources starts one of the product's own modules with a bare -m (the check commands agents run in their sandbox are not that)
        pattern = re.compile(r'(?<![-\w])-m\s+forgecommand\.|"-m",\s*"forgecommand\.')
        launchers = [ROOT / "bin" / "forgecommand", ROOT / "bin" / "forgecommand-worker", ROOT / "deploy" / "docker" / "entrypoint.sh", ROOT / "systemd" / "forgecommand.service"]
        for path in launchers + sorted((ROOT / "src" / "forgecommand").rglob("*.py")):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if pattern.search(line) and not line.lstrip().startswith(("#", '"""', "``", "*")) and '"-P"' not in line and " -P " not in line and '"-I"' not in line:
                    self.assertTrue("Run as" in line or "takes the controller lock" in line or "launcher runs this file" in line, f"{path.relative_to(ROOT)}:{number}: {line.strip()[:120]}")


# ---------------------------------------------------------------------------------------------------------------------------------------------
# A wheel built from this tree, installed into a scratch virtual environment.

def _can_build() -> str | None:
    """None when a wheel can be built offline with this interpreter, else the reason it cannot."""
    try:
        import setuptools
        import wheel  # noqa: F401
    except ImportError as exc:
        return f"setuptools and wheel are needed to build a wheel offline ({exc})"
    if int(setuptools.__version__.split(".")[0]) < 77:
        return "setuptools 77 or newer is needed (PEP 639 licence metadata)"
    if subprocess.run([sys.executable, "-m", "pip", "--version"], capture_output=True).returncode != 0:
        return "pip is not available"
    return None


def _build_wheel(source: Path, out: Path) -> Path:
    environment = {**os.environ, "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    environment.pop("PYTHONPATH", None)
    done = subprocess.run([sys.executable, "-m", "pip", "wheel", "-q", "--no-build-isolation", "--no-index", "--no-deps", "--wheel-dir", str(out), str(source)],
                          capture_output=True, text=True, env=environment, cwd=out, timeout=600)
    if done.returncode != 0:
        raise AssertionError(done.stdout + done.stderr)
    return next(out.glob("forgecommand-*.whl"))


class WheelWorld(unittest.TestCase):
    """Wheels for this tree (1.0.0) and the earlier build (0.1.0), built once for the class."""

    @classmethod
    def setUpClass(cls) -> None:
        reason = _can_build()
        if reason:
            raise unittest.SkipTest(reason)
        cls.temp = tempfile.TemporaryDirectory(prefix="fc-wheels ")
        cls.addClassCleanup(cls.temp.cleanup)
        base = Path(cls.temp.name)
        # This tree: only what a build needs, copied so that no build/ or egg-info is left in the checkout.
        tree = base / "tree"
        tree.mkdir()
        for name in ("pyproject.toml", "LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md"):
            shutil.copy2(ROOT / name, tree / name)
        shutil.copytree(ROOT / "src", tree / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"))
        (base / "new").mkdir()
        cls.new_wheel = _build_wheel(tree, base / "new")
        cls.old_wheel = None
        git = subprocess.run(["git", "cat-file", "-t", EARLIER_BUILD], cwd=ROOT, capture_output=True, text=True)
        if git.returncode == 0 and git.stdout.strip() == "commit":
            old_tree = base / "old-tree"
            old_tree.mkdir()
            archive = subprocess.run(["git", "archive", EARLIER_BUILD], cwd=ROOT, capture_output=True, check=True).stdout
            (base / "old.tar").write_bytes(archive)
            with tarfile.open(base / "old.tar") as tar:
                tar.extractall(old_tree, filter="data")
            (base / "old").mkdir()
            cls.old_wheel = _build_wheel(old_tree, base / "old")


def _make_environment(base: Path, name: str) -> Path | None:
    """A scratch virtual environment that can import jsonschema (from the interpreter's own packages), or None."""
    environment = base / name
    subprocess.run([sys.executable, "-m", "venv", "--system-site-packages", str(environment)], check=True, capture_output=True)
    probe = subprocess.run([str(environment / "bin" / "python"), "-c", "import jsonschema"], capture_output=True)
    return environment if probe.returncode == 0 else None


def _install(environment: Path, wheel_file: Path) -> None:
    # An install as an operator does it: none of this process's PYTHON* variables (the parallel runner sets PYTHONPYCACHEPREFIX, which would send the install's compiled
    # files to a folder outside the release, so the release would start without caches and a later run would then write them).
    done = subprocess.run([str(environment / "bin" / "python"), "-m", "pip", "install", "-q", "--no-index", "--no-deps", "--disable-pip-version-check", "--force-reinstall", str(wheel_file)],
                          capture_output=True, text=True, timeout=300, env=_clean_environment())
    if done.returncode != 0:
        raise AssertionError(done.stdout + done.stderr)


def _clean_environment() -> dict[str, str]:
    environment = {key: value for key, value in os.environ.items() if not key.startswith(("PYTHON", "FORGECOMMAND"))}
    return environment


def _invocations(environment: Path, root: Path) -> str:
    """The same few commands through both installed launchers; everything they print and their exit statuses, as text."""
    out = []
    for arguments in (["forgecommand", "--version"], ["forgecommand"], ["forgecommand", "--root", str(root), "status", "--json"],
                      ["forgecommand-worker", "--root", str(root), "--json", "status"], ["forgecommand-worker"], ["forgecommand-worker", "--root", str(root), "self-test", "--help"]):
        done = subprocess.run([str(environment / "bin" / arguments[0]), *arguments[1:]], capture_output=True, text=True, env=_clean_environment(), cwd=tempfile.gettempdir(), timeout=120)
        out.append(f"### {' '.join(arguments[:1] + arguments[1:2])}\n{done.stdout}{done.stderr}exit={done.returncode}\n")
    return "".join(out).replace(str(environment), "VENV").replace(str(root), "ROOT")


def _site_packages(environment: Path) -> Path:
    return next((environment / "lib").glob("python3*/site-packages"))


def _snapshot(directory: Path) -> dict[str, tuple[int, int]]:
    return {str(path.relative_to(directory)): (path.stat().st_mtime_ns, path.stat().st_size) for path in sorted(directory.rglob("*")) if path.is_file()}


class PackageDataCoverageTests(unittest.TestCase):
    def test_every_non_python_file_in_the_package_is_named_by_package_data(self) -> None:
        # The wheel test below checks only that what package-data names is shipped; a new page file that no pattern names was never
        # expected, so a built image crashed at import (templates/environments.js, found 2026-11-20).  This is the reverse direction.
        package = ROOT / "src" / "forgecommand"
        patterns = PYPROJECT["tool"]["setuptools"]["package-data"]["forgecommand"]
        named = {path for pattern in patterns for path in package.glob(pattern) if path.is_file()}
        on_disk = {path for path in package.rglob("*") if path.is_file() and path.suffix not in (".py", ".pyc") and "__pycache__" not in path.parts}
        placeholders = {package / "templates" / ".keep"}
        self.assertEqual([], sorted(path.relative_to(package).as_posix() for path in on_disk - named - placeholders),
                         "package files no [tool.setuptools.package-data] pattern names: a built wheel or image would not have them")


class WheelTests(WheelWorld):
    def test_the_wheel_holds_entry_points_and_every_template_migration_and_data_file(self) -> None:
        with zipfile.ZipFile(self.new_wheel) as archive:
            names = set(archive.namelist())
            entry_points = archive.read("forgecommand-1.0.0.dist-info/entry_points.txt").decode()
        self.assertEqual("forgecommand-1.0.0-py3-none-any.whl", self.new_wheel.name)
        self.assertEqual("[console_scripts]\nforgecommand = forgecommand.entry:cli\nforgecommand-worker = forgecommand.entry:worker\n", entry_points.strip() + "\n")
        self.assertFalse([name for name in names if ".data/scripts/" in name], "no shell script files are shipped any more")
        package = ROOT / "src" / "forgecommand"
        # every migration, every schema and contract, every data file and every template that package-data names must be in the wheel
        patterns = PYPROJECT["tool"]["setuptools"]["package-data"]["forgecommand"]
        expected = {f"forgecommand/{path.relative_to(package).as_posix()}" for pattern in patterns for path in package.glob(pattern) if path.is_file()}
        self.assertGreater(len(expected), 100)
        self.assertEqual([], sorted(expected - names))
        self.assertTrue(any(name.startswith("forgecommand/migrations/") for name in names))
        migrations = {f"forgecommand/migrations/{path.name}" for path in (package / "migrations").glob("*.sql")}
        self.assertLessEqual(migrations, names)
        self.assertIn("forgecommand/entry.py", names)

    def test_an_installed_environment_runs_both_commands_with_the_documented_version(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fc-venv ") as directory:
            base = Path(directory)
            environment = _make_environment(base, "venv")
            if environment is None:
                self.skipTest("the scratch environment cannot import jsonschema (it needs the interpreter's own packages)")
            _install(environment, self.new_wheel)
            for command in ("forgecommand", "forgecommand-worker"):
                self.assertTrue(os.access(environment / "bin" / command, os.X_OK), command)
            shown = subprocess.run([str(environment / "bin" / "forgecommand"), "--version"], capture_output=True, text=True, env=_clean_environment(), timeout=120)
            self.assertEqual((0, "ForgeCommand 1.0.0\n", ""), (shown.returncode, shown.stdout, shown.stderr))
            root = base / "worker-root"
            worker = subprocess.run([str(environment / "bin" / "forgecommand-worker"), "--root", str(root), "--json", "status"], capture_output=True, text=True, env=_clean_environment(), timeout=120)
            self.assertEqual(0, worker.returncode, worker.stderr)
            self.assertIn('"enrolled": false', worker.stdout)
            refused = subprocess.run([str(environment / "bin" / "forgecommand")], capture_output=True, text=True, env=_clean_environment(), timeout=120)
            self.assertEqual(2, refused.returncode)
            self.assertIn("forgecommand: error:", refused.stderr)

    def test_an_installed_run_writes_no_bytecode_into_the_release(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fc-venv ") as directory:
            base = Path(directory)
            environment = _make_environment(base, "venv")
            if environment is None:
                self.skipTest("the scratch environment cannot import jsonschema (it needs the interpreter's own packages)")
            _install(environment, self.new_wheel)
            package = _site_packages(environment) / "forgecommand"
            root = base / "root"
            # 1. The normal installed state: the install compiled every module, and a run leaves the release exactly as it was.
            self.assertTrue(list(package.rglob("__pycache__/__init__*.pyc")), "the install should have compiled the release in place (an environment variable sent them elsewhere?)")
            before = _snapshot(_site_packages(environment))
            _invocations(environment, root)
            self.assertEqual(before, _snapshot(_site_packages(environment)))
            # 2. Caches missing: the old launcher (python -B) wrote nothing; the entry points set the same flag before the command's own modules are imported, so the
            #    only files that can appear are those of the two modules that must be read first (the package and the entry module).
            for cache in list(package.rglob("__pycache__")):
                shutil.rmtree(cache)
            before = _snapshot(_site_packages(environment))
            _invocations(environment, root)
            written = sorted(set(_snapshot(_site_packages(environment))) - set(before))
            allowed = {"forgecommand/__pycache__/__init__.cpython-312.pyc", "forgecommand/__pycache__/entry.cpython-312.pyc"}
            minor = f"cpython-{sys.version_info.major}{sys.version_info.minor}"
            self.assertLessEqual({name.replace(minor, "cpython-312") for name in written}, allowed, written)

    def test_the_same_environment_upgrades_from_the_earlier_build_and_rolls_back(self) -> None:
        if self.old_wheel is None:
            self.skipTest(f"commit {EARLIER_BUILD} is not in this clone, so the 0.1.0 wheel could not be built")
        with tempfile.TemporaryDirectory(prefix="fc-venv ") as directory:
            base = Path(directory)
            environment = _make_environment(base, "venv")
            if environment is None:
                self.skipTest("the scratch environment cannot import jsonschema (it needs the interpreter's own packages)")
            root = base / "root"
            (root / "config").mkdir(parents=True)
            for name in ("controller.json", "policies.json", "repositories.json", "retry-policy.json"):
                shutil.copy2(ROOT / "config" / name, root / "config" / name)
            import json as _json
            body = _json.loads((root / "config" / "controller.json").read_text(encoding="utf-8"))
            body.update(omp_executable="/opt/example/bin/omp", omp_configuration_root="/opt/example/omp-config")      # (this build refuses the shipped placeholders; the earlier one did not)
            (root / "config" / "controller.json").write_text(_json.dumps(body), encoding="utf-8")
            site = _site_packages(environment)
            bin_directory = environment / "bin"

            def scripts() -> dict[str, str]:
                return {name: (bin_directory / name).read_text(encoding="utf-8", errors="replace").split("\n", 1)[0] for name in ("forgecommand", "forgecommand-worker")}

            def interpreter_of(command: str) -> bool:
                # pip writes "#!<python>" and, when that path holds a space (as this directory's does), a "#!/bin/sh" line followed by an exec of the same interpreter
                head = "\n".join((bin_directory / command).read_text(encoding="utf-8").splitlines()[:3])
                return f"{environment}/bin/python" in head

            def distributions() -> list[str]:
                return sorted(path.name for path in site.iterdir() if path.name.startswith("forgecommand"))

            _install(environment, self.old_wheel)
            old_launchers = scripts()
            self.assertEqual({"forgecommand": "#!/usr/bin/env bash", "forgecommand-worker": "#!/usr/bin/env bash"}, old_launchers)
            self.assertEqual(["forgecommand", "forgecommand-0.1.0.dist-info"], distributions())
            old_text = _invocations(environment, root)
            # upgrade in the same environment
            _install(environment, self.new_wheel)
            self.assertEqual(["forgecommand", "forgecommand-1.0.0.dist-info"], distributions(), "no stale metadata from the earlier build")
            for command in scripts():
                self.assertTrue(interpreter_of(command), command)
                self.assertNotIn("bash", (bin_directory / command).read_text(encoding="utf-8").splitlines()[0], "the shell launcher is gone")
            self.assertFalse(list(site.glob("forgecommand-0.1.0*")))
            new_text = _invocations(environment, root)
            # What must stay the same through the entry points and the launchers: the version line, the output of every call, and every exit status.
            # Three things changed on purpose since the earlier build and are normalised: the commands each usage line lists (compared below instead:
            # every command the earlier build listed is still listed, except the old forms FC-37.8a2 hid from the usage line, repos, tasks, workers-drain and workers-resume, which still
            # parse), the missing-command error that now names that list instead of "command", and the added "worker_program" key of the worker status.
            choice = re.compile(r"\{[a-z0-9,-]+\}")
            def choices(text: str) -> set[str]:
                return {name for group in choice.findall(text) for name in group[1:-1].split(",")}

            def same_but_added(text: str, version: str) -> str:
                text = choice.sub("CHOICES", text.replace(version, "VERSION"))
                text = text.replace("required: command", "required: CHOICES")
                text = re.sub(r',\s*"worker_program":\s*"VENV/bin/forgecommand-worker"', "", text)
                return re.sub(r"\s+", " ", text)

            self.assertEqual(same_but_added(old_text, "0.1.0"), same_but_added(new_text, "1.0.0"),
                             "arguments, output and exit statuses are the same through the entry points and the launchers")
            self.assertEqual(set(), choices(old_text) - choices(new_text) - {"repos", "tasks", "workers-drain", "workers-resume"}, "no command the earlier build listed is gone from the newer usage lines")
            # roll back
            _install(environment, self.old_wheel)
            self.assertEqual(old_launchers, scripts())
            self.assertEqual(["forgecommand", "forgecommand-0.1.0.dist-info"], distributions())
            self.assertEqual(old_text, _invocations(environment, root), "after the rollback the earlier build behaves as it did")
            self.assertFalse(list(site.glob("forgecommand-1.0.0*")))
            self.assertFalse((site / "forgecommand" / "entry.py").exists(), "the new entry module is gone after the rollback")

    def test_nothing_planted_in_the_working_directory_runs_from_the_installed_launcher_or_commands(self) -> None:
        from forgecommand.workstation_setup import launcher_script as _launcher
        with tempfile.TemporaryDirectory(prefix="fc-venv ") as directory:
            base = Path(directory)
            environment = _make_environment(base, "venv")
            if environment is None:
                self.skipTest("the scratch environment cannot import jsonschema (it needs the interpreter's own packages)")
            _install(environment, self.new_wheel)
            plant, marker = _planted_directory(base)
            launcher = base / "forgecommand-launcher"
            with patch("forgecommand.workstation_setup.sys.executable", str(environment / "bin" / "python3")):
                launcher.write_text(_launcher(), encoding="utf-8")
            launcher.chmod(0o755)
            for command in ([str(launcher), "--version"], [str(environment / "bin" / "forgecommand"), "--version"],
                            [str(environment / "bin" / "forgecommand-worker"), "--root", str(base / "w"), "--json", "status"]):
                done = subprocess.run(command, cwd=plant, env=_clean_environment(), capture_output=True, text=True, timeout=120)
                self.assertEqual(0, done.returncode, (command, done.stderr))
                self.assertFalse(marker.exists(), f"something planted ran from {command[0]}")
            self.assertEqual("ForgeCommand 1.0.0\n", subprocess.run([str(launcher), "--version"], cwd=plant, env=_clean_environment(), capture_output=True, text=True).stdout)

    def test_the_installed_commands_import_the_installed_package_not_a_checkout(self) -> None:
        # The installed commands import the installed package, never a checkout beside them.
        with tempfile.TemporaryDirectory(prefix="fc-venv ") as directory:
            base = Path(directory)
            environment = _make_environment(base, "venv")
            if environment is None:
                self.skipTest("the scratch environment cannot import jsonschema (it needs the interpreter's own packages)")
            _install(environment, self.new_wheel)
            located = subprocess.run([str(environment / "bin" / "python"), "-I", "-c", "import forgecommand; print(forgecommand.__file__)"], capture_output=True, text=True, cwd=ROOT,
                                     env={**_clean_environment()})
            self.assertTrue(located.stdout.strip().startswith(str(environment)), located.stdout)


# ---------------------------------------------------------------------------------------------------------------------------------------------
# A controller and a worker of different product versions (S4).  The product version is recorded, never compared: what the two sides check is the protocol "1.0"
# of the hello and the worker listener's /worker/v1 routes.  Each side is given its own version by setting __version__ in the modules of that side.

def _set_versions(case: unittest.TestCase, controller: str, worker: str) -> None:
    import importlib
    for name in ("forgecommand.worker.selftest", "forgecommand.worker.pod", "forgecommand.worker.main", "forgecommand.ssh_sessions", "forgecommand.controller"):
        importlib.import_module(name)
    for name, module in list(sys.modules.items()):
        if not name.startswith("forgecommand.") or not isinstance(getattr(module, "__version__", None), str):
            continue
        patcher = patch.object(module, "__version__", worker if name.startswith("forgecommand.worker") else controller)
        patcher.start()
        case.addCleanup(patcher.stop)


NEEDS_WORKER = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")


class _MixedVersions:
    CONTROLLER_VERSION = ""
    WORKER_VERSION = ""
    lease_seconds = 30

    def setUp(self) -> None:
        _set_versions(self, self.CONTROLLER_VERSION, self.WORKER_VERSION)
        super().setUp()

    def test_enrolment_dispatch_and_a_result_that_comes_home_verified(self) -> None:
        self.make_ready_machine()
        self.assertEqual(self.WORKER_VERSION, self.machine_row()["worker_version"], "the worker's own version is only recorded")
        task_id = self.plan_step("mixed-result")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the result to come home verified")
        self.pump(lambda: self.task_state(task_id) not in ("RESULT_PENDING", "RUNNING", "LEASED"), message="the step to be verified")
        self.assertNotIn(self.task_state(task_id), ("REWORK", "STALLED", "FAILED"))
        attempt = self.controller.db.query("SELECT controller_version FROM attempts WHERE task_id=?", (task_id,))[0]
        self.assertEqual(self.CONTROLLER_VERSION, attempt["controller_version"])

    def test_a_cancelled_step_is_stopped_on_the_machine(self) -> None:
        self.make_ready_machine()
        task_id = self.plan_step("mixed-cancel", "HANG until told to stop")
        self.pump(lambda: (self.controller.db.query("SELECT state FROM worker_jobs WHERE task_id=?", (task_id,)) or [{"state": None}])[0]["state"] == "ACCEPTED" and self.run_state(task_id) == "RUNNING",
                  message="the agent to be running on the machine")
        job_id = self.job(task_id)["job_id"]
        self.controller.cancel_task(task_id)
        self.pump(lambda: self.ledger_state(job_id) == "STOPPED" and self.job(task_id)["state"] == "STOPPED", message="the worker to report the agent stopped")


@unittest.skipUnless(NEEDS_WORKER, "OpenSSL, git and bubblewrap are needed")
class NewControllerOldWorker(_MixedVersions, E2EWorld):
    CONTROLLER_VERSION, WORKER_VERSION = "1.0.0", "0.1.0"


@unittest.skipUnless(NEEDS_WORKER, "OpenSSL, git and bubblewrap are needed")
class OldControllerNewWorker(_MixedVersions, E2EWorld):
    CONTROLLER_VERSION, WORKER_VERSION = "0.1.0", "1.0.0"


class _MixedSession:
    CONTROLLER_VERSION = ""

    def setUp(self) -> None:
        patcher = patch("forgecommand.ssh_sessions.__version__", self.CONTROLLER_VERSION)
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()

    def test_the_hello_names_each_sides_version_and_the_session_answers(self) -> None:
        self.assertEqual(("1.0", "worker", self.WORKER_VERSION), (self.worker_hello["protocol"], self.worker_hello["role"], self.worker_hello["worker_version"]))
        self.assertEqual(("1.0", "controller", self.CONTROLLER_VERSION), (self.client.hello["protocol"], self.client.hello["role"], self.client.hello["controller_version"]))
        answer = self.client.post_json("/worker/v1/jobs/next", {"free_slots": 1, "wait_seconds": 0})
        self.assertEqual(200, answer.status)


class SessionNewControllerOldWorker(_MixedSession, SessionWorld):
    CONTROLLER_VERSION, WORKER_VERSION = "1.0.0", "0.1.0"


class SessionOldControllerNewWorker(_MixedSession, SessionWorld):
    CONTROLLER_VERSION, WORKER_VERSION = "0.1.0", "1.0.0"


class ProtocolIsTheCheckTests(unittest.TestCase):
    def test_nothing_compares_product_versions_and_the_protocol_is_what_is_compared(self) -> None:
        text = {path.name: path.read_text(encoding="utf-8") for path in (ROOT / "src" / "forgecommand").rglob("*.py")}
        for name, source in text.items():
            self.assertIsNone(re.search(r"worker_version\s*(==|!=|<|>)", source), name)
            self.assertIsNone(re.search(r"(==|!=)\s*__version__|__version__\s*(==|!=)", source), name)
        for name in ("stdio.py", "ssh_sessions.py"):
            self.assertIn('get("protocol") != PROTOCOL', text[name])
        self.assertEqual('PROTOCOL_VERSION = "1.0"', next(line for line in text["worker_protocol.py"].splitlines() if line.startswith("PROTOCOL_VERSION")))


if __name__ == "__main__":
    unittest.main()
