"""The container and Kubernetes guides' hand-followed commands, and the facts around them, held against the code.

The backup cleanup commands are taken from the documents and run on folders made in a temporary directory.  Only the shell part that runs inside the
container or pod is executed, with the state volume's backup folder replaced by the temporary one; Docker and Kubernetes are never called.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from typing import Any

from forgecommand import operator_commands, upgrade
from forgecommand.backups import MANIFEST_NAME
from forgecommand.file_names import create_person_path
from forgecommand.request_flow import TASK_WORDS
from tests.fixtures import job_contract_server

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
BACKUPS = "/var/lib/forgecommand/.runtime/backups"
CONTAINER_GUIDE = "guides/install-container.md"
KUBERNETES_GUIDE = "guides/install-kubernetes.md"
PRUNE_SECTIONS = ((CONTAINER_GUIDE, "The disk is full"),)


def sections(name: str) -> dict[str, str]:
    """Heading text -> the text under it, up to the next heading.  A ``#`` line inside a code fence is not a heading."""
    out: dict[str, list[str]] = {}
    title, fenced = "", False
    for line in (DOCS / name).read_text(encoding="utf-8").split("\n"):
        if line.lstrip().startswith("```"):
            fenced = not fenced
        if not fenced and re.match(r"#{1,6} ", line):
            title = line.split(" ", 1)[1].strip()
            out[title] = []
            continue
        out.setdefault(title, []).append(line)
    return {key: "\n".join(value) for key, value in out.items()}


def fences(text: str) -> list[tuple[str, str]]:
    """(language, body) of every code fence, with the fence's own indentation removed.  A fence may carry a marker after its language word, such as
    ``not-tested=needs-docker``; the marker is not part of the language."""
    found = re.findall(r"^([ \t]*)```([a-z]*)(?:[ \t]+[^\n]*)?\n(.*?)\n[ \t]*```[ \t]*$", text, re.S | re.M)
    return [(language, "\n".join(line[len(indent):] for line in body.split("\n"))) for indent, language, body in found]


def prune_commands(document: str, heading: str) -> tuple[list[str], list[str]]:
    """The section's commands that look through the backup folder: (those that remove nothing, those that remove)."""
    blocks = [body for language, body in fences(sections(document)[heading]) if language == "bash" and "find" in body and BACKUPS in body]
    return [b for b in blocks if not re.search(r"\brm\b", b)], [b for b in blocks if re.search(r"\brm\b", b)]


def run_command(block: str, folder: Path, cwd: Path) -> str:
    """Run what the reader's command would run on the backup files, with ``folder`` in place of the state volume's backup folder.

    ``... sh -c '<script>'`` runs ``<script>`` inside the container, so the script is run.  A command without ``sh -c`` hands only its ``find`` to the
    container and leaves every pipe to the reader's own shell, so the line from ``find`` on is run here as that shell would run it."""
    if "sh -c" in block:
        head, quote, tail = block.partition("'")
        words = shlex.split(head.replace("\\\n", " ") + quote + tail)
        script = words[words.index("-c") + 1]
    else:
        script = block[block.index("find "):]
    assert BACKUPS in script
    script = script.replace(BACKUPS, str(folder))
    assert "/var/lib" not in script, script
    done = subprocess.run(["sh", "-c", script], cwd=cwd, capture_output=True, text=True, timeout=60, check=False, env={"PATH": "/usr/bin:/bin"})
    assert done.returncode == 0 and not done.stderr, (done.returncode, done.stderr)
    return done.stdout


def snapshot(base: Path) -> set[str]:
    return {os.path.relpath(os.path.join(where, name), base) for where, folders, files in os.walk(base) for name in folders + files}


def complete_backup(folder: Path, moment: datetime) -> str:
    """A backup folder named the way the product names it, holding a manifest."""
    path = create_person_path(folder, "forgecommand-backup", moment, folder=True)
    (path / MANIFEST_NAME).write_text("{}\n", encoding="utf-8")
    (path / "controller.sqlite3").write_text("x\n", encoding="utf-8")
    return path.name


class BackupCleanupCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.assertNotIn(" ", str(self.base))
        self.folder = self.base / "volume" / "backups"
        self.folder.mkdir(parents=True)
        self.cwd = self.base / "cwd"
        self.cwd.mkdir()

    def decoys(self) -> None:
        """Things beside the backups that no cleanup may touch.  Several look like backups."""
        (self.base / "volume" / "state").mkdir()
        (self.base / "volume" / "state" / "controller.sqlite3").write_text("x\n", encoding="utf-8")
        for name in ("unrelated", "my notes", "forgecommand-backup_2020-01-01_00-00-00-old", "forgecommand-backup_2020-01-01_00-00-00 copy",
                     "forgecommand-backup-20200101T000000000000Z", "unrelated/forgecommand-backup_2020-01-01_00-00-00"):
            (self.folder / name).mkdir()
            (self.folder / name / MANIFEST_NAME).write_text("{}\n", encoding="utf-8")
        for unfinished in ("forgecommand-backup_2019-01-01_00-00-00", "forgecommand-backup_2099-01-01_00-00-00"):      # no manifest
            (self.folder / unfinished).mkdir()
        (self.folder / "forgecommand-backup_2018-01-01_00-00-00").write_text("a file, not a folder\n", encoding="utf-8")
        outside = self.base / "elsewhere"
        outside.mkdir()
        (outside / MANIFEST_NAME).write_text("{}\n", encoding="utf-8")
        (self.folder / "forgecommand-backup_2017-01-01_00-00-00").symlink_to(outside, target_is_directory=True)

    def several(self) -> tuple[list[str], str]:
        """Complete backups, among them ten made in the same second.  (older names, newest name).  The newest one has the oldest modification time."""
        names = [complete_backup(self.folder, datetime(2026, 1, 2, 3, 4, 5))]
        names += [complete_backup(self.folder, datetime(2026, 2, 1, 0, 0, 0)) for _ in range(10)]
        self.assertTrue(names[-1].endswith("_10"))
        for number, name in enumerate(names):
            stamp = 2_000_000_000 - number * 1000
            os.utime(self.folder / name, (stamp, stamp))
        return names[:-1], names[-1]

    def commands(self, document: str, heading: str) -> tuple[str, str]:
        preview, removal = prune_commands(document, heading)
        self.assertEqual((1, 1), (len(preview), len(removal)), f"{document}: one command that only lists and one that removes")
        return preview[0], removal[0]

    def test_the_removing_command_removes_every_complete_backup_but_the_newest(self) -> None:
        for document, heading in PRUNE_SECTIONS:
            with self.subTest(document=document):
                self.setUp()
                self.decoys()
                older, newest = self.several()
                before = snapshot(self.base)
                _preview, removal = prune_commands(document, heading)
                self.assertEqual(1, len(removal), document)
                run_command(removal[0], self.folder, self.cwd)
                gone = {f"volume/backups/{name}{suffix}" for name in older for suffix in ("", "/" + MANIFEST_NAME, "/controller.sqlite3")}
                self.assertEqual(sorted(before - gone), sorted(snapshot(self.base)))
                self.assertTrue((self.folder / newest / MANIFEST_NAME).is_file())

    def test_the_first_command_lists_what_would_go_and_removes_nothing(self) -> None:
        for document, heading in PRUNE_SECTIONS:
            with self.subTest(document=document):
                self.setUp()
                self.decoys()
                older, newest = self.several()
                preview, _removal = self.commands(document, heading)
                before = snapshot(self.base)
                lines = run_command(preview, self.folder, self.cwd).splitlines()
                self.assertEqual(before, snapshot(self.base))
                self.assertEqual([f"would remove: {self.folder / name}" for name in older] + [f"keeps: {self.folder / newest}"], lines)
                text = sections(document)[heading]
                self.assertLess(text.index(preview.split("\n")[-1]), text.index("backup verify"))

    def test_no_backup_and_one_backup_remove_nothing(self) -> None:
        for document, heading in PRUNE_SECTIONS:
            for count in (0, 1):
                with self.subTest(document=document, backups=count):
                    self.setUp()
                    self.decoys()
                    names = [complete_backup(self.folder, datetime(2026, 3, 4, 5, 6, 7)) for _ in range(count)]
                    before = snapshot(self.base)
                    preview, removal = self.commands(document, heading)
                    self.assertEqual([f"keeps: {self.folder / name}" for name in names], run_command(preview, self.folder, self.cwd).splitlines())
                    run_command(removal, self.folder, self.cwd)
                    self.assertEqual(before, snapshot(self.base))


class ComposeVolumeTests(unittest.TestCase):
    compose = (ROOT / "deploy" / "compose" / "compose.yaml").read_text(encoding="utf-8")

    def test_the_permission_fix_changes_the_owner_and_deletes_no_volume(self) -> None:
        user = re.search(r'^\s*user: "(\d+:\d+)"', self.compose, re.M).group(1)
        blocks = [body for language, body in fences(sections(CONTAINER_GUIDE)["The state volume is not writable"]) if language == "bash"]
        for body in blocks:
            self.assertNotRegex(body, r"\bdown\b.*(--volumes|\s-v\b)")
            self.assertNotRegex(body, r"\bvolume (rm|prune)\b")
        runs = [shlex.split(line) for body in blocks for line in body.replace("\\\n", " ").split("\n") if line.startswith("docker run ")]
        self.assertEqual(1, len(runs))
        words = runs[0]
        self.assertIn("chown", words)
        self.assertIn(user, words)
        target = words[words.index("--volume") + 1].split(":", 1)
        self.assertTrue(target[0].endswith("_forgecommand-state"), target)
        self.assertEqual(target[1], words[-1])

    def test_each_place_that_shows_down_with_volumes_names_every_volume_it_deletes(self) -> None:
        volumes = re.findall(r"^  (forgecommand-[a-z]+):", self.compose.split("\nvolumes:\n")[-1], re.M)
        self.assertEqual(["forgecommand-state", "forgecommand-projects"], volumes)
        shown = {title: text for title, text in sections(CONTAINER_GUIDE).items() if "down --volumes" in text}
        self.assertTrue(shown)
        for title, text in shown.items():
            for volume in volumes:
                self.assertIn(volume, text, f"{title}: {volume}")


class TroubleshootingMessageTests(unittest.TestCase):
    def test_the_listener_section_quotes_the_message_the_controller_logs(self) -> None:
        service = (ROOT / "src" / "forgecommand" / "service.py").read_text(encoding="utf-8")
        self.assertIn('"the authenticated listener at %s is not listening yet: %s"', service)
        text = sections(CONTAINER_GUIDE)["The listener is not listening yet"]
        quoted = "\n".join(body for language, body in fences(text) if language != "bash")
        self.assertRegex(quoted, r"the authenticated listener at \S+ is not listening yet: " + re.escape(operator_commands.NO_SIGN_IN_FACT))
        self.assertNotIn("requires an active token", text)

    def test_the_check_sandbox_section_quotes_what_doctor_says(self) -> None:
        doctor = (ROOT / "src" / "forgecommand" / "doctor.py").read_text(encoding="utf-8")
        found = [text for text in sections(CONTAINER_GUIDE).values() if "sandbox.controller_checks: DEGRADED" in text]
        self.assertEqual(1, len(found))
        quoted = [body for language, body in fences(found[0]) if language != "bash"]
        self.assertEqual(1, len(quoted))
        self.assertIn(quoted[0].split(": ...")[0], doctor)

    def test_the_kubernetes_guide_does_not_make_readiness_depend_on_every_probe(self) -> None:
        chart = (ROOT / "deploy" / "helm" / "forgecommand" / "templates" / "statefulset.yaml").read_text(encoding="utf-8")
        for probe in ("startupProbe", "readinessProbe", "livenessProbe"):
            self.assertIn(probe + ":", chart)
        text = sections(KUBERNETES_GUIDE)["5. Check that it is running"]
        self.assertNotRegex(text, r"ready when all three")
        self.assertRegex(text, r"the readiness probe checks every 15 seconds and marks the pod not ready after 3 failures")

    def test_going_back_after_a_failed_pod_is_limited_to_an_unchanged_database(self) -> None:
        source = (ROOT / "src" / "forgecommand" / "upgrade.py").read_text(encoding="utf-8")
        self.assertIn("Nothing was changed.", source)
        self.assertIn("helm rollback", upgrade.ROLLBACK_STATEMENT)
        text = sections(KUBERNETES_GUIDE)["Upgrade"]
        self.assertIn("`Nothing was changed.`", text)
        self.assertIn("do not run `helm rollback`", text)


def task_words(value: Any) -> list[tuple[str, str]]:
    """(state, words) of every task in a decoded example."""
    if isinstance(value, dict):
        own = [(value["state"], value["words"])] if value.get("state") in TASK_WORDS and "words" in value else []
        return own + [pair for item in value.values() for pair in task_words(item)]
    if isinstance(value, list):
        return [pair for item in value for pair in task_words(item)]
    return []


class TaskWordTests(unittest.TestCase):
    def test_the_examples_show_the_words_the_program_answers(self) -> None:
        for name in ("contracts/job-contract-v1.md", "jobs-api.md"):
            with self.subTest(document=name):
                text = (DOCS / name).read_text(encoding="utf-8")
                pairs = [pair for body in re.findall(r"```json\n(.*?)\n```", text, re.S) for pair in task_words(json.loads(body))]
                self.assertIn("CANCELED", [state for state, _words in pairs])
                self.assertEqual([], sorted({(state, words) for state, words in pairs if words != TASK_WORDS[state]}))

    def test_the_fixture_server_answers_the_words_the_program_answers(self) -> None:
        self.assertEqual({state: TASK_WORDS[state] for state in job_contract_server.TASK_WORDS}, job_contract_server.TASK_WORDS)


if __name__ == "__main__":
    unittest.main()
