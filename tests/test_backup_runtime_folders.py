"""USE-09 / FUN-13 (ECO-D-517 item 3): a backup holds the request records, the files attached to requests and the skills.

The keys and certificates beside the database stay out of every backup, and backup create, backup verify, restore plan and
restore apply say in plain words what a backup does not hold.  An older backup without these folders still verifies and restores.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from forgecommand import backups, render
from forgecommand.config import Settings
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.intent_world import IntentWorld

NOT_IN_BACKUP_LINE = "Not in this backup (copy these yourself to restore on another machine):"
SECRET_ITEMS = (".runtime/state/machine-ca", ".runtime/state/web-tls", ".runtime/state/credential-key", ".runtime/state/oidc",
                ".runtime/state/keys", ".runtime/state/backup-hmac.key")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(data)
    path.chmod(0o600)


class RuntimeFolderBackupTests(IntentWorld):
    def settings(self) -> Settings:
        return Settings.from_root(self.root)

    def runtime(self) -> Path:
        return Path(self.settings().runtime_dir)

    def make_backup(self, **kwargs) -> dict:
        return backups.create_backup(self.settings(), include_config=True, **kwargs)

    def fill_runtime_folders(self) -> dict[str, bytes]:
        runtime = self.runtime()
        files = {
            "requests/req-example-1.json": b'{"request_id": "req-example-1", "text": "example work"}\n',
            "documents/" + "a" * 64: b"an attached example file\n",
            "skills/" + "b" * 64 + "/package/instructions.md": b"# Example skill\n\nDo the example step.\n",
        }
        for relative, data in files.items():
            write_private(runtime / relative, data)
        for folder in ("requests", "documents", "skills", "skills/" + "b" * 64, "skills/" + "b" * 64 + "/package"):
            (runtime / folder).chmod(0o700)
        return files

    def strip_to_old_format(self, directory: Path) -> None:
        """Make the backup look like one from before this change: no runtime folders, no manifest field, no authentication code."""
        (directory / backups.HMAC_NAME).unlink(missing_ok=True)
        manifest_path = directory / backups.MANIFEST_NAME
        manifest = json.loads(manifest_path.read_text())
        for item in list(manifest["files"]):
            if item["path"].startswith("runtime/"):
                (directory / item["path"]).unlink()
                manifest["files"].remove(item)
        for folder in sorted((directory / "runtime").rglob("*"), reverse=True) if (directory / "runtime").exists() else []:
            folder.rmdir()
        if (directory / "runtime").exists():
            (directory / "runtime").rmdir()
        manifest.pop(backups.RUNTIME_FOLDERS_KEY, None)
        manifest["manifest_digest"] = hashlib.sha256(backups.canonical_bytes({k: v for k, v in manifest.items() if k != "manifest_digest"})).hexdigest()
        manifest_path.write_text(json.dumps(manifest))

    def test_the_held_folders_are_kept_beside_entries_and_never_a_secret(self) -> None:
        self.assertEqual((".runtime/requests", ".runtime/documents", ".runtime/skills"), tuple(f".runtime/{name}" for name in backups.BACKUP_RUNTIME_FOLDERS))
        self.assertLessEqual({f".runtime/{name}" for name in backups.BACKUP_RUNTIME_FOLDERS}, set(backups.KEEP_BESIDE_PATHS))
        self.assertEqual(set(SECRET_ITEMS), set(backups.SECRET_KEEP_BESIDE))
        self.assertLessEqual(set(SECRET_ITEMS), set(backups.KEEP_BESIDE_PATHS))
        self.assertFalse({f".runtime/{name}" for name in backups.BACKUP_RUNTIME_FOLDERS} & set(SECRET_ITEMS))

    def test_round_trip_copies_the_three_folders_with_a_digest_per_file_and_private_modes(self) -> None:
        files = self.fill_runtime_folders()
        result = self.make_backup()
        directory = Path(result["backup"])
        manifest = json.loads((directory / "manifest.json").read_text())
        listed = {item["path"]: item for item in manifest["files"]}
        for relative, data in files.items():
            entry = listed[f"runtime/{relative}"]
            self.assertEqual((hashlib.sha256(data).hexdigest(), len(data)), (entry["sha256"], entry["size"]))
            self.assertEqual(0o600, (directory / "runtime" / relative).stat().st_mode & 0o777)
        self.assertEqual({"requests": 1, "documents": 1, "skills": 1}, manifest[backups.RUNTIME_FOLDERS_KEY])
        for folder in (directory / "runtime").rglob("*"):
            if folder.is_dir():
                self.assertEqual(0o700, folder.stat().st_mode & 0o777, folder)
        report = backups.verify_backup(directory)
        self.assertTrue(report["runtime_folders_included"])
        target = Path(self.temp.name) / "restored"
        plan = backups.restore_plan(directory, target, local_root=self.root)
        by_hand = [item["path"] for item in plan["copy_by_hand_from_the_old_runtime_directory"]]
        for held in ("requests/", "documents/", "skills/"):
            self.assertNotIn(held, by_hand)
        for kept in ("state/credential-key", "state/machine-ca/", "folder-copies/", "backups/"):
            self.assertIn(kept, by_hand)
        backups.restore_apply(directory, target, confirm=plan["plan_digest"], local_root=self.root)
        new_runtime = Path(Settings.from_root(target).runtime_dir)
        for relative, data in files.items():
            self.assertEqual(data, (new_runtime / relative).read_bytes())
            self.assertEqual(0o600, (new_runtime / relative).stat().st_mode & 0o777)
        for folder in ("requests", "documents", "skills", "skills/" + "b" * 64):
            self.assertEqual(0o700, (new_runtime / folder).stat().st_mode & 0o777, folder)

    def test_links_and_special_files_are_left_out_and_named(self) -> None:
        self.fill_runtime_folders()
        outside = Path(self.temp.name) / "outside.json"
        outside.write_text("{}")
        (self.runtime() / "requests" / "linked.json").symlink_to(outside)
        os.mkfifo(self.runtime() / "documents" / "a-pipe")
        result = self.make_backup()
        reasons = {item["path"]: item["reason"] for item in result["excluded_files"]}
        self.assertIn("link", reasons["runtime/requests/linked.json"])
        self.assertIn("not a regular file", reasons["runtime/documents/a-pipe"])
        paths = [item["path"] for item in json.loads((Path(result["backup"]) / "manifest.json").read_text())["files"]]
        self.assertNotIn("runtime/requests/linked.json", paths)
        self.assertNotIn("runtime/documents/a-pipe", paths)
        backups.verify_backup(result["backup"])

    def test_keys_and_certificates_stay_out_and_are_named_as_secret(self) -> None:
        self.fill_runtime_folders()
        state = self.runtime() / "state"
        write_private(state / "credential-key", b"k" * 44 + b"\n")
        write_private(state / "machine-ca" / "ca.key", b"example authority key\n")
        result = self.make_backup()
        directory = Path(result["backup"])
        names = [str(path.relative_to(directory)) for path in directory.rglob("*")]
        for forbidden in ("credential-key", "machine-ca", "web-tls", "oidc", "keys", backups.KEY_FILE_NAME):
            self.assertFalse([name for name in names if forbidden in Path(name).parts], forbidden)
        report = backups.verify_backup(directory)
        for shown in (result, report):
            left = {item["path"]: item["secret"] for item in shown["not_in_backup"]}
            for secret in SECRET_ITEMS:
                self.assertTrue(left[secret], secret)
            self.assertFalse(left[".runtime/folder-copies"])
            for held in backups.BACKUP_RUNTIME_FOLDERS:
                self.assertNotIn(f".runtime/{held}", left)

    def test_create_verify_and_apply_print_one_list_of_what_is_not_in_the_backup(self) -> None:
        self.fill_runtime_folders()
        result = self.make_backup()
        report = backups.verify_backup(result["backup"])
        target = Path(self.temp.name) / "printed"
        plan = backups.restore_plan(result["backup"], target, local_root=self.root)
        applied = backups.restore_apply(result["backup"], target, confirm=plan["plan_digest"], local_root=self.root)
        for command, shown in ((("backup",), result), (("backup",), report), (("restore", "apply"), applied)):
            text = render.render(command, shown)
            self.assertEqual(1, text.count(NOT_IN_BACKUP_LINE), command)
            self.assertIn("  - .runtime/state/credential-key (secret)", text)
            self.assertIn("  - .runtime/folder-copies\n", text)
            self.assertNotIn("  - .runtime/requests", text)
        for command, shown in ((("restore", "plan"), plan), (("restore", "apply"), applied)):
            text = render.render(command, shown)
            self.assertNotIn("missing_secret_refs", text)
            self.assertNotIn("Missing secret refs", text)
            self.assertIn("Credentials to set up again on this machine (a backup never holds secrets): example_github", text)
        self.assertFalse([line for line in applied["next"] if "missing_secret_refs" in line])
        self.assertTrue([line for line in applied["next"] if "example_github" in line])
        self.assertIn("example_github", applied["missing_secret_refs"])      # (the JSON key stays)

    def test_an_older_backup_without_the_folders_still_verifies_restores_and_says_what_it_lacks(self) -> None:
        self.fill_runtime_folders()
        result = self.make_backup()
        directory = Path(result["backup"])
        self.strip_to_old_format(directory)
        report = backups.verify_backup(directory)
        self.assertFalse(report["runtime_folders_included"])
        left = [item["path"] for item in report["not_in_backup"]]
        for held in backups.BACKUP_RUNTIME_FOLDERS:
            self.assertIn(f".runtime/{held}", left)
        self.assertIn(backups.OLDER_BACKUP_LACKS, render.render(("backup",), report))
        target = Path(self.temp.name) / "from-old"
        plan = backups.restore_plan(directory, target, local_root=self.root)
        by_hand = [item["path"] for item in plan["copy_by_hand_from_the_old_runtime_directory"]]
        for held in ("requests/", "documents/", "skills/"):
            self.assertIn(held, by_hand)
        applied = backups.restore_apply(directory, target, confirm=plan["plan_digest"], local_root=self.root, accept_unauthenticated=True)
        self.assertTrue(applied["emergency_stop"])
        self.assertFalse(applied["runtime_folders_included"])
        self.assertTrue([line for line in applied["next"] if backups.OLDER_BACKUP_LACKS in line])
        self.assertIn(backups.OLDER_BACKUP_LACKS, render.render(("restore", "apply"), applied))
        self.assertFalse((Path(Settings.from_root(target).runtime_dir) / "requests").exists())

    def test_a_changed_runtime_file_or_an_unexpected_runtime_path_is_refused(self) -> None:
        files = self.fill_runtime_folders()
        result = self.make_backup()
        directory = Path(result["backup"])
        changed = directory / "runtime" / next(iter(files))
        changed.chmod(0o600)
        changed.write_bytes(b"changed")
        with self.assertRaisesRegex(ConfigurationError, "SHA-256"):
            backups.verify_backup(directory)
        result = self.make_backup()
        directory = Path(result["backup"])
        (directory / backups.HMAC_NAME).unlink()
        write_private(directory / "runtime" / "state" / "credential-key", b"x")
        manifest_path = directory / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["files"].append({"path": "runtime/state/credential-key", "sha256": hashlib.sha256(b"x").hexdigest(), "size": 1})
        manifest["manifest_digest"] = hashlib.sha256(backups.canonical_bytes({k: v for k, v in manifest.items() if k != "manifest_digest"})).hexdigest()
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ConfigurationError, "runtime"):
            backups.verify_backup(directory)
