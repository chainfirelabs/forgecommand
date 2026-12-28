"""FC-40.1e2: the optional administrator-provisioned second documents source (the mounted folder) and its chart switch.

Every test builds a scratch database and two scratch folders; nothing touches a live controller, a port or the network.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import docs_api, docs_sync
from tests.test_docs_sync import BIG, EMPTY_SHIPPED, SECRET, Base, markdown, shipped_set

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

CHART = Path(__file__).resolve().parents[1] / "deploy" / "helm" / "forgecommand"
HELM = shutil.which("helm")


class MountedBase(Base):
    def setUp(self) -> None:
        super().setUp()
        self.mount = self.root / "mount"
        self.mount.mkdir()

    def put(self, rel: str, text: str) -> Path:
        path = self.mount / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def sync(self, *, actor: str = "alice", is_admin: bool = False, shipped: dict | None = None, free_space=BIG, **extra) -> dict:  # noqa: ANN001
        extra.setdefault("mounted_directory", self.mount)
        return super().sync(actor=actor, is_admin=is_admin, shipped=shipped, free_space=free_space, **extra)

    def document(self, document_id: str):  # noqa: ANN201
        return self.rows("SELECT * FROM user_documents WHERE document_id=?", document_id)[0]

    def kinds(self, document_id: str) -> list[tuple[str, str, str]]:
        return [(v["kind"], v["actor"], v["via"]) for v in self.versions(document_id)]


class MountedLoadTests(MountedBase):
    def test_a_mounted_file_becomes_a_mounted_document_and_counts_nothing(self) -> None:
        self.put("guide.md", markdown("Guide"))
        self.put("sub/more.md", markdown("More"))
        result = self.sync()
        self.assertEqual((result["status"], result["loaded"], result["refused"]), ("done", 0, 0))
        for document_id, path in (("local-guide", "docs/guide.md"), ("local-sub-more", "docs/sub/more.md")):
            row = self.document(document_id)
            self.assertEqual((row["path"], row["origin"], row["author"]), (path, "mounted", "mounted"))
        self.assertEqual(self.kinds("local-guide"), [("content", "mounted", "mounted")])
        self.assertIsNone(self.versions("local-guide")[0]["disk_uid"])
        self.assertEqual(self.current_text("local-guide"), markdown("Guide"))
        self.assertEqual(len(self.messages(result, "mounted")), 2)

    def test_the_result_and_the_command_line_count_the_mounted_documents(self) -> None:
        """FC-M2-POLISH P1: the run row's numbers stay the folder's, and the result reports the mounted documents loaded and unchanged so the count a person reads includes them."""
        from forgecommand.cli import _docs_sync_report
        self.put("guide.md", markdown("Guide"))
        self.put("sub/more.md", markdown("More"))
        first = self.sync()
        self.assertEqual((first["mounted_loaded"], first["mounted_unchanged"]), (2, 0))
        self.assertEqual("2 documents loaded (2 from the mounted folder).", _docs_sync_report(first)[0][0])
        second = self.sync()
        self.assertEqual((second["mounted_loaded"], second["mounted_unchanged"]), (0, 2))
        self.assertEqual("0 documents loaded (2 mounted unchanged).", _docs_sync_report(second)[0][0])
        none = self.sync(mounted_directory=None)
        self.assertEqual((none["mounted_loaded"], none["mounted_unchanged"]), (0, 0))

    def test_a_refused_sync_names_the_documents_folder(self) -> None:
        from forgecommand.cli import _docs_sync_report
        missing = self.root / "no-such-docs"
        result = docs_sync.sync(self.db, missing, actor="alice", is_admin=False, shipped=EMPTY_SHIPPED, free_space=BIG, mounted_directory=self.mount)
        self.assertEqual(("refused", str(missing)), (result["status"], result["folder"]))
        self.assertIn(f"The documents folder is {missing}.", _docs_sync_report(result)[0][0])

    def test_no_mounted_folder_changes_nothing_and_an_unreadable_one_logs_one_line(self) -> None:
        self.put("guide.md", markdown("Guide"))
        for none in (None, ""):
            self.sync(mounted_directory=none)
        self.assertEqual(self.count("user_documents"), 0)
        self.sync()
        self.assertEqual(self.count("user_document_versions"), 1)
        shutil.rmtree(self.mount)
        result = self.sync()
        self.assertEqual(self.count("user_document_versions"), 1)
        self.assertEqual(len([i for i in result["log"] if "mounted documents folder could not be read" in i["message"]]), 1)
        (self.root / "target").mkdir()
        self.mount.symlink_to(self.root / "target", target_is_directory=True)
        self.sync()
        self.assertEqual(self.count("user_document_versions"), 1)

    def test_a_changed_file_is_a_new_version_and_an_unchanged_one_writes_nothing(self) -> None:
        self.put("guide.md", markdown("Guide"))
        self.sync()
        before = self.count("user_document_versions")
        self.sync()
        self.assertEqual(self.count("user_document_versions"), before)
        self.put("guide.md", markdown("Guide", "Changed text."))
        result = self.sync()
        self.assertEqual([v["version"] for v in self.versions("local-guide")], [1, 2])
        self.assertIn("Changed text.", self.current_text("local-guide"))
        self.assertTrue(any("version 2" in m for m in self.messages(result, "mounted")))

    def test_a_file_with_findings_is_not_shown_and_the_last_good_version_stays(self) -> None:
        self.put("guide.md", markdown("Guide"))
        self.sync()
        self.put("guide.md", markdown("Guide", SECRET))
        result = self.sync()
        self.assertEqual(self.current_text("local-guide"), markdown("Guide"))
        bad = self.versions("local-guide")[-1]
        self.assertEqual((bad["accepted"], bad["body"]), (0, None))
        self.assertTrue(self.messages(result, "refused"))
        self.assertEqual(result["refused"], 0)
        again = self.sync()
        self.assertEqual(len(self.versions("local-guide")), 2)
        self.assertTrue(self.messages(again, "refused"))
        self.assertNotIn("huntertwo", self.whole_database_text())

    def test_a_new_mounted_file_with_findings_is_recorded_but_never_shown(self) -> None:
        self.put("guide.md", markdown("Guide", SECRET))
        self.sync()
        self.assertIsNone(self.current_text("local-guide"))
        self.assertNotIn("huntertwo", self.whole_database_text())

    def test_a_file_gone_from_the_mount_withdraws_the_mounted_document_and_a_return_shows_it_again(self) -> None:
        path = self.put("guide.md", markdown("Guide"))
        self.sync()
        path.unlink()
        result = self.sync()
        self.assertEqual(self.kinds("local-guide")[-1], ("withdrawn", "mounted", "mounted"))
        self.assertTrue(self.messages(result, "withdrawn"))
        self.sync()
        self.assertEqual(len(self.versions("local-guide")), 2)
        self.put("guide.md", markdown("Guide"))
        self.sync()
        self.assertEqual([v["kind"] for v in self.versions("local-guide")], ["content", "withdrawn", "content"])

    def test_a_link_in_the_mount_is_ignored_and_does_not_withdraw_nor_load(self) -> None:
        self.put("guide.md", markdown("Guide"))
        self.sync()
        (self.root / "other.md").write_text(markdown("Other"), encoding="utf-8")
        (self.mount / "guide.md").unlink()
        (self.mount / "guide.md").symlink_to(self.root / "other.md")
        result = self.sync()
        self.assertEqual(self.count("user_document_versions"), 1)
        self.assertEqual([i for i in result["log"] if i["rule"] == "withdrawn"], [])

    def test_a_shipped_document_wins_a_path_clash(self) -> None:
        shipped = shipped_set(("shipped-guide", "docs/guide.md", markdown("Shipped")))
        self.put("guide.md", markdown("Mounted"))
        self.put("other.md", markdown("Other"))
        result = self.sync(shipped=shipped)
        self.assertEqual(self.current_text("shipped-guide"), markdown("Shipped"))
        self.assertEqual(self.rows("SELECT document_id FROM user_documents WHERE origin='mounted'")[0]["document_id"], "local-other")
        self.assertEqual(self.count("user_documents"), 2)
        self.assertTrue(any("shipped document wins" in m for m in self.messages(result, "mounted")))

    def test_the_mounted_document_is_served_by_the_docs_api_with_author_mounted(self) -> None:
        self.put("guide.md", markdown("Guide"))
        self.sync()
        docs_api.clear_cache()
        with mock.patch.object(docs_api, "_loaded", return_value={"source": "shipped", "note": None, "entries": []}):
            items = docs_api.index(self.db)["documents"]
        self.assertEqual([(i["id"], i["origin"], i["author"]) for i in items], [("local-guide", "mounted", "mounted")])


class MountedAuthorityTests(MountedBase):
    def test_a_members_synced_file_at_a_mounted_path_is_refused_alone(self) -> None:
        self.put("guide.md", markdown("Guide"))
        self.sync()
        self.write("guide.md", markdown("Member", "Member text."))
        self.write("mine.md", markdown("Mine"))
        result = self.sync(actor="bob")
        self.assertEqual((result["status"], result["loaded"], result["refused"]), ("done", 1, 1))
        self.assertEqual(self.current_text("local-guide"), markdown("Guide"))
        self.assertEqual(self.current_text("local-mine"), markdown("Mine"))
        self.assertTrue(any("mounted document" in m and "only an administrator" in m for m in self.messages(result, "refused")))

    def test_a_members_file_at_a_path_the_mount_adds_later_is_refused_in_the_same_sync(self) -> None:
        self.write("guide.md", markdown("Member"))
        self.put("guide.md", markdown("Guide"))
        result = self.sync(actor="bob")
        self.assertEqual((result["loaded"], result["refused"]), (0, 1))
        self.assertEqual(self.document("local-guide")["origin"], "mounted")

    def test_a_members_upload_at_a_mounted_path_is_refused(self) -> None:
        self.put("guide.md", markdown("Guide"))
        self.sync()
        done = docs_sync.upload(self.db, "guide.md", markdown("Member").encode(), actor="bob", is_admin=False, shipped=EMPTY_SHIPPED, free_space=BIG)
        self.assertEqual((done["status"], done["refused"]), ("refused", 1))
        self.assertIn("mounted document", done["message"])
        self.assertEqual(self.current_text("local-guide"), markdown("Guide"))

    def test_an_administrators_version_is_accepted_and_the_next_changed_mounted_version_supersedes_it(self) -> None:
        self.put("guide.md", markdown("Guide"))
        self.sync()
        self.write("guide.md", markdown("Admin", "Admin text."))
        result = self.sync(actor="root", is_admin=True)
        self.assertEqual(result["loaded"], 1)
        self.assertIn("Admin text.", self.current_text("local-guide"))
        self.assertEqual(self.document("local-guide")["author"], "mounted")
        self.sync(actor="root", is_admin=True)
        self.assertIn("Admin text.", self.current_text("local-guide"))
        self.assertEqual(len(self.versions("local-guide")), 2)
        self.put("guide.md", markdown("Guide", "Second mounted text."))
        again = self.sync(actor="root", is_admin=True)
        self.assertTrue(any("superseded by the changed mounted version" in m for m in self.messages(again, "superseded")))
        self.assertEqual([v["via"] for v in self.versions("local-guide")][:3], ["mounted", "sync", "mounted"])
        self.assertIn("Second mounted text.", self.versions("local-guide")[2]["body"])
        self.assertNotIn("Admin text.", self.versions("local-guide")[2]["body"])
        self.sync(actor="root", is_admin=True)
        self.assertEqual(len(self.versions("local-guide")), 3)

    def test_a_file_gone_from_the_mount_does_not_withdraw_an_administrators_current_version(self) -> None:
        path = self.put("guide.md", markdown("Guide"))
        self.sync()
        self.write("guide.md", markdown("Admin", "Admin text."))
        self.sync(actor="root", is_admin=True)
        path.unlink()
        result = self.sync(actor="root", is_admin=True)
        self.assertIn("Admin text.", self.current_text("local-guide"))
        self.assertTrue(self.messages(result, "kept"))
        self.assertEqual([i for i in result["log"] if i["rule"] == "withdrawn"], [])

    def test_remove_refuses_a_mounted_document_to_a_member_and_while_its_file_is_mounted(self) -> None:
        self.put("guide.md", markdown("Guide"))
        self.sync()
        for admin in (False, True):
            done = docs_sync.remove(self.db, "local-guide", actor="root", is_admin=admin, mounted_directory=self.mount)
            self.assertEqual(done["status"], "refused")
            self.assertIn("mounted", done["message"])
        self.assertEqual(len(self.versions("local-guide")), 1)

    def test_the_reserved_actor_cannot_sync_upload_or_remove(self) -> None:
        with self.assertRaises(ValueError):
            self.sync(actor="mounted", is_admin=True)
        with self.assertRaises(ValueError):
            docs_sync.upload(self.db, "a.md", markdown().encode(), actor="mounted", is_admin=True)
        with self.assertRaises(ValueError):
            docs_sync.remove(self.db, "local-a", actor="mounted", is_admin=True)


class MountedIntentEnvTests(unittest.TestCase):
    def test_the_intent_passes_the_environment_folder_and_treats_empty_as_none(self) -> None:
        from forgecommand import intents
        source = Path(intents.__file__).read_text(encoding="utf-8")
        self.assertIn("mounted_directory=os.environ.get(docs_sync.MOUNTED_ENV) or None", source)
        self.assertEqual(docs_sync.MOUNTED_ENV, "FORGECOMMAND_DOCS_EXTRA_DIR")


@unittest.skipIf(HELM is None or yaml is None, "helm and PyYAML are required")
class MountedChartTests(unittest.TestCase):
    def render(self, values: dict, *extra: str) -> subprocess.CompletedProcess[str]:
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as handle:
            json.dump(values, handle)
        self.addCleanup(os.unlink, handle.name)
        return subprocess.run([HELM, "template", "rel", str(CHART), "-f", handle.name, *extra], capture_output=True, text=True, timeout=120, check=False)

    def stateful(self, completed: subprocess.CompletedProcess[str]) -> dict:
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return next(i for i in yaml.safe_load_all(completed.stdout) if i and i["kind"] == "StatefulSet")["spec"]["template"]["spec"]

    def test_off_by_default_renders_no_mount_and_no_variable(self) -> None:
        spec = self.stateful(self.render({}))
        self.assertNotIn("docs-extra", json.dumps(spec))
        self.assertNotIn("FORGECOMMAND_DOCS_EXTRA_DIR", json.dumps(spec))

    def test_enabled_mounts_the_claim_read_only_and_names_the_folder(self) -> None:
        spec = self.stateful(self.render({"docs": {"extraSource": {"enabled": True, "existingClaim": "team-docs"}}}))
        (container,) = spec["containers"]
        mount = next(m for m in container["volumeMounts"] if m["name"] == "docs-extra")
        self.assertEqual((mount["mountPath"], mount["readOnly"]), ("/var/lib/forgecommand-docs-extra", True))
        volume = next(v for v in spec["volumes"] if v["name"] == "docs-extra")
        self.assertEqual(volume["persistentVolumeClaim"], {"claimName": "team-docs", "readOnly": True})
        self.assertEqual([e["value"] for e in container["env"] if e["name"] == "FORGECOMMAND_DOCS_EXTRA_DIR"], ["/var/lib/forgecommand-docs-extra"])
        self.assertNotIn("docs-extra", json.dumps(spec["initContainers"]))
        custom = self.stateful(self.render({"docs": {"extraSource": {"enabled": True, "existingClaim": "team-docs", "mountPath": "/srv/team-docs"}}}))
        self.assertEqual(custom["containers"][0]["volumeMounts"][-1]["mountPath"], "/srv/team-docs")

    def test_the_schema_and_the_template_refuse_an_incomplete_or_unsafe_source(self) -> None:
        missing = self.render({"docs": {"extraSource": {"enabled": True}}})
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("existingClaim", missing.stderr)
        skipped = self.render({"docs": {"extraSource": {"enabled": True}}}, "--skip-schema-validation")
        self.assertNotEqual(skipped.returncode, 0)
        self.assertIn("docs.extraSource.existingClaim is required", skipped.stderr)
        for bad_path in ("relative", "/a/../b", "/var/lib/forgecommand/x", "/tmp"):
            done = self.render({"docs": {"extraSource": {"enabled": True, "existingClaim": "c", "mountPath": bad_path}}})
            self.assertNotEqual(done.returncode, 0, bad_path)
        for bad_claim in ("Bad Claim", "UPPER"):
            self.assertNotEqual(self.render({"docs": {"extraSource": {"existingClaim": bad_claim}}}).returncode, 0, bad_claim)
        self.assertNotEqual(self.render({"docs": {"extraSource": {"configMap": "x"}}}).returncode, 0)


if __name__ == "__main__":
    unittest.main()


class MountedRemoveTests(MountedBase):
    """FC-40.1e2a: an administrator retires a mounted document whose file is in no configured mount."""

    def loaded(self) -> None:
        self.put("guide.md", markdown("Guide", "mounted words"))
        self.sync()

    def remove(self, *, is_admin: bool = True, mount: object = "unset", document_id: str = "local-guide") -> dict:
        return docs_sync.remove(self.db, document_id, actor="root", is_admin=is_admin, mounted_directory=self.mount if mount == "unset" else mount)  # type: ignore[arg-type]

    def live(self) -> bool:
        return self.versions("local-guide")[-1]["kind"] == "content"

    def test_an_administrator_removes_it_when_no_mount_is_configured(self) -> None:
        self.loaded()
        done = self.remove(mount=None)
        self.assertEqual(("done", 1), (done["status"], done["withdrawn"]))
        self.assertFalse(self.live())
        last = self.versions("local-guide")[-1]
        self.assertEqual((last["kind"], last["via"], last["actor"]), ("withdrawn", "remove", "root"))
        self.assertEqual(self.rows("SELECT via,withdrawn FROM docs_sync_runs WHERE via='remove'")[0]["withdrawn"], 1)

    def test_an_administrator_removes_it_when_the_file_is_gone_from_the_configured_mount(self) -> None:
        self.loaded()
        (self.mount / "guide.md").unlink()
        self.put("other.md", markdown("Other"))
        self.assertEqual(self.remove()["status"], "done")
        self.assertFalse(self.live())

    def test_it_is_refused_while_the_file_is_still_in_the_mount(self) -> None:
        self.loaded()
        before = self.versions("local-guide")
        done = self.remove()
        self.assertEqual((done["status"], done["withdrawn"]), ("refused", 0))
        self.assertIn("its file is still in the mounted folder", done["message"])
        self.assertEqual(len(self.versions("local-guide")), len(before))
        self.assertTrue(self.live())

    def test_it_is_refused_when_the_mount_cannot_be_read(self) -> None:
        self.loaded()
        done = self.remove(mount=self.root / "missing")
        self.assertEqual(done["status"], "refused")
        self.assertIn("could not be read", done["message"])
        self.assertTrue(self.live())

    def test_it_is_refused_when_the_files_folder_could_not_be_read_safely(self) -> None:
        self.loaded()
        real = docs_sync._scan_mounted

        def uncertain(directory, log):  # noqa: ANN001, ANN202
            scan = real(directory, log)
            scan.present.discard("docs/guide.md")
            scan.uncertain.append("docs/")
            return scan
        with mock.patch.object(docs_sync, "_scan_mounted", uncertain):
            done = self.remove(mount=self.mount)
        self.assertEqual(done["status"], "refused")
        self.assertIn("could not be read safely", done["message"])
        self.assertTrue(self.live())

    def test_a_member_is_refused_even_when_the_file_is_gone(self) -> None:
        self.loaded()
        (self.mount / "guide.md").unlink()
        done = self.remove(is_admin=False, mount=None)
        self.assertEqual(done["status"], "refused")
        self.assertIn("is a mounted document, which cannot be removed here", done["message"])
        self.assertTrue(self.live())

    def test_a_shipped_document_stays_unremovable_for_an_administrator(self) -> None:
        self.sync(shipped=shipped_set(("sign-in", "docs/sign-in.md", markdown("Sign in"))))
        done = self.remove(document_id="sign-in", mount=None)
        self.assertEqual(done["status"], "refused")
        self.assertIn("is a shipped document", done["message"])

    def test_history_is_kept_and_a_second_removal_is_refused(self) -> None:
        self.loaded()
        self.remove(mount=None)
        self.assertEqual([v["kind"] for v in self.versions("local-guide")], ["content", "withdrawn"])
        self.assertIn("mounted words", self.rows("SELECT body FROM user_document_versions WHERE document_id='local-guide' AND version=1")[0]["body"])
        self.assertIn("already removed", self.remove(mount=None)["message"])

    def test_turning_the_mount_back_on_keeps_it_removed_until_the_file_changes(self) -> None:
        self.loaded()
        self.remove(mount=None)
        self.sync()
        self.assertFalse(self.live())
        self.put("guide.md", markdown("Guide", "changed words"))
        self.sync()
        self.assertTrue(self.live())
