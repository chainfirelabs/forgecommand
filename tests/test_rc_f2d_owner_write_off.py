"""RC-F2d (contract items 9 and 10): the person who shared a folder, or an administrator, writes off a copy that may never be confirmed gone, from the project's Directories list.

The intent ``work_project.directory_copy_write_off`` is exercised through the real intent service of ``tests/test_directory_grants.py`` (its ``GrantWorld``); the copy rows are the audit rows
the controller writes.  The machine's display name is patched at the one place the service reads it.  Neutral names only.  Nothing here reaches a network or the live controller.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import directory_grants, folder_snapshot, request_authority
from forgecommand.intents import IntentService
from tests import fast_fixtures
from tests.test_directory_grants import GrantWorld

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "src" / "forgecommand" / "templates"
INTENT = "work_project.directory_copy_write_off"
MACHINE = "example-machine"
JOB = "job-example-1"
DIGEST = "b" * 64


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class WriteOffWorld(GrantWorld):
    """Alice allowed a folder of the project and a copy of it is on a machine whose manifest names it ``Build machine 2``."""

    def setUp(self) -> None:
        super().setUp()
        self.grant_id = self.allow()
        names = patch("forgecommand.intents.load_machine_snapshot", side_effect=lambda _connection, machine_id: SimpleNamespace(machine=SimpleNamespace(display_name="Build machine 2")) if machine_id == MACHINE else None, create=True)
        names.start()
        self.addCleanup(names.stop)

    def key(self, grant_id: str | None = None) -> dict[str, str]:
        return {"grant_id": grant_id or self.grant_id, "job_id": JOB, "machine_id": MACHINE, "manifest_digest": DIGEST}

    def send_copy(self, *, storage: str = "memory") -> None:
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type=folder_snapshot.COPY_SENT, reason="a copy of a shared folder may now be on another machine", controller_version="test",
                          policy_version=directory_grants.POLICY, details={**self.key(), "files": 412, "bytes": 18 * 1024 * 1024, "storage_expected": storage, "state": "SENT"},
                          correlation={"machine_id": MACHINE, "dispatch_id": JOB, "outcome_class": "PENDING"})

    def move(self, event: str) -> None:
        """The controller's later row for the copy (the same audit row the sweep and the machine's answer write)."""
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type=event, reason="test", controller_version="test", policy_version=directory_grants.POLICY,
                          details={**self.key(), "files": 412, "bytes": 18 * 1024 * 1024, "storage_expected": "memory", "storage": "memory", "state": event.rsplit("_", 1)[-1]},
                          correlation={"machine_id": MACHINE, "dispatch_id": JOB, "outcome_class": "PENDING"})

    def unconfirmed(self) -> None:
        self.send_copy()
        self.move(folder_snapshot.COPY_UNCONFIRMED)

    def status(self) -> str:
        with self.db.transaction(immediate=False) as connection:
            return str(folder_snapshot.copy_state(connection, self.key())["state"])

    def written_off(self) -> list[tuple]:
        return self.sql("SELECT actor,reason FROM audit_events WHERE event_type=?", folder_snapshot.COPY_WRITTEN_OFF)

    def write_off(self, device: str, reason: str = "the machine is retired", *, project: str | None = None, **over: object) -> tuple[int, dict]:
        params: dict[str, object] = {**self.key(), "reason": reason}
        params.update(over)
        return self.try_intent(device, INTENT, project or self.project, params)


class AuthorityTests(WriteOffWorld):
    def test_the_owner_writes_off_and_the_audit_row_has_the_reason_and_the_owners_name(self) -> None:
        self.unconfirmed()
        status, body = self.write_off("alice-phone")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("WRITTEN_OFF", self.status())
        (granted_by,) = [row[3] for row in self.grants()]
        self.assertEqual([(granted_by, "the machine is retired")], self.written_off(), "the grant stores the principal that allowed it, and that is the actor written off with")
    def test_a_member_who_is_not_the_grants_owner_is_refused_and_nothing_is_written(self) -> None:
        self.unconfirmed()
        self.share(self.project, "Bob", "collaborator")
        status, body = self.write_off("bob-phone")
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("UNCONFIRMED", self.status())
        self.assertEqual([], self.written_off())

    def test_the_projects_owner_who_did_not_share_this_folder_is_refused_by_the_grant_check(self) -> None:
        """An administrator allowed the second folder, so Alice (the project's owner, who has the approve level) is neither its grantor nor an administrator."""
        second = Path(self.data).parent / "second"
        second.mkdir()
        decision = self.asked(str(second))
        status, body = self.answer("root-phone", decision)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        grant = self.grants()[-1][0]
        self.assertNotEqual(grant, self.grant_id)
        self.grant_id = grant
        self.unconfirmed()
        status, body = self.write_off("alice-phone")
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertIn("Only the person who shared the folder, or an administrator", json.dumps(body))
        self.assertEqual("UNCONFIRMED", self.status())
        self.assertEqual([], self.written_off())

    def test_an_administrator_can(self) -> None:
        self.unconfirmed()
        status, body = self.write_off("root-phone", "lost in transit")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("WRITTEN_OFF", self.status())
        self.assertEqual(["lost in transit"], [row[1] for row in self.written_off()])

    def test_a_reason_is_required(self) -> None:
        self.unconfirmed()
        for reason in ("", "   "):
            with self.subTest(reason=reason):
                status, body = self.write_off("alice-phone", reason)
                self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("UNCONFIRMED", self.status())

    def test_a_removed_copy_cannot_be_written_off(self) -> None:
        self.send_copy()
        self.move(folder_snapshot.COPY_REMOVED)
        status, body = self.write_off("alice-phone")
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("REMOVED", self.status())
        self.assertEqual([], self.written_off())

    def test_a_copy_that_was_never_sent_is_refused(self) -> None:
        status, body = self.write_off("alice-phone")
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([], self.written_off())

    def test_a_grant_of_another_project_is_refused_and_nothing_is_written(self) -> None:
        self.unconfirmed()
        other = self.begin("alice-phone", "Another project")["work_project_id"]
        self.assertNotEqual(other, self.project)
        status, body = self.write_off("alice-phone", project=other)
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertIn("not part of this project", json.dumps(body))
        self.assertEqual("UNCONFIRMED", self.status())
        self.assertEqual([], self.written_off())

    def test_the_params_are_checked(self) -> None:
        self.unconfirmed()
        for over in ({"grant_id": "x"}, {"job_id": ""}, {"manifest_digest": "short"}, {"machine_id": "Bad Machine"}, {"reason": "r" * 501}, {"path": "/etc"}):
            with self.subTest(over=over):
                status, body = self.write_off("alice-phone", **over)
                self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("UNCONFIRMED", self.status())
        self.assertEqual([], self.written_off())


class ReadTests(WriteOffWorld):
    def copies(self) -> list[dict]:
        status, body = self.read("alice-phone", f"/api/v1/work-projects/{self.project}/grants")
        self.assertEqual(200, status, body)
        return body["live"][0]["copies"]

    def test_the_grants_read_names_the_machine_and_carries_what_the_page_needs_to_write_off(self) -> None:
        self.unconfirmed()
        (copy,) = self.copies()
        self.assertEqual(("Build machine 2", MACHINE, 412, 18 * 1024 * 1024, "UNCONFIRMED", JOB, DIGEST),
                         (copy["machine_name"], copy["machine"], copy["files"], copy["bytes"], copy["state"], copy["job_id"], copy["manifest_digest"]))

    def test_a_machine_with_no_readable_name_falls_back_to_its_id(self) -> None:
        self.unconfirmed()
        with patch("forgecommand.intents.load_machine_snapshot", return_value=None, create=True):
            (copy,) = self.copies()
        self.assertEqual(MACHINE, copy["machine_name"])

    def test_a_removed_copy_is_not_listed(self) -> None:
        self.send_copy()
        self.move(folder_snapshot.COPY_REMOVED)
        self.assertEqual([], self.copies())


class WiringTests(unittest.TestCase):
    def test_the_intent_is_known_and_needs_the_approve_level_like_stop_sharing(self) -> None:
        self.assertEqual(("work_project", "approve"), request_authority.INTENT_ACCESS[INTENT])
        self.assertEqual(request_authority.INTENT_ACCESS["work_project.directory_revoke"], request_authority.INTENT_ACCESS[INTENT])

    def test_the_document_has_a_row_beside_stop_sharing(self) -> None:
        text = (ROOT / "docs" / "contracts" / "work-projects-v1.md").read_text()
        self.assertIn("work_project.directory_copy_write_off", text)
        self.assertFalse((ROOT / "src" / "forgecommand" / "docs_shipped" / "docs" / "contracts").exists())      # contracts are not part of the shipped user documents

    def test_the_service_has_the_methods(self) -> None:
        self.assertTrue(all(hasattr(IntentService, name) for name in ("_v_wp_copy_write_off", "_x_wp_copy_write_off")))


class PageWordsTests(unittest.TestCase):
    """The page's text, read from the template (the page is built from text nodes only)."""

    js = (TEMPLATES / "dashboard.js").read_text()

    def test_each_unconfirmed_copy_has_a_write_off_button_that_opens_a_sheet_with_a_required_reason(self) -> None:
        self.assertTrue("'Write off'" in self.js, "the button is missing")
        sheet = self.function("openWriteOff")
        self.assertTrue(f"intent:'{INTENT}'" in sheet, "the sheet sends the wrong intent")
        self.assertTrue("needsReason:true" in sheet, "the sheet asks for no reason")
        self.assertFalse("reasonOptional" in sheet, "the reason must be required")
        for name in ("grant_id", "machine_id", "job_id", "manifest_digest"):
            self.assertTrue(name in sheet, name)

    def function(self, name: str) -> str:
        start = self.js.find(f"function {name}(")
        self.assertGreaterEqual(start, 0, f"{name} is missing")
        end = self.js.find("\nfunction ", start + 10)
        return self.js[start:end]

    def test_the_line_names_the_machine_by_its_display_name_and_the_old_words_are_gone(self) -> None:
        self.assertFalse("'Copied to '" in self.js, "the old words are still there")
        self.assertTrue("copy.machine_name" in self.js, "the line does not use the display name")
        self.assertTrue("erased if the machine lost power" in self.js, "the memory sentence is missing")

    def test_the_line_shows_files_size_state_and_storage(self) -> None:
        line = self.function("copyLine")
        for part in ("copy.files", "copy.bytes", "copy.state", "storage"):
            self.assertTrue(part in line, part)
        self.assertTrue(re.search(r"MiB", self.js) is not None)


if __name__ == "__main__":
    unittest.main()
