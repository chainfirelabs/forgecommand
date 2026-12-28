"""Stage 17a.1 (D-028, D-033): people, their devices and per-project sharing.

Service-level, with fakes and no network beyond a throwaway loopback listener: the account records and their audit, who owns what through the
attachment, the level every action needs on a project, what each read surface shows, what the Status page and the timeline say about work the
reader may not read (and that they leak nothing), the sign-in activity, and the workstation commands.  The migration is covered at the end.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import accounts as acc
from forgecommand import request_authority
from forgecommand.errors import ConductorError
from forgecommand.intents import IntentForbidden, IntentService
from tests import fast_fixtures
from tests.account_world import SECOND, SharingWorld
from tests.intent_world import REPOSITORY


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AccountLifecycleTests(SharingWorld):
    def test_an_account_is_created_renamed_given_a_role_disabled_enabled_and_every_change_is_audited(self) -> None:
        made = self.accounts.create("Alex", "admin", actor="local-uid-1000")
        self.assertRegex(made["account_id"], r"^ac-[0-9a-f]{16}$")
        self.assertEqual(("Alex", "admin", "active", True), (made["name"], made["role"], made["state"], made["first_account"]))
        self.assertFalse(self.accounts.create("Sam", "operator", actor="x")["first_account"])
        renamed = self.accounts.rename("Alex", "Alex A", actor="x")
        self.assertEqual(("Alex A", "Alex"), (renamed["name"], renamed["was"]))
        self.assertEqual("operator", self.accounts.set_role("Alex A", "operator", actor="x")["role"])
        self.assertTrue(self.accounts.set_role("Alex A", "operator", actor="x")["unchanged"])
        self.assertEqual("disabled", self.accounts.set_state("Alex A", "disabled", actor="x")["state"])
        self.assertEqual("active", self.accounts.set_state(made["account_id"], "active", actor="x")["state"])   # also by id
        kinds = [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'ACCOUNT_%' ORDER BY audit_id")]
        self.assertEqual(["ACCOUNT_CREATED", "ACCOUNT_CREATED", "ACCOUNT_RENAMED", "ACCOUNT_ROLE_CHANGED", "ACCOUNT_DISABLED", "ACCOUNT_ENABLED"], kinds)
        first = json.loads(self.audit("ACCOUNT_CREATED")[0]["details_json"])
        self.assertEqual({"account_id": made["account_id"], "account_name": "Alex", "role": "admin", "first_account": True}, first)
        self.assertEqual("local-uid-1000", self.audit("ACCOUNT_CREATED")[0]["actor"])

    def test_names_roles_and_duplicates_are_refused_in_plain_words_and_nothing_is_created(self) -> None:
        self.accounts.create("Alice", "operator", actor="x")
        for name, role, words in (("Alice", "operator", "already an account"), ("alice", "operator", "already an account"), ("", "operator", "1 to 40 characters"),
                                  ("x" * 41, "operator", "1 to 40 characters"), ("<b>", "operator", "1 to 40 characters"), ("Bob", "superuser", "'operator' or 'admin'")):
            with self.subTest(name=name, role=role), self.assertRaisesRegex(ConductorError, words):
                self.accounts.create(name, role, actor="x")
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM accounts")[0][0])
        with self.assertRaisesRegex(ConductorError, "There is no account called"):
            self.accounts.set_role("Nobody", "admin", actor="x")

    def test_a_device_belongs_to_at_most_one_account_and_an_account_has_any_number(self) -> None:
        self.set_up_accounts(attach=False)
        self.assertFalse(self.accounts.attach("alice-phone", "Alice", actor="x")["unchanged"])
        self.assertTrue(self.accounts.attach("alice-phone", "Alice", actor="x")["unchanged"])
        self.accounts.attach("alice-laptop", "Alice", actor="x")
        with self.assertRaisesRegex(ConductorError, "already belongs to Alice.*detach it first"):
            self.accounts.attach("alice-phone", "Bob", actor="x")
        self.assertEqual(["alice-laptop", "alice-phone"], sorted(acc.devices_of(self.db, acc.account_of_principal(self.db, "alice-phone")["account_id"])))
        self.assertEqual("Alice", self.accounts.detach("alice-phone", actor="x")["account"])
        self.assertIsNone(acc.account_of_principal(self.db, "alice-phone"))
        self.assertTrue(self.accounts.detach("alice-phone", actor="x")["unchanged"])
        self.assertEqual(["ACCOUNT_DEVICE_ATTACHED", "ACCOUNT_DEVICE_ATTACHED", "ACCOUNT_DEVICE_DETACHED"],
                         [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'ACCOUNT_DEVICE%' ORDER BY audit_id")])

    def test_a_device_can_be_named_by_its_token_id_and_only_a_persons_device_can_be_attached(self) -> None:
        self.set_up_accounts(attach=False)
        token_id = self.people["alice-phone"].split(".")[1]
        self.assertEqual("alice-phone", self.accounts.attach(token_id, "Alice", actor="x")["device"])
        with self.assertRaisesRegex(ConductorError, "automation principal"):
            self.accounts.attach("robot", "Alice", actor="x")
        for bad, words in (("nobody-phone", "There is no device called"), ("0" * 16, "There is no access token"), ("bad name!", "A device is the name")):
            with self.subTest(bad), self.assertRaisesRegex(ConductorError, words):
                self.accounts.attach(bad, "Alice", actor="x")

    def test_no_audit_row_or_listing_holds_a_token_or_a_secret(self) -> None:
        self.set_up_accounts()
        self.grant("Bob", "read")
        everything = json.dumps([dict(row) for row in self.db.query("SELECT * FROM audit_events WHERE event_type LIKE 'ACCOUNT_%' OR event_type LIKE 'PROJECT_%'")], default=str)
        everything += json.dumps(self.accounts.list(), default=str) + json.dumps(self.accounts.shares(), default=str)
        for token in self.people.values():
            self.assertNotIn(token, everything)
            self.assertNotIn(token.split(".")[2], everything)
        self.assertNotIn("fct1", everything)

    def test_accounts_are_never_deleted_and_their_identity_never_changes(self) -> None:
        made = self.accounts.create("Alice", "operator", actor="x")
        with closing(sqlite3.connect(self.db.path, isolation_level=None)) as connection:
            for statement in ("DELETE FROM accounts", "UPDATE accounts SET account_id='ac-" + "0" * 16 + "'", "UPDATE accounts SET created_by='someone-else'"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            connection.execute("UPDATE accounts SET role='admin' WHERE account_id=?", (made["account_id"],))   # a role is allowed to change
            self.accounts.attach("alice-phone", "Alice", actor="x")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE account_devices SET account_id=account_id")
            self.accounts.grant(REPOSITORY, "Alice", "read", actor="x")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE project_grants SET granted_by='forged'")

    def test_the_first_account_ends_the_single_operator_rule_and_unattached_devices_are_listed(self) -> None:
        self.assertEqual([], self.accounts.list())
        self.assertIn("carol-phone", self.accounts.unattached_devices())
        self.set_up_accounts()
        self.assertEqual(["carol-phone", "phone"], self.accounts.unattached_devices())   # "phone" is the fixture's own token
        listed = {item["name"]: item for item in self.accounts.list()}
        self.assertEqual(["alice-laptop", "alice-phone"], listed["Alice"]["devices"])
        self.assertTrue(acc.accounts_exist(self.db))


class OwnershipTests(SharingWorld):
    def test_attaching_the_existing_devices_makes_their_past_requests_the_accounts_and_rewrites_nothing(self) -> None:
        asked = self.ask("alice-phone", "Tidy the docs")
        files = lambda: {path.name: path.read_bytes() for path in Path(self.controller.settings.runtime_dir).rglob("rq-*.json")}   # noqa: E731
        before = files()
        self.assertTrue(before)
        intents_before = [dict(row) for row in self.db.query("SELECT * FROM controller_intents ORDER BY created_at,rowid")]
        self.set_up_accounts()
        self.assertEqual(before, files(), "no request file was touched")
        self.assertEqual(intents_before, [dict(row) for row in self.db.query("SELECT * FROM controller_intents ORDER BY created_at,rowid")], "no intent row was touched")
        # The request now belongs to Alice: her laptop sees it and may cancel it; Bob, who has no access to the project, does not even see it.
        self.assertEqual([asked["request_id"]], self.request_ids("alice-laptop"))
        status, body = self.read("alice-laptop", f"/api/v1/requests/{asked['request_id']}")
        self.assertEqual(("Alice", "the phone", "approve", True), (body["request"]["asked_by_name"], body["request"]["asked_from"],
                                                                    body["request"]["access"]["level"], body["request"]["access"]["mine"]))
        self.assertEqual([], self.request_ids("bob-phone"))
        status, body = self.attempt("alice-laptop", "request.cancel", asked["request_id"], {"reason": "Canceled in the test"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("alice-laptop", self.audit("REQUEST_CANCELLED")[-1]["actor"])
        details = json.loads(self.audit("REQUEST_CANCELLED")[-1]["details_json"])
        self.assertEqual(("alice-laptop", "alice-phone"), (details["acting_principal"], details["original_asker"]))

    def test_before_the_first_account_any_human_device_acts_on_any_request_and_after_it_an_unattached_one_cannot(self) -> None:
        first = self.ask("alice-phone", "Tidy the docs")
        status, body = self.attempt("carol-phone", "request.cancel", first["request_id"], {"reason": "Canceled in the test"})      # D-032: still the single operator's devices
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual({first["request_id"]}, set(self.request_ids("carol-phone", "/api/v1/requests?cleared=0")))
        second = self.ask("alice-phone", "Tidy the guide")
        self.set_up_accounts()
        # Now Carol's device, which belongs to nobody, sees nothing of Alice's and can change nothing of it; the message says how to fix it.
        self.assertEqual([], self.request_ids("carol-phone"))
        status, _h, body = self.get(f"/api/v1/intents/precondition?type=request.cancel&target={second['request_id']}", self.people["carol-phone"])
        self.assertEqual(403, status)   # not even its state is described to a device that may not read the request
        self.assertIn("not shared with you", body["message"])
        envelope = self.service.new_envelope("request.cancel", second["request_id"], {}, precondition_digest="a" * 64)   # a digest guessed or taken from elsewhere does not help
        status, _h, body = self.post(envelope, self.people["carol-phone"])
        self.assertEqual((403, "forbidden"), (status, body["error"]))
        self.assertIn("not shared with you", body["message"])
        self.assertNotEqual("CANCELLED", self.get(f"/api/v1/requests/{second['request_id']}", self.people["alice-phone"])[2]["request"]["state"])
        # D-042 (F-091): a device that belongs to nobody cannot ask for work in an existing project at all, and is told how to fix that.
        status, body = self.attempt("carol-phone", "work.submit", "work", {"request": "Carol's own request", "repository_id": REPOSITORY, "risk": "LOW"})
        self.assertEqual((403, "forbidden"), (status, body["error"]))
        self.assertIn("forgecommand account attach carol-phone --account", body["message"])
        self.assertEqual([], self.request_ids("carol-phone"))
        # An unattached device is told plainly what to do when it asks for something it can read but not change (its own system controls):
        # (S-X: the facts of a whole-system control are not even read by a device that belongs to nobody)
        status, _h, body = self.get("/api/v1/intents/precondition?type=controller.resume&target=controller", self.people["carol-phone"])
        self.assertEqual(403, status)
        self.assertIn("forgecommand account attach carol-phone --account", body["message"])
        self.assertIn("this device does not belong to a person's account yet", body["message"])

    def test_the_stop_controls_stay_open_to_every_device_that_holds_the_scope(self) -> None:
        self.set_up_accounts()
        status, body = self.attempt("carol-phone", "controller.pause", "controller")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        status, _h, _body = self.get("/api/v1/intents/precondition?type=controller.resume&target=controller", self.people["carol-phone"])
        self.assertEqual(403, status)
        status, body = self.attempt("alice-phone", "controller.resume", "controller")   # an operator may
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_the_workstation_is_an_admin_and_an_admin_account_sees_and_does_everything(self) -> None:
        asked = self.ask("alice-phone", "Tidy the docs")
        self.set_up_accounts()
        self.assertEqual([asked["request_id"]], self.request_ids("root-phone"))
        status, body = self.attempt("root-phone", "work.discard", asked["plan"]["plan_id"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        viewer = self.service.viewer(self.local)
        self.assertEqual((True, True, True, request_authority.APPROVE), (viewer.admin, viewer.sees_all, viewer.acts_all, viewer.level("any/project", "someone")))
        with patch.object(IntentService, "_configured_transport", return_value="acp"):
            third = self.ask("alice-phone", "Tidy the guide")
            outcome = self.service.submit(self.local, self.bound("request.cancel", third["request_id"], {"reason": "Canceled in the test"}))
        self.assertEqual("SUCCEEDED", outcome["outcome"])

    def test_non_human_principals_act_only_on_what_they_asked_and_see_only_that_once_accounts_exist(self) -> None:
        asked = self.ask("alice-phone", "Tidy the docs")
        self.assertEqual([asked["request_id"]], self.request_ids("alice-phone"))   # before accounts a service reader sees the lot, without device names
        status, _h, body = self.get("/api/v1/requests", self.robot_token)
        self.assertEqual(200, status)
        self.assertNotIn("asked_by", body["requests"][0])
        self.set_up_accounts()
        status, _h, body = self.get("/api/v1/requests", self.robot_token)
        self.assertEqual((200, []), (status, body["requests"]))
        with self.assertRaises(ConductorError):   # the plan is refused at the plan itself, as in D-032
            self.service.work_plans.discard("robot", False, asked["plan"]["plan_id"])
        # S-X1: once accounts exist a service has a level only on work it asked for itself, so a task control on anyone else's task is refused like any other stranger's.
        with self.assertRaises(IntentForbidden):
            self.service.submit(self.robot, self.service.new_envelope("task.cancel", "T4", {}))

    def test_a_disabled_account_is_refused_on_every_device_in_plain_words_and_is_not_a_failed_sign_in(self) -> None:
        self.set_up_accounts()
        self.accounts.set_state("Alice", "disabled", actor="x")
        failures_before = len(self.audit("AUTHENTICATION_FAILED"))
        for path in ("/api/v1/session", "/api/v1/requests", "/api/v1/health-summary"):
            status, body = self.read("alice-phone", path)
            self.assertEqual((403, "account_disabled"), (status, body["error"]), path)
            self.assertIn("The account Alice is disabled", body["message"])
            self.assertIn("forgecommand account enable Alice", body["message"])
        self.assertEqual(403, self.read("alice-laptop", "/api/v1/intents/precondition?type=request.cancel&target=rq-0000000000000000")[0])
        self.assertEqual(failures_before, len(self.audit("AUTHENTICATION_FAILED")))
        self.accounts.set_state("Alice", "active", actor="x")
        self.assertEqual(200, self.read("alice-phone", "/api/v1/session")[0])

    def test_the_session_says_who_the_person_is_and_hides_system_controls_from_an_unattached_device(self) -> None:
        self.set_up_accounts()
        alice = self.read("alice-phone", "/api/v1/session")[1]
        self.assertEqual(({"name": "Alice", "role": "operator", "state": "active"}, True, False, "the phone"), (alice["account"], alice["accounts_in_use"], alice["admin"], alice["device"]))
        self.assertIn("controller.resume", alice["actions"])
        carol = self.read("carol-phone", "/api/v1/session")[1]
        self.assertIsNone(carol["account"])
        self.assertNotIn("controller.resume", carol["actions"])
        self.assertNotIn("fleet.requalify", carol["actions"])
        self.assertIn("work.submit", carol["actions"])
        self.assertTrue(self.read("root-phone", "/api/v1/session")[1]["admin"])


class ProjectOwnershipTests(SharingWorld):
    def mark_created_here(self, device: str) -> None:
        """Mark the stored requests of ``device`` as the ones that created the project (what a request for a NEW project records)."""
        for path in Path(self.controller.settings.runtime_dir).rglob("rq-*.json"):
            record = json.loads(path.read_text())
            if record["principal_id"] == device:
                record["new_project"] = "created-here"
                path.write_text(json.dumps(record))

    def test_the_owner_is_the_account_of_the_request_that_created_the_project_and_it_is_remembered(self) -> None:
        self.ask("alice-phone", "First request here")
        self.mark_created_here("alice-phone")
        self.clock.advance(seconds=30)   # requests are ordered by the second they were made in
        self.ask("bob-phone", "Second request here")
        self.set_up_accounts()
        viewer = self.service.viewer(self.principal("alice-phone"))
        self.assertTrue(viewer.owns(REPOSITORY))
        self.assertFalse(self.service.viewer(self.principal("bob-phone")).owns(REPOSITORY))
        row = self.db.query("SELECT * FROM project_owners WHERE project_id=?", (REPOSITORY,))[0]
        self.assertEqual("first-request", row["assigned_by"])
        # The owner sees the whole project, including Bob's request; Bob sees only his own.
        self.assertEqual(2, len(self.request_ids("alice-phone")))
        self.assertEqual(1, len(self.request_ids("bob-phone")))
        # Cleaning up old requests can never change who owns the project.
        for path in Path(self.controller.settings.runtime_dir).rglob("rq-*.json"):
            if json.loads(path.read_text())["principal_id"] == "alice-phone":
                path.unlink()
        self.assertTrue(self.service.viewer(self.principal("alice-phone")).owns(REPOSITORY))
        self.assertFalse(self.service.viewer(self.principal("bob-phone")).owns(REPOSITORY))

    def test_asking_first_in_an_existing_project_makes_nobody_its_owner(self) -> None:
        """B-X1: only the request that created a project makes its asker the owner; an ordinary first request (even a very early one) does not."""
        self.ask("alice-phone", "First request here")
        self.set_up_accounts()
        self.assertFalse(self.service.viewer(self.principal("alice-phone")).owns(REPOSITORY))
        self.assertEqual({}, self.service.requests.first_askers())
        self.assertEqual([], self.db.query("SELECT * FROM project_owners"))
        self.accounts.set_owner(REPOSITORY, "Alice", actor="local-uid-1000")        # an administrator names the owner
        self.assertTrue(self.service.viewer(self.principal("alice-phone")).owns(REPOSITORY))

    def test_an_administrator_can_name_a_different_owner_and_it_is_audited(self) -> None:
        self.ask("alice-phone", "First request here")
        self.mark_created_here("alice-phone")
        self.set_up_accounts()
        self.assertTrue(self.service.viewer(self.principal("alice-phone")).owns(REPOSITORY))
        self.accounts.set_owner(REPOSITORY, "Bob", actor="local-uid-1000")
        self.assertFalse(self.service.viewer(self.principal("alice-phone")).owns(REPOSITORY))
        self.assertTrue(self.service.viewer(self.principal("bob-phone")).owns(REPOSITORY))
        self.assertTrue(self.accounts.set_owner(REPOSITORY, "Bob", actor="x")["unchanged"])
        self.assertEqual("Bob", self.accounts.assigned_owners()[REPOSITORY])
        self.assertEqual(["local-uid-1000"], [row["actor"] for row in self.audit("PROJECT_OWNER_ASSIGNED") if "first request" not in row["details_json"]])

    def test_a_project_nobody_asked_in_has_no_owner_and_an_unattached_first_asker_makes_none(self) -> None:
        self.ask("carol-phone", "Carol asked first")
        self.set_up_accounts()
        self.assertFalse(self.service.viewer(self.principal("alice-phone")).owns(REPOSITORY))
        self.assertFalse(self.service.viewer(self.principal("alice-phone")).owns(SECOND))
        self.assertEqual([], self.db.query("SELECT * FROM project_owners"))
