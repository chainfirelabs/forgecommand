"""FC-30 (D-085): work projects: creation on submit, naming, rename, members, repository links, the role matrix, legacy mode, and a non-member's "not found".

* Every request belongs to one work project: a submit without ``work_project_id`` creates one the asker owns, named from the request's first line; with one, the asker needs the collaborator role.
* A work project role only ever narrows: a collaborator who may not ask on a repository cannot link it, and a viewer cannot ask for work at all.  Nothing here widens what ``request_authority`` allows.
* A person who is not a member gets exactly the answer a missing project gets (404), from every intent and every read.
* The intents are exactly-once (idempotency key, precondition digest, 412 when the state moved).  Reads never write.
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import sqlite3
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from contextlib import closing

from forgecommand import project_messages as pm
from forgecommand import projects
from forgecommand.projects import WorkProjects, name_from_text
from forgecommand.service import BackgroundServer, make_handler
from tests import fast_fixtures
from tests.account_world import SECOND, SharingWorld
from tests.intent_world import REPOSITORY
from tests.test_external_jobs import JobWorld
from tests.test_intent_transports import call


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class NamingTests(unittest.TestCase):
    def test_the_name_is_the_first_line_collapsed_and_cut_at_a_word_boundary(self) -> None:
        self.assertEqual("Tidy the docs", name_from_text("Tidy the docs"))
        self.assertEqual("Tidy the docs", name_from_text("\n\n   Tidy\t the   docs  \nsecond line"))
        long = "Update the documentation of the whole controller so that every operator command is described with an example"
        cut = name_from_text(long)
        self.assertLessEqual(len(cut), 80)
        self.assertTrue(cut.endswith("…"))
        self.assertTrue(long.startswith(cut[:-1]))
        self.assertFalse(cut[:-1].endswith(" "))
        self.assertEqual("Update the documentation of the whole controller so that every operator command…", cut)
        self.assertEqual(80, len(name_from_text("x" * 200)), "one long word is cut at the limit")
        self.assertEqual("a" * 80, name_from_text("a" * 80))

    def test_markdown_marks_in_front_of_the_first_line_are_not_part_of_the_name(self) -> None:      # issue 192
        self.assertEqual("Project Example: a small tool", name_from_text("# Project Example: a small tool\n\n## Goals\n- one"))
        self.assertEqual("Tidy the docs", name_from_text("---\n\n### **Tidy the docs** ##\nsecond line"))
        self.assertEqual("Tidy the docs", name_from_text("> - Tidy the docs"))
        self.assertEqual("New project", name_from_text("#\n***\n"))
        self.assertEqual("my_tool v2", name_from_text("my_tool v2"))

    def test_an_empty_request_is_called_new_project_and_a_secret_is_not_put_in_the_name(self) -> None:
        for empty in ("", "   \n\t ", None):
            self.assertEqual("New project", name_from_text(empty))
        self.assertNotIn("sk-", name_from_text("Use the key sk-abcdefghijklmnopqrstuvwxyz0123456789ABCD to call the service"))


class ProjectWorld(SharingWorld):
    """Alice owns the first repository; Bob and Dana are operators with no access; Root is an administrator.  Accounts exist, so every role matters."""

    def setUp(self) -> None:
        super().setUp()
        self.set_up_accounts()
        self.accounts.set_owner(REPOSITORY, "Alice", actor="test")
        self.accounts.grant(REPOSITORY, "Bob", "edit", actor="test")
        self.accounts.set_owner(SECOND, "Alice", actor="test")
        self.store = WorkProjects(self.db)
        self.account_ids = {account["name"]: account["account_id"] for account in self.accounts.list()}

    # ---- helpers
    def sql(self, statement: str, *args: object) -> list[tuple]:
        with closing(sqlite3.connect(self.db.path)) as connection:
            return connection.execute(statement, args).fetchall()

    def begin(self, device: str = "alice-phone", text: str = "Tidy the docs", **params: object) -> dict:
        return self.submit_work(text, token=self.people[device], repository_id=params.pop("repository_id", REPOSITORY), risk="LOW", **params)

    def intent(self, device: str, intent_type: str, project: str, **params: object) -> tuple[int, dict]:
        status, _headers, body = self.act(intent_type, project, params, self.people[device])
        return status, body

    def share(self, project: str, who: str, role: str) -> None:
        status, body = self.intent("alice-phone", "work_project.member_set", project, member_id=self.account_ids[who], role=role)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)

    def read(self, device: str, path: str) -> tuple[int, dict]:
        status, _headers, body = self.get(path, self.people[device])
        return status, body

    def try_intent(self, device: str, name: str, target: str, params: dict | None = None) -> tuple[int, dict]:
        """Send an intent as the page would, but also when the precondition is refused to this person (a non-member): then it goes without a digest and the refusal comes first."""
        status, _headers, reading = self.get(f"/api/v1/intents/precondition?type={name}&target={target}", self.people[device])
        extra = {"precondition_digest": reading["precondition_digest"]} if status == 200 else {}
        envelope = self.service.new_envelope(name, target, params or {}, idempotency_key="try-" + os.urandom(8).hex(), **extra)
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body


class CreationTests(ProjectWorld):
    def test_a_submit_without_a_project_creates_one_the_asker_owns_named_from_the_text(self) -> None:
        result = self.begin(text="Tidy the docs\nand fix the typos")
        project = result["work_project_id"]
        self.assertRegex(project, r"^pj-[0-9a-f]{16}$")
        row, = self.sql("SELECT name,owner_id,state,retention_days FROM work_projects")
        self.assertEqual(("Tidy the docs", self.account_ids["Alice"], "ACTIVE", 90), row)
        self.assertEqual([(self.account_ids["Alice"], "owner")], self.sql("SELECT member_id,role FROM work_project_members"))
        self.assertEqual([(result["request_id"], project, "submit")], self.sql("SELECT request_id,work_project_id,source FROM work_project_requests"))
        self.assertEqual(project, self.service._requests()._load(result["request_id"])["work_project_id"], "the request file carries the project as a hint for the linker")
        self.assertEqual(["CREATED"], [kind for (kind,) in self.sql("SELECT kind FROM work_project_events")])
        self.assertEqual([("GRANTED", "owner")], self.sql("SELECT kind,role FROM work_project_member_events"))
        first, = self.sql("SELECT seq,kind,author,body,source_event FROM project_messages")
        self.assertEqual((1, "operator", f"person:{self.account_ids['Alice']}", "Tidy the docs\nand fix the typos", f"request:{result['request_id']}:text"), first)

    def test_a_submit_into_a_named_project_adds_a_request_and_no_project(self) -> None:
        project = self.begin()["work_project_id"]
        self.clock.advance(seconds=5)
        second = self.begin(text="A second thing", work_project_id=project)
        self.assertEqual(project, second["work_project_id"])
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM work_projects")[0][0])
        self.assertEqual(2, self.sql("SELECT COUNT(*) FROM work_project_requests WHERE work_project_id=?", project)[0][0])
        self.assertEqual(["operator", "operator"], [kind for (kind,) in self.sql("SELECT kind FROM project_messages ORDER BY seq")])

    def test_a_viewer_cannot_ask_for_work_and_a_non_member_is_told_the_project_is_not_known(self) -> None:
        project = self.begin()["work_project_id"]
        self.share(project, "Bob", "viewer")
        before = self.sql("SELECT COUNT(*) FROM work_project_requests")[0][0]
        status, body = self.attempt("bob-phone", "work.submit", "work", {"request": "Bob tries", "work_project_id": project, "repository_id": REPOSITORY, "risk": "LOW"})
        self.assertEqual(403, status, body)
        self.assertIn("does not allow that", json.dumps(body))
        status, body = self.attempt("dana-phone", "work.submit", "work", {"request": "Dana tries", "work_project_id": project, "repository_id": REPOSITORY, "risk": "LOW"})
        missing_status, missing = self.attempt("dana-phone", "work.submit", "work", {"request": "Dana tries", "work_project_id": "pj-" + "0" * 16, "repository_id": REPOSITORY, "risk": "LOW"})
        self.assertEqual((404, 404), (status, missing_status))
        self.assertEqual(body["error"], missing["error"], "a project the person may not know reads exactly like one that does not exist")
        self.assertEqual(before, self.sql("SELECT COUNT(*) FROM work_project_requests")[0][0])

    def test_a_collaborator_may_ask_but_the_repository_rules_still_apply(self) -> None:
        project = self.begin()["work_project_id"]
        self.share(project, "Bob", "collaborator")
        self.clock.advance(seconds=5)
        status, body = self.attempt("bob-phone", "work.submit", "work", {"request": "Bob adds work", "work_project_id": project, "repository_id": REPOSITORY, "risk": "LOW"})
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        # Dana is a collaborator too, but has no edit access on the repository: the role never widens that
        self.share(project, "Dana", "collaborator")
        status, body = self.attempt("dana-phone", "work.submit", "work", {"request": "Dana tries the repository", "work_project_id": project, "repository_id": REPOSITORY, "risk": "LOW"})
        self.assertEqual(403, status, body)
        self.assertIn("edit access", json.dumps(body))

    def test_a_project_that_is_not_active_takes_no_new_work(self) -> None:
        project = self.begin()["work_project_id"]
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state='ENDED' WHERE work_project_id=?", (project,))
            connection.commit()
        status, body = self.attempt("alice-phone", "work.submit", "work", {"request": "More", "work_project_id": project, "repository_id": REPOSITORY, "risk": "LOW"})
        self.assertEqual((422, "FAILED"), (status, body["outcome"]), body)
        self.assertIn("not active", json.dumps(body))

    def test_a_malformed_project_id_is_a_plain_400(self) -> None:
        status, body = self.attempt("alice-phone", "work.submit", "work", {"request": "x", "work_project_id": "pj-nope"})
        self.assertEqual(400, status, body)

    def test_the_request_file_with_the_new_field_is_read_like_any_other_and_unknown_keys_are_ignored(self) -> None:
        result = self.begin()
        flow = self.service._requests()
        record = flow._load(result["request_id"])
        self.assertIn("work_project_id", record)
        record["a_key_from_a_later_release"] = {"x": 1}
        flow._save(record)
        view = flow.get(result["request_id"])
        self.assertEqual(result["request_id"], view["request_id"], "a file with a key this release does not know is still read")


class RenameTests(ProjectWorld):
    def test_the_owner_renames_and_a_controller_message_records_it(self) -> None:
        project = self.begin()["work_project_id"]
        status, body = self.intent("alice-phone", "work_project.rename", project, name="  Docs   cleanup ")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual({"work_project_id": project, "name": "Docs cleanup", "changed": True}, body["result"])
        self.assertEqual("Docs cleanup", self.sql("SELECT name FROM work_projects")[0][0])
        self.assertEqual(["CREATED", "RENAMED"], [kind for (kind,) in self.sql("SELECT kind FROM work_project_events ORDER BY event_id")])
        message = self.sql("SELECT kind,author,body FROM project_messages ORDER BY seq DESC LIMIT 1")[0]
        self.assertEqual(("controller", "controller", 'The project was renamed from "Tidy the docs" to "Docs cleanup".'), message)
        self.assertEqual(1, len(self.audit("WORK_PROJECT_RENAMED")))

    def test_the_same_name_changes_nothing_and_bad_names_are_refused(self) -> None:
        project = self.begin()["work_project_id"]
        status, body = self.intent("alice-phone", "work_project.rename", project, name="Tidy the docs")
        self.assertEqual({"work_project_id": project, "name": "Tidy the docs", "changed": False}, body["result"])
        self.assertEqual(["CREATED"], [kind for (kind,) in self.sql("SELECT kind FROM work_project_events")])
        for bad in ("", "   ", "x" * 121, "bell\x07"):
            status, body = self.intent("alice-phone", "work_project.rename", project, name=bad)
            self.assertIn(status, (400, 200), bad)
            self.assertNotEqual("SUCCEEDED", body.get("outcome"), bad)
        self.assertEqual("Tidy the docs", self.sql("SELECT name FROM work_projects")[0][0])

    def test_a_stale_digest_is_a_412_and_changes_nothing(self) -> None:
        project = self.begin()["work_project_id"]
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=work_project.rename&target={project}", self.people["alice-phone"])
        self.assertEqual(200, status, reading)
        self.assertEqual(200, self.intent("alice-phone", "work_project.rename", project, name="First")[0])
        envelope = self.service.new_envelope("work_project.rename", project, {"name": "Second"}, idempotency_key="stale-1", precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["alice-phone"])
        self.assertEqual(412, status, body)
        self.assertEqual("First", self.sql("SELECT name FROM work_projects")[0][0])

    def test_a_duplicate_with_the_same_key_replays_and_changes_nothing_twice(self) -> None:
        project = self.begin()["work_project_id"]
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=work_project.rename&target={project}", self.people["alice-phone"])
        envelope = self.service.new_envelope("work_project.rename", project, {"name": "Once"}, idempotency_key="once-1", precondition_digest=reading["precondition_digest"])
        first = self.post(envelope, self.people["alice-phone"])
        second = self.post(envelope, self.people["alice-phone"])
        self.assertEqual((200, 200, True), (first[0], second[0], second[2]["idempotent_replay"]))
        self.assertEqual(["CREATED", "RENAMED"], [kind for (kind,) in self.sql("SELECT kind FROM work_project_events ORDER BY event_id")])


class MemberTests(ProjectWorld):
    def test_the_owner_grants_changes_and_removes_with_an_event_for_each(self) -> None:
        project = self.begin()["work_project_id"]
        bob = self.account_ids["Bob"]
        self.share(project, "Bob", "viewer")
        self.share(project, "Bob", "collaborator")
        status, body = self.intent("alice-phone", "work_project.member_set", project, member_id=bob, role="collaborator")
        self.assertEqual(False, body["result"]["changed"], "the same role again changes nothing")
        status, body = self.intent("alice-phone", "work_project.member_remove", project, member_id=bob)
        self.assertEqual({"work_project_id": project, "member_id": bob, "removed": True}, body["result"])
        self.assertEqual([("GRANTED", "viewer", None), ("CHANGED", "collaborator", "viewer"), ("REMOVED", None, "collaborator")],
                         self.sql("SELECT kind,role,previous_role FROM work_project_member_events WHERE member_id=? ORDER BY event_id", bob))
        self.assertEqual([self.account_ids["Alice"]], [member for (member,) in self.sql("SELECT member_id FROM work_project_members")])
        status, body = self.intent("alice-phone", "work_project.member_remove", project, member_id=bob)
        self.assertEqual(False, body["result"]["removed"], "removing someone who is not a member changes nothing")

    def test_the_owner_role_cannot_be_given_or_taken(self) -> None:
        project = self.begin()["work_project_id"]
        alice = self.account_ids["Alice"]
        for params in ({"member_id": self.account_ids["Bob"], "role": "owner"}, {"member_id": alice, "role": "collaborator"}):
            status, body = self.intent("alice-phone", "work_project.member_set", project, **params)
            self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        status, body = self.intent("alice-phone", "work_project.member_remove", project, member_id=alice)
        self.assertEqual("FAILED", body["outcome"])
        self.assertEqual([(alice, "owner")], self.sql("SELECT member_id,role FROM work_project_members"))

    def test_the_member_must_be_a_known_account_or_principal_and_not_a_device_of_an_account(self) -> None:
        project = self.begin()["work_project_id"]
        status, body = self.intent("alice-phone", "work_project.member_set", project, member_id="nobody-at-all", role="viewer")
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("not known", json.dumps(body))
        status, body = self.intent("alice-phone", "work_project.member_set", project, member_id="bob-phone", role="viewer")
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("That id belongs to a device. Share the project with the person's account instead.", json.dumps(body))
        for given_away in ("Bob", "ac-", "account"):      # no account name or id is disclosed
            self.assertNotIn(given_away, json.dumps(body).replace("person's account instead", ""))
        status, body = self.intent("alice-phone", "work_project.member_set", project, member_id="robot", role="viewer")      # (a principal that belongs to no account is a fine member)
        self.assertEqual("SUCCEEDED", body["outcome"], body)

    def test_a_project_has_at_most_100_members(self) -> None:
        project = self.begin()["work_project_id"]
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            for number in range(99):
                connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,?,'viewer','x','2026-10-26T00:00:00')", (project, f"m{number}"))
            connection.commit()
        status, body = self.intent("alice-phone", "work_project.member_set", project, member_id=self.account_ids["Bob"], role="viewer")
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("at most 100", json.dumps(body))


class RepositoryLinkTests(ProjectWorld):
    def test_a_collaborator_with_the_right_on_the_repository_links_and_unlinks(self) -> None:
        project = self.begin()["work_project_id"]
        self.share(project, "Bob", "collaborator")
        status, body = self.intent("bob-phone", "work_project.repository_link", project, repository_id=REPOSITORY)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual([REPOSITORY], self.store.current_repositories(project))
        self.assertEqual("selected", self.sql("SELECT source FROM work_project_repositories WHERE actor='bob-phone'")[0][0])
        status, body = self.intent("bob-phone", "work_project.repository_link", project, repository_id=REPOSITORY)
        self.assertEqual(False, body["result"]["changed"])
        status, body = self.intent("bob-phone", "work_project.repository_unlink", project, repository_id=REPOSITORY)
        self.assertEqual((True, False), (body["result"]["changed"], body["result"]["linked"]))
        self.assertEqual([], self.store.current_repositories(project))
        self.assertEqual(["LINKED", "UNLINKED"], [kind for (kind,) in self.sql("SELECT kind FROM work_project_repositories WHERE actor='bob-phone' ORDER BY event_id")])
        status, body = self.intent("bob-phone", "work_project.repository_unlink", project, repository_id=REPOSITORY)
        self.assertEqual(False, body["result"]["changed"])

    def test_a_collaborator_without_the_right_on_the_repository_cannot_link_it(self) -> None:
        project = self.begin()["work_project_id"]
        self.share(project, "Dana", "collaborator")
        status, body = self.intent("dana-phone", "work_project.repository_link", project, repository_id=REPOSITORY)
        self.assertEqual(403, status, body)
        self.assertIn("edit access", json.dumps(body))
        self.assertEqual([], self.store.current_repositories(project))

    def test_an_unregistered_repository_is_refused_and_at_most_50_are_linked(self) -> None:
        project = self.begin()["work_project_id"]
        status, body = self.intent("root-phone", "work_project.repository_link", project, repository_id="acme/not-registered")      # (an administrator may ask anywhere, so the registry is what refuses)
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("not registered", json.dumps(body))
        with closing(sqlite3.connect(self.db.path)) as connection:
            for number in range(50):
                connection.execute("INSERT INTO work_project_repositories(work_project_id,repository_id,kind,source,actor,intent_id,created_at) VALUES(?,?,'LINKED','selected','x',NULL,'2026-10-26T00:00:00')", (project, f"example/r{number}"))
            connection.commit()
        status, body = self.intent("root-phone", "work_project.repository_link", project, repository_id=SECOND)
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("at most 50", json.dumps(body))

    def test_the_link_is_a_record_and_does_not_change_what_a_request_may_do(self) -> None:
        project = self.begin()["work_project_id"]
        self.share(project, "Dana", "collaborator")
        self.assertEqual(200, self.intent("alice-phone", "work_project.repository_link", project, repository_id=SECOND)[0])
        # a link to SECOND does not let Dana (no edit access there) ask for work on it
        status, body = self.attempt("dana-phone", "work.submit", "work", {"request": "Dana on second", "work_project_id": project, "repository_id": SECOND, "risk": "LOW"})
        self.assertEqual(403, status, body)


class LinkNarrowingTests(ProjectWorld):
    def test_the_executor_judges_the_right_on_the_repository_again_when_it_runs(self) -> None:
        from forgecommand.projects import WorkProjectError
        project = self.begin()["work_project_id"]
        self.share(project, "Dana", "collaborator")      # (a collaborator, but with no right to ask on the repository)
        with self.assertRaises(WorkProjectError):
            self.service._x_wp_repository_link(self.principal("dana-phone"), project, {"repository_id": REPOSITORY})
        self.assertEqual([], self.store.current_repositories(project))
        self.service._x_wp_repository_link(self.principal("alice-phone"), project, {"repository_id": REPOSITORY})      # the owner may
        self.assertEqual([REPOSITORY], self.store.current_repositories(project))

    def test_access_withdrawn_between_authorization_and_execution_is_caught(self) -> None:
        import dataclasses
        from unittest import mock
        project = self.begin()["work_project_id"]
        self.share(project, "Bob", "collaborator")
        real = self.service._x_wp_repository_link

        def withdraw_then_run(principal, target, params):
            self.accounts.revoke(REPOSITORY, "Bob", actor="test")      # (the grant goes after the authorize step)
            return real(principal, target, params)
        spec = self.service.specs["work_project.repository_link"]
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=work_project.repository_link&target={project}", self.people["bob-phone"])
        self.assertEqual(200, status)
        with mock.patch.dict(self.service.specs, {"work_project.repository_link": dataclasses.replace(spec, execute=withdraw_then_run)}):
            envelope = self.service.new_envelope("work_project.repository_link", project, {"repository_id": REPOSITORY}, idempotency_key="race-1", precondition_digest=reading["precondition_digest"])
            status, _h, body = self.post(envelope, self.people["bob-phone"])
        self.assertEqual("FAILED", body.get("outcome"), body)
        self.assertEqual([], self.store.current_repositories(project))


class RoleMatrixTests(ProjectWorld):
    """Every work project intent, per role.  viewer < collaborator < owner; an administrator acts on every project; a non-member is told the project is not known."""

    INTENTS = {
        "work_project.rename": ("owner", lambda w: {"name": "Matrix"}),
        "work_project.member_set": ("owner", lambda w: {"member_id": "robot", "role": "viewer"}),
        "work_project.member_remove": ("owner", lambda w: {"member_id": "robot"}),
        "work_project.repository_link": ("collaborator", lambda w: {"repository_id": REPOSITORY}),
        "work_project.repository_unlink": ("collaborator", lambda w: {"repository_id": REPOSITORY}),
    }
    ORDER = ("viewer", "collaborator", "owner")

    def test_each_intent_by_role(self) -> None:
        project = self.begin()["work_project_id"]
        self.share(project, "Bob", "viewer")
        for name, (needed, params) in self.INTENTS.items():
            for role in self.ORDER:
                with self.subTest(intent=name, role=role):
                    status, body = self.matrix_call(project, "bob-phone", role, name, params(self))
                    if self.ORDER.index(role) >= self.ORDER.index(needed):
                        self.assertEqual(200, status, (name, role, body))
                    else:
                        self.assertEqual(403, status, (name, role, body))
                        self.assertIn("does not allow that", json.dumps(body))
            with self.subTest(intent=name, role="administrator"):
                status, body = self.try_intent("root-phone", name, project, params(self))
                self.assertEqual(200, status, (name, body))
            with self.subTest(intent=name, role="non-member"):
                status, body = self.try_intent("dana-phone", name, project, params(self))
                missing_status, missing = self.try_intent("dana-phone", name, "pj-" + "f" * 16, params(self))
                self.assertEqual((404, 404), (status, missing_status), (name, body))
                self.assertEqual(body["error"], missing["error"])
            with self.subTest(intent=name, role="no account"):
                status, body = self.try_intent("carol-phone", name, project, params(self))
                self.assertEqual(404, status, (name, body))

    def matrix_call(self, project: str, device: str, role: str, name: str, params: dict) -> tuple[int, dict]:
        """Alice (the owner) sets Bob's role, then Bob tries the intent; the owner row is Alice's own, so "owner" is Alice trying it."""
        if role == "owner":
            return self.try_intent("alice-phone", name, project, params)
        self.share(project, "Bob", role)
        return self.try_intent(device, name, project, params)

    def test_the_precondition_of_a_project_is_given_only_to_a_member(self) -> None:
        project = self.begin()["work_project_id"]
        path = f"/api/v1/intents/precondition?type=work_project.rename&target={project}"
        self.assertEqual(200, self.get(path, self.people["alice-phone"])[0])
        self.assertEqual(200, self.get(path, self.people["root-phone"])[0])
        self.assertEqual(404, self.get(path, self.people["dana-phone"])[0])
        self.assertEqual(404, self.get(f"/api/v1/intents/precondition?type=work_project.rename&target=pj-{'0' * 16}", self.people["dana-phone"])[0])


class LegacyModeTests(SharingWorld):
    """Before the first account exists every person's device sees and acts on every work project (the interim rule); a service acts only through a role it holds."""

    def test_a_person_acts_on_every_project_and_a_service_cannot(self) -> None:
        started = self.submit_work("Tidy the docs", token=self.people["alice-phone"], repository_id=REPOSITORY, risk="LOW")
        project = started["work_project_id"]
        self.assertEqual("alice-phone", WorkProjects(self.db).get(project)["owner_id"], "without accounts the owner is the principal itself")
        status, _h, body = self.act("work_project.rename", project, {"name": "Seen by another device"}, self.people["bob-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        status, _h, body = self.get("/api/v1/work-projects", self.people["carol-phone"])
        self.assertEqual([project], [item["work_project_id"] for item in body["work_projects"]])
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=work_project.rename&target={project}", self.people["alice-phone"])
        envelope = self.service.new_envelope("work_project.rename", project, {"name": "By a service"}, idempotency_key="svc-1", precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, self.robot_token)
        self.assertIn(status, (403,), body)


class ReadTests(ProjectWorld):
    def test_the_list_shows_a_member_only_their_projects_newest_first_with_the_role(self) -> None:
        first = self.begin(text="First project")["work_project_id"]
        self.clock.advance(seconds=5)
        second = self.begin(device="bob-phone", text="Second project")["work_project_id"]
        self.share(first, "Bob", "viewer")
        status, body = self.read("bob-phone", "/api/v1/work-projects")
        self.assertEqual(200, status)
        self.assertEqual([(second, "owner"), (first, "viewer")], [(item["work_project_id"], item["role"]) for item in body["work_projects"]])
        item = body["work_projects"][1]
        self.assertEqual(("First project", "ACTIVE", 0, 1), (item["name"], item["state"], item["pending_decisions"], item["latest_seq"]))
        self.assertEqual([first], [item["work_project_id"] for item in self.read("alice-phone", "/api/v1/work-projects")[1]["work_projects"]])
        self.assertEqual({first, second}, {item["work_project_id"] for item in self.read("root-phone", "/api/v1/work-projects")[1]["work_projects"]}, "an administrator sees every project")
        self.assertEqual([], self.read("dana-phone", "/api/v1/work-projects")[1]["work_projects"])

    def test_the_list_pages_with_limit_and_offset_and_rejects_other_options(self) -> None:
        for number in range(3):
            self.begin(text=f"Project {number}")
            self.clock.advance(seconds=5)
        status, body = self.read("alice-phone", "/api/v1/work-projects?limit=2")
        self.assertEqual((200, 2, True), (status, len(body["work_projects"]), body["has_more"]))
        status, rest = self.read("alice-phone", "/api/v1/work-projects?limit=2&offset=2")
        self.assertEqual((1, False), (len(rest["work_projects"]), rest["has_more"]))
        self.assertEqual(3, len({item["work_project_id"] for item in body["work_projects"] + rest["work_projects"]}))
        self.assertEqual(400, self.read("alice-phone", "/api/v1/work-projects?limit=zero")[0])
        self.assertEqual(400, self.read("alice-phone", "/api/v1/work-projects?after=1")[0])
        self.assertEqual(400, self.read("alice-phone", "/api/v1/work-projects?bogus=1")[0])
        self.assertEqual(200, self.read("alice-phone", "/api/v1/work-projects?limit=9999")[0], "a limit above 200 is capped, not refused")

    def test_one_project_shows_members_repositories_requests_and_the_active_request(self) -> None:
        asked = self.begin()
        project = asked["work_project_id"]
        self.share(project, "Bob", "collaborator")
        self.intent("alice-phone", "work_project.repository_link", project, repository_id=REPOSITORY)
        status, body = self.read("bob-phone", f"/api/v1/work-projects/{project}")
        self.assertEqual(200, status, body)
        shown = body["work_project"]
        self.assertEqual(("collaborator", [REPOSITORY], 0), (shown["role"], shown["repositories"], shown["queued_instructions"]))
        self.assertEqual([("owner", self.account_ids["Alice"]), ("collaborator", self.account_ids["Bob"])], [(m["role"], m["member_id"]) for m in shown["members"]])
        self.assertEqual([asked["request_id"]], [r["request_id"] for r in shown["requests"]])
        self.assertEqual(asked["request_id"], shown["active_request_id"], "a request that is waiting for a confirmation is the active one")
        self.assertEqual(400, self.read("bob-phone", f"/api/v1/work-projects/{project}?limit=1")[0])

    def test_a_non_member_and_a_missing_project_get_the_same_404_from_every_read(self) -> None:
        project = self.begin()["work_project_id"]
        missing = "pj-" + "0" * 16
        for suffix in ("", "/messages", "/messages/search?q=tidy"):
            with self.subTest(suffix=suffix):
                hidden = self.read("dana-phone", f"/api/v1/work-projects/{project}{suffix}")
                absent = self.read("dana-phone", f"/api/v1/work-projects/{missing}{suffix}")
                self.assertEqual((404, absent[0]), (hidden[0], absent[0]))
                self.assertEqual(absent[1], hidden[1])
                self.assertEqual(200, self.read("alice-phone", f"/api/v1/work-projects/{project}{suffix}")[0])

    def test_a_disabled_account_sees_nothing(self) -> None:
        project = self.begin()["work_project_id"]
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE accounts SET state='disabled' WHERE name='Alice'")
            connection.commit()
        self.assertEqual(403, self.read("alice-phone", f"/api/v1/work-projects/{project}")[0])
        self.assertEqual(403, self.read("alice-phone", "/api/v1/work-projects")[0])
        self.assertEqual(403, self.try_intent("alice-phone", "work_project.rename", project, {"name": "Nope"})[0])

    def test_the_read_only_loopback_listener_does_not_serve_work_projects(self) -> None:
        project = self.begin()["work_project_id"]
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(str(self.db.path), host="127.0.0.1", port=port))
        self.addCleanup(BackgroundServer(server, "read-only").start().stop)
        for path in ("/api/v1/work-projects", f"/api/v1/work-projects/{project}", f"/api/v1/work-projects/{project}/messages"):
            status, _headers, body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", path)
            self.assertIn(status, {400, 404}, path)
            self.assertNotIn("work_projects", body if isinstance(body, dict) else {})

    def test_reads_take_no_write_transaction(self) -> None:
        project = self.begin()["work_project_id"]
        holder = sqlite3.connect(self.db.path, isolation_level=None)
        self.addCleanup(holder.close)
        holder.execute("BEGIN IMMEDIATE")
        try:
            for path in ("/api/v1/work-projects", f"/api/v1/work-projects/{project}", f"/api/v1/work-projects/{project}/messages", f"/api/v1/work-projects/{project}/messages/search?q=tidy"):
                started = time.monotonic()
                status, _body = self.read("alice-phone", path)
                self.assertEqual(200, status, path)
                self.assertLess(time.monotonic() - started, 5.0, f"{path} waited for the writer")
        finally:
            holder.execute("ROLLBACK")

    def test_reads_change_nothing(self) -> None:
        project = self.begin()["work_project_id"]
        tables = ("work_projects", "work_project_events", "work_project_members", "work_project_member_events", "work_project_repositories", "work_project_requests", "work_project_plans",
                  "project_messages", "project_projector_cursors")
        before = {table: self.sql(f"SELECT * FROM {table}") for table in tables}
        for path in ("/api/v1/work-projects", f"/api/v1/work-projects/{project}", f"/api/v1/work-projects/{project}/messages", f"/api/v1/work-projects/{project}/messages/search?q=tidy"):
            self.read("alice-phone", path)
            self.read("dana-phone", path)
        self.assertEqual(before, {table: self.sql(f"SELECT * FROM {table}") for table in tables})

    def test_no_model_is_called_by_the_intents_the_projector_or_the_reads(self) -> None:
        project = self.begin()["work_project_id"]
        calls = self.codex.complete.call_count + self.local_planner.complete.call_count
        self.share(project, "Bob", "collaborator")
        self.intent("alice-phone", "work_project.rename", project, name="Renamed")
        self.intent("alice-phone", "work_project.repository_link", project, repository_id=REPOSITORY)
        self.service.project_projector.run_once()
        for path in ("/api/v1/work-projects", f"/api/v1/work-projects/{project}", f"/api/v1/work-projects/{project}/messages", f"/api/v1/work-projects/{project}/messages/search?q=tidy"):
            self.read("alice-phone", path)
        self.assertEqual(calls, self.codex.complete.call_count + self.local_planner.complete.call_count)


class ServiceLoopTests(ProjectWorld):
    def test_the_sweep_runs_on_its_own_thread_throttled_and_the_loop_hook_never_raises(self) -> None:
        self.begin()
        projector = self.service.project_projector
        self.assertTrue(projector.start_sweep(wait=True))
        self.assertFalse(projector.start_sweep(wait=True), "a second start inside five seconds does nothing")
        self.clock.advance(seconds=6)
        self.assertTrue(projector.start_sweep(wait=True))
        self.service.run_projector()
        threads = [thread for thread in threading.enumerate() if thread.name == "forgecommand-project-projector" and thread.is_alive()]
        self.assertEqual([], threads)


class PreferenceTests(ProjectWorld):
    def test_the_default_is_queue_and_a_person_sets_their_own_value_with_a_version(self) -> None:
        status, body = self.read("alice-phone", "/api/v1/preferences")
        self.assertEqual((200, {"work.submit_default": "queue"}, {"work.submit_default": 0}), (status, body["preferences"], body["versions"]))
        self.assertEqual({"work.submit_default": "queue"}, body["defaults"])
        status, _h, result = self.act("preference.set", "work.submit_default", {"value": "steer"}, self.people["alice-phone"])
        self.assertEqual((200, {"key": "work.submit_default", "value": "steer", "version": 1, "changed": True}), (status, result["result"]))
        self.assertEqual("steer", self.read("alice-phone", "/api/v1/preferences")[1]["preferences"]["work.submit_default"])
        self.assertEqual("steer", self.read("alice-laptop", "/api/v1/preferences")[1]["preferences"]["work.submit_default"], "every device of the person shares it")
        self.assertEqual("queue", self.read("bob-phone", "/api/v1/preferences")[1]["preferences"]["work.submit_default"], "another person's stays at the default")
        self.assertEqual(False, self.act("preference.set", "work.submit_default", {"value": "steer"}, self.people["alice-phone"])[2]["result"]["changed"])
        self.assertEqual(2, self.act("preference.set", "work.submit_default", {"value": "queue"}, self.people["alice-phone"])[2]["result"]["version"])
        self.assertEqual(2, len(self.audit("PREFERENCE_SET")), "each change is audited; setting the same value again is not a change")

    def test_other_keys_and_values_are_refused(self) -> None:
        for target, value in (("work.other", "queue"), ("work.submit_default", "later"), ("work.submit_default", 1)):
            status, _h, reading = self.get(f"/api/v1/intents/precondition?type=preference.set&target={target}", self.people["alice-phone"])
            envelope = self.service.new_envelope("preference.set", target, {"value": value}, idempotency_key="p-" + os.urandom(6).hex())
            self.assertEqual(400, self.post(envelope, self.people["alice-phone"])[0], (target, value))
        self.assertEqual(400, self.read("alice-phone", "/api/v1/preferences?x=1")[0])

    def test_a_device_with_no_account_has_its_own_preference_and_the_read_scope_is_enough(self) -> None:
        self.assertEqual(200, self.act("preference.set", "work.submit_default", {"value": "steer"}, self.people["carol-phone"])[0])
        self.assertEqual("steer", self.read("carol-phone", "/api/v1/preferences")[1]["preferences"]["work.submit_default"])
        self.assertEqual("queue", self.read("dana-phone", "/api/v1/preferences")[1]["preferences"]["work.submit_default"])


class ActivityOrderTests(ProjectWorld):
    def test_the_list_is_newest_activity_first_with_the_id_as_the_tie_break(self) -> None:
        first = self.begin(text="First")["work_project_id"]
        self.clock.advance(seconds=5)
        second = self.begin(text="Second")["work_project_id"]
        self.clock.advance(seconds=5)
        third = self.begin(text="Third")["work_project_id"]
        def order():
            return [item["work_project_id"] for item in self.read("alice-phone", "/api/v1/work-projects")[1]["work_projects"]]
        self.assertEqual({first, second, third}, set(order()))
        self.assertEqual(third, order()[0])
        before = self.sql("SELECT last_activity_at FROM work_projects WHERE work_project_id=?", first)[0][0]
        with self.db.transaction() as connection:      # a newer message in the oldest project moves it to the top
            pm.append(connection, first, "controller", "controller", "News", "test:news", created_at="2099-01-01T00:00:00+00:00")
        self.assertEqual(first, order()[0])
        self.assertEqual("2099-01-01T00:00:00+00:00", self.sql("SELECT last_activity_at FROM work_projects WHERE work_project_id=?", first)[0][0])
        self.assertGreater("2099-01-01T00:00:00+00:00", before)
        self.assertEqual("2099-01-01T00:00:00+00:00", self.read("alice-phone", "/api/v1/work-projects")[1]["work_projects"][0]["updated_at"])
        # a message older than the newest does not move the time back
        with self.db.transaction() as connection:
            pm.append(connection, first, "controller", "controller", "Old news", "test:old", created_at="2001-01-01T00:00:00+00:00")
        self.assertEqual("2099-01-01T00:00:00+00:00", self.sql("SELECT last_activity_at FROM work_projects WHERE work_project_id=?", first)[0][0])
        # equal times are ordered by id, newest id first
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("DROP TRIGGER work_projects_identity")
            connection.execute("UPDATE work_projects SET last_activity_at='2000-01-01T00:00:00+00:00'")
            connection.execute("CREATE TRIGGER work_projects_identity BEFORE UPDATE ON work_projects WHEN NEW.work_project_id IS NOT OLD.work_project_id OR NEW.owner_id IS NOT OLD.owner_id OR NEW.created_at IS NOT OLD.created_at BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
            connection.commit()
        self.assertEqual(sorted((first, second, third), reverse=True), order())

    def test_the_activity_time_and_the_id_are_the_only_things_the_message_append_changes(self) -> None:
        project = self.begin()["work_project_id"]
        before = self.sql("SELECT name,owner_id,state,created_at,closed_at,deleted_at,retention_days FROM work_projects WHERE work_project_id=?", project)
        with self.db.transaction() as connection:
            pm.append(connection, project, "controller", "controller", "x", "test:x")
        self.assertEqual(before, self.sql("SELECT name,owner_id,state,created_at,closed_at,deleted_at,retention_days FROM work_projects WHERE work_project_id=?", project))


class IdPrefixTests(ProjectWorld):
    def test_a_work_plan_id_is_refused_as_a_project_id_and_the_other_way_round(self) -> None:
        asked = self.ask("alice-phone", "A plan")
        plan_id = asked["plan"]["plan_id"]
        self.assertTrue(plan_id.startswith("wp-"))
        status, body = self.attempt("alice-phone", "work.submit", "work", {"request": "x", "work_project_id": plan_id})
        self.assertEqual(400, status, body)
        for read in (f"/api/v1/work-projects/{plan_id}", f"/api/v1/work-projects/{plan_id}/messages"):
            self.assertIn(self.read("alice-phone", read)[0], (400, 404), read)
        status, _h, body = self.get(f"/api/v1/intents/precondition?type=work_project.rename&target={plan_id}", self.people["alice-phone"])
        self.assertIn(status, (400, 404))
        project = self.sql("SELECT work_project_id FROM work_projects")[0][0]
        self.assertTrue(project.startswith("pj-"))
        status, _h, body = self.get(f"/api/v1/work-plans/{project}", self.people["alice-phone"])
        self.assertEqual(400, status, body)
        self.assertEqual(400, self.act_status("work.confirm", project))

    def act_status(self, intent: str, target: str) -> int:
        envelope = self.service.new_envelope(intent, target, {"plan_digest": "0" * 64}, idempotency_key="id-" + os.urandom(6).hex(), precondition_digest="0" * 64)
        return self.post(envelope, self.people["alice-phone"])[0]


class JobProjectTests(JobWorld):
    def test_a_job_starts_a_work_project_owned_by_the_automation_principal(self) -> None:
        job_id = self.job(objective="Tidy the docs\nand more")
        request_id = self.request_id(job_id)
        with closing(sqlite3.connect(self.db.path)) as connection:
            row = connection.execute("SELECT p.work_project_id,p.name,p.owner_id,p.state,r.source FROM work_project_requests r JOIN work_projects p ON p.work_project_id=r.work_project_id WHERE r.request_id=?", (request_id,)).fetchone()
            members = connection.execute("SELECT member_id,role FROM work_project_members").fetchall()
            first = connection.execute("SELECT kind,author,body FROM project_messages ORDER BY seq").fetchall()
        self.assertEqual(("Tidy the docs", "example-automation", "ACTIVE", "submit"), row[1:])
        self.assertEqual([("example-automation", "owner")], members)
        self.assertEqual(row[0], self.service._requests()._load(request_id)["work_project_id"])
        self.assertEqual([("operator", "person:example-automation", "Tidy the docs\nand more")], first)


if __name__ == "__main__":
    unittest.main()
