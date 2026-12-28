"""Stage 17a.1 (D-033): the workstation commands for accounts and sharing, and migration 046 (schema 46).

Each command shows what will change and asks y/N (``--yes`` for scripts); the output is plain English with runnable example commands (F-054), and
the JSON is the log.  The migration follows the conventions of every schema before it: digest, verifier, fresh-install and upgrade equivalence,
and a downgrade helper that removes exactly what it added.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, database as database_module
from forgecommand import operator_commands as oc
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.intent_world import IntentWorld, REPOSITORY
from tests.schema_downgrade import SCHEMA68_72_OBJECTS, drop_schema46_objects

SECOND = "acme/second"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CliWorld(IntentWorld):
    EXTRA_REPOSITORIES = (SECOND,)

    def setUp(self) -> None:
        super().setUp()
        self.token_ids: dict[str, str] = {}
        for device in ("reader-phone", "reader-laptop", "reader-workstation"):
            issued = self.tokens.issue(principal_id=device, kind="human", scopes=["read", "work:submit"], expires_in_seconds=3600, actor="tester")
            self.token_ids[device] = issued["token_id"]
        self.tokens.issue(principal_id="robot", kind="automation", scopes=["read"], expires_in_seconds=3600, actor="tester")

    def cli(self, *args: str, answers: list[str] | None = None, terminal: bool = False, json_output: bool = True) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        asked: list[str] = []

        def ask(question: str) -> str:
            asked.append(question)
            return (answers or [""]).pop(0)
        prefix = ["--root", str(self.root), *(["--json"] if json_output else [])]
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json" if json_output else "plain"}), patch("forgecommand.qualification_run._default_ask", ask), \
                patch("forgecommand.qualification_run.interactive_terminal", lambda: terminal), redirect_stdout(out), redirect_stderr(err):
            code = cli.main([*prefix, *args])
        self.asked = asked
        return code, out.getvalue(), err.getvalue()

    def accounts_count(self) -> int:
        return self.db.query("SELECT COUNT(*) FROM accounts")[0][0]


class AccountCommandTests(CliWorld):
    def test_creating_the_first_account_shows_what_changes_asks_and_then_names_the_commands_to_attach_the_devices(self) -> None:
        code, out, err = self.cli("account", "create", "Alex", "--role", "admin", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("CREATED", "Alex", "admin", True), (result["status"], result["name"], result["role"], result["first_account"]))
        self.assertIn("This is the first account. From now on, person-based access is in force", err)
        self.assertIn("Attach each person's devices right after", err)
        self.assertEqual(["Create the account Alex? [y/N]"], self.asked)
        self.assertEqual(["reader-laptop", "reader-phone", "reader-workstation"], result["unattached_devices"])
        self.assertEqual(["forgecommand account attach reader-laptop --account Alex", "forgecommand account attach reader-phone --account Alex",
                          "forgecommand account attach reader-workstation --account Alex"], result["attach_commands"])
        created = self.audit("ACCOUNT_CREATED")[0]
        self.assertRegex(created["actor"], r"^local:uid:\d+$")   # the workstation's operating-system identity, never a typed label

    def test_the_plain_output_names_the_devices_and_every_example_command_is_runnable(self) -> None:
        code, out, err = self.cli("account", "create", "Alex", "--role", "admin", "--yes", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("The account Alex was created with the Admin role.", out)
        self.assertIn("person-based access is now in force", out)
        self.assertIn("Devices that belong to nobody yet: reader-laptop, reader-phone, reader-workstation.", out)
        commands = [line.split(": ", 1)[1] for line in out.splitlines() if "forgecommand account attach" in line]
        self.assertEqual(3, len(commands))
        for command in commands:
            self.assertEqual([], oc.placeholder_tokens(command), command)
            self.assertNotIn("{", out)
        self.assertNotIn('"status"', out)   # plain English; the JSON is only logged

    def test_without_a_terminal_and_without_yes_nothing_changes_and_the_reason_is_plain(self) -> None:
        code, out, err = self.cli("account", "create", "Alex", "--role", "admin")
        self.assertEqual(1, code)
        self.assertIn("ACCOUNT_NEEDS_TERMINAL", out)
        self.assertIn("Nothing was changed", out)
        self.assertIn("Add --yes to confirm when not run in a terminal", out)
        self.assertEqual(0, self.accounts_count())

    def test_answering_no_changes_nothing(self) -> None:
        code, out, _err = self.cli("account", "create", "Alex", "--role", "admin", answers=[""], terminal=True)
        self.assertEqual(0, code)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual(0, self.accounts_count())

    def test_attach_detach_roles_names_and_disabling_each_show_what_changes_and_are_audited(self) -> None:
        self.assertEqual(0, self.cli("account", "create", "Alex", "--role", "operator", "--yes")[0])
        code, out, err = self.cli("account", "attach", "reader-phone", "--account", "Alex", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertIn("Its past requests, plans and tasks become that account's", err)
        self.assertEqual(("ATTACHED", "reader-phone", "Alex"), tuple(json.loads(out)[key] for key in ("status", "device", "account")))
        token_id = self.token_ids["reader-laptop"]
        self.assertEqual("ATTACHED", json.loads(self.cli("account", "attach", token_id, "--account", "alex", "--yes")[1])["status"])   # by token id, name in any case
        self.assertEqual("ALREADY_ATTACHED", json.loads(self.cli("account", "attach", "reader-phone", "--account", "Alex", "--yes")[1])["status"])
        self.assertEqual("ROLE_CHANGED", json.loads(self.cli("account", "set-role", "Alex", "--role", "admin", "--yes")[1])["status"])
        self.assertEqual("RENAMED", json.loads(self.cli("account", "rename", "Alex", "--to", "Alex A", "--yes")[1])["status"])
        self.assertEqual("DISABLED", json.loads(self.cli("account", "disable", "Alex A", "--yes")[1])["status"])
        self.assertEqual("ENABLED", json.loads(self.cli("account", "enable", "Alex A", "--yes")[1])["status"])
        self.assertEqual("DETACHED", json.loads(self.cli("account", "detach", "reader-phone", "--yes")[1])["status"])
        self.assertEqual("NOT_ATTACHED", json.loads(self.cli("account", "detach", "reader-phone", "--yes")[1])["status"])
        listed = json.loads(self.cli("account", "list")[1])
        self.assertEqual(["reader-laptop"], listed["accounts"][0]["devices"])
        self.assertEqual(["reader-phone", "reader-workstation"], listed["unattached_devices"])
        self.assertEqual(["ACCOUNT_CREATED", "ACCOUNT_DEVICE_ATTACHED", "ACCOUNT_DEVICE_ATTACHED", "ACCOUNT_ROLE_CHANGED", "ACCOUNT_RENAMED", "ACCOUNT_DISABLED", "ACCOUNT_ENABLED",
                          "ACCOUNT_DEVICE_DETACHED"], [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'ACCOUNT_%' ORDER BY audit_id")])

    def test_refusals_are_plain_and_exit_non_zero_and_change_nothing(self) -> None:
        self.cli("account", "create", "Alex", "--role", "admin", "--yes")
        for args, words in ((("account", "create", "Alex", "--role", "admin"), "already an account called"), (("account", "attach", "nobody-phone", "--account", "Alex"), "There is no device called"),
                            (("account", "attach", "robot", "--account", "Alex"), "automation principal"), (("account", "attach", "reader-phone", "--account", "Nobody"), "There is no account called"),
                            (("account", "set-role", "Nobody", "--role", "admin"), "There is no account called"), (("account", "create", "<b>", "--role", "admin"), "1 to 40 characters")):
            with self.subTest(args=args):
                code, out, _err = self.cli(*args, "--yes", json_output=False)
                self.assertEqual(1, code)
                self.assertTrue(out.startswith("Refused:") and "(ACCOUNT_REFUSED)" in out, out)
                self.assertIn(words, out)
        self.assertEqual(1, self.accounts_count())

    def test_a_device_that_belongs_to_another_person_must_be_detached_first(self) -> None:
        self.cli("account", "create", "Alex", "--role", "admin", "--yes")
        self.cli("account", "create", "Sam", "--role", "operator", "--yes")
        self.cli("account", "attach", "reader-phone", "--account", "Alex", "--yes")
        code, out, _err = self.cli("account", "attach", "reader-phone", "--account", "Sam", "--yes", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("already belongs to Alex", out)
        self.assertIn("forgecommand account detach reader-phone", out)

    def test_the_plain_list_says_who_has_which_devices_and_what_is_shared_with_whom(self) -> None:
        self.cli("account", "create", "Alex", "--role", "admin", "--yes")
        self.cli("account", "attach", "reader-phone", "--account", "Alex", "--yes")
        code, out, _err = self.cli("account", "list", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("Accounts: 1", out)
        self.assertIn("- Alex: Admin, active; devices: reader-phone", out)
        self.assertIn("Devices that belong to nobody yet", out)
        self.assertIn("forgecommand account attach reader-laptop --account Alex", out)
        empty = self.cli("account", "list", json_output=False)  # still one account
        self.assertEqual(0, empty[0])

    def test_listing_with_no_accounts_says_the_old_rule_still_holds_and_how_to_start(self) -> None:
        code, out, _err = self.cli("account", "list", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("There are no accounts yet", out)
        self.assertIn("forgecommand account create", out)
        self.assertEqual([], oc.placeholder_tokens(out.split("Create the first account, for yourself: ", 1)[1].splitlines()[0]))


class ShareCommandTests(CliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.cli("account", "create", "Alex", "--role", "admin", "--yes")
        self.cli("account", "create", "Sam", "--role", "operator", "--yes")

    def test_grant_shows_the_level_in_words_asks_and_is_audited(self) -> None:
        code, out, err = self.cli("share", "grant", "--project", REPOSITORY, "--to", "Sam", "--level", "review", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertIn(f"Share the project {REPOSITORY} with Sam at the review level.", err)
        self.assertIn("also record review findings and ask for changes", err)
        self.assertIn("all of the project's requests and tasks, present and future", err)
        self.assertEqual(("SHARED", "review"), (json.loads(out)["status"], json.loads(out)["level"]))
        row = self.audit("PROJECT_SHARED")[0]
        self.assertEqual((REPOSITORY, "local-uid-" in row["actor"] or row["actor"].startswith("local")), (row["repository_id"], True))

    def test_the_plain_result_and_the_undo_command(self) -> None:
        code, out, _err = self.cli("share", "grant", "--project", REPOSITORY, "--to", "Sam", "--level", "edit", "--yes", json_output=False)
        self.assertEqual(0, code)
        self.assertIn(f"{REPOSITORY} is now shared with Sam at the edit level.", out)
        self.assertIn("Sam can also cancel, clear and retry with directions", out)
        undo = [line for line in out.splitlines() if "forgecommand share revoke" in line][0].split(": ", 1)[1]
        self.assertEqual([], oc.placeholder_tokens(undo))
        code, out, _err = self.cli("share", "grant", "--project", REPOSITORY, "--to", "Sam", "--level", "approve", "--yes", json_output=False)
        self.assertIn("(it was edit)", out)

    def test_revoke_list_and_owner(self) -> None:
        self.cli("share", "grant", "--project", REPOSITORY, "--to", "Sam", "--level", "read", "--yes")
        self.cli("share", "grant", "--project", SECOND, "--to", "Sam", "--level", "edit", "--yes")
        listed = json.loads(self.cli("share", "list")[1])
        self.assertEqual([(SECOND, "Sam", "edit"), (REPOSITORY, "Sam", "read")], [(item["project"], item["account"], item["level"]) for item in listed["shares"]])
        only = json.loads(self.cli("share", "list", "--project", SECOND)[1])
        self.assertEqual([SECOND], [item["project"] for item in only["shares"]])
        code, out, _err = self.cli("share", "list", json_output=False)
        self.assertIn(f"- {REPOSITORY}: Sam can read", out)
        self.assertIn("Unless named above, a project's owner is the account that created it (an administrator names the owner of an existing project).", out)
        revoked = json.loads(self.cli("share", "revoke", "--project", REPOSITORY, "--to", "Sam", "--yes")[1])
        self.assertEqual(("REVOKED", "read"), (revoked["status"], revoked["was"]))
        self.assertEqual("NOT_SHARED", json.loads(self.cli("share", "revoke", "--project", REPOSITORY, "--to", "Sam", "--yes")[1])["status"])
        owner = json.loads(self.cli("share", "owner", "--project", SECOND, "--to", "Alex", "--yes")[1])
        self.assertEqual("OWNER_ASSIGNED", owner["status"])
        self.assertEqual({SECOND: "Alex"}, json.loads(self.cli("share", "list")[1])["assigned_owners"])

    def test_refusals_are_plain_and_unknown_things_change_nothing(self) -> None:
        for args, words in ((("--project", "not/a-project", "--to", "Sam", "--level", "read"), "is not a project this controller knows"),
                            (("--project", REPOSITORY, "--to", "Nobody", "--level", "read"), "There is no account called")):
            with self.subTest(args=args):
                code, out, _err = self.cli("share", "grant", *args, "--yes", json_output=False)
                self.assertEqual(1, code)
                self.assertIn(words, out)
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM project_grants")[0][0])
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):   # the parser itself refuses a level that does not exist
            cli.build_parser().parse_args(["share", "grant", "--project", REPOSITORY, "--to", "Sam", "--level", "owner"])

    def test_without_a_terminal_and_without_yes_nothing_is_shared(self) -> None:
        code, out, _err = self.cli("share", "grant", "--project", REPOSITORY, "--to", "Sam", "--level", "read")
        self.assertEqual(1, code)
        self.assertIn("ACCOUNT_NEEDS_TERMINAL", out)
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM project_grants")[0][0])


# ------------------------------------------------------------------------------------------------------------ migration 046
SCHEMA46_TABLES = {"accounts", "account_devices", "project_grants", "project_owners"}


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def tables(self) -> set[str]:
        with closing(sqlite3.connect(self.path)) as connection:
            return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def test_a_fresh_install_has_the_four_tables_and_the_script_is_pinned_by_digest(self) -> None:
        Database(self.path).migrate()
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 46)
        self.assertTrue(SCHEMA46_TABLES <= self.tables())
        script = Path(database_module.__file__).parent / "migrations" / "046_accounts_and_sharing.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), database_module.MIGRATION_DIGESTS[46])
        step = database_module.MIGRATION_STEPS[46]
        self.assertEqual(("_verify_accounts_and_sharing_shape",), step.verifiers)
        self.assertTrue(step.atomic)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_a_schema_45_database_upgrades_keeping_every_row_and_gets_the_empty_tables(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('reader-phone','human','2026-10-01T00:00:00+00:00','tester')")
            connection.execute("INSERT INTO operator_tokens(token_id,principal_id,token_sha256,scopes_json,issued_at,expires_at,issued_by) VALUES(?,?,?,?,?,?,?)",
                               ("0" * 16, "reader-phone", "a" * 64, '["read"]', "2026-10-01T00:00:00+00:00", "2026-11-01T00:00:00+00:00", "tester"))
            connection.commit()
            connection.execute("INSERT INTO operator_token_events(token_id,event_type,occurred_at,actor,reason) VALUES(?,?,?,?,?)", ("0" * 16, "ISSUED", "2026-10-01T00:00:00+00:00", "tester", "token issued"))
            connection.commit()
            before = {table: list(connection.execute(f"SELECT * FROM {table}")) for table in ("operator_principals", "operator_tokens", "audit_events")}
            drop_schema46_objects(connection)
            connection.execute("PRAGMA user_version=45")
            connection.commit()
        self.assertFalse(SCHEMA46_TABLES & self.tables())
        Database(self.path).migrate()
        self.assertTrue(SCHEMA46_TABLES <= self.tables())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table, rows in before.items():
                self.assertEqual(rows, list(connection.execute(f"SELECT * FROM {table}"))[:len(rows)], table)
            for table in SCHEMA46_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            before = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
            drop_schema46_objects(connection)
            after = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
        removed = before - after
        self.assertTrue(SCHEMA46_TABLES <= removed)
        self.assertEqual(set(), {name for name in removed if not (name in SCHEMA46_TABLES or name in SCHEMA68_72_OBJECTS or name.startswith(("api_key", "policy_document_versions", "repository_profile_assignments", "repository_group_", "work_set", "change_set_decisions", "enrollment_codes", "cluster_", "pod_job_tokens", "ssh_", "declared_services", "service_restarts", "machine_commands", "machine_identit", "machine_certificates", "worker_job", "recovered_work", "activity_", "skill_lint_verdicts", "mcp_probe_results", "plan_template", "external_job", "ui_layouts", "task_hold_events", "skill_fixture_runs", "task_assessment_steps", "assessment_run_events", "oidc_", "job_", "approval_advice", "accounts_", "account_devices_", "project_grants_", "project_owners_", "sqlite_autoindex", "emergency_admin", "device_restrictions", "account_removals", "controller_settings_versions", "repository_cloud_events", "password_credentials", "setup_codes", "authenticators", "password_sessions", "request_documents", "request_directions", "request_plan_links")))})

    def test_the_verifier_refuses_a_database_that_lost_a_guard(self) -> None:
        Database(self.path).migrate()
        for statement, words in (("DROP TRIGGER accounts_immutable_delete", "immutable triggers are incomplete"), ("DROP INDEX project_grants_account_idx", "indexes are incomplete"),
                                 ("DROP TABLE project_owners", "shape is incomplete")):
            with self.subTest(statement), closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
                connection.execute("PRAGMA foreign_keys=OFF")
                connection.execute("BEGIN")
                connection.execute(statement)
                with self.assertRaisesRegex(ConfigurationError, words):
                    Database._verify_accounts_and_sharing_shape(connection)
                connection.execute("ROLLBACK")
        with closing(sqlite3.connect(self.path)) as connection:   # nothing above was committed
            Database._verify_accounts_and_sharing_shape(connection)

    def test_the_tables_enforce_their_own_rules(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            for statement, words in (("INSERT INTO accounts VALUES('bad','x','operator','active','t','a','t','a')", "CHECK"),
                                     ("INSERT INTO accounts VALUES('ac-0000000000000000','x','boss','active','t','a','t','a')", "CHECK"),
                                     ("INSERT INTO accounts VALUES('ac-0000000000000000','x y!','operator','active','t','a','t','a')", "CHECK"),
                                     ("INSERT INTO project_grants VALUES('p','ac-0000000000000000','read','t','a','t','a')", "FOREIGN KEY"),
                                     ("INSERT INTO account_devices VALUES('nobody','ac-0000000000000000','t','a')", "FOREIGN KEY")):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, words):
                    connection.execute(statement)
            connection.execute("INSERT INTO accounts VALUES('ac-0000000000000000','Sam','operator','active','t','a','t','a')")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute("INSERT INTO accounts VALUES('ac-1111111111111111','sam','operator','active','t','a','t','a')")   # names are unique in any case
            connection.execute("INSERT INTO project_grants VALUES('p','ac-0000000000000000','read','t','a','t','a')")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("UPDATE project_grants SET level='owner'")
            connection.execute("UPDATE project_grants SET level='approve'")     # a level may change
            connection.execute("DELETE FROM project_grants")                    # and a grant may be revoked
            connection.execute("INSERT INTO project_owners VALUES('p','ac-0000000000000000','t','a')")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("DELETE FROM project_owners")


if __name__ == "__main__":
    unittest.main()
