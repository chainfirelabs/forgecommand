"""FC-20.4b2b2a and FC-20.4b2b2b: contract rule 4 (and rules 5 and 6), the ``authority`` hook of ``SQLiteAdmission`` (``ToolGatewayAuthority``), on a real temporary migrated database.

Each clause is changed by a second connection between two admits; the barrier tests show that ``BEGIN IMMEDIATE`` serialises a writer against the admit.  Nothing here uses a network.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import unittest
import unittest.mock
from contextlib import closing
from pathlib import Path
from typing import Any, Callable

from forgecommand import settings_store as settings_module
from forgecommand import skill_assignments, skill_store
from forgecommand.database import Database
from forgecommand.errors import ValidationFailure
from forgecommand import tool_gateway_authority as auth
from forgecommand.tool_gateway_authority import FrozenConnection, ToolGatewayAuthority, frozen_contexts, frozen_from_capabilities, key_digest
from forgecommand.skill_loading import url_digest
from forgecommand.runtime.tool_gateway_record import Allowed, AdmitRequest, SQLiteAdmission
from tests import fast_fixtures

TASK, ATTEMPT, RUNNER, CONN = "task-1", "attempt-1", "runner-1", "conn-1"
SHA = "a" * 64
URL = "https://tools.example.test/mcp"
PROJECT = "repo"
CONTEXT = {"project": PROJECT, "role": "worker", "account": None, "agent": None}
ENTRY = {"id": CONN, "name": "Tools", "owner": "ac-0123456789abcdef", "scope": "deployment", "kind": "external-http", "url": URL, "auth_key": None,
         "declared_tools": ["echo", "write"], "read_only_tools": ["echo"], "status": "enabled"}
ALLOW = {"subject": f"mcp:{CONN}", "target": "deployment", "effect": "allow"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AuthorityCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        self.alive = True
        self.local = True
        self.seed()
        self.put_settings(connections=[ENTRY], assignments=[ALLOW])
        self.authority = self.build()
        self.admission = self.make(self.authority)

    # ---- plumbing
    def open(self, timeout: float = 20.0) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=timeout, isolation_level=None)
        connection.row_factory = sqlite3.Row
        return connection

    def build(self, **overrides: Any) -> ToolGatewayAuthority:
        """The authority of the seeded attempt (the frozen connection is the seeded entry as it was), with any argument replaced."""
        arguments: dict[str, Any] = {
            "task_id": TASK, "attempt_id": ATTEMPT, "project": PROJECT, "frozen": {CONN: FrozenConnection(url_digest(URL), "external-http", None)}, "contexts": [dict(CONTEXT)],
            "account_unknown": False, "session_alive": lambda: self.alive, "is_local": lambda connection_id: self.local,       # noqa: ARG005
            "sink_is_local": lambda: True}
        arguments.update(overrides)
        return ToolGatewayAuthority(**arguments)

    @staticmethod
    def settings_sql(version: int, *, connections: list[dict[str, Any]], assignments: list[dict[str, Any]], cloud: str = "off") -> str:
        """The statement that stores a settings version holding exactly these tool-server connections and assignments (cloud connections ``on`` or ``off``)."""
        document = settings_module.defaults()
        document[settings_module.MCP_CONNECTIONS] = skill_store.canonical_connections(connections)
        document[settings_module.SKILL_ASSIGNMENTS] = skill_assignments.canonical_assignments(assignments)
        document[settings_module.CONNECTIONS] = cloud
        text = json.dumps(document, sort_keys=True, separators=(",", ":")).replace("'", "''")
        return ("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) "
                f"VALUES({version},'{text}','{settings_module.digest_of_values(document)}',{version - 1},'now','test','test')")

    def put_settings(self, *, connections: list[dict[str, Any]], assignments: list[dict[str, Any]] | None = None, cloud: str = "off") -> None:
        """A new stored settings version (the newest is the one read).  ``assignments`` default to the one that lets the seeded connection be used."""
        with closing(self.open()) as c:
            version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM controller_settings_versions WHERE version<500").fetchone()[0]
            c.execute(self.settings_sql(version, connections=connections, assignments=[ALLOW] if assignments is None else assignments, cloud=cloud))

    def make(self, authority: Any) -> SQLiteAdmission:
        return SQLiteAdmission(self.open, task_id=TASK, attempt_id=ATTEMPT, runner_id=RUNNER, connections=(CONN,), authority=authority)

    def sql(self, statement: str, parameters: tuple = ()) -> list[tuple]:
        with closing(self.open()) as connection:
            rows = connection.execute(statement, parameters).fetchall()
            return [tuple(row) for row in rows]

    def seed(self) -> None:
        with closing(self.open()) as c:
            c.execute("INSERT INTO policy_profiles VALUES('p','1','p1','{}','now')")
            c.execute("""INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,
                         network_requirement,credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      ("repo", "1", "github", "o", "none", "none", "/nowhere", "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"))
            c.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,current_attempt,created_at,updated_at) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (TASK, "repo", "RUNNING", "o", "LOW", "none", "[]", "[]", 1, "now", "now"))
            c.execute("""INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?)""", (ATTEMPT, TASK, 1, "d-1", "a" * 40, "/r", "{}", "v", "p1", "1.0", "RUNNING"))

    def admit(self, admission: SQLiteAdmission | None = None) -> Any:
        return (admission or self.admission).admit(CONN, "tools/call", "echo", SHA, 10)

    def started(self) -> int:
        return self.sql("SELECT COUNT(*) FROM tool_gateway_calls WHERE kind='STARTED'")[0][0]

    def refusals(self) -> list[str]:
        return [row[0] for row in self.sql("SELECT code FROM tool_gateway_calls WHERE kind='REFUSED' ORDER BY sequence_id")]

    def refused_with(self, code: str) -> None:
        """The second admit's answer: refused with ``code``, no further STARTED row, exactly one REFUSED row with that code."""
        before = self.started()
        answer = self.admit()
        self.assertEqual(getattr(answer, "reason_code", None), code, answer)
        self.assertEqual(self.started(), before)
        self.assertEqual(self.refusals()[-1:], [code])

    def verdict(self, request: AdmitRequest | None = None, authority: ToolGatewayAuthority | None = None) -> Any:
        with closing(self.open()) as connection:
            return (authority or self.authority)(connection, request or AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/call", "echo", SHA, 10))

    def execute(self, *statements: str) -> None:
        with closing(self.open()) as connection:
            for statement in statements:
                connection.execute(statement)

    def hold(self, kind: str = "HOLD") -> str:
        mode = "'FINISH_STEP'" if kind == "HOLD" else "NULL"
        return f"INSERT INTO task_hold_events(task_id,kind,mode,reason,actor,intent_id,created_at) VALUES('{TASK}','{kind}',{mode},'r','a','i','2026-01-01T00:00:00')"

    CORRUPT_SETTINGS = f"INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(999,'{{}}','{'0' * 64}',0,'now','x','y')"
    STOP = "INSERT INTO controller_metadata(key,value,updated_at) VALUES('emergency_stop','true','now') ON CONFLICT(key) DO UPDATE SET value='true'"


class ClauseChangesBetweenTwoAdmits(AuthorityCase):
    """Acceptance 3: each clause of rule 4 in this slice, changed between two admits, refuses the second."""

    def check(self, change: str | Callable[[], None], code: str) -> None:
        first = self.admit()
        self.assertTrue(hasattr(first, "ended"), first)       # the first is admitted
        self.assertEqual((self.started(), self.refusals()), (1, []))
        if callable(change):
            change()
        else:
            self.execute(change)
        self.refused_with(code)

    def test_all_pass_returns_allowed_local_with_the_marked_tools(self) -> None:
        with closing(self.open()) as connection:
            self.assertEqual(self.authority(connection, AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/call", "echo", SHA, 10)), Allowed(cloud=False, tools=frozenset({"echo"})))
        self.assertEqual(self.started(), 0)       # (the hook itself records nothing)

    def test_settings_become_unreadable(self) -> None:
        self.check(self.CORRUPT_SETTINGS, "settings_unreadable")

    def test_emergency_stop_is_turned_on(self) -> None:
        self.check(self.STOP, "emergency_stop")

    def test_emergency_stop_turned_off_again_admits(self) -> None:
        self.execute(self.STOP)
        self.refused_with("emergency_stop")
        self.execute("UPDATE controller_metadata SET value='false' WHERE key='emergency_stop'")
        self.assertTrue(hasattr(self.admit(), "ended"))

    def test_task_is_held(self) -> None:
        self.check(self.hold(), "task_held")

    def test_a_released_hold_admits_again(self) -> None:
        self.execute(self.hold())
        self.refused_with("task_held")
        self.execute(self.hold("RELEASE"))
        self.assertTrue(hasattr(self.admit(), "ended"))

    def test_attempt_is_canceled(self) -> None:
        self.check(f"UPDATE attempts SET status='CANCELED' WHERE attempt_id='{ATTEMPT}'", "attempt_stopped")

    def test_attempt_is_interrupted(self) -> None:
        self.check(f"UPDATE attempts SET status='INTERRUPTED' WHERE attempt_id='{ATTEMPT}'", "attempt_stopped")

    def test_task_leaves_running(self) -> None:
        self.check(f"UPDATE tasks SET state='CANCEL_REQUESTED' WHERE task_id='{TASK}'", "attempt_stopped")

    def test_a_newer_attempt_replaces_the_frozen_one(self) -> None:
        self.check(f"UPDATE tasks SET current_attempt=2 WHERE task_id='{TASK}'", "attempt_stopped")

    def test_leased_is_still_live(self) -> None:
        self.execute(f"UPDATE attempts SET status='LEASED' WHERE attempt_id='{ATTEMPT}'", f"UPDATE tasks SET state='LEASED' WHERE task_id='{TASK}'")
        self.assertTrue(hasattr(self.admit(), "ended"))

    def test_session_ends(self) -> None:
        self.check(lambda: setattr(self, "alive", False), "session_ended")

    def test_a_request_for_another_attempt_is_refused(self) -> None:
        with closing(self.open()) as connection:
            self.assertEqual(self.authority(connection, AdmitRequest(TASK, "attempt-2", RUNNER, CONN, "tools/call", "echo", SHA, 10)), "identity_mismatch")
            self.assertEqual(self.authority(connection, AdmitRequest("task-2", ATTEMPT, RUNNER, CONN, "tools/call", "echo", SHA, 10)), "identity_mismatch")

    def test_the_first_refusal_wins_and_the_order_is_stable(self) -> None:
        order = ("settings_unreadable", "emergency_stop", "task_held", "attempt_stopped", "session_ended")

        def breaker(code: str) -> Any:
            return {"settings_unreadable": lambda: self.execute(self.CORRUPT_SETTINGS), "emergency_stop": lambda: self.execute(self.STOP), "task_held": lambda: self.execute(self.hold()),
                    "attempt_stopped": lambda: self.execute(f"UPDATE attempts SET status='CANCELED' WHERE attempt_id='{ATTEMPT}'"),
                    "session_ended": lambda: setattr(self, "alive", False)}[code]

        for earlier, later in [(order[i], order[j]) for i in range(len(order)) for j in range(i + 1, len(order))]:
            with self.subTest(earlier=earlier, later=later):
                self.setUp()
                breaker(later)()
                breaker(earlier)()
                with closing(self.open()) as connection:
                    self.assertEqual(self.authority(connection, AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/call", "echo", SHA, 10)), earlier)


class Composition(AuthorityCase):
    def test_extra_clauses_run_after_these_and_the_first_refusal_wins(self) -> None:
        calls: list[str] = []

        def extra(connection: sqlite3.Connection, request: AdmitRequest) -> str | None:       # noqa: ARG001
            calls.append("extra")
            return "extra_refused"

        authority = self.build(session_alive=lambda: True, extra_clauses=(extra,))
        with closing(self.open()) as connection:
            request = AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/call", "echo", SHA, 10)
            self.assertEqual(authority(connection, request), "extra_refused")
            self.execute(self.STOP)
            calls.clear()
            self.assertEqual(authority(connection, request), "emergency_stop")
            self.assertEqual(calls, [])       # a refusal of this slice's clauses ends it before the extra one

    def test_reason_codes_are_short_lowercase_and_distinct(self) -> None:
        codes = [value for name, value in vars(auth).items() if name.startswith("REASON_")]
        self.assertEqual(len(codes), len(set(codes)))
        for code in codes:
            self.assertRegex(code, r"^[a-z_]{1,64}$")


class OnlyReads(AuthorityCase):
    def test_the_hook_passes_on_a_query_only_connection_and_opens_no_transaction(self) -> None:
        with closing(self.open()) as connection:
            connection.execute("PRAGMA query_only=ON")
            self.assertIsInstance(self.authority(connection, AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/call", "echo", SHA, 10)), Allowed)
            self.assertFalse(connection.in_transaction)
            before = connection.total_changes
            self.authority(connection, AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/call", "echo", SHA, 10))
            self.assertEqual(connection.total_changes, before)

    def test_the_hook_changes_no_row(self) -> None:
        tables = ("controller_metadata", "controller_settings_versions", "task_hold_events", "tasks", "attempts")
        snapshot = lambda: [self.sql(f"SELECT * FROM {name}") for name in tables]       # noqa: E731
        before = snapshot()
        self.admit()
        self.assertEqual(snapshot(), before)


class UnreadableState(AuthorityCase):
    def test_unreadable_state_refuses_with_its_code_and_a_row(self) -> None:
        cases = {
            "settings_unreadable": ["DROP TABLE controller_settings_versions"],
            "emergency_stop_unreadable": ["DROP TABLE controller_metadata"],
            "task_hold_unreadable": ["DROP TABLE task_hold_events"],
            "attempt_unreadable": ["DROP TABLE attempts"],
        }
        for code, statements in cases.items():
            with self.subTest(code):
                self.setUp()
                self.execute(*statements)
                self.refused_with(code)

    def test_a_corrupt_emergency_stop_value_refuses(self) -> None:
        self.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('emergency_stop','maybe','now')")
        self.refused_with("emergency_stop_unreadable")

    def test_a_missing_emergency_stop_row_is_the_switch_never_turned(self) -> None:
        self.assertEqual(self.sql("SELECT COUNT(*) FROM controller_metadata WHERE key='emergency_stop'"), [(0,)])
        self.assertTrue(hasattr(self.admit(), "ended"))

    def test_a_missing_task_or_attempt_row_refuses(self) -> None:
        self.execute("PRAGMA foreign_keys=OFF", f"DELETE FROM attempts WHERE attempt_id='{ATTEMPT}'")
        self.refused_with("attempt_stopped")
        self.setUp()
        self.execute("PRAGMA foreign_keys=OFF", f"DELETE FROM tasks WHERE task_id='{TASK}'")
        self.refused_with("attempt_stopped")       # (task_holds.is_held is False for a task that is not there; this clause is what refuses)

    def test_a_session_callable_that_raises_or_answers_loosely_refuses(self) -> None:
        for name, answer in (("raises", RuntimeError("no")), ("none", None), ("one", 1), ("string", "yes")):
            with self.subTest(name):
                def probe(answer: Any = answer) -> Any:
                    if isinstance(answer, Exception):
                        raise answer
                    return answer
                admission = self.make(self.build(session_alive=probe))
                self.assertEqual(getattr(self.admit(admission), "reason_code", None), "session_ended")


class SerialisedWithWriters(AuthorityCase):
    """Acceptance 14.  ``BEGIN IMMEDIATE`` serialises: a writer cannot commit between the admit's checks and its STARTED row, and an admit that gets the lock after a commit sees it."""

    def writes(self) -> dict[str, tuple[str, str]]:
        return {
            "hold": ("task_held", self.hold()),
            "emergency_stop": ("emergency_stop", self.STOP),
            "stop": ("attempt_stopped", f"UPDATE attempts SET status='INTERRUPTED' WHERE attempt_id='{ATTEMPT}'"),
            "assignment_removed": ("connection_not_assigned", self.settings_sql(2, connections=[ENTRY], assignments=[])),       # (setUp stores version 1)
            "connection_disabled": ("connection_disabled", self.settings_sql(2, connections=[{**ENTRY, "status": "disabled"}], assignments=[ALLOW])),
        }

    def paused_admission(self, entered: threading.Event, go: threading.Event) -> SQLiteAdmission:
        """An admission whose extra (last) clause tells the test the checks have run, then waits: the admit is holding the lock between its checks and its STARTED row."""
        def pause(connection: sqlite3.Connection, request: AdmitRequest) -> str | None:       # noqa: ARG001
            entered.set()
            if not go.wait(20):
                return "test_timeout"
            return None

        return self.make(self.build(extra_clauses=(pause,)))

    def test_a_writer_blocked_while_an_admit_holds_the_lock_commits_after_it_and_the_next_admit_refuses(self) -> None:
        for name, (code, statement) in self.writes().items():
            with self.subTest(name):
                self.setUp()
                entered, go, wrote = threading.Event(), threading.Event(), threading.Event()
                outcome: dict[str, Any] = {}

                def writer(statement: str = statement) -> None:
                    with closing(self.open(timeout=20)) as connection:
                        connection.execute("BEGIN IMMEDIATE")      # blocks while the admit holds the lock
                        connection.execute(statement)
                        connection.commit()
                        outcome["started_when_committed"] = connection.execute("SELECT COUNT(*) FROM tool_gateway_calls WHERE kind='STARTED'").fetchone()[0]
                    wrote.set()

                def run_admit(admission: SQLiteAdmission = self.paused_admission(entered, go)) -> None:
                    outcome["answer"] = self.admit(admission)

                admit_thread = threading.Thread(target=run_admit)
                admit_thread.start()
                self.assertTrue(entered.wait(20), "the checks did not run")
                writer_thread = threading.Thread(target=writer)
                writer_thread.start()
                self.assertFalse(wrote.wait(0.5), "the writer committed while the admit held the lock")
                go.set()
                admit_thread.join(30)
                writer_thread.join(30)
                self.assertTrue(wrote.is_set())
                self.assertTrue(hasattr(outcome["answer"], "ended"), outcome)       # the checks ran before the write, so this admit goes ahead...
                self.assertEqual(outcome["started_when_committed"], 1)              # ...and its STARTED row was already committed when the writer's commit landed
                self.refused_with(code)                                              # the next admit sees the write

    def test_an_admit_that_takes_the_lock_after_a_writer_commits_sees_the_write(self) -> None:
        for name, (code, statement) in self.writes().items():
            with self.subTest(name):
                self.setUp()
                ran: list[str] = []

                def watch(connection: sqlite3.Connection, request: AdmitRequest) -> str | None:       # noqa: ARG001
                    ran.append("checked")
                    return None

                authority = self.build(session_alive=lambda: True)
                authority.clauses = (watch, *authority.clauses)       # (the spy runs first: it shows when the admit's checks begin)
                admission = self.make(authority)
                holding, release = threading.Event(), threading.Event()
                done = threading.Event()
                outcome: dict[str, Any] = {}

                def writer(statement: str = statement) -> None:
                    with closing(self.open(timeout=20)) as connection:
                        connection.execute("BEGIN IMMEDIATE")
                        connection.execute(statement)
                        holding.set()
                        release.wait(20)
                        connection.commit()

                def run_admit() -> None:
                    outcome["answer"] = self.admit(admission)
                    done.set()

                writer_thread = threading.Thread(target=writer)
                writer_thread.start()
                self.assertTrue(holding.wait(20))
                admit_thread = threading.Thread(target=run_admit)
                admit_thread.start()
                self.assertFalse(done.wait(0.5), "the admit did not wait for the writer's lock")
                self.assertEqual(ran, [], "the checks ran before the admit had the lock")
                release.set()
                writer_thread.join(30)
                admit_thread.join(30)
                self.assertEqual(getattr(outcome["answer"], "reason_code", None), code, outcome)
                self.assertEqual(ran, ["checked"])       # the checks ran once, after the lock came free
                self.assertEqual(self.started(), 0)
                self.assertEqual(self.refusals(), [code])


REQUEST = AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/call", "echo", SHA, 10)
LISTING = AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/list", None, None, 0)
OTHER = "other-repo"
GRANT = "INSERT INTO repository_cloud_events(repository_id,action,occurred_at,actor) VALUES('{}','{}','2026-01-01T00:00:00','local')"


class ConnectionClauses(AuthorityCase):
    """Rule 4 (second half), rule 5 and rule 6: entry, assignment, tool and cloud, each changed by another connection between two admits."""

    def check(self, change: Callable[[], None], code: str) -> None:
        first = self.admit()
        self.assertTrue(hasattr(first, "ended"), first)
        self.assertEqual((self.started(), self.refusals()), (1, []))
        change()
        self.refused_with(code)

    def settings(self, **changes: Any) -> Callable[[], None]:
        entry = {**ENTRY, **changes.pop("entry", {})}
        return lambda: self.put_settings(connections=[entry], **changes)

    # ---- acceptance 2 (authority part)
    def test_a_marked_tool_is_admitted_and_an_unmarked_or_undeclared_one_is_refused_with_a_row(self) -> None:
        self.assertTrue(hasattr(self.admit(), "ended"))
        self.assertEqual(self.started(), 1)
        for tool in ("write", "other", "ECHO"):
            with self.subTest(tool):
                before = len(self.refusals())
                answer = self.admission.admit(CONN, "tools/call", tool, SHA, 10)
                self.assertEqual(getattr(answer, "reason_code", None), "tool_not_marked")
                self.assertEqual((self.started(), len(self.refusals())), (1, before + 1))
        self.assertEqual(self.refusals()[-1], "tool_not_marked")

    def test_tools_list_gives_the_marked_set_and_nothing_else(self) -> None:
        answer = self.admission.admit(CONN, "tools/list", None, None, 0)
        self.assertEqual(frozenset(answer.allowed_tools), frozenset({"echo"}))
        self.put_settings(connections=[{**ENTRY, "declared_tools": ["a", "b", "c"], "read_only_tools": ["a", "c"]}])
        self.assertEqual(frozenset(self.admission.admit(CONN, "tools/list", None, None, 0).allowed_tools), frozenset({"a", "c"}))
        self.put_settings(connections=[{**ENTRY, "read_only_tools": []}])
        self.assertEqual(frozenset(self.admission.admit(CONN, "tools/list", None, None, 0).allowed_tools), frozenset())       # (nothing marked: an empty listing, not a refusal)

    def test_any_other_method_is_refused(self) -> None:
        for method in ("initialize", "tools/other", ""):
            self.assertEqual(self.verdict(AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, method, "echo", SHA, 10)), "tool_not_marked")

    def test_a_call_names_a_tool(self) -> None:
        self.assertEqual(self.verdict(AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/call", None, SHA, 10)), "tool_not_marked")

    # ---- acceptance 3: each clause changed between two admits
    def test_entry_removed(self) -> None:
        self.check(lambda: self.put_settings(connections=[]), "connection_missing")

    def test_entry_replaced_by_another_id(self) -> None:
        self.check(lambda: self.put_settings(connections=[{**ENTRY, "id": "conn-2"}]), "connection_missing")

    def test_entry_disabled_registered_or_validated(self) -> None:
        for status in ("disabled", "registered", "validated"):
            with self.subTest(status):
                self.setUp()
                self.check(self.settings(entry={"status": status}), "connection_disabled")

    def test_address_changed(self) -> None:
        self.check(self.settings(entry={"url": "https://other.example.test/mcp"}), "connection_changed")

    def test_address_changed_by_one_character(self) -> None:
        self.check(self.settings(entry={"url": URL + "/"}), "connection_changed")

    def test_kind_changed(self) -> None:
        self.check(self.settings(entry={"kind": "managed-stdio", "command": ["serve"], "url": None, "declared_tools": [], "read_only_tools": []}), "connection_changed")

    def test_kind_alone_differs_from_the_frozen_one(self) -> None:
        """Same address and key, another kind: only the kind compare can catch it."""
        self.assertEqual(self.verdict(authority=self.build(frozen={CONN: FrozenConnection(url_digest(URL), "managed-stdio", None)})), "connection_changed")

    def test_key_name_changed_added_or_removed_by_digest(self) -> None:
        self.check(self.settings(entry={"auth_key": "tool-key"}), "connection_changed")
        self.setUp()
        self.put_settings(connections=[{**ENTRY, "auth_key": "tool-key"}])
        keyed = self.build(frozen={CONN: FrozenConnection(url_digest(URL), "external-http", key_digest("tool-key"))})
        self.assertIsInstance(self.verdict(authority=keyed), Allowed)
        self.put_settings(connections=[{**ENTRY, "auth_key": "other-key"}])
        self.assertEqual(self.verdict(authority=keyed), "connection_changed")
        self.put_settings(connections=[ENTRY])
        self.assertEqual(self.verdict(authority=keyed), "connection_changed")

    # ---- FC-20.4b3a: the authority built from the packet's data alone
    def packet(self, **overrides: Any) -> dict[str, Any]:
        item = {"id": CONN, "name": "Tools", "reason": "x", "loaded": False, "status": "not loaded", "url_digest": url_digest(URL), "kind": "external-http", "key_digest": None, "tools": ["echo"]}
        item.update(overrides)
        return {"version": 1, "context": dict(CONTEXT), "skills": [], "connections": [item, {"id": "plain", "name": "P", "reason": "x", "loaded": False, "status": "not loaded"}],
                "contexts": [dict(CONTEXT)], "account_unknown": False}

    def from_packet(self, packet: dict[str, Any]) -> ToolGatewayAuthority:
        contexts, unknown = frozen_contexts(packet)
        return self.build(frozen=frozen_from_capabilities(packet), contexts=contexts, account_unknown=unknown)

    def test_an_authority_built_from_the_packet_admits_and_a_changed_address_kind_or_key_refuses(self) -> None:
        packet = self.packet()
        self.assertEqual(["conn-1"], list(frozen_from_capabilities(packet)))          # (the connection with no callable tool is not frozen)
        authority = self.from_packet(packet)
        self.assertEqual(Allowed(cloud=False, tools=frozenset({"echo"})), self.verdict(authority=authority))
        for change in ({"url": "https://other.example.test/mcp"}, {"kind": "managed-stdio", "command": ["serve"], "url": None, "declared_tools": [], "read_only_tools": []}, {"auth_key": "tool-key"}):
            self.put_settings(connections=[{**ENTRY, **change}])
            self.assertEqual("connection_changed", self.verdict(authority=authority), change)
            self.put_settings(connections=[ENTRY])
        self.assertIsInstance(self.verdict(authority=authority), Allowed)

    def test_a_key_frozen_by_digest_admits_only_that_key_name(self) -> None:
        authority = self.from_packet(self.packet(key_digest=key_digest("tool-key")))
        self.put_settings(connections=[{**ENTRY, "auth_key": "tool-key"}])
        self.assertIsInstance(self.verdict(authority=authority), Allowed)
        self.put_settings(connections=[{**ENTRY, "auth_key": "tool-kez"}])
        self.assertEqual("connection_changed", self.verdict(authority=authority))
        self.put_settings(connections=[ENTRY])
        self.assertEqual("connection_changed", self.verdict(authority=authority))

    def test_the_frozen_contexts_are_the_ones_the_assignment_is_resolved_for(self) -> None:
        deny = {"subject": f"mcp:{CONN}", "target": "role:worker", "effect": "deny"}
        self.put_settings(connections=[ENTRY], assignments=[ALLOW, deny])
        self.assertEqual("connection_not_assigned", self.verdict(authority=self.from_packet(self.packet())))
        other = self.packet()
        other["contexts"] = [{**CONTEXT, "role": "reviewer"}]
        self.assertIsInstance(self.verdict(authority=self.from_packet(other)), Allowed)

    def test_account_unknown_is_read_back(self) -> None:
        self.assertEqual(([dict(CONTEXT)], False), frozen_contexts(self.packet()))
        self.assertEqual(([dict(CONTEXT)], True), frozen_contexts({**self.packet(), "account_unknown": True}))

    def test_malformed_frozen_entries_fail_closed(self) -> None:
        good = "a" * 64
        for bad in ({"url_digest": None}, {"url_digest": "abc"}, {"url_digest": URL}, {"kind": ""}, {"kind": 3}, {"key_digest": "tool-key"}, {"key_digest": 5}, {"tools": []}, {"tools": "echo"},
                    {"tools": [1]}, {"url_digest": good.upper()}):
            with self.assertRaises(ValidationFailure, msg=str(bad)):
                frozen_from_capabilities(self.packet(**bad))
        partial = self.packet()
        del partial["connections"][0]["tools"]
        with self.assertRaises(ValidationFailure):
            frozen_from_capabilities(partial)
        repeated = self.packet()
        repeated["connections"].append(dict(repeated["connections"][0]))
        with self.assertRaises(ValidationFailure):
            frozen_from_capabilities(repeated)
        for block in ({"connections": "x"}, {"connections": [3]}, {"connections": [{"name": "no id"}]}, "x"):
            with self.assertRaises(ValidationFailure):
                frozen_from_capabilities(block)
        self.assertEqual({}, frozen_from_capabilities(None))

    def test_malformed_frozen_contexts_fail_closed(self) -> None:
        for bad in ({"contexts": None}, {"contexts": []}, {"contexts": ["x"]}, {"contexts": [{"project": "p"}]}, {"contexts": [{**CONTEXT, "account": 3}]}, {"account_unknown": "no"}, {"account_unknown": None}):
            with self.assertRaises(ValidationFailure, msg=str(bad)):
                frozen_contexts({**self.packet(), **bad})
        packet = self.packet()
        del packet["contexts"]
        with self.assertRaises(ValidationFailure):
            frozen_contexts(packet)

    def test_a_connection_that_was_not_frozen_is_missing(self) -> None:
        self.assertEqual(self.verdict(authority=self.build(frozen={})), "connection_missing")
        self.assertEqual(self.verdict(authority=self.build(frozen={"conn-2": FrozenConnection(url_digest(URL), "external-http", None)})), "connection_missing")

    def test_assignment_removed(self) -> None:
        self.check(lambda: self.put_settings(connections=[ENTRY], assignments=[]), "connection_not_assigned")

    def test_assignment_denied(self) -> None:
        deny = {"subject": f"mcp:{CONN}", "target": f"project:{PROJECT}", "effect": "deny"}
        self.check(lambda: self.put_settings(connections=[ENTRY], assignments=[ALLOW, deny]), "connection_not_assigned")

    def test_assignment_moved_to_another_project(self) -> None:
        self.check(lambda: self.put_settings(connections=[ENTRY], assignments=[{**ALLOW, "target": "project:other-repo"}]), "connection_not_assigned")

    def test_assignment_to_this_project_admits(self) -> None:
        self.put_settings(connections=[ENTRY], assignments=[{**ALLOW, "target": f"project:{PROJECT}"}])
        self.assertIsInstance(self.verdict(), Allowed)

    def test_a_denial_for_an_account_holds_only_when_the_account_is_not_known(self) -> None:
        deny = {"subject": f"mcp:{CONN}", "target": "account:ac-00000000000000aa", "effect": "deny"}
        self.put_settings(connections=[ENTRY], assignments=[ALLOW, deny])
        self.assertIsInstance(self.verdict(), Allowed)       # (the asker is known and is not that account)
        self.assertEqual(self.verdict(authority=self.build(account_unknown=True)), "connection_not_assigned")
        self.assertIsInstance(self.verdict(authority=self.build(contexts=[{**CONTEXT, "account": "ac-0123456789abcdef"}])), Allowed)
        self.assertEqual(self.verdict(authority=self.build(contexts=[{**CONTEXT, "account": "ac-00000000000000aa"}])), "connection_not_assigned")

    def test_every_frozen_context_must_allow_it(self) -> None:
        """A denial for any agent connection the step could run on holds (``freeze`` merges the contexts the same way)."""
        deny = {"subject": f"mcp:{CONN}", "target": "agent:local-b", "effect": "deny"}
        self.put_settings(connections=[ENTRY], assignments=[ALLOW, deny])
        both = [{**CONTEXT, "agent": "local-a"}, {**CONTEXT, "agent": "local-b"}]
        self.assertIsInstance(self.verdict(authority=self.build(contexts=both[:1])), Allowed)
        self.assertEqual(self.verdict(authority=self.build(contexts=both)), "connection_not_assigned")

    def test_tool_unmarked(self) -> None:
        self.check(self.settings(entry={"read_only_tools": []}), "tool_not_marked")

    def test_tool_no_longer_declared(self) -> None:
        self.check(self.settings(entry={"declared_tools": ["write"], "read_only_tools": []}), "tool_not_marked")

    def test_tool_marked_later_admits(self) -> None:
        self.assertEqual(self.verdict(AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/call", "write", SHA, 10)), "tool_not_marked")
        self.put_settings(connections=[{**ENTRY, "read_only_tools": ["echo", "write"]}])
        self.assertIsInstance(self.verdict(AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/call", "write", SHA, 10)), Allowed)

    def test_the_earlier_clauses_come_first(self) -> None:
        self.put_settings(connections=[])
        self.execute(self.STOP)
        self.assertEqual(self.verdict(), "emergency_stop")


class CloudClause(AuthorityCase):
    """Rule 5: a target that is not local follows ``CloudAccess.decision`` for the task's own project with its ``task_id``."""

    def go_cloud(self, *, grant: bool = True, cloud: str = "on") -> None:
        self.local = False
        self.put_settings(connections=[ENTRY], cloud=cloud)
        if grant:
            self.execute(GRANT.format(PROJECT, "GRANTED"))

    def stored(self) -> list[int]:
        return [row[0] for row in self.sql("SELECT cloud FROM tool_gateway_calls WHERE kind='STARTED' ORDER BY sequence_id")]

    def test_a_local_target_needs_no_grant_and_is_recorded_local(self) -> None:
        self.assertTrue(hasattr(self.admit(), "ended"))
        self.assertEqual(self.stored(), [0])

    def test_a_cloud_target_with_the_project_granted_is_admitted_and_recorded_as_cloud(self) -> None:
        self.go_cloud()
        answer = self.admit()
        self.assertTrue(hasattr(answer, "ended"), answer)
        self.assertEqual(self.stored(), [1])
        self.assertEqual(frozenset(self.admission.admit(CONN, "tools/list", None, None, 0).allowed_tools), frozenset({"echo"}))

    def test_a_cloud_target_with_the_grant_off_is_refused(self) -> None:
        self.go_cloud(grant=False)
        self.refused_with("cloud_refused")

    def test_a_cloud_target_with_connections_off_is_refused(self) -> None:
        self.go_cloud(cloud="off")
        self.refused_with("cloud_refused")

    def test_the_grant_revoked_between_two_admits_refuses_the_second(self) -> None:
        self.go_cloud()
        self.assertTrue(hasattr(self.admit(), "ended"))
        self.execute(GRANT.format(PROJECT, "REVOKED"))
        self.refused_with("cloud_refused")
        self.execute(GRANT.format(PROJECT, "GRANTED"))
        self.assertTrue(hasattr(self.admit(), "ended"))

    def test_cloud_connections_turned_off_between_two_admits_refuses_the_second(self) -> None:
        self.go_cloud()
        self.assertTrue(hasattr(self.admit(), "ended"))
        self.put_settings(connections=[ENTRY], cloud="off")
        self.refused_with("cloud_refused")

    def test_the_air_gapped_lock_refuses(self) -> None:
        self.go_cloud()
        document = settings_module.defaults()
        document[settings_module.MCP_CONNECTIONS] = skill_store.canonical_connections([ENTRY])
        document[settings_module.SKILL_ASSIGNMENTS] = skill_assignments.canonical_assignments([ALLOW])
        document[settings_module.CONNECTIONS] = "on"
        document[settings_module.LOCK] = True
        text = json.dumps(document, sort_keys=True, separators=(",", ":"))
        self.execute(f"INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) "
                     f"VALUES(50,'{text}','{settings_module.digest_of_values(document)}',49,'now','test','test')")
        self.refused_with("cloud_refused")

    def test_a_grant_on_another_repository_does_not_help(self) -> None:
        """Acceptance 4: the connection is deployment-wide, but the decision is the task's own project's."""
        self.go_cloud(grant=False)
        self.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,"
                     "network_requirement,credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) SELECT '" + OTHER + "',schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,"
                     "network_requirement,credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at FROM repositories WHERE repository_id='repo'",
                     GRANT.format(OTHER, "GRANTED"))
        self.refused_with("cloud_refused")
        self.execute(GRANT.format(PROJECT, "GRANTED"))
        self.assertTrue(hasattr(self.admit(), "ended"))

    def test_the_decision_is_for_the_tasks_own_project(self) -> None:
        """An authority built for another project than the task's repository is refused even with a grant for that project."""
        self.go_cloud(grant=False)
        self.execute(GRANT.format(PROJECT, "GRANTED"))
        self.assertEqual(self.verdict(authority=self.build(project=OTHER)), "cloud_refused")
        self.assertEqual(self.verdict(), Allowed(cloud=True, tools=frozenset({"echo"})))

    def test_an_unknown_or_failing_classification_is_cloud(self) -> None:
        """Only exactly ``True`` is local: ``False``, an error, ``1``, ``"yes"`` and ``None`` all take the cloud decision (here: refused, the grant is off)."""
        self.put_settings(connections=[ENTRY], cloud="off")

        def raising(connection_id: str) -> bool:      # noqa: ARG001
            raise RuntimeError("no classification")

        for name, answer in (("false", lambda c: False), ("raises", raising), ("one", lambda c: 1), ("string", lambda c: "yes"), ("none", lambda c: None)):      # noqa: ARG005
            with self.subTest(name):
                self.assertEqual(self.verdict(authority=self.build(is_local=answer)), "cloud_refused")
        self.assertEqual(self.verdict(authority=self.build(is_local=lambda c: True)), Allowed(cloud=False, tools=frozenset({"echo"})))       # noqa: ARG005

    def test_a_task_of_another_repository_is_refused(self) -> None:
        self.go_cloud()
        with closing(self.open()) as connection:
            self.assertEqual(self.authority(connection, AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/call", "echo", SHA, 10)), Allowed(cloud=True, tools=frozenset({"echo"})))
        self.execute("PRAGMA foreign_keys=OFF", f"UPDATE tasks SET repository_id='gone' WHERE task_id='{TASK}'")
        self.assertEqual(self.verdict(), "cloud_refused")       # (REQUEST_MISMATCH: the task belongs to a different repository)


class ReadsStayOnTheAdmitConnection(AuthorityCase):
    """Every read, the cloud decision's included, is made on the admit's own connection and sees what that transaction sees."""

    def test_an_uncommitted_grant_is_seen_only_through_the_admit_connection(self) -> None:
        self.local = False
        with closing(self.open()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(self.settings_sql(2, connections=[ENTRY], assignments=[ALLOW], cloud="on"))
            connection.execute(GRANT.format(PROJECT, "GRANTED"))
            seen = self.authority(connection, REQUEST)
            connection.rollback()
        self.assertEqual(seen, Allowed(cloud=True, tools=frozenset({"echo"})))
        with closing(self.open()) as connection:
            self.assertEqual(self.authority(connection, REQUEST), "cloud_refused")       # (committed state: nothing granted)

    def test_an_uncommitted_revocation_is_seen_too(self) -> None:
        self.local = False
        self.put_settings(connections=[ENTRY], cloud="on")
        self.execute(GRANT.format(PROJECT, "GRANTED"))
        with closing(self.open()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(GRANT.format(PROJECT, "REVOKED"))
            seen = self.authority(connection, REQUEST)
            connection.rollback()
        self.assertEqual(seen, "cloud_refused")

    def test_no_other_connection_is_opened(self) -> None:
        self.local = False
        self.put_settings(connections=[ENTRY], cloud="on")
        self.execute(GRANT.format(PROJECT, "GRANTED"))
        with closing(self.open()) as connection, unittest.mock.patch("sqlite3.connect", side_effect=AssertionError("a new connection was opened")), \
                unittest.mock.patch.object(Database, "connect", side_effect=AssertionError("a new connection was opened")):
            self.assertEqual(self.authority(connection, REQUEST), Allowed(cloud=True, tools=frozenset({"echo"})))

    def test_the_bound_reader_has_only_query_and_refuses_another_connection(self) -> None:
        with closing(self.open()) as connection, closing(self.open()) as other:
            reader = auth._BoundReader(connection)
            self.assertEqual([tuple(row) for row in reader.query("SELECT 1")], [(1,)])
            self.assertEqual([tuple(row) for row in reader.query("SELECT 1", connection=connection)], [(1,)])
            with self.assertRaises(RuntimeError):
                reader.query("SELECT 1", connection=other)
            for name in ("transaction", "connect", "audit", "execute"):
                self.assertFalse(hasattr(reader, name), name)
            self.assertFalse(connection.in_transaction)

    def test_the_decision_runs_through_the_reader_for_every_statement(self) -> None:
        """Count the statements the reader gets for a cloud admit: ``decision`` (settings, task, plans, grants) must all arrive there."""
        self.local = False
        self.put_settings(connections=[ENTRY], cloud="on")
        self.execute(GRANT.format(PROJECT, "GRANTED"))
        seen: list[str] = []
        original = auth._BoundReader.query

        def spy(reader: Any, sql: str, parameters: tuple = (), *, connection: Any = None) -> Any:
            seen.append(sql)
            return original(reader, sql, parameters, connection=connection)

        with closing(self.open()) as connection, unittest.mock.patch.object(auth._BoundReader, "query", spy):
            self.assertIsInstance(self.authority(connection, REQUEST), Allowed)
        joined = " ".join(seen)
        for table in ("controller_settings_versions", "FROM tasks", "plan_nodes", "repository_cloud_events", "FROM repositories"):
            self.assertIn(table, joined)


class ClauseOrder(AuthorityCase):
    def test_entry_then_assignment_then_tool_then_cloud(self) -> None:
        def break_entry() -> None:
            self.put_settings(connections=[{**ENTRY, "url": "https://other.example.test/mcp"}], assignments=[ALLOW])

        steps = {
            "connection_changed": (break_entry, REQUEST),
            "connection_not_assigned": (lambda: self.put_settings(connections=[ENTRY], assignments=[]), REQUEST),
            "tool_not_marked": (lambda: None, AdmitRequest(TASK, ATTEMPT, RUNNER, CONN, "tools/call", "write", SHA, 10)),
            "cloud_refused": (lambda: setattr(self, "local", False), REQUEST),
        }
        order = list(steps)
        for i, earlier in enumerate(order):
            for later in order[i + 1:]:
                with self.subTest(earlier=earlier, later=later):
                    self.setUp()
                    request = REQUEST
                    for code in (later, earlier):
                        change, asked = steps[code]
                        change()
                        request = asked if asked is not REQUEST else request
                    # the settings changes above replace each other, so apply the two changes in one version when both are settings changes
                    if {earlier, later} <= {"connection_changed", "connection_not_assigned"}:
                        self.put_settings(connections=[{**ENTRY, "url": "https://other.example.test/mcp"}], assignments=[])
                    with closing(self.open()) as connection:
                        self.assertEqual(self.authority(connection, request), earlier)


if __name__ == "__main__":
    unittest.main()
