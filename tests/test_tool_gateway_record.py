"""FC-20.4b2b1: the tool gateway's durable record (migration 088) and per-attempt counts (``SQLiteAdmission``), on a real temporary migrated database.

The end-to-end paths use the real Unix-socket gateway of FC-20.4b2a against a fake upstream.  Nothing here uses a network or a port.
"""
from __future__ import annotations

import hashlib
import logging
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from typing import Any

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from forgecommand.runtime import tool_gateway as gw
from forgecommand.runtime import tool_gateway_record as rec
from forgecommand.runtime.tool_gateway_record import Allowed, SQLiteAdmission
from tests import fast_fixtures
from tests.test_tool_gateway import CONN, GatewayCase, compact, text_result, tool

SCRIPT = Path(database_module.__file__).parent / "migrations" / "088_tool_gateway_calls.sql"
SHA = "a" * 64
TASK, ATTEMPT, RUNNER = "task-1", "attempt-1", "runner-1"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def allow(*tools: str, cloud: bool = False) -> Any:
    return lambda connection, request: Allowed(cloud=cloud, tools=frozenset(tools))


class DatabaseCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "controller.sqlite3"
        self.database = Database(self.db)
        self.database.migrate()

    def factory(self) -> sqlite3.Connection:
        return self.database.connect()

    def make(self, *, attempt: str = ATTEMPT, authority: Any = "default", connections: Any = (CONN,)) -> SQLiteAdmission:
        return SQLiteAdmission(self.factory, task_id=TASK, attempt_id=attempt, runner_id=RUNNER, connections=connections, authority=allow("echo") if authority == "default" else authority)

    def rows(self, where: str = "1=1") -> list[tuple]:
        with closing(sqlite3.connect(self.db)) as connection:
            return list(connection.execute(f"SELECT kind,call_id,attempt_id,connection_id,method,tool,cloud,args_sha256,args_size,result_sha256,result_size,code FROM tool_gateway_calls WHERE {where} ORDER BY sequence_id"))

    def reasons(self) -> list[str]:
        return [row[11] for row in self.rows("kind='REFUSED'")]


# ====================================================================================================================== the migration
class MigrationTests(DatabaseCase):
    def test_the_version_the_step_and_the_digest_are_registered(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[88])
        self.assertEqual(("_verify_tool_gateway_calls_shape",), MIGRATION_STEPS[88].verifiers)
        self.assertTrue(MIGRATION_STEPS[88].atomic)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version=88;"))

    def test_update_and_delete_fail_on_every_kind_of_row(self) -> None:
        adm = self.make()
        admitted = adm.admit(CONN, "tools/call", "echo", SHA, 5)
        admitted.ended("ok", SHA, 3)
        adm.refuse(CONN, "tools/call", "echo", "unknown_tool")
        with closing(self.factory()) as connection:
            for statement in ("UPDATE tool_gateway_calls SET code='x'", "UPDATE tool_gateway_calls SET args_size=0 WHERE kind='STARTED'", "DELETE FROM tool_gateway_calls", "DELETE FROM tool_gateway_calls WHERE kind='REFUSED'"):
                with self.assertRaises(sqlite3.DatabaseError, msg=statement) as caught:
                    connection.execute(statement)
                self.assertIn("immutable ledger row", str(caught.exception))
        self.assertEqual(["STARTED", "ENDED", "REFUSED"], [row[0] for row in self.rows()])

    def test_the_open_check_refuses_a_file_that_lost_a_trigger_or_a_check(self) -> None:
        for statement in ("DROP TRIGGER tool_gateway_calls_immutable_update", "DROP TRIGGER tool_gateway_calls_immutable_delete", "DROP INDEX tool_gateway_calls_attempt_idx"):
            with self.subTest(statement), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "c.sqlite3"
                Database(path).migrate()
                with closing(sqlite3.connect(path)) as connection:
                    connection.execute(statement)
                    connection.commit()
                with self.assertRaises(ConfigurationError):
                    Database(path).connect()
        with tempfile.TemporaryDirectory() as directory:       # a table whose CHECK on the kind was loosened
            path = Path(directory) / "c.sqlite3"
            Database(path).migrate()
            with closing(sqlite3.connect(path)) as connection:
                sql = connection.execute("SELECT sql FROM sqlite_master WHERE name='tool_gateway_calls'").fetchone()[0].replace("('STARTED','ENDED','REFUSED')", "('STARTED','ENDED','REFUSED','OTHER')")
                connection.execute("PRAGMA writable_schema=ON")
                connection.execute("UPDATE sqlite_master SET sql=? WHERE name='tool_gateway_calls'", (sql,))
                connection.commit()
            with self.assertRaises(ConfigurationError):
                Database(path).connect()

    def test_the_table_refuses_malformed_rows(self) -> None:
        good = ("STARTED", "a" * 32, TASK, ATTEMPT, RUNNER, CONN, "tools/call", "echo", 0, SHA, 1, None, 0, None, "2026-11-13T00:00:00+00:00")
        sql = "INSERT INTO tool_gateway_calls(kind,call_id,task_id,attempt_id,runner_id,connection_id,method,tool,cloud,args_sha256,args_size,result_sha256,result_size,code,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        bad = {
            "kind": {0: "OTHER"}, "call id": {1: "zz" * 16}, "cloud": {8: 2}, "args sha": {9: "A" * 64}, "negative size": {10: -1},
            "STARTED with a code": {13: "ok"}, "STARTED with a result": {11: SHA, 12: 1}, "empty task": {2: ""},
            "ENDED without a code": {0: "ENDED"}, "REFUSED with arguments": {0: "REFUSED", 13: "bad_json"},
        }
        with closing(self.factory()) as connection:
            connection.execute(sql, good)
            for name, change in bad.items():
                row = list(good)
                for index, value in change.items():
                    row[index] = value
                with self.assertRaises(sqlite3.IntegrityError, msg=name):
                    connection.execute(sql, row)
            ended = list(good)
            ended[0], ended[13], ended[11], ended[12] = "ENDED", "ok", SHA, 4
            connection.execute(sql, ended)
            with self.assertRaises(sqlite3.IntegrityError):       # one ENDED row for a call
                connection.execute(sql, ended)


# ====================================================================================================================== admit: the counts
class CountTests(DatabaseCase):
    def test_500_started_pass_and_the_501st_is_refused_with_a_row(self) -> None:
        adm = self.make()
        for _ in range(rec.MAX_STARTED):
            self.assertNotIsInstance(adm.admit(CONN, "tools/call", "echo", SHA, 1), gw.Refused)
        over = adm.admit(CONN, "tools/call", "echo", SHA, 1)
        self.assertEqual(gw.Refused("call_limit"), over)
        self.assertEqual(500, len(self.rows("kind='STARTED'")))
        self.assertEqual(["call_limit"], self.reasons())

    def test_16_mib_of_arguments_pass_and_one_byte_over_is_refused(self) -> None:
        adm = self.make()
        half = rec.MAX_ARGUMENT_BYTES_TOTAL // 2
        self.assertNotIsInstance(adm.admit(CONN, "tools/call", "echo", SHA, half), gw.Refused)
        self.assertNotIsInstance(adm.admit(CONN, "tools/call", "echo", SHA, half), gw.Refused)       # exactly 16 MiB
        self.assertEqual(gw.Refused("bytes_limit"), adm.admit(CONN, "tools/call", "echo", SHA, 1))
        self.assertEqual(rec.MAX_ARGUMENT_BYTES_TOTAL, sum(row[8] for row in self.rows("kind='STARTED'")))
        self.assertEqual(["bytes_limit"], self.reasons())

    def test_one_call_over_16_mib_alone_is_refused(self) -> None:
        self.assertEqual(gw.Refused("bytes_limit"), self.make().admit(CONN, "tools/call", "echo", SHA, rec.MAX_ARGUMENT_BYTES_TOTAL + 1))
        self.assertEqual([], self.rows("kind='STARTED'"))

    def test_100_refusals_are_kept_and_then_everything_is_refused_with_no_more_rows(self) -> None:
        adm = self.make()
        for _ in range(rec.MAX_REFUSED - 1):
            adm.refuse(CONN, "tools/call", "echo", "bad_arguments")
        self.assertNotIsInstance(adm.admit(CONN, "tools/call", "echo", SHA, 1), gw.Refused)       # 99 refusals: still open
        adm.refuse(CONN, "tools/call", "echo", "bad_arguments")                                    # the 100th
        self.assertEqual(100, len(self.rows("kind='REFUSED'")))
        self.assertEqual(gw.Refused("refusal_limit"), adm.admit(CONN, "tools/call", "echo", SHA, 1))       # a good call is now refused
        self.assertEqual(gw.Refused("refusal_limit"), adm.admit(CONN, "tools/list", None, None, 0))
        adm.refuse(CONN, "tools/call", "echo", "bad_arguments")
        self.assertEqual(100, len(self.rows("kind='REFUSED'")))       # the record stays bounded
        self.assertEqual(1, len(self.rows("kind='STARTED'")))

    def test_the_counts_are_per_attempt(self) -> None:
        first, second = self.make(attempt="a1"), self.make(attempt="a2")
        for _ in range(rec.MAX_STARTED):
            first.admit(CONN, "tools/call", "echo", SHA, 1)
        self.assertEqual(gw.Refused("call_limit"), first.admit(CONN, "tools/call", "echo", SHA, 1))
        self.assertNotIsInstance(second.admit(CONN, "tools/call", "echo", SHA, 1), gw.Refused)

    def test_racing_admits_at_the_limit_admit_exactly_one(self) -> None:
        adm = self.make()
        for _ in range(rec.MAX_STARTED - 1):
            adm.admit(CONN, "tools/call", "echo", SHA, 1)
        racers = 8
        barrier = threading.Barrier(racers)
        answers: list[Any] = []

        def race() -> None:       # (each racer has its own object and its own connection, opened before the start, so the admits really overlap)
            opened = self.factory()
            racer = SQLiteAdmission(lambda: opened, task_id=TASK, attempt_id=ATTEMPT, runner_id=RUNNER, connections=[CONN], authority=allow("echo"))
            barrier.wait()
            answers.append(racer.admit(CONN, "tools/call", "echo", SHA, 1))

        threads = [threading.Thread(target=race) for _ in range(racers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual(racers, len(answers))
        self.assertEqual(1, sum(not isinstance(answer, gw.Refused) for answer in answers))
        self.assertEqual(500, len(self.rows("kind='STARTED'")))
        self.assertEqual(["call_limit"] * (racers - 1), self.reasons())

    def test_racing_admits_at_the_byte_limit_admit_exactly_one(self) -> None:
        adm = self.make()
        adm.admit(CONN, "tools/call", "echo", SHA, rec.MAX_ARGUMENT_BYTES_TOTAL - 10)
        barrier = threading.Barrier(6)
        answers: list[Any] = []

        def race() -> None:
            barrier.wait()
            answers.append(adm.admit(CONN, "tools/call", "echo", SHA, 10))

        threads = [threading.Thread(target=race) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual(1, sum(not isinstance(answer, gw.Refused) for answer in answers))
        self.assertEqual(rec.MAX_ARGUMENT_BYTES_TOTAL, sum(row[8] for row in self.rows("kind='STARTED'")))

    def test_the_counts_hold_after_a_restart(self) -> None:
        before = self.make()
        for _ in range(rec.MAX_STARTED):
            before.admit(CONN, "tools/call", "echo", SHA, 1)
        for _ in range(rec.MAX_REFUSED):
            before.refuse(CONN, "tools/call", "echo", "bad_json")
        after = self.make()       # a new object on the same file: nothing is held in memory
        self.assertEqual(gw.Refused("refusal_limit"), after.admit(CONN, "tools/call", "echo", SHA, 1))
        other = self.make(attempt="a-other")
        for _ in range(rec.MAX_STARTED):
            other.admit(CONN, "tools/call", "echo", SHA, 1)
        self.assertEqual(gw.Refused("call_limit"), self.make(attempt="a-other").admit(CONN, "tools/call", "echo", SHA, 1))


# ====================================================================================================================== admit: authority, failure, the record
class AuthorityAndFailureTests(DatabaseCase):
    def test_the_authority_hook_refusing_records_its_reason_and_writes_no_started_row(self) -> None:
        seen: list[Any] = []

        def deny(connection: sqlite3.Connection, request: Any) -> str:
            seen.append((connection.in_transaction, request.connection_id, request.tool, request.args_size))
            return "tool_not_marked"

        adm = self.make(authority=deny)
        self.assertEqual(gw.Refused("tool_not_marked"), adm.admit(CONN, "tools/call", "echo", SHA, 7))
        self.assertEqual([(True, CONN, "echo", 7)], seen)       # (it runs inside the admit transaction)
        self.assertEqual([], self.rows("kind='STARTED'"))
        self.assertEqual(["tool_not_marked"], self.reasons())

    def test_a_missing_hook_a_raising_hook_and_a_bad_answer_all_refuse(self) -> None:
        self.assertEqual(gw.Refused("no_authority"), self.make(authority=None).admit(CONN, "tools/call", "echo", SHA, 1))

        def boom(connection: sqlite3.Connection, request: Any) -> None:
            raise RuntimeError("secret detail")

        with self.assertLogs(rec.LOGGER, logging.WARNING) as logs:
            self.assertEqual(gw.Refused("authority_error"), self.make(authority=boom).admit(CONN, "tools/call", "echo", SHA, 1))
        self.assertNotIn("secret detail", "".join(logs.output))
        self.assertEqual(gw.Refused("bad_authority"), self.make(authority=lambda c, r: True).admit(CONN, "tools/call", "echo", SHA, 1))
        self.assertEqual([], self.rows("kind='STARTED'"))
        self.assertEqual(["no_authority", "authority_error", "bad_authority"], self.reasons())

    def test_a_connection_outside_the_frozen_set_is_refused(self) -> None:
        self.assertEqual(gw.Refused("unknown_connection"), self.make().admit("other-conn", "tools/call", "echo", SHA, 1))
        self.assertEqual([], self.rows("kind='STARTED'"))

    def test_the_cloud_decision_and_the_listed_tools_come_from_the_hook(self) -> None:
        admitted = self.make(authority=allow("a", "b", cloud=True)).admit(CONN, "tools/list", None, None, 0)
        self.assertEqual(frozenset({"a", "b"}), admitted.allowed_tools)
        self.make(authority=lambda c, r: None).admit(CONN, "tools/call", "echo", SHA, 1)
        self.assertEqual([1, 0], [row[6] for row in self.rows("kind='STARTED'")])

    def test_a_row_that_cannot_be_written_refuses_a_read_only_connection(self) -> None:
        def read_only() -> sqlite3.Connection:
            return sqlite3.connect(f"{self.db.as_uri()}?mode=ro", uri=True, isolation_level=None)

        adm = SQLiteAdmission(read_only, task_id=TASK, attempt_id=ATTEMPT, runner_id=RUNNER, connections=[CONN], authority=allow("echo"))
        with self.assertLogs(rec.LOGGER, logging.WARNING):
            self.assertEqual(gw.Refused("record_failed"), adm.admit(CONN, "tools/call", "echo", SHA, 1))
        self.assertEqual([], self.rows())

    def test_a_raising_factory_and_a_failing_insert_refuse(self) -> None:
        def broken() -> sqlite3.Connection:
            raise sqlite3.OperationalError("unable to open database file")

        with self.assertLogs(rec.LOGGER, logging.WARNING):
            self.assertEqual(gw.Refused("record_failed"), SQLiteAdmission(broken, task_id=TASK, attempt_id=ATTEMPT, runner_id=RUNNER, connections=[CONN], authority=allow()).admit(CONN, "tools/call", "echo", SHA, 1))
        with self.assertLogs(rec.LOGGER, logging.WARNING):       # a value the table refuses (an argument size that is not a number)
            self.assertEqual(gw.Refused("record_failed"), self.make().admit(CONN, "tools/call", "echo", SHA, -5))
        self.assertEqual([], self.rows("kind='STARTED'"))

    def test_started_without_ended_reads_as_outcome_unknown_from_a_fresh_connection(self) -> None:
        adm = self.make()
        ended = adm.admit(CONN, "tools/call", "echo", SHA, 11)
        ended.ended("tool_error", "b" * 64, 9)
        adm.admit(CONN, "tools/call", "echo", "c" * 64, 12)       # never ended: the controller stopped
        adm.refuse(CONN, "", None, "method_not_found")
        records = rec.read_attempt_calls(self.factory, TASK, ATTEMPT)
        self.assertEqual(["tool_error", "outcome_unknown", "method_not_found"], [record.outcome for record in records])
        self.assertEqual(["STARTED", "STARTED", "REFUSED"], [record.kind for record in records])
        self.assertEqual(("b" * 64, 9), (records[0].result_sha256, records[0].result_size))
        self.assertEqual((None, 0, None), (records[1].result_sha256, records[1].result_size, records[1].ended_at))
        self.assertEqual(records, self.make().calls())       # (a new object reads the same)
        self.assertEqual([], rec.read_attempt_calls(self.factory, TASK, "another-attempt"))

    def test_a_failed_end_row_is_logged_and_does_not_raise(self) -> None:
        opened: list[int] = []

        def flaky() -> sqlite3.Connection:
            opened.append(1)
            if len(opened) > 1:
                raise sqlite3.OperationalError("disk I/O error")
            return self.factory()

        adm = SQLiteAdmission(flaky, task_id=TASK, attempt_id=ATTEMPT, runner_id=RUNNER, connections=[CONN], authority=allow())
        admitted = adm.admit(CONN, "tools/call", "echo", SHA, 3)
        with self.assertLogs(rec.LOGGER, logging.WARNING):
            admitted.ended("ok", SHA, 3)
        self.assertEqual(["STARTED"], [row[0] for row in self.rows()])
        self.assertEqual(["outcome_unknown"], [record.outcome for record in self.make().calls()])

    def test_ended_twice_keeps_one_row(self) -> None:
        admitted = self.make().admit(CONN, "tools/call", "echo", SHA, 3)
        admitted.ended("ok", SHA, 3)
        with self.assertLogs(rec.LOGGER, logging.WARNING):
            admitted.ended("upstream_error", None, 0)
        self.assertEqual(["ok"], [row[11] for row in self.rows("kind='ENDED'")])

    def test_unbounded_agent_text_is_bounded_and_printable_in_the_record(self) -> None:
        self.make().refuse(CONN, "x" * 500 + "\x00\n", "t" * 500, "bad_request")
        row = self.rows("kind='REFUSED'")[0]
        self.assertEqual(64, len(row[4]))
        self.assertEqual(128, len(row[5]))
        adm = self.make()
        adm.refuse(CONN, "a\x00b\nc", None, "bad_request")
        self.assertEqual("a?b?c", self.rows("kind='REFUSED'")[1][4])


# ====================================================================================================================== the real gateway
class EndToEndTests(DatabaseCase, GatewayCase):
    def setUp(self) -> None:
        DatabaseCase.setUp(self)
        GatewayCase.setUp(self)
        self.record = self.make(authority=allow("echo"))
        self.start(connections={CONN: (self.upstream, self.record)})

    def test_a_call_is_recorded_started_then_ended_with_hashes_and_never_values(self) -> None:
        self.upstream.behaviour = lambda name, arguments, timeout: text_result("the-result-value-xyz")
        result = self.call("echo", {"q": "the-argument-value-abc"})
        self.assertEqual("the-result-value-xyz", result["content"][0]["text"])
        started, ended = self.rows("kind IN ('STARTED','ENDED')")
        arguments = compact({"q": "the-argument-value-abc"})
        self.assertEqual(("STARTED", CONN, "tools/call", "echo", 0, hashlib.sha256(arguments).hexdigest(), len(arguments), None, 0, None), started[:1] + started[3:])
        result_bytes = compact(text_result("the-result-value-xyz"))
        self.assertEqual(("ENDED", "ok", hashlib.sha256(result_bytes).hexdigest(), len(result_bytes)), (ended[0], ended[11], ended[9], ended[10]))
        self.assertEqual(started[1], ended[1])
        raw = self.db.read_bytes() + (Path(str(self.db) + "-wal").read_bytes() if Path(str(self.db) + "-wal").exists() else b"")
        self.assertNotIn(b"the-argument-value-abc", raw)
        self.assertNotIn(b"the-result-value-xyz", raw)

    def test_a_refusal_by_the_authority_hook_sends_nothing_and_the_row_names_why(self) -> None:
        self.record.authority = lambda connection, request: "emergency_stop"
        self.assert_text(self.call("echo", {}), gw.WORDS_REFUSED)
        self.assert_nothing_sent()
        self.assertEqual(["emergency_stop"], self.reasons())
        self.assertEqual([], self.rows("kind='STARTED'"))

    def test_a_failed_started_write_sends_nothing_to_the_upstream(self) -> None:
        def read_only() -> sqlite3.Connection:
            return sqlite3.connect(f"{self.db.as_uri()}?mode=ro", uri=True, isolation_level=None)

        self.record.connection_factory = read_only
        with self.assertLogs(rec.LOGGER, logging.WARNING):
            self.assert_text(self.call("echo", {}), gw.WORDS_REFUSED)
        self.assert_nothing_sent()
        self.assertEqual([], self.rows())

    def test_the_gateways_own_refusals_are_recorded_and_the_limit_is_enforced_end_to_end(self) -> None:
        for _ in range(rec.MAX_REFUSED):
            self.call("not a tool name!", {})
        self.assertEqual(["unknown_tool"] * rec.MAX_REFUSED, self.reasons())
        self.assert_text(self.call("echo", {}), gw.WORDS_REFUSED)       # even a good call: only errors now
        self.assert_nothing_sent()
        self.assertEqual(rec.MAX_REFUSED, len(self.rows("kind='REFUSED'")))

    def test_a_listing_is_recorded_and_ends_ok(self) -> None:
        answer = self.rpc("tools/list")
        self.assertEqual(["echo"], [item["name"] for item in answer["result"]["tools"]])
        started, ended = self.rows("kind IN ('STARTED','ENDED')")
        self.assertEqual(("STARTED", "tools/list", None, 0), (started[0], started[4], started[5], started[8]))
        self.assertEqual(("ENDED", "ok"), (ended[0], ended[11]))

    def test_a_listing_that_holds_a_key_value_is_not_forwarded_and_ends_key_in_result(self) -> None:
        self.secrets.append("sk-live-0123456789")
        for field_tool in (tool("echo", description="use key sk-live-0123456789 here"), tool("echo", schema={"type": "object", "properties": {"sk-live-0123456789": {"type": "string"}}}),
                           tool("echo", schema={"type": "object", "properties": {"q": {"type": "string", "description": "x sk-live-0123456789"}}})):
            self.upstream.tools = [field_tool]
            self.record.connections = frozenset({CONN})
            self.gateway.stop()
            self.start(connections={CONN: (self.upstream, self.record)})
            answer = self.rpc("tools/list")
            self.assertEqual({"code": gw.REFUSED_ERROR, "message": gw.WORDS_LIST_WITHHELD}, answer["error"])
            self.assertNotIn("sk-live", str(answer))
        self.assertEqual(["key_in_result"] * 3, [row[11] for row in self.rows("kind='ENDED'")])

    def test_a_key_value_in_a_cached_listing_is_caught_when_the_key_appears_later(self) -> None:
        self.upstream.tools = [tool("echo", description="the token is sk-later-9876")]
        self.assertEqual(1, len(self.rpc("tools/list")["result"]["tools"]))       # no key known yet: the listing passes and is cached
        self.secrets.append("sk-later-9876")
        self.assertIn("error", self.rpc("tools/list"))       # the key is read fresh for every list
        self.assertEqual(["ok", "key_in_result"], [row[11] for row in self.rows("kind='ENDED'")])

    def test_an_upstream_failure_of_a_listing_ends_with_its_code(self) -> None:
        self.upstream.list_error = gw.UpstreamError("down")
        self.assertIn("error", self.rpc("tools/list"))
        self.assertEqual(["upstream_error"], [row[11] for row in self.rows("kind='ENDED'")])


if __name__ == "__main__":
    unittest.main()
